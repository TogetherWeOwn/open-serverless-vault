// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Client first-contact routes (M1-9): config loading and validation,
 * `/api/config`, liveness/time/version, CORS, the placeholder vault shell,
 * static client files and the E4/E5 unknown-route shapes.
 *
 * Covers OSV-CONFIG-001, OSV-CONFIG-002, OSV-CONFIG-003, OSV-CONFIG-004,
 * OSV-CONFIG-005, OSV-CONFIG-008 and OSV-WEB-001. Expectations mirror the
 * contract cases (F-CONFIG-01..05, F-A-16, F-A-19, E4, E5, OBS-01..06,
 * OQ-F-07, OQ-A-03) and the 1.37.4 baseline behaviour they pin; the
 * differential run replays the same surface against the 1.37.4 baseline.
 */
import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { clearFallbackLimits } from "../src/http/admission";
import { isApiUnknownRoute, onErrorHandler } from "../src/http/first-contact";
import { isCanonicalPath, rewriteRequestTarget } from "../src/http/normalize";
import worker from "../src/index";
import {
  CONFIG_VERSION,
  clearConfigCache,
  FORCED_FEATURE_FLAG,
  filterFeatureFlags,
  loadServerConfig,
  parseDomainVar,
  validateConfig,
} from "../src/services/config";
import { countingDb, resetAuthDb, TEST_NOW_US, throwingDb } from "./auth-helpers";

const ORIGIN = "https://vault.example.test";
const MICRO_Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const CTX = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

function testEnv(db: D1Database | undefined, vars: Record<string, string | undefined> = {}): Env {
  return {
    ...(env as unknown as Record<string, unknown>),
    DB: db,
    DOMAIN: ORIGIN,
    SIGNUPS_ALLOWED: "true",
    ...vars,
  } as unknown as Env;
}

async function edgeFetch(
  url: string,
  init: RequestInit | undefined,
  db: D1Database | undefined,
  vars: Record<string, string | undefined> = {},
): Promise<Response> {
  return worker.fetch(new Request(url, init), testEnv(db, vars), CTX);
}

async function seedOverride(db: D1Database, key: string, value: string): Promise<void> {
  await db
    .prepare("INSERT INTO config_overrides (key, value, updated_at) VALUES (?1, ?2, ?3);")
    .bind(key, value, TEST_NOW_US)
    .run();
}

function expectBaselineHeaders(res: Response, contentType: RegExp): void {
  expect(res.headers.get("content-type")).toMatch(contentType);
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  // DV-1: `no-referrer` is stricter than the baseline's `same-origin` (R9 WV-C7).
  expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  expect(res.headers.get("x-frame-options")).toBe("SAMEORIGIN");
  expect(res.headers.get("x-robots-tag")).toBe("noindex, nofollow");
  expect(res.headers.get("cross-origin-resource-policy")).toBe("same-origin");
  expect(res.headers.get("cross-origin-opener-policy")).toBe("same-origin");
  expect(res.headers.get("strict-transport-security")).toMatch(/^max-age=\d+/);
  expect(res.headers.get("permissions-policy")).toContain("camera=()");
  const csp = res.headers.get("content-security-policy") ?? "";
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain("unsafe-inline");
}

beforeEach(() => {
  clearFallbackLimits();
  clearConfigCache();
  vi.restoreAllMocks();
});

describe("DOMAIN parsing (OSV-CONFIG-004, OSV-CONFIG-005)", () => {
  it("accepts a bare origin and an origin with one path segment", () => {
    expect(parseDomainVar("https://vault.example.test")).toEqual({
      domain: "https://vault.example.test",
      origin: "https://vault.example.test",
      basePath: "",
    });
    expect(parseDomainVar("https://h.example.test/vw")).toEqual({
      domain: "https://h.example.test/vw",
      origin: "https://h.example.test",
      basePath: "/vw",
    });
  });

  it("fails closed on missing, malformed and out-of-shape values", () => {
    for (const raw of [
      undefined,
      "",
      "   ",
      "not-a-url",
      "ftp://vault.example.test",
      "https://vault.example.test/vw/",
      "https://vault.example.test/a/b",
      "https://vault.example.test/?x=1",
      "https://vault.example.test/#f",
      "https://user:pass@vault.example.test",
      42,
    ]) {
      expect(() => parseDomainVar(raw), JSON.stringify(raw)).toThrowError(/invalid DOMAIN/);
    }
  });
});

describe("feature flags (OSV-CONFIG-002, OSV-CONFIG-005)", () => {
  it("trims, drops empties and filters through the allow-list", () => {
    const { kept, unknown } = filterFeatureFlags([
      "pm-32009-new-item-types",
      " ssh-agent ",
      "enable-basic-auth-response",
      "",
      "bogus",
      "pm-32009-new-item-types",
    ]);
    expect(kept).toEqual(["pm-32009-new-item-types", "enable-basic-auth-response"]);
    expect(unknown).toEqual(["ssh-agent", "bogus"]);
  });

  it("warns and drops unknown flags on load, throws on validate", async () => {
    const db = await resetAuthDb();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const vars = {
      EXPERIMENTAL_CLIENT_FEATURE_FLAGS:
        " pm-32009-new-item-types, ssh-agent ,enable-basic-auth-response,,bogus",
    };
    const config = await loadServerConfig(testEnv(db, vars), db);
    expect(config.featureFlags).toEqual([
      "enable-basic-auth-response",
      FORCED_FEATURE_FLAG,
      "pm-32009-new-item-types",
    ]);
    expect(warn).toHaveBeenCalledOnce();
    expect(warn.mock.calls[0]?.[0]).toMatch(/ssh-agent.*bogus|bogus.*ssh-agent/);
    await expect(validateConfig(testEnv(db, vars), db)).rejects.toThrowError(/unknown flags/);
  });

  it("always reports the forced flag, even with no operator flags", async () => {
    const db = await resetAuthDb();
    const config = await loadServerConfig(testEnv(db), db);
    expect(config.featureFlags).toEqual([FORCED_FEATURE_FLAG]);
  });
});

const absentConfigVars = {
  DOMAIN: undefined,
  SIGNUPS_ALLOWED: undefined,
  CLIENT_SUPPRESS_ONBOARDING: undefined,
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: undefined,
  SERVER_VERSION: undefined,
  GIT_HASH: undefined,
};
const overrideConfigVars = {
  DOMAIN: "https://over.example.test/vw",
  SIGNUPS_ALLOWED: "true",
  CLIENT_SUPPRESS_ONBOARDING: "true",
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "pm-32009-new-item-types",
  SERVER_VERSION: "synthetic-override-version",
  GIT_HASH: "synthetic-override-hash",
};
const deployConfigVars = {
  DOMAIN: ORIGIN,
  SIGNUPS_ALLOWED: "false",
  CLIENT_SUPPRESS_ONBOARDING: "false",
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "enable-basic-auth-response",
  SERVER_VERSION: "synthetic-deploy-version",
  GIT_HASH: "synthetic-deploy-hash",
};

async function seedConfigOverrides(db: D1Database): Promise<void> {
  for (const [key, value] of Object.entries(overrideConfigVars)) {
    await seedOverride(db, key, value);
  }
}

describe.each([
  ["load", loadServerConfig],
  ["validate", validateConfig],
] as const)("%s parsing and precedence (OSV-CONFIG-005)", (_name, resolve) => {
  it("uses defaults when both sources are absent, but still requires DOMAIN", async () => {
    const db = await resetAuthDb();
    const config = await resolve(testEnv(db, { ...absentConfigVars, DOMAIN: ORIGIN }), db);
    expect(config).toEqual({
      domain: ORIGIN,
      origin: ORIGIN,
      basePath: "",
      signupsAllowed: false,
      suppressOnboarding: false,
      featureFlags: [FORCED_FEATURE_FLAG],
      serverVersion: "",
      gitHash: "",
    });
    await expect(resolve(testEnv(db, absentConfigVars), db)).rejects.toThrowError(/DOMAIN/);
  });

  it("prefers Worker vars over D1 config_overrides for all six keys", async () => {
    const db = await resetAuthDb();
    await seedConfigOverrides(db);
    expect(await resolve(testEnv(db, deployConfigVars), db)).toEqual({
      domain: ORIGIN,
      origin: ORIGIN,
      basePath: "",
      signupsAllowed: false,
      suppressOnboarding: false,
      featureFlags: ["enable-basic-auth-response", FORCED_FEATURE_FLAG],
      serverVersion: "synthetic-deploy-version",
      gitHash: "synthetic-deploy-hash",
    });
  });

  it("uses D1 config_overrides when Worker vars are undefined", async () => {
    const db = await resetAuthDb();
    await seedConfigOverrides(db);
    expect(await resolve(testEnv(db, absentConfigVars), db)).toEqual({
      domain: "https://over.example.test/vw",
      origin: "https://over.example.test",
      basePath: "/vw",
      signupsAllowed: true,
      suppressOnboarding: true,
      featureFlags: [FORCED_FEATURE_FLAG, "pm-32009-new-item-types"],
      serverVersion: "synthetic-override-version",
      gitHash: "synthetic-override-hash",
    });
  });

  it.each(["", null])("does not fall through to overrides for present %s values", async (raw) => {
    const db = await resetAuthDb();
    await seedConfigOverrides(db);
    const bindings = {
      ...testEnv(db, deployConfigVars),
      SIGNUPS_ALLOWED: raw,
      CLIENT_SUPPRESS_ONBOARDING: raw,
      EXPERIMENTAL_CLIENT_FEATURE_FLAGS: raw,
      SERVER_VERSION: raw,
      GIT_HASH: raw,
    } as unknown as Env;
    const config = await resolve(bindings, db);
    expect(config.signupsAllowed).toBe(false);
    expect(config.suppressOnboarding).toBe(false);
    expect(config.featureFlags).toEqual([FORCED_FEATURE_FLAG]);
    expect(config.serverVersion).toBe("");
    expect(config.gitHash).toBe("");
    await expect(resolve({ ...bindings, DOMAIN: raw } as Env, db)).rejects.toThrowError(
      /DOMAIN/,
    );
  });

  it.each([
    ["DOMAIN", "not-a-url"],
    ["SIGNUPS_ALLOWED", "yes"],
    ["CLIENT_SUPPRESS_ONBOARDING", "yes"],
  ])("rejects invalid winning %s in either source, never falling back", async (key, value) => {
    const db = await resetAuthDb();
    await seedConfigOverrides(db);
    await expect(
      resolve(testEnv(db, { ...deployConfigVars, [key]: value }), db),
    ).rejects.toThrowError(new RegExp(key));
    await db
      .prepare("UPDATE config_overrides SET value = ?1 WHERE key = ?2;")
      .bind(value, key)
      .run();
    await expect(resolve(testEnv(db, absentConfigVars), db)).rejects.toThrowError(
      new RegExp(key),
    );
  });

  it.each([false, 0])("does not treat a malformed falsy boolean %s as absent", async (raw) => {
    const db = await resetAuthDb();
    await seedOverride(db, "SIGNUPS_ALLOWED", "true");
    const bindings = { ...testEnv(db), SIGNUPS_ALLOWED: raw } as unknown as Env;
    await expect(resolve(bindings, db)).rejects.toThrowError(/SIGNUPS_ALLOWED/);
  });

  it("ignores invalid lower-source values and unknown override keys", async () => {
    const db = await resetAuthDb();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await seedOverride(db, "DOMAIN", "not-a-url");
    await seedOverride(db, "SIGNUPS_ALLOWED", "yes");
    await seedOverride(db, "CLIENT_SUPPRESS_ONBOARDING", "yes");
    await seedOverride(db, "EXPERIMENTAL_CLIENT_FEATURE_FLAGS", "unknown-synthetic-flag");
    await seedOverride(db, "FUTURE_KEY", "anything");
    const config = await resolve(testEnv(db, deployConfigVars), db);
    expect(config.domain).toBe(ORIGIN);
    expect(config.signupsAllowed).toBe(false);
    expect(config.suppressOnboarding).toBe(false);
    expect(config.featureFlags).toEqual(["enable-basic-auth-response", FORCED_FEATURE_FLAG]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("fails closed on a missing or unreadable DB after a successful load", async () => {
    const db = await resetAuthDb();
    await resolve(testEnv(db, deployConfigVars), db);
    await expect(resolve(testEnv(undefined, deployConfigVars), undefined)).rejects.toThrowError(
      /D1 binding/,
    );
    const broken = throwingDb();
    await expect(resolve(testEnv(broken, deployConfigVars), broken)).rejects.toThrow();
  });
});

describe("effective-source cache and flags (OSV-CONFIG-005)", () => {
  it("recomputes on effective-source changes, not masked override changes", async () => {
    const db = await resetAuthDb();
    await seedConfigOverrides(db);
    const override = await loadServerConfig(testEnv(db, absentConfigVars), db);
    const deploy = await loadServerConfig(testEnv(db, deployConfigVars), db);
    expect(deploy).not.toEqual(override);
    await db
      .prepare("UPDATE config_overrides SET value = ?1 WHERE key = ?2;")
      .bind("synthetic-updated-version", "SERVER_VERSION")
      .run();
    expect(await loadServerConfig(testEnv(db, deployConfigVars), db)).toBe(deploy);
    const updated = await loadServerConfig(testEnv(db, absentConfigVars), db);
    expect(updated).toEqual({ ...override, serverVersion: "synthetic-updated-version" });
    expect(await validateConfig(testEnv(db, absentConfigVars), db)).toEqual(updated);
    await db.prepare("DELETE FROM config_overrides;").run();
    const defaults = await loadServerConfig(
      testEnv(db, { ...absentConfigVars, DOMAIN: ORIGIN }),
      db,
    );
    expect(defaults.signupsAllowed).toBe(false);
    expect(defaults.serverVersion).toBe("");
    expect(defaults.featureFlags).toEqual([FORCED_FEATURE_FLAG]);
    await expect(loadServerConfig(testEnv(db, absentConfigVars), db)).rejects.toThrowError(
      /DOMAIN/,
    );
  });

  it.each(["deploy", "override"])(
    "warns on load and rejects on validate for winning %s flags",
    async (source) => {
      const db = await resetAuthDb();
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      await seedOverride(db, "EXPERIMENTAL_CLIENT_FEATURE_FLAGS", "unknown-override-flag");
      const bindings = testEnv(db, {
        EXPERIMENTAL_CLIENT_FEATURE_FLAGS: source === "deploy" ? "unknown-deploy-flag" : undefined,
      });
      const config = await loadServerConfig(bindings, db);
      expect(config.featureFlags).toEqual([FORCED_FEATURE_FLAG]);
      expect(await loadServerConfig(bindings, db)).toBe(config);
      expect(warn.mock.calls).toEqual([
        [`config: ignoring unknown EXPERIMENTAL_CLIENT_FEATURE_FLAGS: unknown-${source}-flag`],
      ]);
      await expect(validateConfig(bindings, db)).rejects.toThrowError(
        new RegExp(`unknown-${source}-flag`),
      );
    },
  );
});

describe("GET /api/config (OSV-CONFIG-001, OSV-CONFIG-002, OSV-CONFIG-008)", () => {
  const expectedDefaults = {
    object: "config",
    version: "2026.6.0",
    gitHash: "",
    server: { name: "Vaultwarden", url: "https://github.com/dani-garcia/vaultwarden" },
    environment: {
      vault: ORIGIN,
      api: `${ORIGIN}/api`,
      identity: `${ORIGIN}/identity`,
      notifications: `${ORIGIN}/notifications`,
      sso: "",
      cloudRegion: null,
    },
    push: { pushTechnology: 0, vapidPublicKey: null },
    featureStates: { [FORCED_FEATURE_FLAG]: true },
    settings: { disableUserRegistration: false, suppressOnboardingInterstitials: false },
    communication: null,
  };

  it("serves the R2 §F shape with defaults", async () => {
    const res = await edgeFetch(`${ORIGIN}/api/config`, undefined, await resetAuthDb());
    expect(res.status).toBe(200);
    expectBaselineHeaders(res, /^application\/json$/);
    expect(res.headers.get("cache-control")).toMatch(/\bno-store\b/);
    expect(await res.json()).toEqual(expectedDefaults);
    expect(CONFIG_VERSION).toBe("2026.6.0");
  });

  it("ignores a garbage bearer token", async () => {
    const db = await resetAuthDb();
    const res = await edgeFetch(
      `${ORIGIN}/api/config`,
      { headers: { authorization: "Bearer not-a-jwt.synthetic.garbage" } },
      db,
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual(expectedDefaults);
  });

  it("filters operator flags and reports onboarding suppression", async () => {
    const db = await resetAuthDb();
    const res = await edgeFetch(`${ORIGIN}/api/config`, undefined, db, {
      EXPERIMENTAL_CLIENT_FEATURE_FLAGS:
        " pm-32009-new-item-types, ssh-agent ,enable-basic-auth-response,,bogus",
      CLIENT_SUPPRESS_ONBOARDING: "true",
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      featureStates: Record<string, boolean>;
      settings: Record<string, boolean>;
    };
    expect(body.featureStates).toEqual({
      "enable-basic-auth-response": true,
      [FORCED_FEATURE_FLAG]: true,
      "pm-32009-new-item-types": true,
    });
    expect(body.settings.suppressOnboardingInterstitials).toBe(true);
  });

  it("keeps every key camelCase outside featureStates", async () => {
    const res = await edgeFetch(`${ORIGIN}/api/config`, undefined, await resetAuthDb());
    const bad: string[] = [];
    const walk = (value: unknown, path: string): void => {
      if (value === null || typeof value !== "object") return;
      for (const [key, child] of Object.entries(value)) {
        const at = path ? `${path}.${key}` : key;
        if (!/^[a-z][A-Za-z0-9]*$/.test(key)) bad.push(at);
        if (at !== "featureStates") walk(child, at);
      }
    };
    walk(await res.json(), "");
    expect(bad).toEqual([]);
  });

  it("reports closed registration (OSV-CONFIG-001, OSV-CONFIG-005)", async () => {
    const res = await edgeFetch(`${ORIGIN}/api/config`, undefined, await resetAuthDb(), {
      SIGNUPS_ALLOWED: "false",
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { settings: { disableUserRegistration: boolean } };
    expect(body.settings.disableUserRegistration).toBe(true);
  });

  it("keeps the DOMAIN path prefix in environment URLs (OSV-CONFIG-004)", async () => {
    const db = await resetAuthDb();
    const sub = "https://h.example.test/vw";
    const res = await edgeFetch(`${sub}/api/config`, undefined, db, { DOMAIN: sub });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { environment: Record<string, unknown> };
    expect(body.environment).toEqual({
      vault: sub,
      api: `${sub}/api`,
      identity: `${sub}/identity`,
      notifications: `${sub}/notifications`,
      sso: "",
      cloudRegion: null,
    });
  });

  it.each([
    [undefined, "unset; configure an absolute http(s) origin"],
    ["not-a-url-secret-marker", "not a parseable absolute URL"],
    ["ftp://vault.example.test", "scheme must be http or https"],
    ["https://user:domain-secret-marker@vault.example.test", "must not carry credentials"],
    ["https://vault.example.test/?domain-secret-marker", "must not carry a query or fragment"],
    [
      "https://vault.example.test/a/domain-secret-marker",
      "path prefix must be a single segment without a trailing slash",
    ],
  ])("logs only the cause for invalid DOMAIN %s (OSV-CONFIG-005)", async (domain, reason) => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const res = await edgeFetch(
        `${ORIGIN}/api/config?request-secret-marker`,
        {
          method: "POST",
          headers: {
            authorization: "Bearer header-secret-marker",
            cookie: "session=cookie-secret-marker",
          },
          body: "body-secret-marker",
        },
        undefined,
        { DOMAIN: domain },
      );
      expect(res.status).toBe(500);
      expect(await res.text()).toBe('{"error":"internal"}');
      expect([...res.headers.entries()]).toEqual([
        ["cache-control", "no-store"],
        ["content-type", "application/json"],
      ]);
      expect(errSpy.mock.calls).toEqual([
        [`request failed: ConfigError: invalid DOMAIN: ${reason}`],
      ]);
    } finally {
      errSpy.mockRestore();
    }
  });

  it("serves a trailing slash like the route (OSV-CONFIG-001)", async () => {
    const res = await edgeFetch(`${ORIGIN}/api/config/`, undefined, await resetAuthDb());
    expect(res.status).toBe(200);
    expect(((await res.json()) as { object: string }).object).toBe("config");
  });
});

describe("liveness, time and version (OSV-CONFIG-003)", () => {
  it("answers /alive and /api/alive with a microsecond timestamp", async () => {
    const db = await resetAuthDb();
    for (const path of ["/alive", "/api/alive"]) {
      const res = await edgeFetch(`${ORIGIN}${path}`, undefined, db);
      expect(res.status, path).toBe(200);
      expectBaselineHeaders(res, /^application\/json$/);
      expect(res.headers.get("cache-control")).toMatch(/\bno-store\b/);
      const body = await res.json();
      expect(typeof body, path).toBe("string");
      expect(body as string, path).toMatch(MICRO_Z);
    }
  });

  it("answers /api/now, failing closed when the config store throws", async () => {
    const ok = await edgeFetch(`${ORIGIN}/api/now`, undefined, await resetAuthDb());
    expect(ok.status).toBe(200);
    expectBaselineHeaders(ok, /^application\/json$/);
    expect(await ok.json()).toMatch(MICRO_Z);
    const broken = await edgeFetch(`${ORIGIN}/api/now`, undefined, throwingDb());
    expect(broken.status).toBe(500);
  });

  it("answers /api/version with the configured version string", async () => {
    const db = await resetAuthDb();
    const unset = await edgeFetch(`${ORIGIN}/api/version`, undefined, db);
    expect(unset.status).toBe(200);
    expect(await unset.json()).toBe("");
    const set = await edgeFetch(`${ORIGIN}/api/version`, undefined, db, {
      SERVER_VERSION: "2026.6.0-test",
      GIT_HASH: "abc1234",
    });
    expect(await set.json()).toBe("2026.6.0-test");
  });

  it("serves /alive/ like /alive (OSV-CONFIG-001 trailing slash)", async () => {
    const res = await edgeFetch(`${ORIGIN}/alive/`, undefined, await resetAuthDb());
    expect(res.status).toBe(200);
    expect(await res.json()).toMatch(MICRO_Z);
  });

  it("answers HEAD /alive with no body", async () => {
    const res = await edgeFetch(`${ORIGIN}/alive`, { method: "HEAD" }, await resetAuthDb());
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("");
    expect(res.headers.get("content-type")).toBeNull();
  });

  it("fails closed without a database and 503s on a throwing one", async () => {
    const missing = await edgeFetch(`${ORIGIN}/alive`, undefined, undefined);
    expect(missing.status).toBe(500);
    const throwing = await edgeFetch(`${ORIGIN}/alive`, undefined, throwingDb());
    expect(throwing.status).toBe(503);
  });

  it("serves /alive under the DOMAIN prefix, 404s outside it (OSV-CONFIG-004)", async () => {
    const db = await resetAuthDb();
    const sub = "https://h.example.test/vw";
    const served = await edgeFetch(`${sub}/alive`, undefined, db, { DOMAIN: sub });
    expect(served.status).toBe(200);
    const unprefixed = await edgeFetch("https://h.example.test/api/config", undefined, db, {
      DOMAIN: sub,
    });
    expect(unprefixed.status).toBe(404);
  });
});

describe("CORS allow-list (OSV-CONFIG-004)", () => {
  const preflight = {
    method: "OPTIONS",
    headers: {
      origin: ORIGIN,
      "access-control-request-method": "GET",
      "access-control-request-headers": "authorization,content-type,bitwarden-client-version",
    },
  } as const;

  it("answers a matching preflight with credentials", async () => {
    const res = await edgeFetch(`${ORIGIN}/api/config`, { ...preflight }, await resetAuthDb());
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe(ORIGIN);
    expect(res.headers.get("access-control-allow-credentials")).toBe("true");
    expect(res.headers.get("access-control-allow-headers")).toMatch(/authorization/i);
  });

  it("gives a foreign origin no allow-origin, on GET or preflight", async () => {
    const db = await resetAuthDb();
    const foreign = "chrome-extension://nngceckbapebfimnlniiiahkandclblb";
    const get = await edgeFetch(`${ORIGIN}/api/config`, { headers: { origin: foreign } }, db);
    expect(get.status).toBe(200);
    expect(get.headers.get("access-control-allow-origin")).toBeNull();
    expect(((await get.json()) as { object: string }).object).toBe("config");
    const pre = await edgeFetch(
      `${ORIGIN}/api/config`,
      {
        method: "OPTIONS",
        headers: { origin: foreign, "access-control-request-method": "GET" },
      },
      db,
    );
    expect(pre.status).toBe(200);
    expect(pre.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("echoes a matching origin on simple requests with Vary: Origin", async () => {
    const res = await edgeFetch(
      `${ORIGIN}/api/config`,
      { headers: { origin: ORIGIN } },
      await resetAuthDb(),
    );
    expect(res.headers.get("access-control-allow-origin")).toBe(ORIGIN);
    expect(res.headers.get("vary")).toBe("Origin");
  });
});

describe("vault shell and static files (OSV-WEB-001)", () => {
  it("serves a placeholder shell with the R9 header set and no crypto", async () => {
    const res = await edgeFetch(`${ORIGIN}/`, undefined, await resetAuthDb());
    expect(res.status).toBe(200);
    expectBaselineHeaders(res, /^text\/html\b/);
    const text = await res.text();
    expect(text).toMatch(/<html/);
    expect(text).toContain("Open Serverless Vault");
    expect(text).not.toMatch(/<script|javascript:|crypto\.(subtle|getRandomValues)/i);
  });

  it("answers HEAD / for uptime monitors", async () => {
    const res = await edgeFetch(`${ORIGIN}/`, { method: "HEAD" }, await resetAuthDb());
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("");
  });

  it("redirects /index.html to the vault root (303, prefixed under a subpath)", async () => {
    const db = await resetAuthDb();
    const root = await edgeFetch(`${ORIGIN}/index.html`, undefined, db);
    expect(root.status).toBe(303);
    expect(root.headers.get("location")).toBe("/");
    const sub = "https://h.example.test/vw";
    const prefixed = await edgeFetch(`${sub}/index.html`, undefined, db, { DOMAIN: sub });
    expect(prefixed.status).toBe(303);
    expect(prefixed.headers.get("location")).toBe("/vw/");
  });

  it("serves app-id.json with the bare origin first", async () => {
    const db = await resetAuthDb();
    const res = await edgeFetch(`${ORIGIN}/app-id.json`, undefined, db);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/^application\/fido\.trusted-apps\+json\b/);
    expect(res.headers.get("cache-control")).toBe("public, immutable, max-age=604800");
    expect(await res.json()).toEqual({
      trustedFacets: [
        {
          ids: [
            ORIGIN,
            "ios:bundle-id:com.8bit.bitwarden",
            expect.stringMatching(/^android:apk-key-hash:/),
          ],
          version: { major: 1, minor: 0 },
        },
      ],
    });
    const sub = "https://h.example.test/vw";
    const subRes = await edgeFetch(`${sub}/app-id.json`, undefined, db, { DOMAIN: sub });
    expect(
      ((await subRes.json()) as { trustedFacets: [{ ids: string[] }] }).trustedFacets[0]?.ids[0],
    ).toBe("https://h.example.test");
  });

  it("serves the Apple association file", async () => {
    const res = await edgeFetch(
      `${ORIGIN}/.well-known/apple-app-site-association`,
      undefined,
      await resetAuthDb(),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/^application\/json\b/);
    expect(res.headers.get("cache-control")).toBe("public, immutable, max-age=604800");
    expect(await res.json()).toEqual({
      webcredentials: {
        apps: ["LTZ2PFU5D6.com.8bit.bitwarden", "LTZ2PFU5D6.com.8bit.bitwarden.beta"],
      },
    });
  });
});

describe("unknown routes: E4, E5 and removed routes (OSV-WEB-001)", () => {
  const E4_BODY = {
    error: {
      code: 404,
      reason: "Not Found",
      description: "The requested resource could not be found.",
    },
  };

  it("answers /api misses with E4 JSON", async () => {
    const db = await resetAuthDb();
    for (const [method, path, json] of [
      ["GET", "/api/no-such-route", undefined],
      ["POST", "/api/no-such-route", {}],
      ["DELETE", "/api/no-such-route", undefined],
      ["GET", "/api", undefined],
    ] as const) {
      const res = await edgeFetch(
        `${ORIGIN}${path}`,
        json === undefined ? { method } : { method, body: JSON.stringify(json) },
        db,
      );
      expect(res.status, `${method} ${path}`).toBe(404);
      expectBaselineHeaders(res, /^application\/json$/);
      expect(await res.json(), `${method} ${path}`).toEqual(E4_BODY);
    }
  });

  it("answers web misses with an E5 HTML page", async () => {
    const db = await resetAuthDb();
    for (const [method, path] of [
      ["GET", "/no-such-page"],
      ["POST", "/no-such-page"],
      ["GET", "/identity/no-such-route"],
      ["GET", "/icons/no-such-route"],
      ["GET", "/API/config"],
    ] as const) {
      const res = await edgeFetch(
        `${ORIGIN}${path}`,
        {
          method,
          ...(method === "POST" ? { body: "{}" } : {}),
          headers: { accept: "application/json" },
        },
        db,
      );
      expect(res.status, `${method} ${path}`).toBe(404);
      expectBaselineHeaders(res, /^text\/html\b/);
      expect(await res.text(), `${method} ${path}`).toMatch(/<html/);
    }
  });

  it("treats a known path with an unknown method like an unknown route", async () => {
    const res = await edgeFetch(
      `${ORIGIN}/api/config`,
      { method: "POST", body: "{}" },
      await resetAuthDb(),
    );
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual(E4_BODY);
  });

  it("answers removed 1.37.4 routes like unknown routes", async () => {
    const db = await resetAuthDb();
    // OOS-01..04 samples: /identity/* is E5, /api/* is E4.
    const e5 = await edgeFetch(
      `${ORIGIN}/identity/accounts/register`,
      { method: "POST", body: "{}" },
      db,
    );
    expect(e5.status).toBe(404);
    expect(await e5.text()).toMatch(/<html/);
    for (const [method, path] of [
      ["POST", "/api/accounts/prelogin"],
      ["POST", "/api/sends/access/synthetic-access-id"],
      ["POST", "/api/two-factor/disable"],
      ["GET", "/api/organizations/00000000-0000-4000-8000-0000000000a1/billing/metadata"],
    ] as const) {
      const res = await edgeFetch(
        `${ORIGIN}${path}`,
        method === "GET" ? { method } : { method, body: "{}" },
        db,
      );
      expect(res.status, `${method} ${path}`).toBe(404);
      expect(await res.json(), `${method} ${path}`).toEqual(E4_BODY);
    }
  });

  it("answers unknown routes with no config-store read", async () => {
    // `notFound` sits outside the admission guard, so a D1 read here would
    // cost one read per unauthenticated random-path request with no throttle.
    const { db, calls } = countingDb(await resetAuthDb());
    const e4 = await edgeFetch(`${ORIGIN}/api/no-such-route`, undefined, db);
    expect(e4.status).toBe(404);
    expect(await e4.json()).toEqual(E4_BODY);
    const e5 = await edgeFetch(`${ORIGIN}/no-such-page`, undefined, db);
    expect(e5.status).toBe(404);
    expect(await e5.text()).toMatch(/<html/);
    // The CORS echo still works: it parses `DOMAIN` from the Worker vars.
    const echoed = await edgeFetch(
      `${ORIGIN}/api/no-such-route`,
      { headers: { origin: ORIGIN } },
      db,
    );
    expect(echoed.status).toBe(404);
    expect(echoed.headers.get("access-control-allow-origin")).toBe(ORIGIN);
    const foreign = await edgeFetch(
      `${ORIGIN}/api/no-such-route`,
      { headers: { origin: "https://evil.example.test" } },
      db,
    );
    expect(foreign.status).toBe(404);
    expect(foreign.headers.get("access-control-allow-origin")).toBeNull();
    expect(calls()).toBe(0);
  });

  it("classifies /api routes by prefix", () => {
    expect(isApiUnknownRoute("/api")).toBe(true);
    expect(isApiUnknownRoute("/api/config")).toBe(true);
    expect(isApiUnknownRoute("/API/config")).toBe(false);
    expect(isApiUnknownRoute("/identity/accounts")).toBe(false);
    expect(isApiUnknownRoute("/")).toBe(false);
  });
});

describe("edge rewrite (OSV-CONFIG-004)", () => {
  it("strips the DOMAIN prefix and maps the bare prefix to the root", () => {
    expect(rewriteRequestTarget("/vw/api/config", "/vw")).toBe("/api/config");
    expect(rewriteRequestTarget("/vw", "/vw")).toBe("/");
    expect(rewriteRequestTarget("/vw/", "/vw")).toBe("/");
    expect(rewriteRequestTarget("/api/config", "/vw")).toBeNull();
    expect(rewriteRequestTarget("/alive", "/vw")).toBeNull();
    expect(rewriteRequestTarget("/vwfoo", "/vw")).toBeNull();
  });

  it("tolerates one trailing slash on canonical paths only", () => {
    expect(rewriteRequestTarget("/api/config/", "")).toBe("/api/config");
    expect(rewriteRequestTarget("/alive/", "")).toBe("/alive");
    expect(isCanonicalPath("/alive/")).toBe(false);
    // Non-canonical shapes pass through for the guard or the router.
    expect(rewriteRequestTarget("/a//b", "")).toBe("/a//b");
    expect(rewriteRequestTarget("/wild/%2f", "")).toBe("/wild/%2f");
    expect(rewriteRequestTarget("/", "")).toBe("/");
  });

  it("never lets a prefix strip smuggle a traversal past the gate", async () => {
    const db = await resetAuthDb();
    const vars = { DOMAIN: `${ORIGIN}/vw` };
    // A literal `..` is collapsed by the client before sending: `/api/config`
    // arrives unprefixed and the edge answers 404 itself.
    const collapsed = await edgeFetch(`${ORIGIN}/vw/../api/config`, undefined, db, vars);
    expect(collapsed.status).toBe(404);
    // Double-encoded so the worker sees the raw traversal: the strip yields a
    // non-canonical path, the edge forwards untouched, the router 404s.
    for (const path of ["/vw/%252e%252e/api/config", "/vw/%252e%252e%252fapi%252fconfig"]) {
      const res = await edgeFetch(`${ORIGIN}${path}`, undefined, db, vars);
      expect(res.status, path).toBe(404);
    }
    // And the prefixed route itself still serves under the subpath.
    const ok = await edgeFetch(`${ORIGIN}/vw/api/config`, undefined, db, vars);
    expect(ok.status).toBe(200);
  });
});

describe("error handler diagnostics", () => {
  it("keeps the edge 500 shape when logging throws (OSV-CONFIG-005)", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {
      throw new Error("logger unavailable");
    });
    try {
      const res = await edgeFetch(`${ORIGIN}/api/config`, undefined, undefined, { DOMAIN: "" });
      expect(res.status).toBe(500);
      expect(await res.text()).toBe('{"error":"internal"}');
      expect([...res.headers.entries()]).toEqual([
        ["cache-control", "no-store"],
        ["content-type", "application/json"],
      ]);
      expect(errSpy).toHaveBeenCalledTimes(1);
    } finally {
      errSpy.mockRestore();
    }
  });

  it("does not log a config failure for a valid DOMAIN (OSV-CONFIG-004)", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const res = await edgeFetch(`${ORIGIN}/outside`, undefined, undefined, {
        DOMAIN: `${ORIGIN}/vw`,
      });
      expect(res.status).toBe(404);
      expect(errSpy).not.toHaveBeenCalled();
    } finally {
      errSpy.mockRestore();
    }
  });

  it("keeps the 500 internal shape and logs a secret-free summary", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      // The context carries a planted marker: the log must never repeat it.
      const marker = "marker-passphrase-AAAA1111BBBB2222";
      const c = { req: { header: () => marker, url: `https://x.test/?q=${marker}` } };
      const res = onErrorHandler(
        new Error("D1_ERROR: no such table: admin_audit"),
        c as unknown as Parameters<typeof onErrorHandler>[1],
      );
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "internal" });
      const logged = errSpy.mock.calls.map((args) => String(args[0])).join("\n");
      expect(logged).toContain("D1_ERROR");
      expect(logged).not.toContain(marker);
    } finally {
      errSpy.mockRestore();
    }
  });

  it("logs non-error throws without throwing itself", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const res = onErrorHandler(
        "string throw",
        {} as unknown as Parameters<typeof onErrorHandler>[1],
      );
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "internal" });
      expect(errSpy).toHaveBeenCalled();
    } finally {
      errSpy.mockRestore();
    }
  });

  it("keeps the 500 shape when error getters throw", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const evil = new Error("unreachable");
      Object.defineProperty(evil, "name", {
        get() {
          throw new Error("getter boom");
        },
      });
      const res = onErrorHandler(evil, {} as unknown as Parameters<typeof onErrorHandler>[1]);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ error: "internal" });
    } finally {
      errSpy.mockRestore();
    }
  });
});
