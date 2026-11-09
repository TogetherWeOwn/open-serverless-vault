// SPDX-License-Identifier: AGPL-3.0-or-later
// Route auth-class inventory test: every served route declares its guard,
// and every declared route is served with a matching guard. The completeness
// direction (every served route is declared) activates when INVENTORY_STRICT
// flips true with the authentication framework; nothing else changes.
import { createExecutionContext, env, SELF } from "cloudflare:test";
import { Hono } from "hono";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import migration0001 from "../migrations/0001_initial.sql?raw";
import migration0002 from "../migrations/0002_admin_audit.sql?raw";
import { createApp } from "../src/app";
import { parseRoot } from "../src/auth/admin-throttle";
import { generateToken } from "../src/auth/admin-token";
import type { Env } from "../src/env";
import { ADMIN_HANDLERS } from "../src/http/admin-routes";
import { admissionGuard, clearFallbackLimits } from "../src/http/admission";
import {
  AUTH_CLASSES,
  INVENTORY_STRICT,
  ROUTE_INVENTORY,
  type RouteAuthEntry,
} from "../src/http/route-inventory";
import { type GuardedEnv, registerRoute } from "../src/http/router";
import worker from "../src/index";
import {
  clearConfigCache,
  FEATURE_FLAG_ALLOW_LIST,
  FORCED_FEATURE_FLAG,
  loadServerConfig,
  validateConfig,
} from "../src/services/config";
import { applySqlScript } from "./migrations/harness";

const key = (method: string, path: string) => `${method} ${path}`;

// Source: http/admin-routes.ts and auth/admin-flows.ts. Public means no
// *session* required, not no validation: setup is state/token gated, login
// establishes a session, and the setup catch-alls only conceal that entry.
const PUBLIC_ADMIN_ENTRIES = {
  bootstrap: ["GET /admin/setup", "POST /admin/setup"],
  login: ["GET /admin/login", "POST /admin/api/login"],
  assets: ["GET /admin/app.js", "GET /admin/styles.css"],
  concealedSetup: [
    "ALL /admin/setup/*",
    "PUT /admin/setup",
    "PATCH /admin/setup",
    "DELETE /admin/setup",
    "OPTIONS /admin/setup",
  ],
};
const publicAdminKeys = new Set(Object.values(PUBLIC_ADMIN_ENTRIES).flat());

function adminOperations(entries: readonly RouteAuthEntry[]): RouteAuthEntry[] {
  const admin = entries.filter((e) => e.path === "/admin" || e.path.startsWith("/admin/"));
  expect(admin.map((e) => key(e.method, e.path)).sort()).toEqual(
    Object.keys(ADMIN_HANDLERS).sort(),
  );
  const operations = admin.filter((e) => !publicAdminKeys.has(key(e.method, e.path)));
  expect(operations.length, "admin operation probes must not be vacuous").toBeGreaterThan(0);
  for (const entry of admin) {
    expect(entry.auth, `admin auth class: ${key(entry.method, entry.path)}`).toBe(
      publicAdminKeys.has(key(entry.method, entry.path)) ? "public" : "admin",
    );
  }
  return operations;
}

type FetchProbe = (request: Request, bindings: Env) => Promise<Response>;

async function assertAdminDenied(
  fetch: FetchProbe,
  operations: readonly RouteAuthEntry[],
  bindings: Env,
  basePath = "",
  suffixes: readonly string[] = [""],
): Promise<void> {
  expect(operations.length, "admin operation probes must not be vacuous").toBeGreaterThan(0);
  for (const entry of operations) {
    // Both canonical and edge-tolerated trailing-slash paths must retain auth.
    for (const suffix of suffixes) {
      clearFallbackLimits();
      const path = `${basePath}${entry.path}${suffix}`;
      const response = await fetch(
        new Request(`https://example.com${path}`, {
          method: entry.method,
          headers: { Origin: "https://example.com" },
          redirect: "manual",
        }),
        bindings,
      );
      expect(response.status, `admin authentication required: ${entry.method} ${path}`).toBe(401);
      expect(await response.json()).toEqual({ error: "unauthorized" });
    }
  }
}

// The admin probes read D1, so the SELF worker needs the schema. Probes
// write nothing (refusals land before any write; GETs are read-only).
beforeAll(async () => {
  await applySqlScript((env as Env).DB, migration0001);
  await applySqlScript((env as Env).DB, migration0002);
});

describe("route auth inventory", () => {
  it("declares a known auth class exactly once per route", () => {
    const seen = new Set<string>();
    for (const entry of ROUTE_INVENTORY) {
      expect([...AUTH_CLASSES] as string[]).toContain(entry.auth);
      const k = key(entry.method, entry.path);
      expect(seen.has(k), `duplicate inventory entry: ${k}`).toBe(false);
      seen.add(k);
    }
  });

  it("serves every inventoried route with its declared guard", async () => {
    const app = createApp();
    const served = new Set(app.routes.map((r) => key(r.method, r.path)));
    for (const entry of ROUTE_INVENTORY) {
      const k = key(entry.method, entry.path);
      expect(served.has(k), `inventoried route not served: ${k}`).toBe(true);
      // `ALL` is not a fetchable method: probe the wildcard with GET, which
      // the `ALL` route also serves.
      const probeMethod = entry.method === "ALL" ? "GET" : entry.method;
      if (entry.auth === "public") {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: probeMethod,
          redirect: "manual",
        });
        // A bare probe carries no Origin, so state-gated public routes
        // answer with their documented guard (403 admission, 404 S7) rather
        // than 2xx. Anything below 500 proves the route is served.
        expect(res.status, `${k} is public but not served`).toBeLessThan(500);
      } else {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: probeMethod,
          redirect: "manual",
        });
        // Unauthenticated callers never reach an admin handler: the
        // admission guard refuses with 401 (403 stays possible for future
        // rule-1 denials). Anything else means the guard is missing.
        expect(
          [401, 403].includes(res.status),
          `${k} declares ${entry.auth} but answers ${res.status} unauthenticated`,
        ).toBe(true);
      }
    }
  });

  it("serves no uninventoried route once strict", () => {
    const app = createApp();
    const declared = new Set(ROUTE_INVENTORY.map((e) => key(e.method, e.path)));
    const unlisted = app.routes.map((r) => key(r.method, r.path)).filter((k) => !declared.has(k));
    if (!INVENTORY_STRICT) {
      if (unlisted.length > 0)
        console.warn(`unlisted routes (tolerated until strict): ${unlisted.join(", ")}`);
      return;
    }
    expect(unlisted, `uninventoried routes served while strict: ${unlisted.join(", ")}`).toEqual(
      [],
    );
  });
});

// AC-A3: extend the existing inventory gate, not a parallel source scanner.
// Current settings come from services/config.ts and Env; neither has an
// admin-auth off switch. These profiles exercise defaults, both boolean
// values, all allowed flags, override precedence and the resolver cache.
const enabledVars = {
  SIGNUPS_ALLOWED: "true",
  CLIENT_SUPPRESS_ONBOARDING: "true",
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: FEATURE_FLAG_ALLOW_LIST.join(","),
  SERVER_VERSION: "synthetic-version",
  GIT_HASH: "synthetic-hash",
};
const disabledVars = {
  SIGNUPS_ALLOWED: "false",
  CLIENT_SUPPRESS_ONBOARDING: "false",
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "",
  SERVER_VERSION: "",
  GIT_HASH: "",
};
const configProfiles = [
  { name: "defaults, no admin secrets", vars: {}, overrides: {}, enabled: false },
  { name: "Worker vars enabled", vars: enabledVars, overrides: {}, enabled: true },
  {
    name: "Worker vars stay enabled over D1",
    vars: enabledVars,
    overrides: disabledVars,
    enabled: true,
  },
  {
    name: "Worker vars stay disabled over D1",
    vars: disabledVars,
    overrides: enabledVars,
    enabled: false,
  },
];

describe("admin authentication cannot be disabled", () => {
  beforeEach(async () => {
    clearFallbackLimits();
    clearConfigCache();
    await (env as Env).DB.exec("DELETE FROM config_overrides;");
  });

  it("separates public entry points from protected operations, even if a label is weakened", () => {
    const operations = adminOperations(ROUTE_INVENTORY);
    expect(operations.map((e) => key(e.method, e.path)).sort()).toEqual([
      "GET /admin",
      "GET /admin/api/config/sections/:section",
      "GET /admin/api/diagnostics",
      "GET /admin/api/diagnostics/error-pages",
      "GET /admin/api/session",
      "POST /admin/api/config/sections/:section/reset",
      "POST /admin/api/session/keepalive",
      "POST /admin/api/signout",
      "PUT /admin/api/config/sections/:section",
    ]);
    expect(INVENTORY_STRICT).toBe(true);
    for (const operation of operations) {
      const weakened = ROUTE_INVENTORY.map((e) =>
        e === operation ? { ...e, auth: "public" as const } : e,
      );
      expect(() => adminOperations(weakened)).toThrow(/admin auth class/);
    }
    expect(() => adminOperations([])).toThrow();
  });

  for (const basePath of ["", "/vault"]) {
    for (const profile of configProfiles) {
      it(`${basePath || "root"}: ${profile.name} retains auth through the Worker edge`, async () => {
        const db = (env as Env).DB;
        const domain = `https://example.com${basePath}`;
        const bindings = { DB: db, DOMAIN: domain, ...profile.vars } as Env;
        if (profile.name !== "defaults, no admin secrets") {
          bindings.ADMIN_SETUP_TOKEN = generateToken(crypto.getRandomValues(new Uint8Array(13)));
          const bytes = crypto.getRandomValues(new Uint8Array(32));
          const encoded = btoa(String.fromCharCode(...bytes))
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/, "");
          bindings.AUTH_KEK = `synthet1.${encoded}`;
          expect(parseRoot(bindings.AUTH_KEK)).not.toBeNull();
        }
        // Populate the actual synthetic config store, not a mock resolver.
        for (const [name, value] of Object.entries(profile.overrides)) {
          await db
            .prepare("INSERT INTO config_overrides (key, value, updated_at) VALUES (?1, ?2, ?3);")
            .bind(name, value, 1)
            .run();
        }
        const resolved = await loadServerConfig(bindings, db);
        expect(await loadServerConfig(bindings, db)).toEqual(resolved);
        expect(await validateConfig(bindings, db)).toEqual(resolved);
        expect(resolved.signupsAllowed).toBe(profile.enabled);
        expect(resolved.suppressOnboarding).toBe(profile.enabled);
        expect(resolved.domain).toBe(domain);
        expect(resolved.basePath).toBe(basePath);
        expect(resolved.origin).toBe("https://example.com");
        expect(resolved.serverVersion).toBe(profile.enabled ? "synthetic-version" : "");
        expect(resolved.gitHash).toBe(profile.enabled ? "synthetic-hash" : "");
        expect(resolved.featureFlags).toEqual(
          [FORCED_FEATURE_FLAG, ...(profile.enabled ? FEATURE_FLAG_ALLOW_LIST : [])].sort(),
        );
        // A newly resolved setting requires an explicit coverage assessment.
        expect(Object.keys(resolved).sort()).toEqual([
          "basePath",
          "domain",
          "featureFlags",
          "gitHash",
          "origin",
          "serverVersion",
          "signupsAllowed",
          "suppressOnboarding",
        ]);
        await assertAdminDenied(
          (request, e) => worker.fetch(request, e, createExecutionContext()),
          adminOperations(ROUTE_INVENTORY),
          bindings,
          basePath,
          ["", "/"],
        );
        // Probe real registration with sentinels under every config profile:
        // handler-level rechecks must not mask a settings-dependent guard gap.
        const fixture = new Hono<GuardedEnv>();
        const operations = adminOperations(ROUTE_INVENTORY);
        let reached = 0;
        for (const entry of operations) {
          registerRoute(fixture, entry, (c) => {
            reached += 1;
            return c.json({ sentinel: true });
          });
        }
        await assertAdminDenied(
          (request, e) => Promise.resolve(fixture.fetch(request, e)),
          operations,
          bindings,
        );
        expect(reached).toBe(0);
        if (basePath !== "") {
          for (const entry of adminOperations(ROUTE_INVENTORY)) {
            const response = await worker.fetch(
              new Request(`https://example.com${entry.path}`, { method: entry.method }),
              bindings,
              createExecutionContext(),
            );
            expect(response.status, "unprefixed operation must not be served").toBe(404);
          }
        }
      });
    }
  }

  it("detects a missing guard on every protected-operation fixture", async () => {
    const operations = adminOperations(ROUTE_INVENTORY);
    for (const missing of operations) {
      const fixture = new Hono<GuardedEnv>();
      for (const entry of operations) {
        const handler = () => Response.json({ sentinel: true });
        if (entry === missing) fixture.on(entry.method, entry.path, handler);
        else registerRoute(fixture, entry, handler);
      }
      await expect(
        assertAdminDenied((request, e) => Promise.resolve(fixture.fetch(request, e)), operations, {
          DB: (env as Env).DB,
          DOMAIN: "https://example.com",
        } as Env),
      ).rejects.toThrow("admin authentication required");
    }
  });

  it("detects a settings-dependent bypass rather than accepting the default-only result", async () => {
    const entry = adminOperations(ROUTE_INVENTORY)[0];
    if (!entry) throw new Error("missing admin operation fixture");
    const fixture = new Hono<GuardedEnv>();
    // Deliberate test-only mutant using a current setting and current route.
    // It is not an app setting or an admitted runtime behavior.
    fixture.on(
      entry.method,
      entry.path,
      (c, next) => (c.env.SIGNUPS_ALLOWED === "true" ? next() : admissionGuard(entry)(c, next)),
      (c) => c.json({ sentinel: true }),
    );
    const probe: FetchProbe = (request, e) => Promise.resolve(fixture.fetch(request, e));
    const bindings: Env = { DB: (env as Env).DB, DOMAIN: "https://example.com" } as Env;
    await assertAdminDenied(probe, [entry], bindings);
    await expect(
      assertAdminDenied(probe, [entry], { ...bindings, SIGNUPS_ALLOWED: "true" }),
    ).rejects.toThrow("admin authentication required");
    await expect(assertAdminDenied(probe, [], bindings)).rejects.toThrow("must not be vacuous");
  });
});
