// SPDX-License-Identifier: AGPL-3.0-or-later
/** OSV-CONFIG-002 / OSV-ADMIN-005: real section routes and guarded D1 commits.
 * Synthetic sessions bypass password verification, not request/commit guards. */
import { createExecutionContext } from "cloudflare:test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createConfigWriteAuthorization } from "../../src/auth/admin-config-flows";
import { issueSession, serializeSessionCookie } from "../../src/auth/admin-session";
import { createSession } from "../../src/db/admin";
import { readAdminAuditRows } from "../../src/db/admin-audit";
import { readAdminConfigState } from "../../src/db/admin-config";
import type { AdminWriteContext } from "../../src/db/admin-foundation-types";
import type { Env } from "../../src/env";
import { ADMIN_CONFIG_RESOLVER } from "../../src/http/admin-config-routes";
import { clearFallbackLimits } from "../../src/http/admission";
import worker from "../../src/index";
import {
  type AdminConfigResult,
  type AdminSection,
  readAdminSection as readSection,
  resetAdminSection as resetSection,
  saveAdminSection as saveSection,
} from "../../src/services/admin-config";
import {
  clearConfigCache,
  FEATURE_FLAG_ALLOW_LIST,
  FORCED_FEATURE_FLAG,
  loadServerConfig,
  resolveConfigCandidate,
  VAR_NAMES,
  validateConfig,
} from "../../src/services/config";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "../migrations/harness";

const readAdminSection = readSection.bind(null, ADMIN_CONFIG_RESOLVER);
function saveAdminSection(env: Env, context: AdminWriteContext, section: string, input: unknown) {
  return saveSection(
    ADMIN_CONFIG_RESOLVER,
    env,
    createConfigWriteAuthorization(context),
    section,
    input,
  );
}
function resetAdminSection(env: Env, context: AdminWriteContext, section: string, input: unknown) {
  return resetSection(
    ADMIN_CONFIG_RESOLVER,
    env,
    createConfigWriteAuthorization(context),
    section,
    input,
  );
}

const ORIGIN = "https://vault.example";
const FLAGS = "EXPERIMENTAL_CLIENT_FEATURE_FLAGS";
const JOIN = "access.who-can-join";
const FLAGS_SECTION = "integrations";
const FLAG = "ssh-agent-v2";
let e: Env;
let cookie: string;
let csrf: string;
let context: AdminWriteContext;

type Receipt = AdminSection & { operationId: string | null; auditCount: number };
function value(result: AdminConfigResult): Receipt {
  expect(result.ok).toBe(true);
  if (!result.ok) throw new Error("expected success");
  return result.value as Receipt;
}
async function section(section = FLAGS_SECTION, env = e): Promise<Receipt> {
  return value(await readAdminSection(env, section, Date.now() * 1000));
}
function setFlags(revision: string, flags: readonly string[] = [FLAG]) {
  return { expectedRevision: revision, edits: [{ key: FLAGS, op: "set", value: flags }] };
}
async function put(key: string, raw: string): Promise<void> {
  await getTestDb()
    .prepare("INSERT OR REPLACE INTO config_overrides (key,value,updated_at) VALUES (?1,?2,1);")
    .bind(key, raw)
    .run();
}
async function countAudits(): Promise<number> {
  return (await readAdminAuditRows(e)).length;
}
async function call(
  method = "GET",
  sectionId = FLAGS_SECTION,
  body?: unknown,
  options: {
    env?: Env;
    reset?: boolean;
    headers?: Record<string, string>;
    raw?: string | ReadableStream<Uint8Array>;
  } = {},
): Promise<Response> {
  const env = options.env ?? e;
  const prefix = new URL(env.DOMAIN as string).pathname.replace(/\/$/, "");
  const headers = {
    Cookie: cookie,
    Origin: ORIGIN,
    "Content-Type": "application/json",
    "X-CSRF-Token": csrf,
    ...options.headers,
  };
  return worker.fetch(
    new Request(
      `${ORIGIN}${prefix}/admin/api/config/sections/${sectionId}${options.reset ? "/reset" : ""}`,
      {
        method,
        headers,
        ...(method === "GET" ? {} : { body: options.raw ?? JSON.stringify(body) }),
      },
    ),
    env,
    createExecutionContext(),
  );
}

beforeEach(async () => {
  vi.restoreAllMocks();
  clearConfigCache();
  clearFallbackLimits();
  const db = getTestDb();
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
  e = { DB: db, DOMAIN: ORIGIN } as Env;
  await db
    .prepare(
      "UPDATE admin_state SET state = 'sealed', admin_verifier_alg = 'pbkdf2-sha256', admin_verifier_iterations = 600000, admin_verifier_salt = ?1, admin_verifier_hash = ?2 WHERE id = 1;",
    )
    .bind(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2))
    .run();
  const now = Date.now();
  const session = await issueSession(now);
  cookie = serializeSessionCookie(session.secret).split(";")[0] as string;
  csrf = session.csrfToken;
  context = { sessionIdHash: session.idHash, nowUs: now * 1000, ipPrefix: null };
  await createSession(
    e,
    session.idHash,
    now * 1000,
    (now + 60_000) * 1000,
    (now + 120_000) * 1000,
    null,
  );
});

describe("typed settings sources and save/reset", () => {
  it("composes the real strict resolver and metadata without copying registry values", () => {
    expect(ADMIN_CONFIG_RESOLVER.variableNames).toBe(VAR_NAMES);
    expect(ADMIN_CONFIG_RESOLVER.allowedFlags).toBe(FEATURE_FLAG_ALLOW_LIST);
    expect(ADMIN_CONFIG_RESOLVER.forcedFlag).toBe(FORCED_FEATURE_FLAG);
    expect(ADMIN_CONFIG_RESOLVER.invalidateCache).toBe(clearConfigCache);
    expect(ADMIN_CONFIG_RESOLVER.resolveCandidate).toBe(resolveConfigCandidate);
    expect(Object.isFrozen(ADMIN_CONFIG_RESOLVER)).toBe(true);
    expect(() =>
      ADMIN_CONFIG_RESOLVER.resolveCandidate(
        { ...e, EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "unknown-flag" },
        new Map(),
      ),
    ).toThrow();
    expect(ADMIN_CONFIG_RESOLVER.isConfigError(new Error("synthetic-store-error"))).toBe(false);
  });

  it.each(["", "/vault"])(
    "serves the admitted API at %s with committed receipts",
    async (prefix) => {
      const env = { ...e, DOMAIN: `${ORIGIN}${prefix}` };
      const first = await call("GET", FLAGS_SECTION, undefined, { env });
      expect(first.status).toBe(200);
      expect(first.headers.get("Cache-Control")).toBe("no-store");
      expect(first.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(first.headers.get("X-Content-Type-Options")).toBe("nosniff");
      const initial = (await first.json()) as Receipt;
      expect(initial.settings).toEqual([
        {
          key: FLAGS,
          source: "default",
          effective: [FORCED_FEATURE_FLAG],
          overridePresent: false,
          savedOverride: null,
        },
      ]);
      const saved = await call(
        "PUT",
        FLAGS_SECTION,
        setFlags(initial.revision, [FLAG, FEATURE_FLAG_ALLOW_LIST[0] as string]),
        { env },
      );
      expect(saved.status).toBe(200);
      const receipt = (await saved.json()) as Receipt;
      expect(receipt.auditCount).toBe(1);
      expect(receipt.operationId).toMatch(/^[0-9a-f-]{36}$/);
      expect(receipt.settings[0]).toMatchObject({
        source: "admin",
        savedOverride: [FEATURE_FLAG_ALLOW_LIST[0], FLAG].sort(),
      });
      expect((await readAdminAuditRows(env))[0]).toMatchObject({
        event: "config_set",
        operationId: receipt.operationId,
        change: {
          before: { override: null },
          after: { override: [FEATURE_FLAG_ALLOW_LIST[0], FLAG].sort() },
        },
      });
      expect(
        (
          await call(
            "POST",
            FLAGS_SECTION,
            { expectedRevision: receipt.revision },
            { env, reset: true },
          )
        ).status,
      ).toBe(200);
      if (prefix) {
        const unprefixed = await worker.fetch(
          new Request(`${ORIGIN}/admin/api/config/sections/integrations`, {
            headers: { Cookie: cookie },
          }),
          env,
          createExecutionContext(),
        );
        expect(unprefixed.status).toBe(404);
      }
    },
  );

  it("audits an explicit default, distinguishes a no-op and guards absent removes", async () => {
    const initial = await section();
    const saved = value(
      await saveAdminSection(e, context, FLAGS_SECTION, setFlags(initial.revision, [])),
    );
    expect(saved.settings[0]).toMatchObject({
      source: "admin",
      savedOverride: [],
      effective: [FORCED_FEATURE_FLAG],
    });
    expect(saved.auditCount).toBe(1);
    const noop = value(
      await saveAdminSection(e, context, FLAGS_SECTION, setFlags(saved.revision, [])),
    );
    expect(noop).toMatchObject({ revision: saved.revision, operationId: null, auditCount: 0 });
    const removed = value(
      await saveAdminSection(e, context, FLAGS_SECTION, {
        expectedRevision: noop.revision,
        edits: [{ key: FLAGS, op: "remove" }],
      }),
    );
    expect(removed.auditCount).toBe(1);
    expect((await readAdminAuditRows(e)).some((row) => row.event === "config_remove")).toBe(true);
    expect(
      value(
        await saveAdminSection(e, context, FLAGS_SECTION, {
          expectedRevision: removed.revision,
          edits: [{ key: FLAGS, op: "remove" }],
        }),
      ),
    ).toMatchObject({ revision: removed.revision, operationId: null, auditCount: 0 });
    expect(await countAudits()).toBe(2);
  });

  it("resets only owned rows including a deploy-shadowed override", async () => {
    await put(FLAGS, FLAG);
    await put("SIGNUPS_ALLOWED", "true");
    await put("CLIENT_SUPPRESS_ONBOARDING", "true");
    await put("DOMAIN", "https://legacy.example");
    await put("SERVER_VERSION", "legacy");
    await put("GIT_HASH", "legacy");
    await put("unknown_legacy_key", "synthetic-private-marker");
    const env = { ...e, EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "" };
    const before = await section(FLAGS_SECTION, env);
    expect(before.settings[0]).toMatchObject({
      source: "deploy",
      savedOverride: [FLAG],
      effective: [FORCED_FEATURE_FLAG],
    });
    expect(
      await saveAdminSection(env, context, FLAGS_SECTION, setFlags(before.revision, [])),
    ).toMatchObject({ ok: false, status: 422, body: { error: "deploy_read_only" } });
    const reset = value(
      await resetAdminSection(env, context, FLAGS_SECTION, { expectedRevision: before.revision }),
    );
    expect(reset.settings[0]).toMatchObject({
      source: "deploy",
      savedOverride: null,
      overridePresent: false,
      effective: [FORCED_FEATURE_FLAG],
    });
    expect(reset.auditCount).toBe(1);
    expect([...(await readAdminConfigState(env)).overrides.keys()].sort()).toEqual(
      [
        "SIGNUPS_ALLOWED",
        "CLIENT_SUPPRESS_ONBOARDING",
        "DOMAIN",
        "SERVER_VERSION",
        "GIT_HASH",
        "unknown_legacy_key",
      ].sort(),
    );
    expect(
      value(
        await resetAdminSection(env, context, FLAGS_SECTION, { expectedRevision: reset.revision }),
      ),
    ).toMatchObject({ revision: reset.revision, operationId: null, auditCount: 0 });
    const audit = (await readAdminAuditRows(env))[0];
    expect(audit).toMatchObject({
      event: "config_reset",
      change: {
        before: { source: "deploy", override: [FLAG] },
        after: { source: "deploy", override: null },
      },
    });
    expect(JSON.stringify({ reset, audit })).not.toContain("synthetic-private-marker");
  });

  it.each([undefined, "", "false", "true"])(
    "projects boolean presence without truthiness for %s",
    async (deploy) => {
      await put("SIGNUPS_ALLOWED", "true");
      const env: Env = { ...e };
      if (deploy !== undefined) env.SIGNUPS_ALLOWED = deploy;
      const before = await section(JOIN, env);
      expect(before.settings[0]).toMatchObject({
        source: deploy === undefined ? "admin" : "deploy",
        effective: deploy === undefined || deploy === "true",
        savedOverride: true,
      });
      const reset = value(
        await resetAdminSection(env, context, JOIN, { expectedRevision: before.revision }),
      );
      expect(reset.settings[0]).toMatchObject({
        source: deploy === undefined ? "default" : "deploy",
        effective: deploy === "true",
        savedOverride: null,
      });
    },
  );

  it.each(["set", "remove"])(
    "holds ordinary Who-can-join %s without pretending step-up",
    async (op) => {
      await put("SIGNUPS_ALLOWED", "true");
      const before = await section(JOIN);
      const edit =
        op === "set"
          ? { key: "SIGNUPS_ALLOWED", op, value: false }
          : { key: "SIGNUPS_ALLOWED", op };
      const response = await call("PUT", JOIN, {
        expectedRevision: before.revision,
        edits: [edit],
      });
      expect(response.status).toBe(409);
      expect(await response.json()).toEqual({ error: "step_up_unavailable" });
      expect((await readAdminConfigState(e)).overrides.get("SIGNUPS_ALLOWED")).toBe("true");
      expect(await countAudits()).toBe(0);
      expect(
        (await call("POST", JOIN, { expectedRevision: before.revision }, { reset: true })).status,
      ).toBe(200);
    },
  );

  describe.each(["", "/vault"])("legacy flag recovery at %s", (prefix) => {
    it.each([
      { deploy: "legacy-flag", stored: undefined },
      { deploy: undefined, stored: `legacy-flag,${FLAG}` },
      { deploy: undefined, stored: "legacy-flag" },
      { deploy: "", stored: `legacy-flag,${FLAG}` },
    ])("reads and resets startup-compatible state %#", async ({ deploy, stored }) => {
      vi.spyOn(console, "warn").mockImplementation(() => {});
      const env: Env = { ...e, DOMAIN: `${ORIGIN}${prefix}` };
      if (deploy !== undefined) env.EXPERIMENTAL_CLIENT_FEATURE_FLAGS = deploy;
      if (stored !== undefined) await put(FLAGS, stored);
      await put("SIGNUPS_ALLOWED", "true");
      await put("unknown_legacy_key", "synthetic-private-marker");
      const startup = await loadServerConfig(env, env.DB);
      const response = await call("GET", FLAGS_SECTION, undefined, { env });
      expect(response.status).toBe(200);
      const before = (await response.json()) as Receipt;
      expect(before.revision).toMatch(/^c1\./);
      expect(before.settings[0]).toEqual({
        key: FLAGS,
        source: deploy !== undefined ? "deploy" : "admin",
        effective: startup.featureFlags,
        overridePresent: stored !== undefined,
        savedOverride: stored === undefined ? null : stored.includes(FLAG) ? [FLAG] : [],
      });
      expect(
        (await call("PUT", FLAGS_SECTION, setFlags(before.revision, ["legacy-flag"]), { env }))
          .status,
      ).toBe(422);
      if (deploy === "legacy-flag") {
        expect(
          (
            await call(
              "PUT",
              FLAGS_SECTION,
              { expectedRevision: before.revision, edits: [{ key: FLAGS, op: "remove" }] },
              { env },
            )
          ).status,
        ).toBe(422);
      }
      expect(await countAudits()).toBe(0);
      const joinRead = await call("GET", JOIN, undefined, { env });
      expect(joinRead.status).toBe(200);
      const join = (await joinRead.json()) as Receipt;
      const joinReset = await call(
        "POST",
        JOIN,
        { expectedRevision: join.revision },
        { env, reset: true },
      );
      expect(joinReset.status).toBe(200);
      expect(((await joinReset.json()) as Receipt).auditCount).toBe(1);
      expect((await readAdminConfigState(env)).overrides.get(FLAGS)).toBe(stored);
      const fresh = await section(FLAGS_SECTION, env);
      const resetResponse = await call(
        "POST",
        FLAGS_SECTION,
        { expectedRevision: fresh.revision },
        { env, reset: true },
      );
      expect(resetResponse.status).toBe(200);
      const reset = (await resetResponse.json()) as Receipt;
      expect(reset.auditCount).toBe(stored === undefined ? 0 : 1);
      expect(reset.settings[0]).toMatchObject({
        source: deploy !== undefined ? "deploy" : "default",
        effective: [FORCED_FEATURE_FLAG],
        overridePresent: false,
        savedOverride: null,
      });
      expect(reset.revision === fresh.revision).toBe(stored === undefined);
      const state = await readAdminConfigState(env);
      expect([...state.overrides]).toEqual([["unknown_legacy_key", "synthetic-private-marker"]]);
      const audits = await readAdminAuditRows(env);
      if (stored !== undefined) {
        expect(audits.find((row) => row.change?.key === FLAGS)).toMatchObject({
          event: "config_reset",
          change: {
            before: { override: stored.includes(FLAG) ? [FLAG] : [] },
            after: { override: null },
          },
        });
      }
      expect(JSON.stringify({ before, reset, audits })).not.toContain("legacy-flag");
      expect(JSON.stringify({ before, reset, audits })).not.toContain("synthetic-private-marker");
    });
  });

  it.each(["", "/vault"])(
    "isolates integrations from a shadowed invalid boolean at %s",
    async (prefix) => {
      await put("SIGNUPS_ALLOWED", "yes");
      const env = { ...e, DOMAIN: `${ORIGIN}${prefix}`, SIGNUPS_ALLOWED: "false" };
      expect((await loadServerConfig(env, env.DB)).signupsAllowed).toBe(false);
      const read = await call("GET", FLAGS_SECTION, undefined, { env });
      expect(read.status).toBe(200);
      const before = (await read.json()) as Receipt;
      expect(before.revision).toMatch(/^c1\./);
      expect(before.settings).toEqual([
        {
          key: FLAGS,
          source: "default",
          effective: [FORCED_FEATURE_FLAG],
          overridePresent: false,
          savedOverride: null,
        },
      ]);
      expect(
        (await call("PUT", FLAGS_SECTION, setFlags(before.revision, ["legacy-flag"]), { env }))
          .status,
      ).toBe(422);
      expect(await countAudits()).toBe(0);
      const savedResponse = await call("PUT", FLAGS_SECTION, setFlags(before.revision), { env });
      expect(savedResponse.status).toBe(200);
      const saved = (await savedResponse.json()) as Receipt;
      expect(saved.auditCount).toBe(1);
      expect(saved.revision).not.toBe(before.revision);
      expect(saved.settings[0]).toMatchObject({ source: "admin", savedOverride: [FLAG] });
      expect((await readAdminConfigState(env)).overrides.get("SIGNUPS_ALLOWED")).toBe("yes");
      const resetResponse = await call(
        "POST",
        FLAGS_SECTION,
        { expectedRevision: saved.revision },
        { env, reset: true },
      );
      expect(resetResponse.status).toBe(200);
      const reset = (await resetResponse.json()) as Receipt;
      expect(reset.auditCount).toBe(1);
      expect(reset.revision).not.toBe(saved.revision);
      expect(reset.settings).toEqual(before.settings);
      expect([...(await readAdminConfigState(env)).overrides]).toEqual([
        ["SIGNUPS_ALLOWED", "yes"],
      ]);
      const effective = resolveConfigCandidate(env, (await readAdminConfigState(env)).overrides);
      expect(effective.config.signupsAllowed).toBe(false);
      expect(effective.sources.SIGNUPS_ALLOWED).toBe("deploy");
      const audits = await readAdminAuditRows(env);
      expect(audits).toHaveLength(2);
      expect(audits.every((row) => row.change?.key === FLAGS)).toBe(true);
      expect(audits.map((row) => row.event).sort()).toEqual(["config_reset", "config_set"]);
      expect(JSON.stringify({ before, saved, reset, audits })).not.toContain("yes");
    },
  );

  it("still rejects an invalid winning boolean in whole-effective-config validation", async () => {
    const before = await section();
    await put("SIGNUPS_ALLOWED", "yes");
    expect((await call("GET")).status).toBe(503);
    expect((await call("PUT", FLAGS_SECTION, setFlags(before.revision))).status).toBe(422);
    expect(
      (await call("POST", FLAGS_SECTION, { expectedRevision: before.revision }, { reset: true }))
        .status,
    ).toBe(422);
    expect([...(await readAdminConfigState(e)).overrides]).toEqual([["SIGNUPS_ALLOWED", "yes"]]);
    expect((await readAdminConfigState(e)).storedRevision).toBe("0");
    expect(await countAudits()).toBe(0);
  });

  it("strictly validates a replacement candidate after tolerantly reading legacy flags", async () => {
    await put(FLAGS, "legacy-flag");
    const before = await section();
    const saved = value(
      await saveAdminSection(e, context, FLAGS_SECTION, setFlags(before.revision)),
    );
    expect(saved.auditCount).toBe(1);
    expect(saved.settings[0]).toMatchObject({ savedOverride: [FLAG], source: "admin" });
    expect((await readAdminConfigState(e)).overrides.get(FLAGS)).toBe(FLAG);
  });

  it("re-reads saved state for startup and preserves strict unknown-flag saves", async () => {
    expect((await loadServerConfig(e, e.DB)).featureFlags).toEqual([FORCED_FEATURE_FLAG]);
    const initial = await section();
    value(await saveAdminSection(e, context, FLAGS_SECTION, setFlags(initial.revision)));
    expect((await loadServerConfig(e, e.DB)).featureFlags).toEqual(
      [FORCED_FEATURE_FLAG, FLAG].sort(),
    );
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const invalid = { ...e, EXPERIMENTAL_CLIENT_FEATURE_FLAGS: "unknown-flag" };
    expect((await loadServerConfig(invalid, invalid.DB)).featureFlags).toEqual([
      FORCED_FEATURE_FLAG,
    ]);
    expect(warn).toHaveBeenCalledTimes(1);
    await loadServerConfig(invalid, invalid.DB);
    expect(warn).toHaveBeenCalledTimes(1);
    await expect(validateConfig(invalid, invalid.DB)).rejects.toThrow();
    expect(() => resolveConfigCandidate(invalid, new Map())).toThrow();
  });
});

describe("closed inputs and safe errors", () => {
  it.each(["features", "email", "access.admin-protection", "unknown", "all"])(
    "never exposes unimplemented section %s",
    async (id) => {
      expect((await call("GET", id)).status).toBe(404);
      expect((await call("PUT", id, setFlags((await section()).revision))).status).toBe(404);
    },
  );

  it.each([
    { edits: [] },
    { edits: [{ key: "AUTH_KEK", op: "set", value: "synthetic-private-marker" }] },
    { edits: [{ key: "DOMAIN", op: "remove" }] },
    { edits: [{ key: "CLIENT_SUPPRESS_ONBOARDING", op: "remove" }] },
    { edits: [{ key: "SIGNUPS_ALLOWED", op: "remove" }] },
    { edits: [{ key: FLAGS, op: "set", value: [], extra: true }] },
    { edits: [{ key: FLAGS, op: "remove", value: [] }] },
    {
      edits: [
        { key: FLAGS, op: "remove" },
        { key: FLAGS, op: "remove" },
      ],
    },
    { edits: [{ key: FLAGS, op: "set", value: [] }], stepUp: true },
    { edits: [{ key: FLAGS, op: "set", value: [] }], section: FLAGS_SECTION },
  ])("rejects unknown/duplicate/unowned shape %# without mutation", async (input) => {
    const before = await section();
    const result = await saveAdminSection(e, context, FLAGS_SECTION, {
      expectedRevision: before.revision,
      ...input,
    });
    expect(result).toMatchObject({ ok: false, status: 400 });
    expect(JSON.stringify(result)).not.toContain("synthetic-private-marker");
    expect((await section()).revision).toBe(before.revision);
    expect(await countAudits()).toBe(0);
  });

  it.each([
    null,
    false,
    "",
    ["unknown-flag"],
    [FORCED_FEATURE_FLAG],
    [FLAG, FLAG],
    [1],
    [" ssh-agent-v2 "],
    ["ssh-agent-v2,enable-basic-auth-response"],
    [","],
    ["ssh-agent-v2,ssh-agent-v2"],
    [FLAG, `${FLAG},`],
  ])("rejects non-typed/unknown flags %#", async (flags) => {
    const before = await section();
    expect(
      await saveAdminSection(e, context, FLAGS_SECTION, {
        expectedRevision: before.revision,
        edits: [{ key: FLAGS, op: "set", value: flags }],
      }),
    ).toMatchObject({ ok: false, status: 422 });
    expect(await countAudits()).toBe(0);
  });

  it("bounds operations and flag members and rejects noncanonical revisions", async () => {
    const before = await section();
    expect(
      await saveAdminSection(e, context, FLAGS_SECTION, {
        expectedRevision: before.revision,
        edits: Array.from({ length: 33 }, () => ({ key: FLAGS, op: "remove" })),
      }),
    ).toMatchObject({ ok: false, status: 413 });
    expect(
      await saveAdminSection(
        e,
        context,
        FLAGS_SECTION,
        setFlags(before.revision, Array(10).fill(FLAG)),
      ),
    ).toMatchObject({ ok: false, status: 413 });
    for (const token of ["", "0", `${before.revision}=`, `c1.${"A".repeat(510)}`]) {
      expect(
        await resetAdminSection(e, context, FLAGS_SECTION, { expectedRevision: token }),
      ).toMatchObject({ ok: false, status: 400 });
    }
    const decoded = JSON.parse(
      atob(before.revision.slice(3).replace(/-/g, "+").replace(/_/g, "/")),
    );
    for (const data of [
      { ...decoded, storedRevision: "00" },
      { ...decoded, storedRevision: "9007199254740992" },
      { ...decoded, extra: true },
      { ...decoded, deployDigest: decoded.deployDigest.toUpperCase() },
      { deployDigest: decoded.deployDigest, storedRevision: decoded.storedRevision, v: 1 },
    ]) {
      const token = `c1.${btoa(JSON.stringify(data)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`;
      expect(
        await resetAdminSection(e, context, FLAGS_SECTION, { expectedRevision: token }),
      ).toMatchObject({ ok: false, status: 400 });
    }
  });

  it("fingerprints exactly the six non-secret deployment strings", async () => {
    const first = await section();
    const token = JSON.parse(atob(first.revision.slice(3).replace(/-/g, "+").replace(/_/g, "/")));
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(
        JSON.stringify(VAR_NAMES.map((key) => [key, e[key] !== undefined, e[key] ?? null])),
      ),
    );
    expect(token.deployDigest).toBe(
      Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""),
    );
    expect(
      (await section(FLAGS_SECTION, { ...e, ADMIN_SETUP_TOKEN: "synthetic-private-marker" }))
        .revision,
    ).toBe(first.revision);
    expect((await section(FLAGS_SECTION, { ...e, SIGNUPS_ALLOWED: "" })).revision).not.toBe(
      first.revision,
    );
    expect((await section(FLAGS_SECTION, { ...e, SIGNUPS_ALLOWED: "false" })).revision).not.toBe(
      first.revision,
    );
    expect(
      await readAdminSection(
        { ...e, SIGNUPS_ALLOWED: false } as unknown as Env,
        FLAGS_SECTION,
        context.nowUs,
      ),
    ).toMatchObject({ ok: false, status: 503 });
  });

  it("returns only a fresh section on stale storage or deployment revision", async () => {
    const before = await section();
    const saved = value(
      await saveAdminSection(e, context, FLAGS_SECTION, setFlags(before.revision)),
    );
    const stale = await resetAdminSection(e, context, FLAGS_SECTION, {
      expectedRevision: before.revision,
    });
    expect(stale).toEqual({
      ok: false,
      status: 409,
      body: { error: "revision_conflict", ...(await section()) },
    });
    expect(
      await resetAdminSection({ ...e, SIGNUPS_ALLOWED: "false" }, context, FLAGS_SECTION, {
        expectedRevision: saved.revision,
      }),
    ).toMatchObject({ ok: false, status: 409, body: { error: "revision_conflict" } });
    expect(await countAudits()).toBe(1);
  });

  it("bounds actual chunked bytes and malformed UTF-8/JSON before service writes", async () => {
    const before = await section();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(8192));
        controller.enqueue(new Uint8Array(8193));
        controller.close();
      },
    });
    expect((await call("PUT", FLAGS_SECTION, undefined, { raw: stream })).status).toBe(413);
    expect((await call("PUT", FLAGS_SECTION, undefined, { raw: "{" })).status).toBe(400);
    const invalidUtf8 = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0xff]));
        controller.close();
      },
    });
    expect((await call("PUT", FLAGS_SECTION, undefined, { raw: invalidUtf8 })).status).toBe(400);
    const invalidStringBytes = new TextEncoder().encode(JSON.stringify(setFlags(before.revision)));
    const flagOffset = new TextDecoder().decode(invalidStringBytes).indexOf(FLAG);
    expect(flagOffset).toBeGreaterThan(0);
    invalidStringBytes[flagOffset] = 0xff;
    const invalidString = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(invalidStringBytes);
        controller.close();
      },
    });
    expect((await call("PUT", FLAGS_SECTION, undefined, { raw: invalidString })).status).toBe(400);
    expect(
      (
        await call(
          "POST",
          FLAGS_SECTION,
          { expectedRevision: before.revision, reset: "reset" },
          { reset: true },
        )
      ).status,
    ).toBe(400);
    expect(await countAudits()).toBe(0);
  });
});

/** Interleave a real storage mutation after service validation, before the real batch. */
function beforeBatch(action: () => Promise<unknown>): Env {
  let first = true;
  const db = getTestDb();
  return {
    ...e,
    DB: new Proxy(db, {
      get(target, property) {
        if (property === "batch")
          return async (statements: D1PreparedStatement[]) => {
            if (first) {
              first = false;
              await action();
            }
            return target.batch(statements);
          };
        const member = Reflect.get(target, property);
        return typeof member === "function" ? member.bind(target) : member;
      },
    }),
  };
}

/** Advance runtime time only after the awaited preparatory state read, not in the batch. */
function afterStateRead(action: () => void): Env {
  let first = true;
  const db = getTestDb();
  return {
    ...e,
    DB: new Proxy(db, {
      get(target, property) {
        if (property === "prepare")
          return (sql: string) => {
            const statement = target.prepare(sql);
            if (!sql.includes("FROM admin_config_state s LEFT JOIN config_overrides"))
              return statement;
            return new Proxy(statement, {
              get(prepared, member) {
                if (member === "all")
                  return async () => {
                    const result = await prepared.all();
                    if (first) {
                      first = false;
                      action();
                    }
                    return result;
                  };
                const value = Reflect.get(prepared, member);
                return typeof value === "function" ? value.bind(prepared) : value;
              },
            });
          };
        const member = Reflect.get(target, property);
        return typeof member === "function" ? member.bind(target) : member;
      },
    }),
  };
}

describe("atomic rollback and unchanged admission refusals", () => {
  describe.each(["idle", "absolute"])("natural %s expiry during preparation", (expiry) => {
    it.each(["save", "reset", "noop-save", "noop-reset"])(
      "aborts %s without changing config, audit, revision or expiry columns",
      async (operation) => {
        const now = context.nowUs / 1000;
        const clock = vi.spyOn(Date, "now").mockReturnValue(now);
        if (operation === "reset") await put(FLAGS, FLAG);
        await getTestDb()
          .prepare("UPDATE admin_sessions SET idle_expires_at = ?1, absolute_expires_at = ?2;")
          .bind(
            (now + (expiry === "idle" ? 1000 : 60_000)) * 1000,
            (now + (expiry === "absolute" ? 1000 : 60_000)) * 1000,
          )
          .run();
        const { results: lifetimes } = await getTestDb()
          .prepare("SELECT idle_expires_at,absolute_expires_at FROM admin_sessions;")
          .all();
        const before = await section();
        const state = await readAdminConfigState(e);
        const advance = vi.fn(() => clock.mockReturnValue(now + 2000));
        const env = afterStateRead(advance);
        const reset = operation.endsWith("reset");
        const input = reset
          ? { expectedRevision: before.revision }
          : operation === "noop-save"
            ? { expectedRevision: before.revision, edits: [{ key: FLAGS, op: "remove" }] }
            : setFlags(before.revision);
        const response = await call(reset ? "POST" : "PUT", FLAGS_SECTION, input, { env, reset });
        expect(advance).toHaveBeenCalledTimes(1);
        expect(response.status).toBe(401);
        expect(await response.json()).toEqual({ error: "unauthorized" });
        expect(await readAdminConfigState(e)).toEqual(state);
        expect((await section()).revision).toBe(before.revision);
        expect(await countAudits()).toBe(0);
        const { results: currentLifetimes } = await getTestDb()
          .prepare("SELECT idle_expires_at,absolute_expires_at FROM admin_sessions;")
          .all();
        expect(currentLifetimes).toEqual(lifetimes);
      },
    );
  });

  it.each(["save", "reset"])("rejects %s at exact unchanged expiry", async (mode) => {
    const now = context.nowUs / 1000;
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    const before = await section();
    const state = await readAdminConfigState(e);
    const env = afterStateRead(() => clock.mockReturnValue(now + 60_000));
    const reset = mode === "reset";
    const response = await call(
      reset ? "POST" : "PUT",
      FLAGS_SECTION,
      reset ? { expectedRevision: before.revision } : setFlags(before.revision),
      { env, reset },
    );
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
    expect(await readAdminConfigState(e)).toEqual(state);
    expect(await countAudits()).toBe(0);
  });

  it("captures trusted time without sharing mutable admitted identity", () => {
    const expected = new Uint8Array(context.sessionIdHash);
    const authorization = createConfigWriteAuthorization(context);
    context.sessionIdHash.fill(0);
    context.ipPrefix = "192.0.2.0/24";
    authorization.admissionContext.sessionIdHash.fill(1);
    const now = context.nowUs / 1000 + 2000;
    vi.spyOn(Date, "now").mockReturnValue(now);
    const captured = authorization.captureCommitContext();
    expect(captured).toEqual({ sessionIdHash: expected, ipPrefix: null, nowUs: now * 1000 });
    captured.sessionIdHash.fill(2);
    expect(authorization.captureCommitContext().sessionIdHash).toEqual(expected);
    expect(Object.isFrozen(authorization)).toBe(true);
    expect(Object.isFrozen(authorization.admissionContext)).toBe(true);
  });

  it.each(["throw", "invalid"])("fails closed on %s commit-context capture", async (failure) => {
    const before = await section();
    const authorization = createConfigWriteAuthorization(context);
    const result = await saveSection(
      ADMIN_CONFIG_RESOLVER,
      e,
      {
        ...authorization,
        captureCommitContext: () => {
          if (failure === "throw") throw new Error("synthetic-clock-failure");
          return { ...authorization.captureCommitContext(), nowUs: Number.NaN };
        },
      },
      FLAGS_SECTION,
      setFlags(before.revision),
    );
    expect(result).toEqual({ ok: false, status: 503, body: { error: "store_unavailable" } });
    expect((await readAdminConfigState(e)).storedRevision).toBe("0");
    expect((await readAdminConfigState(e)).overrides.size).toBe(0);
    expect(await countAudits()).toBe(0);
  });

  it("commits with the fresh runtime timestamp when preparation ends before expiry", async () => {
    const now = context.nowUs / 1000;
    const clock = vi.spyOn(Date, "now").mockReturnValue(now);
    const before = await section();
    const env = afterStateRead(() => clock.mockReturnValue(now + 2000));
    const response = await call("PUT", FLAGS_SECTION, setFlags(before.revision), { env });
    expect(response.status).toBe(200);
    const receipt = (await response.json()) as Receipt;
    expect(receipt.auditCount).toBe(1);
    expect((await readAdminAuditRows(e))[0]).toMatchObject({
      timestampUtc: new Date(now + 2000).toISOString().replace("Z", "000Z"),
    });
  });

  it.each(["revoked", "idle", "absolute", "recovering"])(
    "rechecks %s between admission and commit",
    async (state) => {
      const before = await section();
      const env = beforeBatch(async () => {
        if (state === "revoked") await getTestDb().exec("DELETE FROM admin_sessions;");
        else if (state === "recovering")
          await getTestDb().exec("UPDATE admin_state SET state = 'recovering' WHERE id = 1;");
        else
          await getTestDb()
            .prepare(
              `UPDATE admin_sessions SET ${state === "idle" ? "idle_expires_at" : "absolute_expires_at"} = ?1;`,
            )
            .bind(context.nowUs)
            .run();
      });
      expect(
        await saveAdminSection(env, context, FLAGS_SECTION, setFlags(before.revision)),
      ).toMatchObject({ ok: false, status: 401, body: { error: "unauthorized" } });
      expect((await readAdminConfigState(e)).overrides.size).toBe(0);
      expect((await readAdminConfigState(e)).storedRevision).toBe("0");
      expect(await countAudits()).toBe(0);
    },
  );

  it("checks guards on no-op saves and no-op resets", async () => {
    const before = await section();
    const env = beforeBatch(() => getTestDb().exec("DELETE FROM admin_sessions;"));
    expect(
      await saveAdminSection(env, context, FLAGS_SECTION, {
        expectedRevision: before.revision,
        edits: [{ key: FLAGS, op: "remove" }],
      }),
    ).toMatchObject({ ok: false, status: 401 });
    expect(
      await resetAdminSection(e, context, FLAGS_SECTION, { expectedRevision: before.revision }),
    ).toMatchObject({ ok: false, status: 401 });
  });

  it("has one winner and a fresh conflict for concurrent saves", async () => {
    const before = await section();
    const results = await Promise.all([
      saveAdminSection(e, context, FLAGS_SECTION, setFlags(before.revision, [FLAG])),
      saveAdminSection(e, context, FLAGS_SECTION, setFlags(before.revision, [])),
    ]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    expect(results.find((r) => !r.ok)).toMatchObject({
      ok: false,
      status: 409,
      body: { error: "revision_conflict" },
    });
    expect(await countAudits()).toBe(1);
    expect((await readAdminConfigState(e)).storedRevision).toBe("1");
  });

  it.each(["audit", "revision"])("rolls back the whole section on %s failure", async (where) => {
    await put(FLAGS, FLAG);
    const before = await section();
    await getTestDb().exec(
      where === "audit"
        ? "CREATE TRIGGER synthetic_failure BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic-private-marker'); END;"
        : "CREATE TRIGGER synthetic_failure BEFORE UPDATE ON admin_config_state BEGIN SELECT RAISE(ABORT, 'synthetic-private-marker'); END;",
    );
    const result = await resetAdminSection(e, context, FLAGS_SECTION, {
      expectedRevision: before.revision,
    });
    expect(result).toEqual({ ok: false, status: 503, body: { error: "store_unavailable" } });
    expect((await readAdminConfigState(e)).overrides.get(FLAGS)).toBe(FLAG);
    expect((await section()).revision).toBe(before.revision);
    expect(await countAudits()).toBe(0);
  });

  it.each(["admin_config_state", "admin_audit_events"])(
    "never uses the startup absent-table fallback for missing %s",
    async (table) => {
      const before = await section();
      await getTestDb().exec(`DROP TABLE ${table};`);
      expect(
        await resetAdminSection(e, context, FLAGS_SECTION, { expectedRevision: before.revision }),
      ).toMatchObject({ ok: false, status: 503 });
    },
  );

  it.each([
    [{ Cookie: "" }, 401, { error: "unauthorized" }],
    [{ Cookie: "", Authorization: "Bearer synthetic-vault-token" }, 401, { error: "unauthorized" }],
    [{ Origin: "https://other.example" }, 403, { error: "forbidden", reason: "origin" }],
    [{ Origin: "" }, 403, { error: "forbidden", reason: "csrf" }],
    [{ "X-CSRF-Token": "" }, 403, { error: "forbidden", reason: "csrf" }],
    [{ "X-CSRF-Token": "invalid" }, 403, { error: "forbidden", reason: "csrf" }],
    [{ "Sec-Fetch-Site": "cross-site" }, 403, { error: "forbidden", reason: "csrf" }],
    [{ "Content-Type": "text/plain" }, 403, { error: "forbidden", reason: "csrf" }],
  ] as const)("keeps admission refusal %#", async (headers, status, body) => {
    const before = await section();
    const res = await call("PUT", FLAGS_SECTION, setFlags(before.revision), { headers });
    expect(res.status).toBe(status);
    expect(await res.json()).toEqual(body);
    expect(await countAudits()).toBe(0);
  });

  it("GET is read-only and expired/revoked sessions cannot read or write", async () => {
    const { results: rows } = await getTestDb()
      .prepare("SELECT idle_expires_at,absolute_expires_at FROM admin_sessions;")
      .all();
    expect((await call()).status).toBe(200);
    const { results: currentRows } = await getTestDb()
      .prepare("SELECT idle_expires_at,absolute_expires_at FROM admin_sessions;")
      .all();
    expect(currentRows).toEqual(rows);
    expect(await countAudits()).toBe(0);
    await getTestDb()
      .prepare("UPDATE admin_sessions SET idle_expires_at = ?1;")
      .bind(Date.now() * 1000)
      .run();
    expect((await call()).status).toBe(401);
    await getTestDb().exec("DELETE FROM admin_sessions;");
    expect((await call("POST", FLAGS_SECTION, {}, { reset: true })).status).toBe(401);
  });
});
