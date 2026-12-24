// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it } from "vitest";
import { createSession, writeAudit } from "../../src/db/admin";
import { buildConfigAuditInsert, readAdminAuditRows } from "../../src/db/admin-audit";
import {
  type AdminConfigCommitInput,
  buildAdminConfigCommit,
  readAdminConfigState,
  runAdminConfigCommit,
} from "../../src/db/admin-config";
import {
  ADMIN_FEATURE_FLAGS,
  ADMIN_FORCED_FEATURE_FLAG,
  type AdminWriteContext,
  canonicalLegacyMutation,
  canonicalPublicChange,
  type PublicChange,
} from "../../src/db/admin-foundation-types";
import type { Env } from "../../src/env";
import { FEATURE_FLAG_ALLOW_LIST, FORCED_FEATURE_FLAG } from "../../src/services/config";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "../migrations/harness";

const NOW = 1_800_000_000_123_456;
const sessionHash = new Uint8Array(32).fill(7);
const context = (): AdminWriteContext => ({
  sessionIdHash: sessionHash.slice(),
  nowUs: NOW,
  ipPrefix: "203.0.113.0/24",
});
const env = (): Env => ({ DB: getTestDb() }) as Env;
const boolChange = (before: boolean | null, after: boolean | null): PublicChange => ({
  v: 1,
  key: "SIGNUPS_ALLOWED",
  before: {
    override: before,
    source: before === null ? "default" : "admin",
    effective: before ?? false,
  },
  after: {
    override: after,
    source: after === null ? "default" : "admin",
    effective: after ?? false,
  },
});

function mutation(change: PublicChange) {
  const { v: _version, ...value } = change;
  return value;
}

async function input(change = boolChange(null, true)): Promise<AdminConfigCommitInput> {
  return {
    context: context(),
    state: await readAdminConfigState(env()),
    section: "access.who-can-join",
    mode: "save",
    changes: [{ event: "config_set", mutation: mutation(change) }],
  };
}

async function counts(): Promise<{ config: number; audit: number; revision: string }> {
  const db = getTestDb();
  return {
    config:
      (await db.prepare("SELECT COUNT(*) AS n FROM config_overrides;").first<{ n: number }>())?.n ??
      -1,
    audit:
      (await db.prepare("SELECT COUNT(*) AS n FROM admin_audit_events;").first<{ n: number }>())
        ?.n ?? -1,
    revision: (await readAdminConfigState(env())).storedRevision,
  };
}

beforeEach(async () => {
  const db = getTestDb();
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
  // Synthetic opaque verifier storage satisfies the existing sealed-state CHECK;
  // this fixture does not run password verification or introduce a credential.
  await db
    .prepare(
      "UPDATE admin_state SET state = 'sealed', admin_verifier_alg = 'pbkdf2-sha256', admin_verifier_iterations = 600000, admin_verifier_salt = ?1, admin_verifier_hash = ?2 WHERE id = 1;",
    )
    .bind(new Uint8Array(32).fill(1), new Uint8Array(32).fill(2))
    .run();
  await createSession(env(), sessionHash, NOW - 100, NOW + 100, NOW + 1000, null);
});

// OSV-ADMIN-005: storage-only config writer coverage, not runtime editor delivery.
describe("guarded admin config store", () => {
  // OSV-CONFIG-002: the stored flag vocabulary matches the shipped loader.
  it("keeps the initial public vocabulary aligned with the shipped loader", () => {
    expect(ADMIN_FEATURE_FLAGS).toEqual(FEATURE_FLAG_ALLOW_LIST);
    expect(ADMIN_FORCED_FEATURE_FLAG).toBe(FORCED_FEATURE_FLAG);
  });

  it("has one all-or-nothing winner when two commits race on one revision", async () => {
    const first = buildAdminConfigCommit(await input());
    const second = buildAdminConfigCommit(await input(boolChange(null, false)));
    const results = await Promise.all([
      runAdminConfigCommit(env(), first),
      runAdminConfigCommit(env(), second),
    ]);
    expect(results.filter((result) => result.ok)).toHaveLength(1);
    expect(results.filter((result) => !result.ok)).toEqual([
      {
        ok: false,
        error: "revision_conflict",
        state: expect.objectContaining({ storedRevision: "1" }),
      },
    ]);
    expect(await counts()).toEqual({ config: 1, audit: 1, revision: "1" });
    const rows = await readAdminAuditRows(env());
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      event: "config_set",
      operationId: results.find((result) => result.ok)?.operationId,
      timestampUtc: "2027-01-15T08:00:00.123456Z",
    });
  });

  it("rolls config, audit and revision back when the audit insert fails", async () => {
    const built = buildAdminConfigCommit(await input());
    await getTestDb().exec(
      "CREATE TRIGGER fail_config_audit BEFORE INSERT ON admin_audit_events BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;",
    );
    expect(await runAdminConfigCommit(env(), built)).toEqual({
      ok: false,
      error: "store_unavailable",
    });
    expect(await counts()).toEqual({ config: 0, audit: 0, revision: "0" });
  });

  it("rolls back even a failure after mutation, audit and revision statements", async () => {
    const built = buildAdminConfigCommit(await input());
    await getTestDb().exec(
      "CREATE TRIGGER fail_revision BEFORE UPDATE ON admin_config_state BEGIN SELECT RAISE(ABORT, 'synthetic late failure'); END;",
    );
    expect(await runAdminConfigCommit(env(), built)).toEqual({
      ok: false,
      error: "store_unavailable",
    });
    expect(await counts()).toEqual({ config: 0, audit: 0, revision: "0" });
  });

  it.each(["revoked", "idle-expired", "absolute-expired", "recovering", "unsealed"])(
    "checks %s after admission at commit time",
    async (failure) => {
      const built = buildAdminConfigCommit(await input());
      const db = getTestDb();
      if (failure === "revoked") await db.exec("DELETE FROM admin_sessions;");
      if (failure === "idle-expired")
        await db.prepare("UPDATE admin_sessions SET idle_expires_at = ?1;").bind(NOW).run();
      if (failure === "absolute-expired")
        await db.prepare("UPDATE admin_sessions SET absolute_expires_at = ?1;").bind(NOW).run();
      if (failure === "recovering" || failure === "unsealed")
        await db.prepare("UPDATE admin_state SET state = ?1;").bind(failure).run();
      expect(await runAdminConfigCommit(env(), built)).toEqual({
        ok: false,
        error: "session_invalid",
      });
      expect(await counts()).toEqual({ config: 0, audit: 0, revision: "0" });
    },
  );

  it("audits an explicit same-default override, then leaves a true no-op unchanged", async () => {
    const initial = await runAdminConfigCommit(
      env(),
      buildAdminConfigCommit(await input(boolChange(null, false))),
    );
    expect(initial).toMatchObject({ ok: true, auditCount: 1, state: { storedRevision: "1" } });
    const row = (await readAdminAuditRows(env()))[0];
    expect(row?.change).toEqual(boolChange(null, false));
    const noop = await input(boolChange(false, false));
    const result = await runAdminConfigCommit(env(), buildAdminConfigCommit(noop));
    expect(result).toMatchObject({
      ok: true,
      operationId: null,
      auditCount: 0,
      state: { storedRevision: "1" },
    });
    expect(await counts()).toEqual({ config: 1, audit: 1, revision: "1" });
  });

  it("guards no-ops against revoked sessions and stale revisions too", async () => {
    await runAdminConfigCommit(env(), buildAdminConfigCommit(await input(boolChange(null, false))));
    const noop = buildAdminConfigCommit(await input(boolChange(false, false)));
    await getTestDb().exec("UPDATE admin_config_state SET revision = 2 WHERE id = 1;");
    expect(await runAdminConfigCommit(env(), noop)).toMatchObject({
      ok: false,
      error: "revision_conflict",
    });
    const fresh = buildAdminConfigCommit(await input(boolChange(false, false)));
    await getTestDb().exec("DELETE FROM admin_sessions;");
    expect(await runAdminConfigCommit(env(), fresh)).toEqual({
      ok: false,
      error: "session_invalid",
    });
    expect(await counts()).toEqual({ config: 1, audit: 1, revision: "2" });
  });

  it("removes a shadowed override without claiming the effective policy changed", async () => {
    await getTestDb().exec(
      "INSERT INTO config_overrides VALUES ('SIGNUPS_ALLOWED', 'false', 1), ('DOMAIN', 'https://example.test', 1), ('CLIENT_SUPPRESS_ONBOARDING', 'true', 1), ('UNKNOWN_LEGACY', 'retained', 1), ('EXPERIMENTAL_CLIENT_FEATURE_FLAGS', '', 1);",
    );
    const request = await input();
    request.mode = "reset";
    request.changes = [
      {
        event: "config_reset",
        mutation: {
          key: "SIGNUPS_ALLOWED",
          before: { override: false, source: "deploy", effective: true },
          after: { override: null, source: "deploy", effective: true },
        },
      },
    ];
    const result = await runAdminConfigCommit(env(), buildAdminConfigCommit(request));
    expect(result.ok).toBe(true);
    const state = await readAdminConfigState(env());
    expect([...state.overrides]).toEqual([
      ["CLIENT_SUPPRESS_ONBOARDING", "true"],
      ["DOMAIN", "https://example.test"],
      ["EXPERIMENTAL_CLIENT_FEATURE_FLAGS", ""],
      ["UNKNOWN_LEGACY", "retained"],
    ]);
    expect((await readAdminAuditRows(env()))[0]).toMatchObject({
      event: "config_reset",
      change: {
        before: { source: "deploy", effective: true },
        after: { source: "deploy", effective: true, override: null },
      },
    });
  });

  // OSV-ADMIN-005, OSV-CONFIG-002: explicit flag overrides retain canonical storage.
  it("distinguishes an explicit empty flag list from absence and persists canonical lists", async () => {
    const flags: PublicChange = {
      v: 1,
      key: "EXPERIMENTAL_CLIENT_FEATURE_FLAGS",
      before: { override: null, source: "default", effective: [FORCED_FEATURE_FLAG] },
      after: { override: [], source: "admin", effective: [FORCED_FEATURE_FLAG] },
    };
    const request = await input();
    request.section = "integrations";
    request.changes = [{ event: "config_set", mutation: mutation(flags) }];
    expect(await runAdminConfigCommit(env(), buildAdminConfigCommit(request))).toMatchObject({
      ok: true,
      auditCount: 1,
    });
    expect((await readAdminConfigState(env())).overrides.get(flags.key)).toBe("");
    const next = {
      ...request,
      state: await readAdminConfigState(env()),
      changes: [
        {
          event: "config_set" as const,
          mutation: mutation({
            ...flags,
            before: flags.after,
            after: {
              override: ["enable-basic-auth-response", "ssh-agent-v2"],
              source: "admin",
              effective: ["enable-basic-auth-response", FORCED_FEATURE_FLAG, "ssh-agent-v2"],
            },
          }),
        },
      ],
    };
    expect(await runAdminConfigCommit(env(), buildAdminConfigCommit(next))).toMatchObject({
      ok: true,
      auditCount: 1,
    });
    expect((await readAdminConfigState(env())).overrides.get(flags.key)).toBe(
      "enable-basic-auth-response,ssh-agent-v2",
    );
  });

  it("per-key remove deletes the row, and empty resets remain guarded no-ops", async () => {
    await runAdminConfigCommit(env(), buildAdminConfigCommit(await input()));
    const request = await input(boolChange(true, null));
    request.changes = [{ event: "config_remove", mutation: mutation(boolChange(true, null)) }];
    expect(await runAdminConfigCommit(env(), buildAdminConfigCommit(request))).toMatchObject({
      ok: true,
      auditCount: 1,
    });
    expect(await counts()).toEqual({ config: 0, audit: 2, revision: "2" });
    const empty = {
      ...request,
      mode: "reset" as const,
      state: await readAdminConfigState(env()),
      changes: [],
    };
    expect(await runAdminConfigCommit(env(), buildAdminConfigCommit(empty))).toMatchObject({
      ok: true,
      auditCount: 0,
      operationId: null,
    });
  });

  it("rejects wrong sections, duplicate/unknown keys, deploy sets and incomplete resets", async () => {
    const request = await input();
    expect(() => buildAdminConfigCommit({ ...request, section: "integrations" })).toThrow(
      "invalid_input",
    );
    expect(() =>
      buildAdminConfigCommit({ ...request, changes: [...request.changes, ...request.changes] }),
    ).toThrow("invalid_input");
    expect(() => canonicalPublicChange({ ...boolChange(null, true), key: "AUTH_KEK" })).toThrow(
      "invalid_input",
    );
    expect(() =>
      buildAdminConfigCommit({
        ...request,
        changes: [
          {
            event: "config_set",
            mutation: {
              key: "SIGNUPS_ALLOWED",
              before: { override: null, source: "deploy", effective: false },
              after: { override: true, source: "deploy", effective: false },
            },
          },
        ],
      }),
    ).toThrow("invalid_input");
    await getTestDb().exec("INSERT INTO config_overrides VALUES ('SIGNUPS_ALLOWED', 'false', 1);");
    expect(() =>
      buildAdminConfigCommit({
        ...request,
        state: { storedRevision: "0", overrides: new Map([["SIGNUPS_ALLOWED", "false"]]) },
        mode: "reset",
        changes: [],
      }),
    ).toThrow("invalid_input");
  });

  it("derives the identical v1 audit bytes from a separate closed mutation", async () => {
    const change = boolChange(null, true);
    const request = await input(change);
    await runAdminConfigCommit(env(), buildAdminConfigCommit(request));
    const row = await getTestDb()
      .prepare("SELECT change_json, schema_version FROM admin_audit_events;")
      .first<{ change_json: string; schema_version: number }>();
    expect(row).toEqual({ change_json: JSON.stringify(change), schema_version: 1 });
    const item = request.changes[0];
    for (const invalid of [
      { event: "config_set", change },
      { ...item, change },
      { ...item, policy: { beforeRequired: false, afterRequired: true } },
      { ...item, mutation: change },
      { ...item, mutation: { ...mutation(change), rawValue: "synthetic-canary" } },
      { ...item, mutation: { ...mutation(change), key: "CF_ACCESS_REQUIRED" } },
      { ...item, mutation: { ...mutation(change), key: "CF_ACCESS_TRUST_BUNDLE" } },
    ]) {
      expect(() => buildAdminConfigCommit({ ...request, changes: [invalid] } as never)).toThrow(
        "invalid_input",
      );
    }
  });

  it("rejects a changed raw stored pre-state even without a revision bump", async () => {
    await getTestDb().exec("INSERT INTO config_overrides VALUES ('SIGNUPS_ALLOWED', 'false', 1);");
    const built = buildAdminConfigCommit(await input(boolChange(false, true)));
    await getTestDb().exec(
      "UPDATE config_overrides SET value = 'true' WHERE key = 'SIGNUPS_ALLOWED';",
    );
    expect(await runAdminConfigCommit(env(), built)).toEqual({
      ok: false,
      error: "store_unavailable",
    });
    expect(await counts()).toEqual({ config: 1, audit: 0, revision: "0" });
  });

  it("copies and freezes flag mutations without handing raw objects to audit", async () => {
    const flags = ["ssh-agent-v2"];
    const effective = [FORCED_FEATURE_FLAG, ...flags];
    const raw = {
      key: "EXPERIMENTAL_CLIENT_FEATURE_FLAGS" as const,
      before: { override: null, source: "default" as const, effective: [FORCED_FEATURE_FLAG] },
      after: { override: flags, source: "admin" as const, effective },
    };
    const copy = canonicalLegacyMutation(raw);
    expect(Object.isFrozen(copy)).toBe(true);
    expect(Object.isFrozen(copy.after)).toBe(true);
    expect(Object.isFrozen(copy.after.override)).toBe(true);
    expect(Object.isFrozen(copy.after.effective)).toBe(true);
    const request = await input();
    request.section = "integrations";
    request.changes = [{ event: "config_set", mutation: raw }];
    const built = buildAdminConfigCommit(request);
    flags.push("synthetic-raw-canary");
    effective.push("synthetic-effective-canary");
    expect(copy.after.override).toEqual(["ssh-agent-v2"]);
    expect(await runAdminConfigCommit(env(), built)).toMatchObject({ ok: true, auditCount: 1 });
    expect((await readAdminConfigState(env())).overrides.get(raw.key)).toBe("ssh-agent-v2");
    const rows = await readAdminAuditRows(env());
    expect(JSON.stringify(rows)).not.toContain("synthetic-raw-canary");
    expect(JSON.stringify(rows)).not.toContain("synthetic-effective-canary");
  });

  it("freezes statement order, params and captured inputs; forged batches cannot run", async () => {
    const request = await input();
    const built = buildAdminConfigCommit(request);
    request.context.sessionIdHash.fill(8);
    request.context.nowUs = 0;
    (request.state.overrides as Map<string, string>).set("SIGNUPS_ALLOWED", "false");
    expect(Object.isFrozen(built)).toBe(true);
    expect(Object.isFrozen(built.parts)).toBe(true);
    expect(Object.isFrozen(built.parts[0]?.params[0])).toBe(true);
    expect(() => (built.parts as unknown[]).shift()).toThrow();
    expect(await runAdminConfigCommit(env(), built)).toMatchObject({ ok: true, auditCount: 1 });
    await expect(runAdminConfigCommit(env(), { ...built })).rejects.toThrow("invalid_input");
  });

  it("refuses unsafe/noncanonical revisions and overflow, but preserves the safe maximum exactly", async () => {
    const request = await input();
    for (const storedRevision of ["01", "-1", "9007199254740992", "1e3"]) {
      expect(() =>
        buildAdminConfigCommit({ ...request, state: { ...request.state, storedRevision } }),
      ).toThrow("invalid_input");
    }
    await getTestDb().exec("UPDATE admin_config_state SET revision = 9007199254740990;");
    const result = await runAdminConfigCommit(env(), buildAdminConfigCommit(await input()));
    expect(result).toMatchObject({ ok: true, state: { storedRevision: "9007199254740991" } });
    expect(() =>
      buildAdminConfigCommit({
        ...request,
        state: { ...request.state, storedRevision: "9007199254740991" },
      }),
    ).toThrow("store_unavailable");
    await expect(
      getTestDb().exec("UPDATE admin_config_state SET revision = 9007199254740992;"),
    ).rejects.toThrow();
  });

  it("fails closed when state or audit schema is unavailable, including on no-op", async () => {
    const request = await input();
    request.mode = "reset";
    request.changes = [];
    const built = buildAdminConfigCommit(request);
    await getTestDb().exec("DROP TABLE admin_audit_events;");
    expect(await runAdminConfigCommit(env(), built)).toEqual({
      ok: false,
      error: "store_unavailable",
    });
    await getTestDb().exec("DROP TABLE admin_config_state;");
    await expect(readAdminConfigState(env())).rejects.toThrow("store_unavailable");
  });
});

describe("legacy-compatible public audit normaliser", () => {
  it("combines both stores deterministically without selecting or exposing legacy detail", async () => {
    const secret = "synthetic-provider-key-never-in-output";
    await writeAudit(env(), {
      id: "older",
      at: NOW,
      event: "recover_armed",
      ipPrefix: "unknown",
      detail: secret,
    });
    await writeAudit(env(), {
      id: "newer",
      at: NOW,
      event: "sealed",
      ipPrefix: "2001:db8:0:0::/64",
      detail: "synthetic-csrf-setup-session-secret",
    });
    await runAdminConfigCommit(env(), buildAdminConfigCommit(await input()));
    const rows = await readAdminAuditRows(env());
    expect(rows.map((row) => row.id.split(":")[0])).toEqual(["v2", "legacy", "legacy"]);
    expect(rows[1]).toMatchObject({
      id: "legacy:older",
      credentialKind: "legacy_unknown",
      section: "admin-recovery",
      target: null,
      change: null,
      settingKey: null,
      operationId: null,
      ipPrefix: null,
    });
    expect(rows[2]).toMatchObject({
      event: "sealed",
      section: "admin-auth",
      ipPrefix: "2001:db8:0:0::/64",
    });
    expect(JSON.stringify(rows)).not.toContain(secret);
    expect(JSON.stringify(rows)).not.toContain("synthetic-csrf");
    expect(await readAdminAuditRows(env(), 1)).toHaveLength(1);
    const oldDetail = await getTestDb()
      .prepare("SELECT detail FROM admin_audit WHERE id = 'older';")
      .first<{ detail: string }>();
    expect(oldDetail?.detail).toBe(secret);
    await expect(
      writeAudit(env(), {
        id: "wrong",
        at: NOW,
        event: "config_set" as never,
        ipPrefix: null,
        detail: null,
      }),
    ).rejects.toThrow();
  });

  it("rejects malformed legacy and new rows instead of fabricating an envelope", async () => {
    await writeAudit(env(), { id: "bad", at: -1, event: "login_ok", ipPrefix: null, detail: null });
    await expect(readAdminAuditRows(env())).rejects.toThrow("store_unavailable");
    await getTestDb().exec("DELETE FROM admin_audit;");
    await runAdminConfigCommit(env(), buildAdminConfigCommit(await input()));
    // Still structurally legal SQL JSON, but an invalid application value.
    const bad = {
      v: 1,
      key: "SIGNUPS_ALLOWED",
      before: { override: null, source: "default", effective: false },
      after: { override: true, source: "admin", effective: true, rawSecret: "never" },
    };
    await getTestDb()
      .prepare("UPDATE admin_audit_events SET change_json = ?1;")
      .bind(JSON.stringify(bad))
      .run();
    await expect(readAdminAuditRows(env())).rejects.toThrow("store_unavailable");
  });

  it("enforces SQL event combinations, JSON required fields and nullability", async () => {
    const part = buildConfigAuditInsert({
      id: crypto.randomUUID(),
      operationId: crypto.randomUUID(),
      at: NOW,
      ipPrefix: null,
      event: "config_set",
      change: boolChange(null, true),
    });
    await getTestDb()
      .prepare(part.sql)
      .bind(...part.params)
      .run();
    for (const sql of [
      "UPDATE admin_audit_events SET target_id = NULL;",
      "UPDATE admin_audit_events SET target_label = NULL;",
      "UPDATE admin_audit_events SET section = 'email';",
      "UPDATE admin_audit_events SET event = 'audit_export';",
      "UPDATE admin_audit_events SET change_json = '{}';",
      "UPDATE admin_audit_events SET change_json = 'not json';",
      "UPDATE admin_audit_events SET risk_panel = 'completed';",
      "UPDATE admin_audit_events SET change_json = NULL;",
    ])
      await expect(getTestDb().exec(sql)).rejects.toThrow();
    expect(await readAdminAuditRows(env())).toHaveLength(1);
  });

  // OSV-ADMIN-005, OSV-CONFIG-002: flag projections reject unsupported stored values.
  it("does not admit forced/unknown/duplicate flags or secret-shaped extra properties", () => {
    const flags = (override: string[]): unknown => ({
      v: 1,
      key: "EXPERIMENTAL_CLIENT_FEATURE_FLAGS",
      before: { override: null, source: "default", effective: [] },
      after: { override, source: "admin", effective: override },
    });
    for (const invalid of [
      [FORCED_FEATURE_FLAG],
      ["synthetic-secret"],
      ["ssh-agent-v2", "ssh-agent-v2"],
    ])
      expect(() => canonicalPublicChange(flags(invalid))).toThrow("invalid_input");
    expect(() =>
      canonicalPublicChange({ ...boolChange(null, true), rawValue: "synthetic-passphrase" }),
    ).toThrow("invalid_input");
    for (const ipPrefix of ["203.0.113.7", "203.0.113.7/24", "2001:db8::99", "2001:db8::99/64"]) {
      expect(() =>
        buildConfigAuditInsert({
          id: crypto.randomUUID(),
          operationId: crypto.randomUUID(),
          at: NOW,
          ipPrefix,
          event: "config_set",
          change: boolChange(null, true),
        }),
      ).toThrow("invalid_input");
    }
  });
});
