// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-1 Fresh apply (A1 section 2.6): migrations 0001-0003 apply cleanly to an
 * empty D1, the resulting schema equals the committed schema.snapshot.sql,
 * and PRAGMA foreign_key_check is empty.
 *
 * Also pins the checksum manifest (A1 section 2.5 rule 3: an applied
 * migration is never edited) and the ADR-008 schema contract, plus the M2
 * (0003) checklist columns, foreign keys and rule indexes.
 */
import { describe, expect, it } from "vitest";
import {
  applyMigrations,
  dumpSchema,
  emptyDatabase,
  foreignKeyCheck,
  foreignKeyList,
  getTestDb,
  MIGRATION_FILES,
  normalizeSql,
  SCHEMA_SNAPSHOT_SQL,
  tableInfo,
  tableNames,
  verifyManifest,
} from "./harness";

const EXPECTED_TABLES = [
  "abort_guard",
  "admin_audit",
  "admin_audit_events",
  "admin_config_state",
  "admin_sessions",
  "admin_state",
  "auth_requests",
  "backups",
  "ciphers",
  "config_overrides",
  "devices",
  "folders",
  "mail_outbox",
  "one_shot_tokens",
  "ops",
  "rate_counters",
  "refresh_records",
  "reverify_counters",
  "server_keys",
  "short_code_challenges",
  "success_markers",
  "system_state",
  "twofactor",
  "user_stamp_exceptions",
  "users",
  "attachments",
  "sends",
  "webauthn_challenges",
  "duo_states",
  "user_verification_tokens",
  "delayed_object_deletions",
  "organizations",
  "org_api_keys",
  "memberships",
  "collections",
  "groups",
  "collections_users",
  "groups_users",
  "collections_groups",
  "ciphers_collections",
  "org_policies",
  "events",
];

/** table -> [[from column, referenced table, referenced column]] */
const EXPECTED_FKS: Record<string, Array<[string, string, string]>> = {
  user_stamp_exceptions: [["user_id", "users", "id"]],
  devices: [["user_id", "users", "id"]],
  ops: [["user_id", "users", "id"]],
  // Migration 0003: composite device FK plus one user FK per owned table.
  // 0005 enforces existing organization_id columns with expand-only triggers.
  refresh_records: [
    ["user_id", "devices", "user_id"],
    ["device_identifier", "devices", "identifier"],
  ],
  success_markers: [["user_id", "users", "id"]],
  reverify_counters: [["user_id", "users", "id"]],
  one_shot_tokens: [["user_id", "users", "id"]],
  short_code_challenges: [["user_id", "users", "id"]],
  twofactor: [["user_id", "users", "id"]],
  auth_requests: [["user_id", "users", "id"]],
  ciphers: [["user_id", "users", "id"]],
  folders: [["user_id", "users", "id"]],
  mail_outbox: [["user_id", "users", "id"]],
  attachments: [["cipher_id", "ciphers", "id"]],
  sends: [["user_id", "users", "id"]],
  webauthn_challenges: [["user_id", "users", "id"]],
  duo_states: [["user_id", "users", "id"]],
  user_verification_tokens: [
    ["user_id", "devices", "user_id"],
    ["device_id", "devices", "identifier"],
  ],
};

describe("MT-1 fresh apply", () => {
  it("manifest pins every migration file (applied migrations are never edited)", async () => {
    const problems = await verifyManifest(MIGRATION_FILES);
    expect(problems).toEqual([]);
  });

  it("applies cleanly to an empty database and matches schema.snapshot.sql", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    expect(normalizeSql(await dumpSchema(db))).toBe(normalizeSql(SCHEMA_SNAPSHOT_SQL));
  });

  it("foreign_key_check is empty after fresh apply", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("seeds exactly the admin_state singleton", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const res = await db.prepare("SELECT * FROM admin_state;").all<Record<string, unknown>>();
    expect(res.results).toHaveLength(1);
    expect(res.results[0]).toMatchObject({
      id: 1,
      state: "unsealed",
      setup_fail_count: 0,
      setup_burned: 0,
    });
  });

  it("creates exactly the M1–M4 offline tables, all STRICT", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    expect(await tableNames(db)).toEqual([...EXPECTED_TABLES].sort());
    for (const t of EXPECTED_TABLES) {
      const info = await tableInfo(db, t);
      expect(info.length, `${t} has columns`).toBeGreaterThan(0);
      const sql = await db
        .prepare("SELECT sql FROM sqlite_master WHERE name = ?;")
        .bind(t)
        .all<{ sql: string }>();
      expect(sql.results[0]?.sql, `${t} is STRICT`).toContain("STRICT");
    }
  });

  it("carries the documented foreign keys and rule indexes", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    for (const [table, fks] of Object.entries(EXPECTED_FKS)) {
      const actual = await foreignKeyList(db, table);
      for (const [from, refTable, refTo] of fks) {
        expect(
          actual.some((a) => a.from === from && a.table === refTable && a.to === refTo),
          `${table}.${from} -> ${refTable}(${refTo})`,
        ).toBe(true);
      }
    }
    const idx = await db
      .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL;")
      .all<{ name: string; sql: string }>();
    const names = idx.results.map((r) => r.name);
    expect(names).toContain("devices_refresh_token_hash");
    expect(names).toContain("server_keys_one_active");
    const partial = idx.results.find((r) => r.name === "server_keys_one_active");
    expect(partial?.sql).toContain("WHERE retired_at IS NULL");
    // Migration 0003 rule indexes: the named queries each table is read by.
    for (const name of [
      "auth_requests_expires_at",
      "auth_requests_user_id",
      "ciphers_user_id",
      "ciphers_organization_id",
      "folders_user_id",
      "short_code_challenges_user_purpose",
      "success_markers_user_id",
      "one_shot_tokens_user_id",
      "one_shot_tokens_purpose_subject",
      "mail_outbox_sent_at",
    ]) {
      expect(names, `rule index ${name} exists`).toContain(name);
    }
  });

  it("carries the M2 checklist columns with their guards", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const columnsOf = async (table: string): Promise<Record<string, number>> => {
      const info = await tableInfo(db, table);
      return Object.fromEntries(info.map((c) => [c.name, c.notnull]));
    };
    // users: kdf_legacy (NULL = no client KDF stored) plus mfa_epoch (NOT NULL
    // DEFAULT 0; remember tokens and 2FA changes key off it).
    const users = await tableInfo(db, "users");
    const byName = Object.fromEntries(users.map((c) => [c.name, c]));
    expect(byName.kdf_legacy, "users.kdf_legacy exists").toBeDefined();
    expect(byName.mfa_epoch?.notnull, "users.mfa_epoch is NOT NULL").toBe(1);
    const usersSql = await db
      .prepare("SELECT sql FROM sqlite_master WHERE name = 'users';")
      .all<{ sql: string }>();
    expect(usersSql.results[0]?.sql, "users.mfa_epoch defaults to 0").toContain(
      "mfa_epoch INTEGER NOT NULL DEFAULT 0",
    );
    // Equivalent-domain storage rides the users row (A1 section 2.2): the
    // checklist pins the columns, not the interpretation (later card).
    expect(byName.equivalent_domains, "users.equivalent_domains exists").toBeDefined();
    expect(byName.excluded_global_domains, "users.excluded_global_domains exists").toBeDefined();
    // devices: refresh family plus remember binding.
    const devices = await columnsOf("devices");
    for (const col of ["family", "pruned_through", "remember_epoch", "remember_expires_at"]) {
      expect(col in devices, `devices.${col} exists`).toBe(true);
    }
    // Tier-2 expiry: NULL means "no expiry" for the M1 admin-login rows.
    const counters = await columnsOf("rate_counters");
    expect("expires_at" in counters, "rate_counters.expires_at exists").toBe(true);
    // Short-code challenges store only the HMAC plus the key id that wrote it.
    const challenges = await columnsOf("short_code_challenges");
    for (const col of ["code_hash", "kid", "attempts", "consumed_at"]) {
      expect(col in challenges, `short_code_challenges.${col} exists`).toBe(true);
    }
    // Ciphers carry exactly one owner: the XOR CHECK pins personal-vs-org.
    const cipherSql = await db
      .prepare("SELECT sql FROM sqlite_master WHERE name = 'ciphers';")
      .all<{ sql: string }>();
    expect(cipherSql.results[0]?.sql).toContain("(user_id IS NULL) <> (organization_id IS NULL)");
    // Auth-request lifecycle columns: hash plus status with its guarded values.
    const authSql = await db
      .prepare("SELECT sql FROM sqlite_master WHERE name = 'auth_requests';")
      .all<{ sql: string }>();
    expect(authSql.results[0]?.sql).toContain("access_code_hash");
    expect(authSql.results[0]?.sql).toContain("'pending'");
    expect(authSql.results[0]?.sql).toContain("'consumed'");
  });

  it("rejects bad rows the way the guards rely on (CHECK + FK + STRICT)", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    // Abort guard: inserting 1 must fail, or pattern 7 has no backstop.
    await expect(db.exec("INSERT INTO abort_guard (x) VALUES (1);")).rejects.toThrow();
    // Orphan device must fail: rule 1 reads assume devices always join to users.
    await expect(
      db.exec(
        "INSERT INTO devices (user_id, identifier, created_at, updated_at) VALUES ('nope', 'd', 1, 1);",
      ),
    ).rejects.toThrow(/FOREIGN KEY/i);
    // Setup burn counter cannot exceed 5: the reserve-then-compare order (ADR-008
    // section 8.6 step 5) depends on this bound.
    await expect(
      db.exec("UPDATE admin_state SET setup_fail_count = 6 WHERE id = 1;"),
    ).rejects.toThrow(/CHECK/i);
    // STRICT: wrong types fail instead of coercing.
    await expect(
      db.exec(
        "INSERT INTO config_overrides (key, value, updated_at) VALUES ('k', 'v', 'yesterday');",
      ),
    ).rejects.toThrow();
    // Singleton: a second system_state row must fail.
    await expect(
      db.exec("INSERT INTO system_state (id, install_id, schema_version) VALUES (2, 'x', 1);"),
    ).rejects.toThrow(/CHECK/i);
    // Migration 0003 rejections the later cards rely on. One seeded user keeps
    // every FK target valid.
    await db.exec(
      "INSERT INTO users (id, email, created_at, updated_at) VALUES ('u-m2', 'm2@example.test', 1, 1);",
    );
    // kdf_legacy accepts only NULL/0/1.
    await expect(db.exec("UPDATE users SET kdf_legacy = 2 WHERE id = 'u-m2';")).rejects.toThrow(
      /CHECK/i,
    );
    // Keep both FK targets valid so these cases isolate the owner XOR.
    await db.exec(
      "INSERT INTO organizations (id, name, created_at, updated_at) VALUES ('o1', 'Fixture Org', 1, 1);",
    );
    // Ciphers need exactly one owner: both NULL and both set fail the XOR.
    await expect(
      db.exec(
        "INSERT INTO ciphers (id, user_id, organization_id, type, name, created_at, updated_at) VALUES ('c1', NULL, NULL, 1, 'n', 1, 1);",
      ),
    ).rejects.toThrow(/CHECK/i);
    await expect(
      db.exec(
        "INSERT INTO ciphers (id, user_id, organization_id, type, name, created_at, updated_at) VALUES ('c2', 'u-m2', 'o1', 1, 'n', 1, 1);",
      ),
    ).rejects.toThrow(/CHECK/i);
    // Cipher type range 1-8.
    await expect(
      db.exec(
        "INSERT INTO ciphers (id, user_id, type, name, created_at, updated_at) VALUES ('c3', 'u-m2', 9, 'n', 1, 1);",
      ),
    ).rejects.toThrow(/CHECK/i);
    // twofactor type range 0-8.
    await expect(
      db.exec("INSERT INTO twofactor (user_id, type, updated_at) VALUES ('u-m2', 9, 1);"),
    ).rejects.toThrow(/CHECK/i);
    // twofactor enabled is boolean 0/1 (STRICT + CHECK).
    await expect(
      db.exec(
        "INSERT INTO twofactor (user_id, type, enabled, updated_at) VALUES ('u-m2', 0, 2, 1);",
      ),
    ).rejects.toThrow(/CHECK/i);
    // auth_requests status is the guarded-transition set.
    await expect(
      db.exec(
        "INSERT INTO auth_requests (id, user_id, public_key, access_code_hash, status, created_at, expires_at) VALUES ('a1', 'u-m2', 'p', X'00', 'bogus', 1, 2);",
      ),
    ).rejects.toThrow(/CHECK/i);
    // Orphan refresh record must fail: records die with their device row.
    await expect(
      db.exec(
        "INSERT INTO refresh_records (user_id, device_identifier, family, generation, token_hash, issued_at) VALUES ('u-m2', 'ghost', 'f', 0, X'00', 1);",
      ),
    ).rejects.toThrow(/FOREIGN KEY/i);
    // STRICT: wrongly typed short-code hash fails instead of coercing.
    await expect(
      db.exec(
        "INSERT INTO short_code_challenges (challenge_id, purpose, user_id, code_hash, kid, created_at, expires_at) VALUES ('s1', 'p', 'u-m2', 'not-a-blob', 'k', 1, 2);",
      ),
    ).rejects.toThrow();
  });
});
