// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-3 Ciphertext preservation (A1 section 2.6): over the MT-2 fixtures,
 * every encrypted column is byte-identical before and after the migrations,
 * unless the migration is an explicitly reviewed crypto migration.
 *
 * ACTIVE from migration 0001: with no later migration yet, the harness runs
 * the full compare over the committed v0001 fixture (before == after), plus
 * a tamper control that proves the comparator actually fails on a one-byte
 * difference. The first schema-changing migration exercises the real path
 * with zero test changes.
 */
import { describe, expect, it } from "vitest";
import { ENCRYPTED_COLUMN_EXCLUSIONS, ENCRYPTED_COLUMNS, seedTwoFactorForTest } from "./fixtures";
import {
  applyMigrations,
  applySqlScript,
  compareEncryptedColumns,
  compareLegacyProviderMetadata,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  getTestDb,
  MIGRATION_FILES,
  snapshotEncryptedTables,
  tableInfo,
  tableNames,
} from "./harness";

/**
 * Name shapes that mean "ciphertext or secret" by convention. A later feature
 * migration that adds such a column must register it in ENCRYPTED_COLUMNS
 * (or justify an ENCRYPTED_COLUMN_EXCLUSIONS entry) or this test goes red.
 */
const SENSITIVE_NAME_RULES: Array<(column: string) => boolean> = [
  (c) => c.endsWith("_wrapped"),
  (c) => c.endsWith("_aead"),
  (c) => c.endsWith("_hmac"),
  (c) => c.endsWith("_sha256"),
  (c) => c.endsWith("_hash"),
  (c) => c.endsWith("_salt"),
  (c) => c.endsWith("_jwk"),
  (c) => c === "akey",
  (c) => c === "push_token",
  // Migration 0003: exact `key` (ciphers.key, rate_counters.key,
  // success_markers.key; config_overrides.key is the reviewed exclusion) and
  // exact `data` (ciphers.data, twofactor.data, org_policies.data). A later feature migration
  // that adds a bare `key`/`data` column must register it or justify it.
  (c) => c === "key",
  (c) => c === "data",
];

describe("MT-3 ciphertext preservation", () => {
  it("tracks the MFA secret columns, not public provider metadata", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0004"] ?? "");
    const user = await db.prepare("SELECT id FROM users LIMIT 1;").first<{ id: string }>();
    await seedTwoFactorForTest(db, user?.id ?? "", 8);
    const before = await snapshotEncryptedTables(db);
    expect(compareLegacyProviderMetadata(before, await snapshotEncryptedTables(db))).toEqual([]);
    await db.exec("UPDATE twofactor SET data = '{\"fixture\":true}';");
    expect(compareEncryptedColumns(before, await snapshotEncryptedTables(db))).toEqual([]);
    expect(compareLegacyProviderMetadata(before, await snapshotEncryptedTables(db))).toHaveLength(
      1,
    );
    await db.exec("UPDATE twofactor SET recovery_code_hash = zeroblob(32);");
    expect(compareEncryptedColumns(before, await snapshotEncryptedTables(db))).toHaveLength(1);
    await db.exec("UPDATE twofactor SET secret_aead = 'fixture-changed';");
    expect(compareEncryptedColumns(before, await snapshotEncryptedTables(db))).toHaveLength(2);
  });

  it("every registry column exists in the current schema", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    for (const col of ENCRYPTED_COLUMNS) {
      const dot = col.indexOf(".");
      const columns = await tableInfo(db, col.slice(0, dot));
      expect(
        columns.some((c) => c.name === col.slice(dot + 1)),
        `registry column ${col} exists`,
      ).toBe(true);
    }
  });

  it("no sensitive-looking column escapes the registry (completeness)", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const unregistered: string[] = [];
    for (const table of await tableNames(db)) {
      for (const col of await tableInfo(db, table)) {
        const qualified = `${table}.${col.name}`;
        if (!SENSITIVE_NAME_RULES.some((rule) => rule(col.name))) continue;
        if (ENCRYPTED_COLUMNS.includes(qualified)) continue;
        if (ENCRYPTED_COLUMN_EXCLUSIONS.includes(qualified)) continue;
        unregistered.push(qualified);
      }
    }
    expect(unregistered).toEqual([]);
  });

  it("fixture ciphertext survives every migration after its version, byte-identical", async () => {
    const versionOf = (name: string): string => {
      const m = /^(\d+)_/.exec(name);
      if (!m?.[1]) throw new Error(`migration without numeric prefix: ${name}`);
      return m[1];
    };
    for (const [version, fixture] of Object.entries(FIXTURE_SQL_BY_VERSION)) {
      const db = getTestDb();
      await emptyDatabase(db);
      // Each fixture loads on its own version's schema, then every later
      // migration runs: the real upgrade path for that version.
      const idx = MIGRATION_FILES.findIndex((f) => versionOf(f.name) === version);
      if (idx < 0) throw new Error(`fixture v${version} has no migration file`);
      await applyMigrations(db, MIGRATION_FILES.slice(0, idx + 1));
      await applySqlScript(db, fixture);
      if (version >= "0003") {
        const user = await db.prepare("SELECT id FROM users LIMIT 1;").first<{ id: string }>();
        await seedTwoFactorForTest(db, user?.id ?? "");
      }
      const before = await snapshotEncryptedTables(db);
      await applyMigrations(db, MIGRATION_FILES.slice(idx + 1));
      const after = await snapshotEncryptedTables(db);
      expect(compareEncryptedColumns(before, after), `v${version} ciphertext survives`).toEqual([]);
      expect(compareLegacyProviderMetadata(before, after), `v${version} metadata survives`).toEqual(
        [],
      );
      expect(await foreignKeyCheck(db), `v${version} FK check empty`).toEqual([]);
    }
  });

  it("compares every org API key row using its full owner/type key", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    const before = await snapshotEncryptedTables(db);
    const keys = before.get("org_api_keys") ?? [];
    expect(keys).toHaveLength(3);
    for (const [index, row] of keys.entries()) {
      const after = new Map(before);
      after.set(
        "org_api_keys",
        keys.map((key, i) =>
          i === index ? { ...key, api_key_wrapped: `${row.api_key_wrapped}-tampered` } : key,
        ),
      );
      expect(compareEncryptedColumns(before, after)).toHaveLength(1);
    }
  });

  it("tamper control: a one-byte change is reported, and only that cell", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0001"] ?? "");
    const before = await snapshotEncryptedTables(db);
    const after = new Map<string, Array<Record<string, unknown>>>();
    for (const [table, rows] of before) {
      after.set(
        table,
        rows.map((r) => ({ ...r })),
      );
    }
    const users = after.get("users") ?? [];
    const first = users[0]?.akey;
    if (typeof first !== "string" || first.length === 0) {
      throw new Error("fixture users.akey missing: cannot run tamper control");
    }
    users[0] = { ...users[0], akey: `${first.slice(0, -1)}${first.endsWith("A") ? "B" : "A"}` };
    const diffs = compareEncryptedColumns(before, after);
    expect(diffs).toHaveLength(1);
    expect(diffs[0]).toContain("users.akey");
  });
});
