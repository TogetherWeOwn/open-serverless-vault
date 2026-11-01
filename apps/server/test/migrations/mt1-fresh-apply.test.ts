// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-1 Fresh apply (A1 section 2.6): migration 0001 applies cleanly to an
 * empty D1, the resulting schema equals the committed schema.snapshot.sql,
 * and PRAGMA foreign_key_check is empty.
 *
 * Also pins the checksum manifest (A1 section 2.5 rule 3: an applied
 * migration is never edited) and the ADR-008 schema contract.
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
  "admin_sessions",
  "admin_state",
  "backups",
  "config_overrides",
  "devices",
  "ops",
  "rate_counters",
  "server_keys",
  "system_state",
  "user_stamp_exceptions",
  "users",
];

/** table -> [[from column, referenced table, referenced column]] */
const EXPECTED_FKS: Record<string, Array<[string, string, string]>> = {
  user_stamp_exceptions: [["user_id", "users", "id"]],
  devices: [["user_id", "users", "id"]],
  ops: [["user_id", "users", "id"]],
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

  it("creates exactly the M1 tables, all STRICT", async () => {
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
  });
});
