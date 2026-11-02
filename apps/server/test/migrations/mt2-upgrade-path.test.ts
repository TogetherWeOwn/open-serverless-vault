// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-2 Upgrade path (A1 section 2.6): for every released schema version,
 * load its committed synthetic fixture and apply all later migrations.
 *
 * WIRED, not yet active: there is no released schema version (releases.json
 * is empty), so the full path cannot run. What runs now:
 * - the A1 rule "a migration PR that adds a schema version without a new
 *   fixture fails CI": every migration file must have a committed fixture;
 * - the fixture loader wiring (committed v0001 applies cleanly and matches
 *   the generator row counts).
 * The first release pins its version in releases.json, and the full checks
 * below activate automatically (fail-closed: a released version without a
 * loadable fixture is red).
 */
import { describe, expect, it } from "vitest";
import { generateFixtureTables, seedTwoFactorForTest } from "./fixtures";
import {
  applyMigrations,
  applySqlScript,
  countRows,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  getTestDb,
  MIGRATION_FILES,
  RELEASES,
  tableInfo,
} from "./harness";

function versionOf(migrationName: string): string {
  const m = /^(\d+)_/.exec(migrationName);
  if (!m?.[1]) throw new Error(`migration without numeric prefix: ${migrationName}`);
  return m[1];
}

describe("MT-2 upgrade path", () => {
  it("every migration file ships its committed fixture (gate for the next release)", async () => {
    for (const f of MIGRATION_FILES) {
      expect(
        FIXTURE_SQL_BY_VERSION[versionOf(f.name)],
        `${f.name} has no committed fixture`,
      ).toBeDefined();
    }
  });

  it("fixture loader wiring: committed v0001 applies and matches the generator", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0001"] ?? "");
    const counts = await countRows(db);
    const expected = Object.fromEntries(
      generateFixtureTables("0001")
        .filter((t) => !t.name.startsWith("__"))
        .map((t) => [t.name, t.rows.length]),
    );
    // admin_state is seeded by the migration (1 row), then updated by the fixture.
    expect({ ...counts, admin_state: 1 }).toMatchObject({ ...expected, admin_state: 1 });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("fixture loader wiring: committed v0003 applies and matches the generator", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0003"] ?? "");
    const counts = await countRows(db);
    const expected = Object.fromEntries(
      generateFixtureTables("0003")
        .filter((t) => !t.name.startsWith("__"))
        .map((t) => [t.name, t.rows.length]),
    );
    expect({ ...counts, admin_state: 1 }).toMatchObject({ ...expected, admin_state: 1 });
    // v0003 learns the M2 tables: ciphers and folders arrive with rows, the
    // behavioural tables start empty (R-1: providers harness-only).
    expect(counts.ciphers).toBe(2);
    expect(counts.folders).toBe(2);
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("R-1: default fixtures carry no provider rows; the harness seeder is the only writer", async () => {
    for (const version of ["0001", "0002", "0003"]) {
      const sql = FIXTURE_SQL_BY_VERSION[version] ?? "";
      expect(sql, `v${version} fixture mentions no twofactor INSERT`).not.toMatch(
        /INSERT INTO twofactor/i,
      );
    }
    // mfa_epoch exists from this migration, so a later card can key remember
    // tokens off it; the default fixture backfills 0.
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const cols = await tableInfo(db, "users");
    expect(
      cols.some((c) => c.name === "mfa_epoch"),
      "users.mfa_epoch exists",
    ).toBe(true);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0003"] ?? "");
    const epochs = await db
      .prepare("SELECT DISTINCT mfa_epoch AS e FROM users;")
      .all<{ e: number }>();
    expect(epochs.results.map((r) => r.e)).toEqual([0]);
    const counts = await countRows(db);
    expect(counts.twofactor).toBe(0);
    // The harness-only seeder inserts a valid enabled row for a fixture user.
    const user = await db.prepare("SELECT id FROM users LIMIT 1;").all<{ id: string }>();
    const userId = user.results[0]?.id ?? "";
    await seedTwoFactorForTest(db, userId);
    const rows = await db
      .prepare("SELECT user_id AS u, type AS t, enabled AS e FROM twofactor;")
      .all<{ u: string; t: number; e: number }>();
    expect(rows.results).toHaveLength(1);
    expect(rows.results[0]).toMatchObject({ u: userId, t: 0, e: 1 });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("upgrade path over every released version (activates at first release)", async () => {
    if (RELEASES.released.length === 0) {
      // Pre-release: nothing released, nothing to upgrade. The wiring above
      // proves the loader works; releases.json pins the activation point.
      expect(MIGRATION_FILES.map((f) => f.name)).toEqual([
        "0001_initial.sql",
        "0002_admin_audit.sql",
        "0003_m2_personal_vault.sql",
      ]);
      return;
    }
    for (const version of RELEASES.released) {
      const fixture = FIXTURE_SQL_BY_VERSION[version];
      if (!fixture) throw new Error(`released version ${version} has no committed fixture`);
      const db = getTestDb();
      await emptyDatabase(db);
      const idx = MIGRATION_FILES.findIndex((f) => versionOf(f.name) === version);
      if (idx < 0) throw new Error(`released version ${version} has no migration file`);
      // Fixture databases predate wrangler bookkeeping: apply the fixture's
      // own version first, then every later migration.
      await applyMigrations(db, MIGRATION_FILES.slice(0, idx + 1));
      await applySqlScript(db, fixture);
      const before = await countRows(db);
      await applyMigrations(db, MIGRATION_FILES.slice(idx + 1));
      expect(await foreignKeyCheck(db)).toEqual([]);
      const after = await countRows(db);
      for (const [table, n] of Object.entries(before)) {
        expect(after[table], `${table} row count preserved`).toBe(n);
      }
    }
  });
});
