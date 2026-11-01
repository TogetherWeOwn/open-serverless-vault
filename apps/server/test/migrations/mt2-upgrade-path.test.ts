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
import { generateFixtureTables } from "./fixtures";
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
      generateFixtureTables()
        .filter((t) => !t.name.startsWith("__"))
        .map((t) => [t.name, t.rows.length]),
    );
    // admin_state is seeded by the migration (1 row), then updated by the fixture.
    expect({ ...counts, admin_state: 1 }).toMatchObject({ ...expected, admin_state: 1 });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("upgrade path over every released version (activates at first release)", async () => {
    if (RELEASES.released.length === 0) {
      // Pre-release: nothing released, nothing to upgrade. The wiring above
      // proves the loader works; releases.json pins the activation point.
      expect(MIGRATION_FILES.map((f) => f.name)).toEqual([
        "0001_initial.sql",
        "0002_admin_audit.sql",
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
