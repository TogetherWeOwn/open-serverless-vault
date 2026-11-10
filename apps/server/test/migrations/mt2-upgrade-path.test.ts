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
  cellKey,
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

type RowSnapshot = Record<string, Record<string, unknown>[]>;

/** Every row of every table, ordered by PRAGMA primary-key order (rowid if none). */
async function snapshotRows(db: ReturnType<typeof getTestDb>): Promise<RowSnapshot> {
  const snapshot: RowSnapshot = {};
  for (const table of Object.keys(await countRows(db))) {
    const pk = (await tableInfo(db, table))
      .filter((c) => c.pk > 0)
      .sort((a, b) => a.pk - b.pk)
      .map((c) => `"${c.name}"`);
    const order = pk.length > 0 ? pk.join(", ") : "rowid";
    const res = await db
      .prepare(`SELECT * FROM "${table}" ORDER BY ${order};`)
      .all<Record<string, unknown>>();
    snapshot[table] = res.results;
  }
  return snapshot;
}

/** Differences for every pre-existing column of every pre-existing row. */
function oldValueDiffs(before: RowSnapshot, after: RowSnapshot): string[] {
  const diffs: string[] = [];
  for (const [table, rows] of Object.entries(before)) {
    const next = after[table] ?? [];
    if (next.length !== rows.length) diffs.push(`${table}: row count`);
    rows.forEach((row, i) => {
      for (const [col, value] of Object.entries(row)) {
        if (cellKey(next[i]?.[col]) !== cellKey(value)) {
          diffs.push(`${table}[${i}].${col}`);
        }
      }
    });
  }
  return diffs;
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

  it("v0004 fixture loads files, Sends and session-class MFA state", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0004"] ?? "");
    const expected: Record<string, number> = {};
    for (const t of generateFixtureTables("0004")) {
      if (t.name.startsWith("__")) continue;
      expected[t.name] = (expected[t.name] ?? 0) + t.rows.length;
    }
    expect(await countRows(db)).toMatchObject({ ...expected, admin_state: 1 });
    expect(expected.attachments).toBe(2);
    expect(expected.sends).toBe(2);
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("v0005 fixture loads two organizations and every org relation", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    // ciphers appears in more than one generator entry: sum by name.
    const expected: Record<string, number> = {};
    for (const t of generateFixtureTables("0005")) {
      if (t.name.startsWith("__")) continue;
      expected[t.name] = (expected[t.name] ?? 0) + t.rows.length;
    }
    expect(await countRows(db)).toMatchObject({ ...expected, admin_state: 1 });
    expect(expected.organizations).toBe(2);
    expect(expected.ciphers).toBe(4);
    for (const table of [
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
      "mail_outbox",
    ]) {
      expect(expected[table], `${table} has fixture rows`).toBeGreaterThan(0);
    }
    const invited = await db
      .prepare("SELECT COUNT(*) AS n FROM memberships WHERE user_id IS NULL AND status = 0;")
      .first<{ n: number }>();
    expect(invited?.n).toBe(1);
    const statuses = await db
      .prepare("SELECT DISTINCT status AS s FROM memberships ORDER BY status;")
      .all<{ s: number }>();
    expect(statuses.results.map((r) => r.s)).toEqual([-1, 0, 1, 2]);
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("v0004 fixture upgrades to latest, keeping every old value and adding empty org tables", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    const idx = MIGRATION_FILES.findIndex((f) => versionOf(f.name) === "0004");
    if (idx < 0) throw new Error("no 0004 migration file");
    await applyMigrations(db, MIGRATION_FILES.slice(0, idx + 1));
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0004"] ?? "");
    const before = await countRows(db);
    const rowsBefore = await snapshotRows(db);
    await applyMigrations(db, MIGRATION_FILES.slice(idx + 1));
    const after = await countRows(db);
    const rowsAfter = await snapshotRows(db);
    expect(oldValueDiffs(rowsBefore, rowsAfter)).toEqual([]);
    for (const [table, n] of Object.entries(before)) {
      expect(after[table], `${table} row count preserved`).toBe(n);
    }
    for (const table of [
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
    ]) {
      expect(after[table], `${table} empty after upgrade`).toBe(0);
    }
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("M2 fixtures upgrade without removing columns or rewriting rows", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES.slice(0, 3));
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0003"] ?? "");
    const user = await db.prepare("SELECT id FROM users LIMIT 1;").first<{ id: string }>();
    await seedTwoFactorForTest(db, user?.id ?? "");
    const legacy = await db.prepare("SELECT * FROM twofactor;").first();
    const before = await countRows(db);
    const rowsBefore = await snapshotRows(db);
    const columns = new Map<string, string[]>();
    for (const table of Object.keys(before)) {
      columns.set(
        table,
        (await tableInfo(db, table)).map((c) => c.name),
      );
    }
    await applyMigrations(db, MIGRATION_FILES.slice(3));
    const after = await countRows(db);
    const rowsAfter = await snapshotRows(db);
    // The legacy twofactor row gains only the new columns, all NULL (no backfill).
    const legacyAfter = { ...legacy, id: null, secret_aead: null, recovery_code_hash: null };
    expect(await db.prepare("SELECT * FROM twofactor;").first()).toEqual(legacyAfter);
    expect(rowsBefore.twofactor?.length).toBe(1);
    // Every old value of every old row survives, in primary-key order.
    expect(oldValueDiffs(rowsBefore, rowsAfter)).toEqual([]);
    // Tamper control: the comparator must notice a changed value or a lost row.
    const tampered = structuredClone(rowsAfter);
    const victim = Object.entries(tampered).find(
      ([table, rows]) => rows.length > 0 && (rowsBefore[table]?.length ?? 0) > 0,
    );
    const firstRow = victim?.[1][0];
    const firstCol = firstRow ? Object.keys(firstRow)[0] : undefined;
    if (!victim || !firstRow || !firstCol) throw new Error("fixture has no rows to tamper");
    firstRow[firstCol] = `${String(firstRow[firstCol])}-tampered`;
    expect(oldValueDiffs(rowsBefore, tampered)).toContain(`${victim[0]}[0].${firstCol}`);
    victim[1].pop();
    expect(oldValueDiffs(rowsBefore, tampered)).toContain(`${victim[0]}: row count`);
    // The retained synthetic row has no AAD identity and cannot acquire a blob.
    await expect(db.exec("UPDATE twofactor SET secret_aead = 'fixture';")).rejects.toThrow();
    for (const [table, count] of Object.entries(before)) {
      expect(after[table], `${table} row count`).toBe(count);
      expect((await tableInfo(db, table)).map((c) => c.name)).toEqual(
        expect.arrayContaining(columns.get(table) ?? []),
      );
    }
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("R-1: default fixtures carry no provider rows; the harness seeder is the only writer", async () => {
    for (const version of ["0001", "0002", "0003", "0004", "0005", "0006"]) {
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
        "0004_m3_advanced_personal.sql",
        "0005_m4_org_schema.sql",
        "0006_admin_foundation.sql",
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
