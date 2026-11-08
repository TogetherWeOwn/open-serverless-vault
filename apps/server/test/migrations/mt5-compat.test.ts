// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-5 N-1 compatibility (A1 section 2.6): the previous release's API
 * contract suite stays green against the new schema (proves rollback safety).
 *
 * WIRED, not yet active: there is no previous release. What runs now pins
 * the hook the contract suite will call and proves the gate is fail-closed:
 * the moment releases.json names a version, this test demands a real
 * compatibility result instead of passing vacuously.
 */
import { describe, expect, it } from "vitest";
import {
  applyMigrations,
  applySqlScript,
  checkN1Compat,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  getTestDb,
  MIGRATION_FILES,
  RELEASES,
} from "./harness";

describe("MT-5 N-1 compatibility", () => {
  it("prior personal SQL shapes still read and write with the expanded org schema retained", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    const row = await db
      .prepare(
        "SELECT id, user_id, name, key, updated_at FROM ciphers WHERE user_id IS NOT NULL LIMIT 1;",
      )
      .first<{
        id: string;
        user_id: string;
        name: string;
        key: string | null;
        updated_at: number;
      }>();
    if (!row) throw new Error("personal fixture missing");
    await db
      .prepare("UPDATE ciphers SET updated_at = ? WHERE id = ? AND user_id = ?;")
      .bind(row.updated_at + 1, row.id, row.user_id)
      .run();
    expect(
      await db
        .prepare("SELECT name, key, updated_at FROM ciphers WHERE id = ? AND user_id = ?;")
        .bind(row.id, row.user_id)
        .first(),
    ).toEqual({ name: row.name, key: row.key, updated_at: row.updated_at + 1 });
    await db
      .prepare(
        "INSERT INTO ciphers (id, user_id, type, name, created_at, updated_at) VALUES ('rollback-personal', ?, 1, 'fixture', 1, 1);",
      )
      .bind(row.user_id)
      .run();
    await db.exec("DELETE FROM ciphers WHERE id = 'rollback-personal';");
    expect((await db.prepare("SELECT id FROM organizations;").all()).results).toHaveLength(2);
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("previous release contract suite is green on the new schema", () => {
    const result = checkN1Compat();
    if (RELEASES.released.length === 0) {
      expect(result.status).toBe("no-released-version");
      return;
    }
    expect(result.status, result.detail).toBe("pass");
  });
});
