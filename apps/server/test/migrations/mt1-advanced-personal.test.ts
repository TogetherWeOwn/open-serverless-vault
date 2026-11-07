// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import {
  applyMigrations,
  applySqlScript,
  countRows,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  getTestDb,
  MIGRATION_FILES,
  tableInfo,
} from "./harness";

async function seededDb(): Promise<D1Database> {
  const db = getTestDb();
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
  await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0004"] ?? "");
  return db;
}

describe("MT-1 advanced-personal schema", () => {
  it("requires all three Send password fields, their exact sizes and the server iteration constant", async () => {
    const db = await seededDb();
    for (const assignment of [
      "password_hash = NULL",
      "password_salt = NULL",
      "password_iter = NULL",
      "password_hash = zeroblob(31)",
      "password_salt = zeroblob(63)",
      "password_iter = 600000",
      "password_hash = 'plaintext'",
    ]) {
      await expect(db.exec(`UPDATE sends SET ${assignment} WHERE type = 0;`)).rejects.toThrow();
    }
    await db.exec("UPDATE sends SET password_hash = NULL, password_salt = NULL, password_iter = NULL WHERE type = 0;");
    await expect(db.exec("UPDATE sends SET password_hash = zeroblob(32) WHERE type = 0;")).rejects.toThrow();
    await db.exec("UPDATE sends SET password_hash = zeroblob(32), password_salt = zeroblob(64), password_iter = 100000 WHERE type = 0;");
  });

  it("keeps declared and actual sizes separate and refuses incomplete available objects", async () => {
    const db = await seededDb();
    for (const sql of [
      "UPDATE attachments SET status = 'available' WHERE status = 'pending';",
      "UPDATE attachments SET declared_size = -1;",
      "UPDATE attachments SET content_sha256 = zeroblob(31) WHERE status = 'available';",
      "UPDATE sends SET file_size = declared_file_size + 1 WHERE type = 1;",
      "UPDATE sends SET file_size = NULL WHERE type = 1;",
      "UPDATE sends SET content_sha256 = NULL WHERE type = 1;",
      "UPDATE sends SET access_count = -1;",
      "UPDATE sends SET max_access_count = -1;",
      "UPDATE sends SET disabled = 2;",
      "UPDATE sends SET hide_email = 2;",
      "UPDATE sends SET file_status = 'available' WHERE type = 0;",
    ]) {
      await expect(db.exec(sql)).rejects.toThrow();
    }
    // Attachment tolerance belongs to the runtime upload contract, not DDL.
    await db.exec("UPDATE attachments SET size = declared_size + 1, content_sha256 = zeroblob(32), status = 'available' WHERE status = 'pending';");
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("retains the one M2 short-code scheme, remember binding and backup machinery", async () => {
    const db = await seededDb();
    const challengeColumns = (await tableInfo(db, "short_code_challenges")).map((c) => c.name);
    expect(challengeColumns).toEqual(expect.arrayContaining([
      "code_hash", "kid", "attempts", "subject", "expires_at", "consumed_at", "invalidated_at",
    ]));
    expect(challengeColumns).not.toContain("code_hmac");
    expect(challengeColumns).not.toContain("hmac_kid");
    const deviceColumns = (await tableInfo(db, "devices")).map((c) => c.name);
    expect(deviceColumns).toEqual(expect.arrayContaining([
      "twofactor_remember_hash", "remember_epoch", "remember_expires_at",
    ]));
    expect(deviceColumns).not.toContain("remember_token_hash");
    expect((await tableInfo(db, "users")).filter((c) => c.name === "mfa_epoch")).toHaveLength(1);
    expect((await tableInfo(db, "system_state")).map((c) => c.name)).toEqual(expect.arrayContaining([
      "write_freeze_until", "write_freeze_backup_id", "restore_state", "schema_version", "install_id",
    ]));
    expect((await tableInfo(db, "backups")).map((c) => c.name)).toEqual(expect.arrayContaining([
      "freeze_until", "status", "manifest_sha256", "abort_reason",
    ]));
    // Existing M2 purposes are deliberately not narrowed by a new enum CHECK.
    await db.exec("UPDATE short_code_challenges SET purpose = 'fixture-legacy-email-change';");
    await db.exec("UPDATE short_code_challenges SET invalidated_at = created_at;");
  });

  it("binds session state to the owning device and preserves delayed deletion after owner deletion", async () => {
    const db = await seededDb();
    await expect(db.exec("UPDATE duo_states SET device_identifier = 'foreign-device';")).rejects.toThrow();
    await expect(db.exec("UPDATE user_verification_tokens SET device_id = 'foreign-device';")).rejects.toThrow();
    await expect(db.exec("UPDATE duo_states SET nonce_hash = zeroblob(31);")).rejects.toThrow();
    await expect(db.exec("UPDATE user_verification_tokens SET token_hash = zeroblob(31);")).rejects.toThrow();
    await expect(db.exec("UPDATE user_verification_tokens SET purpose = 'login';")).rejects.toThrow();
    await expect(db.exec("UPDATE webauthn_challenges SET kind = 'other';")).rejects.toThrow();
    await expect(db.exec("UPDATE delayed_object_deletions SET delete_after = created_at - 1;")).rejects.toThrow();
    await db.exec("DELETE FROM users;");
    expect(await countRows(db)).toMatchObject({
      attachments: 0,
      sends: 0,
      short_code_challenges: 0,
      webauthn_challenges: 0,
      duo_states: 0,
      user_verification_tokens: 0,
      delayed_object_deletions: 1,
    });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });
});
