// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { decodeCanonicalBase64, validateEncString } from "../../src/crypto/encstring";
import { generateFixtureTables } from "./fixtures";
import {
  applyMigrations,
  applySqlScript,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  getTestDb,
  MIGRATION_FILES,
} from "./harness";
import { ORG_CORPUS_PROVENANCE, ORG_KEY_SHARING_NEGATIVES, ORG_VALUES } from "./org-corpus";

describe("org offline corpus — syntax/storage, not AC-11 unlock or route qualification", () => {
  it("admits both 256-byte type-3 membership fields through the existing key-sharing class", () => {
    expect(ORG_CORPUS_PROVENANCE.decryptable).toBe(false);
    for (const value of [ORG_VALUES.membershipAkey, ORG_VALUES.resetPasswordKey]) {
      expect(value.startsWith("3.")).toBe(true);
      expect(decodeCanonicalBase64(value.slice(2))).toHaveLength(256);
      expect(validateEncString(value, "key-sharing")).toBe(true);
      expect(validateEncString(value, "auth-request")).toBe(false);
      expect(validateEncString(value, "symmetric")).toBe(false);
    }
    expect(validateEncString(ORG_VALUES.currentKeySharing, "key-sharing")).toBe(true);
    expect(validateEncString(ORG_VALUES.symmetric, "symmetric")).toBe(true);
  });

  it("keeps malformed key-sharing bytes outside the first-rewrite allow-list", () => {
    for (const { id, value } of ORG_KEY_SHARING_NEGATIVES) {
      expect(validateEncString(value, "key-sharing"), id).toBe(false);
    }
    // Empty withdrawal is a future route-scoped action, never a validator exception.
    expect(validateEncString("", "key-sharing")).toBe(false);
  });

  it("reads stored legacy values unchanged and round-trips a syntax-valid overlay in the org schema", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    const table = generateFixtureTables("0005").find((item) => item.name === "memberships");
    if (!table) throw new Error("missing memberships fixture");
    const row = table.rows[0];
    if (!row) throw new Error("missing membership row");
    const id = String(row[table.columns.indexOf("id")]);
    const legacy = {
      akey: String(row[table.columns.indexOf("akey")]),
      reset_password_key: String(row[table.columns.indexOf("reset_password_key")]),
    };
    const read = () =>
      db.prepare("SELECT akey, reset_password_key FROM memberships WHERE id = ?;").bind(id).first();
    // SQL read-side does not invoke or normalize through the write validator.
    expect(await read()).toEqual(legacy);
    expect(validateEncString(legacy.akey, "key-sharing")).toBe(false);
    expect(validateEncString(legacy.reset_password_key, "key-sharing")).toBe(false);
    // Validator decisions above are the first-rewrite boundary, not a claim
    // that an unimplemented import loader or org route already enforces it.
    expect(await read()).toEqual(legacy);
    expect(validateEncString(ORG_VALUES.membershipAkey, "key-sharing")).toBe(true);
    expect(validateEncString(ORG_VALUES.resetPasswordKey, "key-sharing")).toBe(true);
    await db
      .prepare("UPDATE memberships SET akey = ?, reset_password_key = ? WHERE id = ?;")
      .bind(ORG_VALUES.membershipAkey, ORG_VALUES.resetPasswordKey, id)
      .run();
    expect(await read()).toEqual({
      akey: ORG_VALUES.membershipAkey,
      reset_password_key: ORG_VALUES.resetPasswordKey,
    });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });
});
