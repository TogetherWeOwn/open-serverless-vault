// SPDX-License-Identifier: AGPL-3.0-or-later
import { env } from "cloudflare:test";
import type { Env } from "../../src/env";
import type { OrgFacts } from "../../src/policy/org";
import { ORG_FACT_TABLES } from "../../src/policy/org-expression";

/** Test-only tables, deliberately without production keys so isolation can be challenged. */
const COLUMNS = {
  memberships:
    "id TEXT, user_id TEXT, organization_id TEXT, status INTEGER, type INTEGER, access_all INTEGER, create_new_collections INTEGER, edit_any_collection INTEGER, delete_any_collection INTEGER",
  groups: "id TEXT, organization_id TEXT, access_all INTEGER",
  group_members: "membership_id TEXT, group_id TEXT, organization_id TEXT",
  collection_users:
    "membership_id TEXT, collection_id TEXT, organization_id TEXT, read_only INTEGER, hide_passwords INTEGER, manage INTEGER",
  collection_groups:
    "group_id TEXT, collection_id TEXT, organization_id TEXT, read_only INTEGER, hide_passwords INTEGER, manage INTEGER",
  collections: "id TEXT, organization_id TEXT",
  ciphers: "id TEXT, organization_id TEXT",
  cipher_collections: "cipher_id TEXT, collection_id TEXT, organization_id TEXT",
} as const;

export async function seedFactDatabase(facts: OrgFacts): Promise<D1Database> {
  const db = (env as Env).DB;
  for (const table of ORG_FACT_TABLES) {
    await db.exec(`DROP TABLE IF EXISTS offline_${table}`);
    await db.exec(`CREATE TABLE offline_${table} (${COLUMNS[table]})`);
    for (const row of facts[table]) {
      const keys = Object.keys(row);
      await db
        .prepare(
          `INSERT INTO offline_${table} (${keys.join(", ")}) VALUES (${keys.map(() => "?").join(", ")})`,
        )
        .bind(...Object.values(row))
        .run();
    }
  }
  return db;
}
