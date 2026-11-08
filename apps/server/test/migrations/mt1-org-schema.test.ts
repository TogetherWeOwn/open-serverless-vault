// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import {
  applyMigrations,
  applySqlScript,
  emptyDatabase,
  FIXTURE_SQL_BY_VERSION,
  foreignKeyCheck,
  foreignKeyList,
  getTestDb,
  MIGRATION_FILES,
  splitStatements,
} from "./harness";

async function seededDb(): Promise<D1Database> {
  const db = getTestDb();
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
  await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0004"] ?? "");
  await applySqlScript(
    db,
    `INSERT INTO organizations (id, name, created_at, updated_at) VALUES ('org-a', 'A', 1, 1), ('org-b', 'B', 1, 1);
     INSERT INTO users (id, email, created_at, updated_at) VALUES ('user-a', 'a@example.test', 1, 1), ('user-b', 'b@example.test', 1, 1);
     INSERT INTO memberships (id, organization_id, user_id, email, status, type, created_at, updated_at) VALUES ('member-a', 'org-a', 'user-a', 'a@example.test', 2, 0, 1, 1), ('member-b', 'org-b', 'user-b', 'b@example.test', 2, 2, 1, 1);
     INSERT INTO collections (id, organization_id, name, created_at, updated_at) VALUES ('collection-a', 'org-a', '2.fixture-a', 1, 1), ('collection-b', 'org-b', '2.fixture-b', 1, 1);
     INSERT INTO groups (id, organization_id, name, created_at, updated_at) VALUES ('group-a', 'org-a', 'A', 1, 1), ('group-b', 'org-b', 'B', 1, 1);
     INSERT INTO ciphers (id, organization_id, type, name, created_at, updated_at) VALUES ('cipher-a', 'org-a', 1, '2.fixture-a', 1, 1), ('cipher-b', 'org-b', 1, '2.fixture-b', 1, 1);`,
  );
  return db;
}

const relations = [
  {
    table: "collections_users",
    left: "collection_id",
    right: "membership_id",
    a: "collection-a",
    b: "member-a",
    foreignLeft: "collection-b",
    foreignRight: "member-b",
  },
  {
    table: "groups_users",
    left: "group_id",
    right: "membership_id",
    a: "group-a",
    b: "member-a",
    foreignLeft: "group-b",
    foreignRight: "member-b",
  },
  {
    table: "collections_groups",
    left: "collection_id",
    right: "group_id",
    a: "collection-a",
    b: "group-a",
    foreignLeft: "collection-b",
    foreignRight: "group-b",
  },
  {
    table: "ciphers_collections",
    left: "cipher_id",
    right: "collection_id",
    a: "cipher-a",
    b: "collection-a",
    foreignLeft: "cipher-b",
    foreignRight: "collection-b",
  },
] as const;

describe("MT-1 org schema: same-org relations", () => {
  it("cleans populated org relations before reapplying the migration chain", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    await emptyDatabase(db);
    const remaining = await db
      .prepare(
        "SELECT name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name <> 'd1_migrations';",
      )
      .all<{ name: string }>();
    expect(remaining.results).toEqual([]);
    await applyMigrations(db, MIGRATION_FILES);
    await applySqlScript(db, FIXTURE_SQL_BY_VERSION["0005"] ?? "");
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  for (const relation of relations) {
    it(`${relation.table} accepts same-org pairs and rejects every foreign, orphan and NULL endpoint`, async () => {
      const db = await seededDb();
      const { table, left, right, a, b, foreignLeft, foreignRight } = relation;
      const insert = `INSERT INTO ${table} (organization_id, ${left}, ${right}) VALUES (?, ?, ?);`;
      const invalid = [
        ["org-a", foreignLeft, b],
        ["org-a", a, foreignRight],
        ["org-a", foreignLeft, foreignRight],
        ["org-b", a, b],
        ["missing-org", a, b],
        ["org-a", "missing-left", b],
        ["org-a", a, "missing-right"],
        [null, a, b],
        ["org-a", null, b],
        ["org-a", a, null],
      ];
      if (right === "membership_id") invalid.push(["org-a", a, "user-a"], ["org-a", a, "user-b"]);
      if (left === "cipher_id") {
        const personal = await db
          .prepare("SELECT id FROM ciphers WHERE user_id IS NOT NULL LIMIT 1;")
          .first<{ id: string }>();
        expect(personal).not.toBeNull();
        invalid.push(["org-a", personal?.id ?? "", b]);
      }
      for (const values of invalid) {
        await expect(
          db
            .prepare(insert)
            .bind(...values)
            .run(),
          `${table}: ${JSON.stringify(values)}`,
        ).rejects.toThrow();
      }
      await db.prepare(insert).bind("org-a", a, b).run();
      await db.prepare(insert).bind("org-b", foreignLeft, foreignRight).run();
      await expect(db.prepare(insert).bind("org-a", a, b).run()).rejects.toThrow();
      for (const [column, value] of [
        [left, foreignLeft],
        [right, foreignRight],
        [left, "missing"],
        [right, "missing"],
        ["organization_id", "org-b"],
        ["organization_id", null],
      ]) {
        await expect(
          db
            .prepare(`UPDATE ${table} SET ${column} = ? WHERE organization_id = 'org-a';`)
            .bind(value)
            .run(),
        ).rejects.toThrow();
      }
      expect((await db.prepare(`SELECT * FROM ${table};`).all()).results).toHaveLength(2);
      // Both parent keys must be composite, not merely independent id lookups.
      const keys = await foreignKeyList(db, table);
      expect(keys.filter((key) => key.from === "organization_id")).toHaveLength(2);
      expect(await foreignKeyCheck(db)).toEqual([]);
    });
  }

  it("prevents parent re-scoping and cascades only owned grant rows", async () => {
    const db = await seededDb();
    for (const { table, left, right, a, b } of relations) {
      await db
        .prepare(
          `INSERT INTO ${table} (organization_id, ${left}, ${right}) VALUES ('org-a', ?, ?);`,
        )
        .bind(a, b)
        .run();
    }
    for (const table of ["memberships", "groups", "collections", "ciphers"]) {
      await expect(
        db.exec(`UPDATE ${table} SET organization_id = 'org-b' WHERE organization_id = 'org-a';`),
      ).rejects.toThrow();
    }
    await db.exec("DELETE FROM memberships WHERE id = 'member-a';");
    for (const table of ["collections_users", "groups_users"]) {
      expect((await db.prepare(`SELECT * FROM ${table};`).all()).results).toEqual([]);
    }
    expect((await db.prepare("SELECT * FROM collections_groups;").all()).results).toHaveLength(1);
    await db.exec("DELETE FROM collections WHERE id = 'collection-a';");
    for (const table of ["collections_groups", "ciphers_collections"]) {
      expect((await db.prepare(`SELECT * FROM ${table};`).all()).results).toEqual([]);
    }
    expect(
      await db.prepare("SELECT id FROM ciphers WHERE id = 'cipher-a';").first(),
    ).not.toBeNull();
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("requires real org/user parents and one membership per bound user in each org", async () => {
    const db = await seededDb();
    for (const table of ["memberships", "collections", "groups"]) {
      await expect(db.exec(`UPDATE ${table} SET organization_id = 'missing';`)).rejects.toThrow();
    }
    await expect(db.exec("UPDATE memberships SET user_id = 'missing';")).rejects.toThrow();
    await expect(
      db.exec(
        "INSERT INTO memberships (id, organization_id, user_id, email, status, type, created_at, updated_at) VALUES ('duplicate', 'org-a', 'user-a', 'a@example.test', 0, 2, 1, 1);",
      ),
    ).rejects.toThrow();
    // A user may belong to multiple orgs; NULL-user invitations are independent.
    await db.exec("UPDATE memberships SET user_id = 'user-a' WHERE id = 'member-b';");
    await db.exec(
      "INSERT INTO memberships (id, organization_id, email, status, type, created_at, updated_at) VALUES ('invite-1', 'org-a', 'one@example.test', 0, 2, 1, 1), ('invite-2', 'org-a', 'two@example.test', 0, 2, 1, 1);",
    );
    for (const assignment of [
      "status = -2",
      "status = 3",
      "type = -1",
      "type = 5",
      "access_all = 2",
    ]) {
      await expect(db.exec(`UPDATE memberships SET ${assignment};`)).rejects.toThrow();
    }
    for (const table of ["collections_users", "collections_groups"]) {
      await db.exec(
        `INSERT INTO ${table} (organization_id, collection_id, ${table === "collections_users" ? "membership_id" : "group_id"}) VALUES ('org-a', 'collection-a', '${table === "collections_users" ? "member-a" : "group-a"}');`,
      );
      for (const flag of ["read_only", "hide_passwords", "manage"]) {
        await expect(db.exec(`UPDATE ${table} SET ${flag} = 2;`)).rejects.toThrow();
      }
    }
    await expect(db.exec("UPDATE groups SET access_all = 2;")).rejects.toThrow();
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("keeps API key revisions integer and policies unique within their org", async () => {
    const db = await seededDb();
    await db.exec(
      "INSERT INTO org_api_keys (organization_id, type, api_key_wrapped) VALUES ('org-a', 0, 'fixture-wrapped');",
    );
    await db.exec(
      "INSERT INTO org_policies (id, organization_id, type, enabled, data, updated_at) VALUES ('policy-a', 'org-a', 3, 1, '{}', 1), ('policy-b', 'org-b', 3, 0, NULL, 1);",
    );
    for (const table of ["org_api_keys", "org_policies"]) {
      await expect(db.exec(`UPDATE ${table} SET organization_id = 'missing';`)).rejects.toThrow();
    }
    for (const value of ["-1", "1.5", "'not-an-integer'"]) {
      await expect(db.exec(`UPDATE org_api_keys SET revision = ${value};`)).rejects.toThrow();
    }
    await db.exec("UPDATE org_api_keys SET revision = revision + 1;");
    expect(await db.prepare("SELECT revision FROM org_api_keys;").first()).toEqual({ revision: 1 });
    await expect(
      db.exec(
        "INSERT INTO org_api_keys (organization_id, type, api_key_wrapped) VALUES ('org-a', 0, 'duplicate');",
      ),
    ).rejects.toThrow();
    await expect(
      db.exec(
        "INSERT INTO org_policies (id, organization_id, type, updated_at) VALUES ('duplicate', 'org-a', 3, 1);",
      ),
    ).rejects.toThrow();
    await expect(db.exec("UPDATE org_policies SET enabled = 2;")).rejects.toThrow();
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("records historical event ids without FKs, even after the described rows disappear", async () => {
    const db = await seededDb();
    expect(await foreignKeyList(db, "events")).toEqual([]);
    await db.exec(
      "INSERT INTO events (id, type, user_id, organization_id, cipher_id, collection_id, group_id, membership_id, acting_user_id, policy_id, date_at) VALUES ('event-a', 1, 'user-a', 'org-a', 'cipher-a', 'collection-a', 'group-a', 'member-a', 'historical-actor', 'historical-policy', 1);",
    );
    await db.exec("DELETE FROM ciphers WHERE id = 'cipher-a';");
    await db.exec("DELETE FROM organizations WHERE id = 'org-a';");
    await db.exec("DELETE FROM users WHERE id = 'user-a';");
    expect(
      await db.prepare("SELECT organization_id, membership_id, cipher_id FROM events;").first(),
    ).toEqual({ organization_id: "org-a", membership_id: "member-a", cipher_id: "cipher-a" });
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("documents D1 partial-index FK and existing-column ALTER limitations with executable probes", async () => {
    const db = await seededDb();
    await db.exec("CREATE TABLE probe_parent (id TEXT PRIMARY KEY, organization_id TEXT) STRICT;");
    await db.exec(
      "CREATE UNIQUE INDEX probe_partial ON probe_parent (organization_id, id) WHERE organization_id IS NOT NULL;",
    );
    await db.exec(
      "CREATE TABLE probe_child (organization_id TEXT NOT NULL, parent_id TEXT NOT NULL, FOREIGN KEY (organization_id, parent_id) REFERENCES probe_parent (organization_id, id)) STRICT;",
    );
    await db.exec("INSERT INTO probe_parent VALUES ('p', 'org-a');");
    await expect(db.exec("INSERT INTO probe_child VALUES ('org-a', 'p');")).rejects.toThrow(
      /foreign key mismatch/i,
    );
    await expect(
      db.exec(
        "ALTER TABLE probe_parent ADD CONSTRAINT org_fk FOREIGN KEY (organization_id) REFERENCES organizations (id);",
      ),
    ).rejects.toThrow(/syntax error/i);
    // Leave no deliberately invalid FK schema for the final consistency check.
    await db.exec("DROP TABLE probe_child;");
    await db.exec("DROP TABLE probe_parent;");
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("enforces existing cipher/Send org parents on insert/update and restricts parent delete/rekey", async () => {
    const db = await seededDb();
    for (const [table, columns, values] of [
      [
        "ciphers",
        "id, organization_id, type, name, created_at, updated_at",
        "'orphan', 'missing', 1, '2.fixture', 1, 1",
      ],
      [
        "sends",
        "id, organization_id, type, name, akey, deletion_at, created_at, updated_at",
        "'orphan', 'missing', 0, '2.fixture', '2.fixture', 2, 1, 1",
      ],
    ]) {
      await expect(
        db.exec(`INSERT INTO ${table} (${columns}) VALUES (${values});`),
      ).rejects.toThrow(/organization missing/);
      await expect(
        db.exec(`UPDATE ${table} SET user_id = NULL, organization_id = 'missing';`),
      ).rejects.toThrow(/organization missing/);
    }
    await expect(db.exec("DELETE FROM organizations WHERE id = 'org-a';")).rejects.toThrow(
      /still owns/,
    );
    await expect(
      db.exec("UPDATE organizations SET id = 'renamed' WHERE id = 'org-a';"),
    ).rejects.toThrow(/still owns/);
    await db.exec("DELETE FROM ciphers WHERE id = 'cipher-a';");
    await db.exec(
      "INSERT INTO sends (id, organization_id, type, name, akey, deletion_at, created_at, updated_at) VALUES ('send-a', 'org-a', 0, '2.fixture', '2.fixture', 2, 1, 1);",
    );
    await expect(db.exec("DELETE FROM organizations WHERE id = 'org-a';")).rejects.toThrow(
      /still owns/,
    );
    await expect(
      db.exec("UPDATE organizations SET id = 'renamed' WHERE id = 'org-a';"),
    ).rejects.toThrow(/still owns/);
    await db.exec("DELETE FROM sends WHERE id = 'send-a';");
    await db.exec("DELETE FROM organizations WHERE id = 'org-a';");
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("restricts replacement writes at both org ownership endpoints without recursive triggers", async () => {
    for (const table of ["ciphers", "sends"]) {
      for (const sql of [
        "UPDATE OR REPLACE organizations SET id = 'org-b' WHERE id = 'org-a';",
        "INSERT OR REPLACE INTO organizations (id, name, created_at, updated_at) VALUES ('org-b', 'replacement', 2, 2);",
        "REPLACE INTO organizations (id, name, created_at, updated_at) VALUES ('org-b', 'replacement', 2, 2);",
        "UPDATE OR REPLACE organizations SET id = 'org-a' WHERE id = 'org-b';",
        "INSERT INTO organizations (id, name, created_at, updated_at) VALUES ('org-a', 'replacement', 2, 2) ON CONFLICT(id) DO UPDATE SET id = 'org-b';",
        "INSERT INTO organizations (id, name, created_at, updated_at) VALUES ('org-b', 'replacement', 2, 2) ON CONFLICT(id) DO UPDATE SET name = excluded.name;",
        "INSERT OR IGNORE INTO organizations (id, name, created_at, updated_at) VALUES ('org-b', 'replacement', 2, 2);",
      ]) {
        const db = await seededDb();
        expect(await db.prepare("PRAGMA recursive_triggers;").first()).toEqual({
          recursive_triggers: 0,
        });
        await db.exec("DELETE FROM ciphers;");
        // The rekey source must be empty: ordinary source FKs would mask the gap.
        for (const parent of ["memberships", "collections", "groups"]) {
          await db.exec(`DELETE FROM ${parent} WHERE organization_id = 'org-a';`);
        }
        if (table === "ciphers") {
          await db.exec(
            "INSERT INTO ciphers (id, organization_id, type, name, created_at, updated_at) VALUES ('owned', 'org-b', 1, '2.fixture', 1, 1);",
          );
          await db.exec(
            "INSERT INTO ciphers_collections (organization_id, cipher_id, collection_id) VALUES ('org-b', 'owned', 'collection-b');",
          );
        } else {
          await db.exec(
            "INSERT INTO sends (id, organization_id, type, name, akey, deletion_at, created_at, updated_at) VALUES ('owned', 'org-b', 0, '2.fixture', '2.fixture', 2, 1, 1);",
          );
        }
        await db.exec(
          "INSERT INTO collections_users (organization_id, collection_id, membership_id) VALUES ('org-b', 'collection-b', 'member-b');",
        );
        const queries = [
          "SELECT * FROM organizations ORDER BY id;",
          "SELECT * FROM memberships ORDER BY id;",
          "SELECT * FROM collections ORDER BY id;",
          "SELECT * FROM groups ORDER BY id;",
          "SELECT * FROM collections_users;",
          "SELECT * FROM ciphers_collections;",
          `SELECT * FROM ${table} ORDER BY id;`,
        ];
        const before = await Promise.all(queries.map((query) => db.prepare(query).all()));
        const error = await db.exec(sql).then(
          () => "unexpected success",
          (cause: unknown) => String(cause),
        );
        // Soft assertions report every replacement variant on the unfixed schema.
        expect.soft(error, `${table}: ${sql}`).toMatch(/still owns/);
        const after = await Promise.all(queries.map((query) => db.prepare(query).all()));
        expect
          .soft(
            after.map((result) => result.results),
            `${table}: ${sql}`,
          )
          .toEqual(before.map((result) => result.results));
        expect(await foreignKeyCheck(db)).toEqual([]);
      }
    }

    const db = await seededDb();
    // Hidden SQLite row identities must not provide another replacement target.
    for (const alias of ["rowid", "_rowid_", "oid"]) {
      await expect(
        db.exec(`UPDATE OR REPLACE organizations SET ${alias} = 1 WHERE id = 'org-b';`),
      ).rejects.toThrow(/no.*column/i);
      await expect(
        db.exec(
          `INSERT OR REPLACE INTO organizations (${alias}, id, name, created_at, updated_at) VALUES (1, 'replacement', 'replacement', 2, 2);`,
        ),
      ).rejects.toThrow(/no.*column/i);
    }
    // Metadata and same-id updates remain valid while vault rows exist.
    await db.exec("UPDATE organizations SET name = 'renamed', id = id WHERE id = 'org-b';");
    expect(await db.prepare("SELECT name FROM organizations WHERE id = 'org-b';").first()).toEqual({
      name: "renamed",
    });
    // Empty organizations retain normal insert, rekey, replacement and deletion.
    await db.exec(
      "INSERT INTO organizations (id, name, created_at, updated_at) VALUES ('empty-a', 'A', 1, 1), ('empty-b', 'B', 1, 1);",
    );
    await db.exec("UPDATE organizations SET id = 'empty-c' WHERE id = 'empty-a';");
    await db.exec("UPDATE OR REPLACE organizations SET id = 'empty-b' WHERE id = 'empty-c';");
    await db.exec(
      "INSERT OR REPLACE INTO organizations (id, name, created_at, updated_at) VALUES ('empty-b', 'replacement', 2, 2);",
    );
    expect(
      await db.prepare("SELECT name FROM organizations WHERE id = 'empty-b';").first(),
    ).toEqual({
      name: "replacement",
    });
    await db.exec("DELETE FROM organizations WHERE id = 'empty-b';");
    expect(await foreignKeyCheck(db)).toEqual([]);
  });

  it("keeps trigger body semicolons intact in the D1 script loader", () => {
    const statements = splitStatements(
      "CREATE TRIGGER t BEFORE INSERT ON x BEGIN SELECT RAISE(ABORT, 'fixture;stop'); END; SELECT 'after';",
    );
    expect(statements).toEqual([
      "CREATE TRIGGER t BEFORE INSERT ON x BEGIN SELECT RAISE(ABORT, 'fixture;stop'); END",
      "SELECT 'after'",
    ]);
  });
});
