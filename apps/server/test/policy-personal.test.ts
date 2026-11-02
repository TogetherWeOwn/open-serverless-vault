// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Unit tests for the personal authorization rules (A2 §4.8, §3.9, AZ-D14):
 * owner-equals-caller point decisions, the compiled batch predicate, and
 * the deny-shape table in both positions — the mechanism test covering the
 * single M1 table entry the owner's D-1 answer flips.
 */
import { describe, expect, it } from "vitest";
import {
  AUTHORIZATION_GUARD_STATUS,
  buildPersonalBatch,
  personalOwnerAbortGuardPart,
  type StampContext,
} from "../src/db/index";
import {
  decideAccountSelf,
  decidePersonalOwner,
  PERSONAL_RESOURCES,
  type PersonalResource,
  personalOwnerParams,
  personalOwnerSql,
  renderPersonalDeny,
} from "../src/policy/index";
import { FIXTURE_BASE_US } from "./migrations/fixtures";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "./migrations/harness";

const NOW_US = FIXTURE_BASE_US;
const NOW_MS = Math.floor(FIXTURE_BASE_US / 1000);

const ALICE = "11111111-1111-4111-8111-111111111111";
const BOB = "22222222-2222-4222-8222-222222222222";

describe("owner-equals-caller point decisions (A2 §4.8)", () => {
  it("allows the owner and denies foreign or missing rows as not_found", () => {
    expect(decidePersonalOwner(ALICE, ALICE)).toBe("allow");
    expect(decidePersonalOwner(ALICE, BOB)).toBe("not_found");
    expect(decidePersonalOwner(ALICE, null)).toBe("not_found");
    expect(decidePersonalOwner(ALICE, undefined)).toBe("not_found");
    expect(decidePersonalOwner(ALICE, "")).toBe("not_found");
  });

  it("treats account.self as the caller: no presented id, or the caller's", () => {
    expect(decideAccountSelf(ALICE, null)).toBe("allow");
    expect(decideAccountSelf(ALICE, undefined)).toBe("allow");
    expect(decideAccountSelf(ALICE, ALICE)).toBe("allow");
    expect(decideAccountSelf(ALICE, BOB)).toBe("not_found");
  });
});

describe("compiled owner predicate (A2 AZ-D2/AZ-R6)", () => {
  it("is one SQL fragment with the caller in the ?1 slot", () => {
    expect(personalOwnerSql("user_id")).toBe("user_id = ?1");
    expect(personalOwnerParams(ALICE)).toEqual([ALICE]);
  });

  it("refuses non-identifier columns", () => {
    for (const bad of ["user_id; DROP TABLE folders", "user id", '"user_id"', ""]) {
      expect(() => personalOwnerSql(bad)).toThrow();
    }
  });

  it("embeds the same fragment in the batch abort guard", () => {
    const part = personalOwnerAbortGuardPart(ALICE, { table: "folders", rowId: "f1" });
    expect(part.sql).toContain(personalOwnerSql("user_id"));
    expect(part.sql).toContain("NOT EXISTS");
    expect(part.params).toEqual([ALICE, "f1"]);
  });

  it("refuses to build when the owner and the guard subject differ", () => {
    const guard: StampContext = { userId: BOB, presentedStamp: "s", nowUs: NOW_US, route: "r" };
    expect(() =>
      buildPersonalBatch({
        guard,
        ownerUserId: ALICE,
        target: { table: "folders", rowId: "f1" },
        parts: [],
        nowMs: NOW_MS,
      }),
    ).toThrow(/owner must equal the guard subject/);
  });
});

describe("deny-shape table (A2 §3.9, AZ-D14)", () => {
  it("renders invisible as 404 and visible-but-forbidden as the table entry", () => {
    expect(renderPersonalDeny("cipher", "not_found", AUTHORIZATION_GUARD_STATUS)).toEqual({
      status: 404,
      body: "Resource not found.",
    });
    expect(renderPersonalDeny("cipher", "forbidden", AUTHORIZATION_GUARD_STATUS)).toEqual({
      status: AUTHORIZATION_GUARD_STATUS,
      body: "You don't have permission to perform this action.",
    });
    expect(renderPersonalDeny("account-self", "forbidden", AUTHORIZATION_GUARD_STATUS)).toEqual({
      status: AUTHORIZATION_GUARD_STATUS,
      body: "You don't have permission to perform this action.",
    });
  });

  it("renders the §7 parity bodies 400 for both kinds", () => {
    const parity: Array<[PersonalResource, string]> = [
      ["folder", "Invalid folder"],
      ["device", "No device found"],
      ["auth-request", "AuthRequest doesn't exist"],
      ["send", "Send not found"],
    ];
    for (const [resource, body] of parity) {
      expect(renderPersonalDeny(resource, "not_found", AUTHORIZATION_GUARD_STATUS)).toEqual({
        status: 400,
        body,
      });
      expect(renderPersonalDeny(resource, "forbidden", AUTHORIZATION_GUARD_STATUS)).toEqual({
        status: 400,
        body,
      });
    }
  });

  it("covers PERSONAL_RESOURCES exactly and never renders 403", () => {
    expect([...PERSONAL_RESOURCES].sort()).toEqual(
      ["account-self", "auth-request", "cipher", "device", "folder", "send"].sort(),
    );
    for (const resource of PERSONAL_RESOURCES) {
      for (const kind of ["not_found", "forbidden"] as const) {
        const shape = renderPersonalDeny(resource, kind, AUTHORIZATION_GUARD_STATUS);
        expect(shape.status, `${resource}/${kind}`).not.toBe(403);
        expect([400, 404]).toContain(shape.status);
      }
    }
  });

  it("flips with the one M1 table entry in the forbidden position", () => {
    // The owner's D-1 answer is a one-line flip of AUTHORIZATION_GUARD_STATUS
    // (db/mapper, owned by T-1): this test fails if the deny table names any
    // other status in the forbidden position.
    expect(AUTHORIZATION_GUARD_STATUS).toBe(400);
    expect(renderPersonalDeny("cipher", "forbidden", AUTHORIZATION_GUARD_STATUS).status).toBe(
      AUTHORIZATION_GUARD_STATUS,
    );
  });
});

describe("personal batch on D1", () => {
  const FOLDER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

  async function seed() {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    for (const [id, stamp] of [
      [ALICE, "stamp-alice"],
      [BOB, "stamp-bob"],
    ] as const) {
      await db
        .prepare(
          "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, 1, 'enabled', ?3, 0, ?4, ?4);",
        )
        .bind(id, `${id}@example.test`, stamp, NOW_US)
        .run();
    }
    await db
      .prepare(
        "INSERT INTO folders (id, user_id, name, created_at, updated_at) VALUES (?1, ?2, 'mine', ?3, ?3);",
      )
      .bind(FOLDER, ALICE, NOW_US)
      .run();
    return db;
  }

  function renameBatch(userId: string, stamp: string, ownerUserId: string, name: string) {
    return buildPersonalBatch({
      guard: { userId, presentedStamp: stamp, nowUs: NOW_US, route: "put_folder" },
      ownerUserId,
      target: { table: "folders", rowId: FOLDER },
      parts: [
        {
          sql: `UPDATE folders SET name = ?2, updated_at = ?3 WHERE id = ?4 AND ${personalOwnerSql("user_id")};`,
          params: [ownerUserId, name, NOW_US, FOLDER],
        },
      ],
      nowMs: NOW_MS,
    });
  }

  async function folderName(db: D1Database): Promise<string | null> {
    const row = await db
      .prepare("SELECT name FROM folders WHERE id = ?1;")
      .bind(FOLDER)
      .first<{ name: string }>();
    return row?.name ?? null;
  }

  it("commits the owner's batch", async () => {
    const db = await seed();
    await renameBatch(ALICE, "stamp-alice", ALICE, "renamed").run(db);
    expect(await folderName(db)).toBe("renamed");
  });

  it("rolls a cross-user batch back: nothing is written", async () => {
    const db = await seed();
    await expect(renameBatch(BOB, "stamp-bob", BOB, "hijacked").run(db)).rejects.toThrow(
      /CHECK|CONSTRAINT/i,
    );
    expect(await folderName(db)).toBe("mine");
  });
});
