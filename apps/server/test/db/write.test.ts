// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Unit tests for `db/write` guarded batch builders (M1 card 7).
 *
 * Structural: every exported builder for authenticated routes opens with the
 * stamp abort guard (A1 §1.3 CI rule); org-scoped builders refuse to build
 * until the A2 predicates exist. Behavioural: the ADR-003 §3.1 monotonic
 * rule and the guard-failure re-read mapper precedence
 * 401 → 503 → 404/409 → 400 (AZ-D14: the forbidden position is 400, never
 * 403). Full R6 probe ports (P6–P12 with race statistics) live in
 * `probes-p6-p12.test.ts`.
 */
import { describe, expect, it } from "vitest";
import {
  AUTHORIZATION_GUARD_STATUS,
  type BatchPart,
  type BuiltBatch,
  buildAuthenticatedBatch,
  buildConditionalFlipBatch,
  buildCredentialGrantBatch,
  buildOrgScopedBatch,
  buildRefreshGrantBatch,
  buildRevocationBatch,
  mapGuardFailureToStatus,
  PolicyPredicatesUnavailableError,
  resolveGuardFailure,
  revisionBumpPart,
  type StampContext,
  stampAbortGuardPart,
  stampExistsSql,
  stampPredicateSql,
} from "../../src/db/index";
import { FIXTURE_BASE_US } from "../migrations/fixtures";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "../migrations/harness";

const NOW_US = FIXTURE_BASE_US;
const NOW_MS = Math.floor(FIXTURE_BASE_US / 1000);

function ctx(overrides: Partial<StampContext> = {}): StampContext {
  return {
    userId: "11111111-1111-4111-8111-111111111111",
    presentedStamp: "22222222-2222-4222-8222-222222222222",
    nowUs: NOW_US,
    route: "put_cipher",
    ...overrides,
  };
}

const GRANT_CTX = { userId: ctx().userId, stampAtVerification: ctx().presentedStamp };

describe("stamp predicate", () => {
  it("binds user, stamp, time and exact route in a fixed order", () => {
    const sql = stampPredicateSql();
    expect(sql).toContain("security_stamp = ?2");
    expect(sql).toContain("user_stamp_exceptions");
    // Exception match: exact route, exact old stamp, unexpired — in that row.
    expect(sql).toMatch(/old_stamp = \?2.*expires_at > \?3.*value = \?4/s);
    expect(stampExistsSql()).toContain(`WHERE ${stampPredicateSql()}`);
  });

  it("abort guard fails closed on a stale stamp and commits on a fresh one", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const c = ctx();
    await db
      .prepare(
        "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, 1, 'enabled', ?3, 0, ?4, ?4);",
      )
      .bind(c.userId, "probe@example.test", c.presentedStamp, NOW_US)
      .run();
    const fresh: StampContext = { ...c };
    const stale: StampContext = { ...c, presentedStamp: "stale-stamp" };
    await expect(
      db.batch([
        db.prepare(stampAbortGuardPart(stale).sql).bind(...stampAbortGuardPart(stale).params),
      ]),
    ).rejects.toThrow(/CHECK|CONSTRAINT/i);
    await expect(
      db.batch([
        db.prepare(stampAbortGuardPart(fresh).sql).bind(...stampAbortGuardPart(fresh).params),
      ]),
    ).resolves.toBeDefined();
  });
});

describe("every authenticated builder opens with the stamp guard", () => {
  const builders: [string, () => BuiltBatch][] = [
    [
      "buildAuthenticatedBatch",
      () =>
        buildAuthenticatedBatch({
          guard: ctx(),
          parts: [{ sql: "SELECT 1;", params: [] }],
          nowMs: NOW_MS,
        }),
    ],
    [
      "buildRevocationBatch",
      () =>
        buildRevocationBatch({
          guard: ctx(),
          targetUserId: ctx().userId,
          expectedStamp: ctx().presentedStamp,
          newStamp: "33333333-3333-4333-8333-333333333333",
          deviceTokens: [{ identifier: "d1", newHash: new Uint8Array([1]) }],
          nowUs: NOW_US,
          nowMs: NOW_MS,
        }),
    ],
    [
      "buildCredentialGrantBatch",
      () =>
        buildCredentialGrantBatch({
          verification: GRANT_CTX,
          route: "login",
          deviceIdentifier: "d1",
          refreshTokenHash: new Uint8Array([1, 2]),
          nowUs: NOW_US,
          nowMs: NOW_MS,
        }),
    ],
    [
      "buildRefreshGrantBatch",
      () =>
        buildRefreshGrantBatch({
          verification: GRANT_CTX,
          route: "refresh",
          deviceIdentifier: "d1",
          presentedRefreshHash: new Uint8Array([1, 2]),
          newRefreshHash: new Uint8Array([3, 4]),
          nowUs: NOW_US,
          nowMs: NOW_MS,
        }),
    ],
    [
      "buildConditionalFlipBatch",
      () =>
        buildConditionalFlipBatch({
          guard: ctx({ route: "post_rotatekey" }),
          ownerUserId: ctx().userId,
          pairs: [{ liveTable: "t_live", stagingTable: "t_staged", valueColumns: ["payload"] }],
          rotateStampTo: "new-stamp",
          nowUs: NOW_US,
          nowMs: NOW_MS,
        }),
    ],
    [
      "buildOrgScopedBatch",
      () =>
        buildOrgScopedBatch({
          policy: () => ({ sql: "SELECT 1", params: [] }),
          action: { action: "cipher.read", actorUserId: ctx().userId },
          guard: ctx(),
          parts: [{ sql: "SELECT 1;", params: [] }],
          nowMs: NOW_MS,
        }),
    ],
  ];

  for (const [name, build] of builders) {
    it(`${name} opens with the stamp abort guard`, () => {
      const batch = build();
      expect(batch.parts.length).toBeGreaterThan(1);
      const head = batch.parts[0];
      expect(head?.sql).toContain("INSERT INTO abort_guard");
      expect(head?.sql).toContain("security_stamp");
      expect(head?.sql).toContain("user_stamp_exceptions");
    });
  }

  it("built batches are frozen: the abort guard cannot be dropped or rewritten", () => {
    const batch = buildRevocationBatch({
      guard: ctx(),
      targetUserId: ctx().userId,
      expectedStamp: ctx().presentedStamp,
      newStamp: "33333333-3333-4333-8333-333333333333",
      deviceTokens: [{ identifier: "d1", newHash: new Uint8Array([1]) }],
      nowUs: NOW_US,
      nowMs: NOW_MS,
    });
    expect(Object.isFrozen(batch.parts)).toBe(true);
    for (const part of batch.parts) {
      expect(Object.isFrozen(part)).toBe(true);
      expect(Object.isFrozen(part.params)).toBe(true);
    }
    expect(() => (batch.parts as BatchPart[]).shift()).toThrow(TypeError);
    // The guard is still first after the attempted mutation.
    expect(batch.parts[0]?.sql).toContain("INSERT INTO abort_guard");
  });

  it("conditional flip refuses to build when the owner is not the guard subject", () => {
    expect(() =>
      buildConditionalFlipBatch({
        guard: ctx({ route: "post_rotatekey" }),
        ownerUserId: "99999999-9999-4999-8999-999999999999",
        pairs: [{ liveTable: "t_live", stagingTable: "t_staged", valueColumns: ["payload"] }],
        rotateStampTo: "new-stamp",
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }),
    ).toThrow(/owner must equal the guard subject/);
  });

  it("rejects unsafe flip identifiers instead of interpolating them", () => {
    expect(() =>
      buildConditionalFlipBatch({
        guard: ctx({ route: "post_rotatekey" }),
        ownerUserId: ctx().userId,
        pairs: [
          { liveTable: 'ciphers"; DROP TABLE users; --', stagingTable: "s", valueColumns: ["p"] },
        ],
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }),
    ).toThrow(/unsafe/);
  });
});

describe("org-scoped builders refuse to build until A2 exists", () => {
  const action = { action: "collection.manage", actorUserId: ctx().userId };

  it.each([null, undefined])("throws with policy = %s", (policy) => {
    expect(() =>
      buildOrgScopedBatch({ policy, action, guard: ctx(), parts: [], nowMs: NOW_MS }),
    ).toThrowError(PolicyPredicatesUnavailableError);
  });

  it("embeds the hook fragment as a permission abort guard once supplied", () => {
    const batch = buildOrgScopedBatch({
      policy: (a) => ({
        sql: "SELECT 1 FROM memberships WHERE user_id = ?1 AND org_id = ?2",
        params: [a.actorUserId, "org-1"],
      }),
      action,
      guard: ctx(),
      parts: [],
      nowMs: NOW_MS,
    });
    const guards = batch.parts.filter((p) => p.sql.startsWith("INSERT INTO abort_guard"));
    expect(guards).toHaveLength(2);
    expect(guards[1]?.sql).toContain("memberships");
    expect(guards[1]?.params).toEqual([ctx().userId, "org-1"]);
  });

  it("permission abort guard fails closed when the predicate finds no row", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const c = ctx();
    await db
      .prepare(
        "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, 1, 'enabled', ?3, 0, ?4, ?4);",
      )
      .bind(c.userId, "policy@example.test", c.presentedStamp, NOW_US)
      .run();
    const batchFor = (actorId: string) =>
      buildOrgScopedBatch({
        policy: () => ({ sql: "SELECT 1 FROM users WHERE id = ?1", params: [actorId] }),
        action,
        guard: c,
        parts: [],
        nowMs: NOW_MS,
      });
    // Permission row present: commits (bump only).
    await expect(batchFor(c.userId).run(db)).resolves.toBeDefined();
    // Predicate finds no row: the scalar subquery is NULL, and without the
    // COALESCE wrap `NOT NULL` would skip the abort and commit the write.
    await expect(batchFor("99999999-9999-4999-8999-999999999999").run(db)).rejects.toThrow(
      /CHECK|CONSTRAINT/i,
    );
  });
});

describe("revision bump monotonic rule (ADR-003 §3.1)", () => {
  it("bumps as MAX(now_ms, revision_ms + 1)", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const id = "44444444-4444-4444-8444-444444444444";
    await db
      .prepare(
        "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, 1, 'enabled', 's', ?3, ?4, ?4);",
      )
      .bind(id, "bump@example.test", NOW_MS, NOW_US)
      .run();
    const read = async () =>
      (
        await db
          .prepare("SELECT revision_ms AS r FROM users WHERE id = ?1;")
          .bind(id)
          .first<{ r: number }>()
      )?.r;

    // Two bumps in the same millisecond still advance by one each.
    const same = revisionBumpPart({ kind: "ids", userIds: [id] }, NOW_MS);
    await db.batch([db.prepare(same.sql).bind(...same.params)]);
    await db.batch([db.prepare(same.sql).bind(...same.params)]);
    expect(await read()).toBe(NOW_MS + 2);

    // A clock step backwards still advances by one.
    const back = revisionBumpPart({ kind: "ids", userIds: [id] }, NOW_MS - 60_000);
    await db.batch([db.prepare(back.sql).bind(...back.params)]);
    expect(await read()).toBe(NOW_MS + 3);

    // A far-future clock jumps forward to it.
    const fwd = revisionBumpPart({ kind: "ids", userIds: [id] }, NOW_MS + 5_000);
    await db.batch([db.prepare(fwd.sql).bind(...fwd.params)]);
    expect(await read()).toBe(NOW_MS + 5_000);
  });

  it("supports a snapshot subquery for the affected set (ADR-003 §3.2)", () => {
    const part = revisionBumpPart(
      {
        kind: "subquery",
        sql: "SELECT user_id FROM memberships WHERE org_id = ?1",
        params: ["org-1"],
      },
      NOW_MS,
    );
    expect(part.sql).toBe(
      "UPDATE users SET revision_ms = MAX(?1, revision_ms + 1) WHERE id IN (SELECT user_id FROM memberships WHERE org_id = ?2);",
    );
    expect(part.params).toEqual([NOW_MS, "org-1"]);
  });
});

describe("guard-failure re-read mapper", () => {
  it("applies the 401 → 503 → 404/409 → 400 precedence", () => {
    const base = { stampOk: true, freezeActive: false, target: "ok" as const, stale: false };
    // Precedence: each earlier failure wins over every later one.
    expect(
      mapGuardFailureToStatus({
        ...base,
        stampOk: false,
        freezeActive: true,
        target: "missing",
        stale: true,
      }),
    ).toBe(401);
    expect(
      mapGuardFailureToStatus({ ...base, freezeActive: true, target: "missing", stale: true }),
    ).toBe(503);
    expect(mapGuardFailureToStatus({ ...base, target: "missing", stale: true })).toBe(404);
    expect(mapGuardFailureToStatus({ ...base, target: "forbidden", stale: true })).toBe(
      AUTHORIZATION_GUARD_STATUS,
    );
    expect(mapGuardFailureToStatus({ ...base, target: "conflict", stale: true })).toBe(409);
    expect(mapGuardFailureToStatus({ ...base, stale: true })).toBe(400);
    // Clean re-read after a spurious failure: resync, not a guard status.
    expect(mapGuardFailureToStatus(base)).toBe(400);
  });

  it("takes the authorization-guard status from one table entry", () => {
    expect(AUTHORIZATION_GUARD_STATUS).toBe(400);
    expect(
      mapGuardFailureToStatus({
        stampOk: true,
        freezeActive: false,
        target: "forbidden",
        stale: false,
      }),
    ).toBe(AUTHORIZATION_GUARD_STATUS);
  });

  it("re-reads stamp and freeze on the primary", async () => {
    const db = getTestDb();
    await emptyDatabase(db);
    await applyMigrations(db, MIGRATION_FILES);
    const c = ctx();
    await db
      .prepare(
        "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, 1, 'enabled', ?3, 0, ?4, ?4);",
      )
      .bind(c.userId, "map@example.test", c.presentedStamp, NOW_US)
      .run();

    // Live stamp, no freeze row yet: permission decides.
    await expect(
      resolveGuardFailure(db, { guard: c, target: "forbidden", stale: false }),
    ).resolves.toBe(AUTHORIZATION_GUARD_STATUS);
    await expect(
      resolveGuardFailure(db, { guard: c, target: "missing", stale: false }),
    ).resolves.toBe(404);

    // Stale stamp: 401 even when the permission re-read also fails.
    await expect(
      resolveGuardFailure(db, {
        guard: { ...c, presentedStamp: "rotated-away" },
        target: "missing",
        stale: false,
      }),
    ).resolves.toBe(401);

    // Active freeze beats the permission mapping but loses to the stamp.
    await db
      .prepare(
        "INSERT INTO system_state (id, install_id, schema_version, write_freeze_until) VALUES (1, 'i', 1, ?1);",
      )
      .bind(NOW_US + 60_000_000)
      .run();
    await expect(
      resolveGuardFailure(db, { guard: c, target: "forbidden", stale: false }),
    ).resolves.toBe(503);
    await expect(
      resolveGuardFailure(db, {
        guard: { ...c, presentedStamp: "rotated-away" },
        target: "forbidden",
        stale: false,
      }),
    ).resolves.toBe(401);

    // Expired freeze is inactive again.
    await db
      .prepare("UPDATE system_state SET write_freeze_until = ?1 WHERE id = 1;")
      .bind(NOW_US - 1)
      .run();
    await expect(
      resolveGuardFailure(db, { guard: c, target: "forbidden", stale: false }),
    ).resolves.toBe(AUTHORIZATION_GUARD_STATUS);
  });
});
