// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 consistency probes P6–P12 ported as tests on our schema (M1 card 7).
 *
 * Every guarded write goes through the `db/write` builders under test — the
 * probes exercise the builders, not hand-written SQL. Probe semantics follow
 * R6 §2.3: P6 old/new stamp; P7 the full 21-position × 20-trial race (420
 * trials, 8,400 racing writes, expecting 4,200 committed before the revoke,
 * 4,200 refused, 0 committed after it); P8 abort-guard rollback; P9 exactly
 * one revocation wins; P10 the stamp-exception routes until expiry; P11 the
 * key-rotation conditional flip over 500 staged rows in all five cases; P12
 * the credential-issuance grants (a)–(g) including the full login race sweep.
 *
 * Environment note: Miniflare executes a `Promise.all` dispatch queue in
 * order against its single D1 connection, so "dispatched after the revoke"
 * is observable per trial. Production holds the same property by
 * construction (single-writer primary). The per-trial revision-delta check
 * (`revision_ms` advances by exactly commits + 1) is order-independent and
 * proves no phantom commit and no lost bump in any environment.
 */
import { describe, expect, it } from "vitest";
import {
  buildAuthenticatedBatch,
  buildConditionalFlipBatch,
  buildCredentialGrantBatch,
  buildRefreshGrantBatch,
  buildRevocationBatch,
  guardedUserUpdatePart,
  type RevocationInput,
  resolveGuardFailure,
  type StampContext,
} from "../../src/db/index";
import { FIXTURE_BASE_US } from "../migrations/fixtures";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "../migrations/harness";

const NOW_US = FIXTURE_BASE_US;
const NOW_MS = Math.floor(FIXTURE_BASE_US / 1000);
const TWO_MIN_US = 120_000_000;

const POST_ROTATEKEY = "post_rotatekey";
const PUT_CIPHER = "put_cipher";
const GET_CONTACTS = "get_contacts";
const GET_PUBLIC_KEYS = "get_public_keys";
const GET_API_WEBAUTHN = "get_api_webauthn";
const PASSWORD_CHANGE_ROUTES = [POST_ROTATEKEY, GET_CONTACTS, GET_PUBLIC_KEYS, GET_API_WEBAUTHN];

let seq = 0;
function uid(tag: string): string {
  seq += 1;
  return `01234567-89ab-4def-8012-${String(seq).padStart(4, "0").slice(-4)}${tag.slice(0, 8).padEnd(8, "0")}`;
}

async function setupSchema(db: D1Database): Promise<void> {
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
}

async function mkUser(
  db: D1Database,
  overrides: { stamp?: string; enabled?: number; email?: string } = {},
): Promise<{ id: string; stamp: string }> {
  const id = uid("user");
  const stamp = overrides.stamp ?? uid("stamp");
  await db
    .prepare(
      "INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms, created_at, updated_at) VALUES (?1, ?2, ?3, 'enabled', ?4, 0, ?5, ?5);",
    )
    .bind(id, overrides.email ?? `${id}@example.test`, overrides.enabled ?? 1, stamp, NOW_US)
    .run();
  return { id, stamp };
}

async function mkDevice(
  db: D1Database,
  userId: string,
  identifier: string,
  refreshHash?: Uint8Array,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO devices (user_id, identifier, refresh_token_hash, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4);",
    )
    .bind(userId, identifier, refreshHash ?? null, NOW_US)
    .run();
}

function guardFor(userId: string, stamp: string, route: string, nowUs = NOW_US): StampContext {
  return { userId, presentedStamp: stamp, nowUs, route };
}

/** Guarded single-statement user write through the builder. Rejection counts as refused (0). */
async function guardedUserWrite(
  db: D1Database,
  guard: StampContext,
  name: string,
): Promise<number> {
  const batch = buildAuthenticatedBatch({
    guard,
    parts: [guardedUserUpdatePart(guard, "name = ?5", [name])],
    nowMs: NOW_MS,
  });
  try {
    const results = await batch.run(db);
    return results[1]?.meta.changes ?? 0;
  } catch {
    return 0;
  }
}

async function revoke(
  db: D1Database,
  input: Omit<RevocationInput, "nowUs" | "nowMs">,
): Promise<number> {
  const batch = buildRevocationBatch({ ...input, nowUs: NOW_US, nowMs: NOW_MS });
  const results = await batch.run(db);
  // Parts: [0] stamp abort guard, [1] CAS abort guard, [2] stamp UPDATE.
  return results[2]?.meta.changes ?? 0;
}

async function revisionOf(db: D1Database, userId: string): Promise<number> {
  const row = await db
    .prepare("SELECT revision_ms AS r FROM users WHERE id = ?1;")
    .bind(userId)
    .first<{ r: number }>();
  return row?.r ?? -1;
}

describe("P6–P9 stamp-guard batch behaviour", () => {
  it("P6: a guarded edit with the old stamp is refused after the revoking batch commits", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device);
    const next = uid("stamp");

    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [{ identifier: device, newHash: new Uint8Array([9, 9]) }],
      }),
    ).toBe(1);

    expect(await guardedUserWrite(db, guardFor(id, stamp, PUT_CIPHER), "old")).toBe(0);
    expect(await guardedUserWrite(db, guardFor(id, next, PUT_CIPHER), "new")).toBe(1);

    // The refused write maps to 401: the stamp predicate is false on re-read.
    await expect(
      resolveGuardFailure(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        target: "ok",
        stale: false,
      }),
    ).resolves.toBe(401);
  });

  it("P7: full race sweep — 420 trials, 8,400 racing writes, 0 committed after the revoke", async () => {
    const db = getTestDb();
    await setupSchema(db);
    let committedBefore = 0;
    let refusedAfter = 0;

    for (let pos = 0; pos <= 20; pos += 1) {
      for (let trial = 0; trial < 20; trial += 1) {
        const { id, stamp } = await mkUser(db);
        const next = uid("stamp");
        const revAt = revisionOf(db, id);

        // 21 dispatch slots; the revoke occupies slot `pos`.
        const slots: Promise<number>[] = [];
        for (let slot = 0; slot <= 20; slot += 1) {
          if (slot === pos) {
            slots.push(
              revoke(db, {
                guard: guardFor(id, stamp, PUT_CIPHER),
                targetUserId: id,
                expectedStamp: stamp,
                newStamp: next,
                deviceTokens: [],
                deleteDevices: true,
              }).catch(() => 0),
            );
          } else {
            slots.push(
              guardedUserWrite(db, guardFor(id, stamp, PUT_CIPHER), `w-${pos}-${trial}-${slot}`),
            );
          }
        }
        const outcomes = await Promise.all(slots);
        const revokeOutcome = outcomes[pos];
        expect(revokeOutcome, `trial ${trial} at position ${pos}: revoke commits`).toBe(1);

        let trialOnes = 0;
        outcomes.forEach((o, slot) => {
          if (slot === pos) return;
          if (slot < pos) {
            expect(o, `trial ${trial} pos ${pos} slot ${slot}: before the revoke commits`).toBe(1);
            trialOnes += 1;
            committedBefore += 1;
          } else {
            // The R6 guarantee: no write authorized by the revoked state
            // commits after the revoking batch.
            expect(o, `trial ${trial} pos ${pos} slot ${slot}: after the revoke is refused`).toBe(
              0,
            );
            refusedAfter += 1;
          }
        });

        // Order-independent backstop: every committed write bumped exactly
        // once, plus the revoke bump; nothing phantom committed. The first
        // bump lands on NOW_MS (MAX with a zero base); each later bump adds 1.
        expect(await revisionOf(db, id)).toBe(NOW_MS + trialOnes);
        expect(await revAt).toBe(0);
      }
    }

    expect(committedBefore).toBe(4_200);
    expect(refusedAfter).toBe(4_200);
  }, 180_000);

  it("P8: abort guard rolls the whole batch back on a stale stamp", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const stale = uid("stamp");

    const batchFor = (presented: string) =>
      buildAuthenticatedBatch({
        guard: guardFor(id, presented, PUT_CIPHER),
        parts: [
          guardedUserUpdatePart(guardFor(id, presented, PUT_CIPHER), "name = ?5", ["changed"]),
        ],
        nowMs: NOW_MS,
      });

    await expect(batchFor(stale).run(db)).rejects.toThrow(/CHECK|CONSTRAINT/i);
    const row = await db
      .prepare("SELECT name AS n FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ n: string | null }>();
    expect(row?.n, "stale batch rolled back").toBe(null);

    await batchFor(stamp).run(db);
    const row2 = await db
      .prepare("SELECT name AS n FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ n: string | null }>();
    expect(row2?.n, "fresh batch commits").toBe("changed");
  });

  it("P9: two concurrent revoking batches — exactly one wins, the loser maps to 401", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device, new Uint8Array([1]));
    const nextA = uid("stamp");
    const nextB = uid("stamp");

    const attempt = (next: string, tok: number[]) =>
      revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [{ identifier: device, newHash: new Uint8Array(tok) }],
      }).then(
        () => 1,
        () => 0,
      );
    const outcomes = await Promise.all([attempt(nextA, [10]), attempt(nextB, [11])]);
    expect([...outcomes].sort()).toEqual([0, 1]);

    const stored = await db
      .prepare("SELECT security_stamp AS s FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ s: string }>();
    expect([nextA, nextB]).toContain(stored?.s);

    // The loser presents the rotated-away stamp: 401 on re-read.
    await expect(
      resolveGuardFailure(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        target: "ok",
        stale: false,
      }),
    ).resolves.toBe(401);
  });

  it("P9b: a stale admin deauth aborts — the target's newer stamp survives", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const admin = await mkUser(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device, new Uint8Array([1]));
    const next = uid("stamp");

    // The target rotates first (X → Y); the admin's deauth still expects X.
    await db.prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1;").bind(id, next).run();

    // Guard subject (admin) is not the target: the stamp abort guard holds,
    // so only the CAS abort guard can refuse this batch.
    await expect(
      buildRevocationBatch({
        guard: guardFor(admin.id, admin.stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: uid("stamp"),
        deviceTokens: [{ identifier: device, newHash: new Uint8Array([2]) }],
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db),
    ).rejects.toThrow(/CHECK|CONSTRAINT/i);

    // Nothing committed: Y survives, the device token is untouched.
    const stored = await db
      .prepare("SELECT security_stamp AS s FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ s: string }>();
    expect(stored?.s).toBe(next);
    const token = await db
      .prepare(
        "SELECT refresh_token_hash AS h FROM devices WHERE user_id = ?1 AND identifier = ?2;",
      )
      .bind(id, device)
      .first<{ h: Uint8Array }>();
    expect([...(token?.h ?? [])]).toEqual([1]);
  });

  it("P9c: a stale revocation through a live stamp exception still aborts", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device, new Uint8Array([1]));
    const next = uid("stamp");

    // Password change X → Y with an exception row for the old stamp.
    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [{ identifier: device, newHash: new Uint8Array([2]) }],
        exception: {
          oldStamp: stamp,
          routes: PASSWORD_CHANGE_ROUTES,
          expiresAtUs: NOW_US + TWO_MIN_US,
        },
      }),
    ).toBe(1);

    // The old stamp still authorizes the exception routes, so the stamp abort
    // guard passes — but the CAS guard sees stored Y ≠ expected X and aborts.
    await expect(
      buildRevocationBatch({
        guard: guardFor(id, stamp, POST_ROTATEKEY),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: uid("stamp"),
        deviceTokens: [{ identifier: device, newHash: new Uint8Array([3]) }],
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db),
    ).rejects.toThrow(/CHECK|CONSTRAINT/i);

    const stored = await db
      .prepare("SELECT security_stamp AS s FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ s: string }>();
    expect(stored?.s).toBe(next);
  });

  it("P9d: revocation clears an unlisted device's refresh token", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const listed = uid("dev");
    const unlisted = uid("dev");
    await mkDevice(db, id, listed, new Uint8Array([1]));
    await mkDevice(db, id, unlisted, new Uint8Array([2]));
    const next = uid("stamp");

    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [{ identifier: listed, newHash: new Uint8Array([9, 9]) }],
      }),
    ).toBe(1);

    // The listed device rotates; the unlisted one is swept to NULL.
    const rows = await db
      .prepare("SELECT identifier AS i, refresh_token_hash AS h FROM devices WHERE user_id = ?1;")
      .bind(id)
      .all<{ i: string; h: Uint8Array | null }>();
    const byId = new Map((rows.results ?? []).map((r) => [r.i, r.h]));
    expect(byId.get(listed) == null ? [] : [...(byId.get(listed) as Uint8Array)]).toEqual([9, 9]);
    expect(byId.get(unlisted)).toBe(null);
  });

  it("P9e: revocation with an empty device list rotates the stamp and sweeps every device", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device, new Uint8Array([1]));
    const next = uid("stamp");

    // Device-free shape (an empty list sweeps every device via json_each('[]'),
    // so it can neither throw nor leave a token live).
    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [],
      }),
    ).toBe(1);

    const stored = await db
      .prepare("SELECT security_stamp AS s FROM users WHERE id = ?1;")
      .bind(id)
      .first<{ s: string }>();
    expect(stored?.s).toBe(next);
    const held = await db
      .prepare(
        "SELECT refresh_token_hash AS h FROM devices WHERE user_id = ?1 AND identifier = ?2;",
      )
      .bind(id, device)
      .first<{ h: Uint8Array | null }>();
    expect(held?.h).toBe(null);
  });
});

describe("P10 stamp exception", () => {
  it("authorizes exactly the exception routes until expiry", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const next = uid("stamp");

    // Password-change batch: exception row plus stamp rotation, atomically.
    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [],
        deleteDevices: true,
        exception: {
          oldStamp: stamp,
          routes: PASSWORD_CHANGE_ROUTES,
          expiresAtUs: NOW_US + TWO_MIN_US,
        },
      }),
    ).toBe(1);

    expect(await guardedUserWrite(db, guardFor(id, stamp, POST_ROTATEKEY), "a")).toBe(1);
    expect(await guardedUserWrite(db, guardFor(id, stamp, PUT_CIPHER), "b")).toBe(0);
    expect(await guardedUserWrite(db, guardFor(id, uid("stamp"), POST_ROTATEKEY), "c")).toBe(0);
    // After expiry the old stamp authorizes nothing, even on the exception routes.
    const expired = guardFor(id, stamp, POST_ROTATEKEY, NOW_US + TWO_MIN_US + 1);
    expect(await guardedUserWrite(db, expired, "d")).toBe(0);
  });
});

describe("P11 key-rotation conditional flip", () => {
  const LIVE = "p11_live";
  const STAGED = "p11_staged";
  const N = 500;
  const T = NOW_US;

  async function seedFlip(db: D1Database, userId: string): Promise<void> {
    await db.exec(
      `CREATE TABLE ${LIVE} (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, payload TEXT NOT NULL, updated_at INTEGER NOT NULL) STRICT;`,
    );
    await db.exec(
      `CREATE TABLE ${STAGED} (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, payload TEXT NOT NULL, updated_at INTEGER NOT NULL) STRICT;`,
    );
    for (let i = 0; i < N; i += 1) {
      const cid = `cipher-${i.toString().padStart(4, "0")}`;
      await db
        .prepare(`INSERT INTO ${LIVE} (id, user_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4);`)
        .bind(cid, userId, `old-${i}`, T)
        .run();
      await db
        .prepare(
          `INSERT INTO ${STAGED} (id, user_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4);`,
        )
        .bind(cid, userId, `new-${i}`, T)
        .run();
    }
    await db
      .prepare(
        "INSERT INTO ops (op_id, kind, user_id, stamp_at_start, status, created_at, expires_at) VALUES (?1, 'key_rotation', ?2, ?3, 'staging', ?4, ?5);",
      )
      .bind(`op-${userId.slice(-4)}`, userId, "s", T, T + TWO_MIN_US)
      .run();
  }

  async function dropFlip(db: D1Database): Promise<void> {
    await db.exec(`DROP TABLE ${LIVE};`);
    await db.exec(`DROP TABLE ${STAGED};`);
    await db.exec("DELETE FROM ops;");
  }

  async function liveNewCount(db: D1Database): Promise<number> {
    const row = await db
      .prepare(`SELECT COUNT(*) AS c FROM ${LIVE} WHERE payload LIKE 'new-%';`)
      .first<{ c: number }>();
    return row?.c ?? -1;
  }

  async function stagedCount(db: D1Database): Promise<number> {
    const row = await db.prepare(`SELECT COUNT(*) AS c FROM ${STAGED};`).first<{ c: number }>();
    return row?.c ?? -1;
  }

  async function userState(
    db: D1Database,
    userId: string,
  ): Promise<{ akey: string | null; stamp: string | null }> {
    const row = await db
      .prepare("SELECT akey AS a, security_stamp AS s FROM users WHERE id = ?1;")
      .bind(userId)
      .first<{ a: string | null; s: string | null }>();
    return { akey: row?.a ?? null, stamp: row?.s ?? null };
  }

  async function flipIt(
    db: D1Database,
    guard: StampContext,
    userId: string,
    nextStamp: string,
    akey: string,
  ) {
    return buildConditionalFlipBatch({
      guard,
      ownerUserId: userId,
      pairs: [{ liveTable: LIVE, stagingTable: STAGED, valueColumns: ["payload"] }],
      userKey: { akey },
      rotateStampTo: nextStamp,
      opId: `op-${userId.slice(-4)}`,
      nowUs: NOW_US,
      nowMs: NOW_MS,
    }).run(db);
  }

  it("clean: commits all 500, rotates key and stamp, clears staging", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);
    const next = uid("stamp");

    await flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, next, "wrapped-new");

    expect(await liveNewCount(db)).toBe(500);
    expect(await stagedCount(db)).toBe(0);
    expect(await userState(db, id)).toEqual({ akey: "wrapped-new", stamp: next });
    const op = await db.prepare("SELECT status AS s FROM ops;").first<{ s: string }>();
    expect(op?.s).toBe("flipped");
    await dropFlip(db);
  }, 60_000);

  it("flip with rotateStampTo clears device credentials in the same batch", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    await mkDevice(db, id, device, new Uint8Array([1]));
    await db
      .prepare(
        "UPDATE devices SET twofactor_remember_hash = ?3 WHERE user_id = ?1 AND identifier = ?2;",
      )
      .bind(id, device, new Uint8Array([2]))
      .run();
    await seedFlip(db, id);
    const next = uid("stamp");

    await flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, next, "wrapped-new");

    expect(await userState(db, id)).toEqual({ akey: "wrapped-new", stamp: next });
    const held = await db
      .prepare(
        "SELECT refresh_token_hash AS h, twofactor_remember_hash AS r FROM devices WHERE user_id = ?1 AND identifier = ?2;",
      )
      .bind(id, device)
      .first<{ h: Uint8Array | null; r: Uint8Array | null }>();
    expect(held?.h).toBe(null);
    expect(held?.r).toBe(null);
    await dropFlip(db);
  }, 60_000);

  it("flip advances row versions: a second flip from the old snapshot aborts", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);
    const flipAt = (guard: StampContext, next: string, akey: string, nowUs: number) =>
      buildConditionalFlipBatch({
        guard,
        ownerUserId: id,
        pairs: [{ liveTable: LIVE, stagingTable: STAGED, valueColumns: ["payload"] }],
        userKey: { akey },
        rotateStampTo: next,
        opId: `op-${id.slice(-4)}`,
        nowUs,
        nowMs: NOW_MS,
      }).run(db);

    // Flip A commits at a later microsecond: payloads flip and versions advance.
    const nextA = uid("stamp");
    await flipAt(guardFor(id, stamp, POST_ROTATEKEY), nextA, "wrapped-a", T + 100);
    expect(await liveNewCount(db)).toBe(500);
    const ver = await db
      .prepare(`SELECT updated_at AS u FROM ${LIVE} WHERE id = 'cipher-0007';`)
      .first<{ u: number }>();
    expect(ver?.u).toBe(T + 100);

    // Rotation B staged from the old snapshot (updated_at T) re-stages after
    // A's staging wipe. The id sets match, so only guard (c) can catch it:
    // live (T+100) <> staged (T) aborts, and B cannot overwrite A's payload
    // with its older-derived value.
    for (let i = 0; i < N; i += 1) {
      const cid = `cipher-${i.toString().padStart(4, "0")}`;
      await db
        .prepare(
          `INSERT INTO ${STAGED} (id, user_id, payload, updated_at) VALUES (?1, ?2, ?3, ?4);`,
        )
        .bind(cid, id, `old-b-${i}`, T)
        .run();
    }
    await expect(
      flipAt(guardFor(id, nextA, POST_ROTATEKEY), uid("stamp"), "wrapped-b", T + 200),
    ).rejects.toThrow();
    expect(await liveNewCount(db)).toBe(500);
    expect(await userState(db, id)).toEqual({ akey: "wrapped-a", stamp: nextA });
    await dropFlip(db);
  }, 120_000);

  it("concurrent edit aborts with no mixed state", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);

    // Another device edits one cipher after the payload was staged.
    await db
      .prepare(`UPDATE ${LIVE} SET payload = 'evil', updated_at = ?2 WHERE id = 'cipher-0007';`)
      .bind(id, T + 1)
      .run();

    await expect(
      flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, uid("stamp"), "wrapped-new"),
    ).rejects.toThrow();
    expect(await liveNewCount(db)).toBe(0);
    expect(await stagedCount(db)).toBe(500);
    expect(await userState(db, id)).toEqual({ akey: null, stamp });
    await dropFlip(db);
  }, 60_000);

  it("concurrent create aborts with no mixed state", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);

    await db
      .prepare(
        `INSERT INTO ${LIVE} (id, user_id, payload, updated_at) VALUES ('cipher-new', ?1, 'late', ?2);`,
      )
      .bind(id, T)
      .run();

    await expect(
      flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, uid("stamp"), "wrapped-new"),
    ).rejects.toThrow();
    expect(await liveNewCount(db)).toBe(0);
    expect(await stagedCount(db)).toBe(500);
    expect(await userState(db, id)).toEqual({ akey: null, stamp });
    await dropFlip(db);
  }, 60_000);

  it("concurrent delete aborts with no mixed state", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);

    await db.prepare(`DELETE FROM ${LIVE} WHERE id = 'cipher-0007';`).run();

    await expect(
      flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, uid("stamp"), "wrapped-new"),
    ).rejects.toThrow();
    expect(await liveNewCount(db)).toBe(0);
    expect(await stagedCount(db)).toBe(500);
    expect(await userState(db, id)).toEqual({ akey: null, stamp });
    await dropFlip(db);
  }, 60_000);

  it("stamp rotation between staging and flip aborts", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    await seedFlip(db, id);

    await db
      .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1;")
      .bind(id, uid("stamp"))
      .run();

    await expect(
      flipIt(db, guardFor(id, stamp, POST_ROTATEKEY), id, uid("stamp"), "wrapped-new"),
    ).rejects.toThrow();
    expect(await liveNewCount(db)).toBe(0);
    expect(await stagedCount(db)).toBe(500);
    const state = await userState(db, id);
    expect(state.akey).toBe(null);
    expect(state.stamp).not.toBe(stamp);
    await dropFlip(db);
  }, 60_000);
});

describe("P12 credential-issuance grants", () => {
  const LOGIN_ROUTE = "login";
  const REFRESH_ROUTE = "refresh";
  const REMEMBER_ROUTE = "twofactor_remember";

  it("(a)–(f): control, baseline gap, guarded login, refresh CAS, concurrent refresh, remember", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("dev");
    const rt0 = new Uint8Array([1, 2, 3, 4]);
    await mkDevice(db, id, device, rt0);

    const login = (presentedStamp: string) =>
      buildCredentialGrantBatch({
        verification: { userId: id, stampAtVerification: presentedStamp },
        route: LOGIN_ROUTE,
        deviceIdentifier: device,
        refreshTokenHash: new Uint8Array([5, 6, 7, 8]),
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db);

    // (a) control: guarded login write commits.
    await expect(login(stamp)).resolves.toBeDefined();

    // Rule 4 revoke: new stamp plus every device token rotated together.
    const next = uid("stamp");
    const rt1 = new Uint8Array([9, 9, 9, 9]);
    expect(
      await revoke(db, {
        guard: guardFor(id, stamp, PUT_CIPHER),
        targetUserId: id,
        expectedStamp: stamp,
        newStamp: next,
        deviceTokens: [{ identifier: device, newHash: rt1 }],
      }),
    ).toBe(1);

    // (b) baseline gap: an unguarded login write after the revoke still
    // commits. This is the gap R6 found; it is why every write is guarded.
    const gap = await db
      .prepare("UPDATE devices SET push_token = 'gap' WHERE user_id = ?1 AND identifier = ?2;")
      .bind(id, device)
      .run();
    expect(gap.meta.changes).toBe(1);

    // (c) the same write guarded is refused.
    await expect(login(stamp)).rejects.toThrow();

    // (d) refresh compare-and-swap on the rotated token is refused.
    const cas = () =>
      buildRefreshGrantBatch({
        verification: { userId: id, stampAtVerification: stamp },
        route: REFRESH_ROUTE,
        deviceIdentifier: device,
        presentedRefreshHash: rt0,
        newRefreshHash: new Uint8Array([10]),
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db);
    await expect(cas()).rejects.toThrow();

    // (e) two concurrent refreshes presenting the same token: exactly one wins.
    await db
      .prepare("UPDATE devices SET refresh_token_hash = ?3 WHERE user_id = ?1 AND identifier = ?2;")
      .bind(id, device, rt0)
      .run();
    const race = await Promise.allSettled([
      buildRefreshGrantBatch({
        verification: { userId: id, stampAtVerification: next },
        route: REFRESH_ROUTE,
        deviceIdentifier: device,
        presentedRefreshHash: rt0,
        newRefreshHash: new Uint8Array([11]),
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db),
      buildRefreshGrantBatch({
        verification: { userId: id, stampAtVerification: next },
        route: REFRESH_ROUTE,
        deviceIdentifier: device,
        presentedRefreshHash: rt0,
        newRefreshHash: new Uint8Array([12]),
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db),
    ]);
    expect(race.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    const stored = await db
      .prepare(
        "SELECT refresh_token_hash AS h FROM devices WHERE user_id = ?1 AND identifier = ?2;",
      )
      .bind(id, device)
      .first<{ h: Uint8Array }>();
    expect([[11], [12]]).toContainEqual([...(stored?.h ?? [])]);

    // (f) a guarded 2FA-remember write after the revoke is refused.
    await expect(
      buildCredentialGrantBatch({
        verification: { userId: id, stampAtVerification: stamp },
        route: REMEMBER_ROUTE,
        deviceIdentifier: device,
        refreshTokenHash: rt1,
        rememberHash: new Uint8Array([13]),
        nowUs: NOW_US,
        nowMs: NOW_MS,
      }).run(db),
    ).rejects.toThrow();
  });

  it("P12g: full login race sweep — 420 trials, 8,400 logins, 0 committed after the revoke", async () => {
    const db = getTestDb();
    await setupSchema(db);
    let committedBefore = 0;
    let refusedAfter = 0;

    for (let pos = 0; pos <= 20; pos += 1) {
      for (let trial = 0; trial < 20; trial += 1) {
        const { id, stamp } = await mkUser(db);
        const device = uid("dev");
        await mkDevice(db, id, device, new Uint8Array([1]));
        const next = uid("stamp");

        const loginAttempt = (presentedStamp: string, tokenByte: number) =>
          buildCredentialGrantBatch({
            verification: { userId: id, stampAtVerification: presentedStamp },
            route: LOGIN_ROUTE,
            deviceIdentifier: device,
            refreshTokenHash: new Uint8Array([tokenByte]),
            nowUs: NOW_US,
            nowMs: NOW_MS,
          })
            .run(db)
            .then(
              () => 1,
              () => 0,
            );

        const slots: Promise<number>[] = [];
        for (let slot = 0; slot <= 20; slot += 1) {
          if (slot === pos) {
            slots.push(
              revoke(db, {
                guard: guardFor(id, stamp, PUT_CIPHER),
                targetUserId: id,
                expectedStamp: stamp,
                newStamp: next,
                deviceTokens: [{ identifier: device, newHash: new Uint8Array([7, 7]) }],
              }).catch(() => 0),
            );
          } else {
            slots.push(loginAttempt(stamp, slot));
          }
        }
        const outcomes = await Promise.all(slots);
        expect(outcomes[pos], `trial ${trial} at position ${pos}: revoke commits`).toBe(1);

        let trialOnes = 0;
        outcomes.forEach((o, slot) => {
          if (slot === pos) return;
          if (slot < pos) {
            expect(
              o,
              `trial ${trial} pos ${pos} slot ${slot}: login before the revoke commits`,
            ).toBe(1);
            trialOnes += 1;
            committedBefore += 1;
          } else {
            // No device row or refresh token may be installed after the revoke.
            expect(o, `trial ${trial} pos ${pos} slot ${slot}: login after the revoke aborts`).toBe(
              0,
            );
            refusedAfter += 1;
          }
        });

        expect(await revisionOf(db, id)).toBe(NOW_MS + trialOnes);
      }
    }

    expect(committedBefore).toBe(4_200);
    expect(refusedAfter).toBe(4_200);
  }, 180_000);
});
