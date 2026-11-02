// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * MT-6 Guard survival (A1 section 2.6): re-run the R6 probes P6–P12 on the
 * migrated schema and require the same outcomes as R6 section 2.3.
 *
 * ACTIVE for the probes expressible on the current schema (users, devices,
 * user_stamp_exceptions, abort_guard, ciphers): P6, P7, P8, P9, P10, P11 and
 * P12. P11 runs the production conditional-flip builder against the real
 * `ciphers` table plus a test-local staging table (the rotation card owns the
 * production staging tables under the expand-only rule). The full P6–P12 port,
 * including the concurrent race statistics, is owned by the db/write builders
 * card; this file proves the migrated schema carries the guards that port
 * relies on.
 */
import { describe, expect, it } from "vitest";
import { buildConditionalFlipBatch } from "../../src/db/index";
import { FIXTURE_BASE_US } from "./fixtures";
import {
  applyMigrations,
  emptyDatabase,
  getTestDb,
  MIGRATION_FILES,
  singleLine,
  stampGuardWhere,
} from "./harness";

const NOW = FIXTURE_BASE_US;
const POST_ROTATEKEY = "post_rotatekey";
const PUT_CIPHER = "put_cipher";

let seq = 0;
function uid(tag: string): string {
  seq += 1;
  return `01234567-89ab-4def-8012-00000000${String(seq).padStart(4, "0")}${tag.slice(0, 4)}`;
}

async function setupSchema(db: D1Database): Promise<void> {
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
}

async function mkUser(
  db: D1Database,
  overrides: { stamp?: string; enabled?: number; email?: string } = {},
): Promise<{ id: string; stamp: string }> {
  const id = uid("u");
  const stamp = overrides.stamp ?? uid("s");
  const email = overrides.email ?? `${id}@example.test`;
  await db
    .prepare(
      singleLine(`INSERT INTO users (id, email, enabled, status, security_stamp, revision_ms,
        created_at, updated_at) VALUES (?1, ?2, ?3, 'enabled', ?4, 0, ?5, ?5);`),
    )
    .bind(id, email, overrides.enabled ?? 1, stamp, NOW)
    .run();
  return { id, stamp };
}

async function mkException(
  db: D1Database,
  userId: string,
  oldStamp: string,
  routes: string[],
  expiresAt: number,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO user_stamp_exceptions (user_id, old_stamp, routes, expires_at) VALUES (?1, ?2, ?3, ?4);",
    )
    .bind(userId, oldStamp, JSON.stringify(routes), expiresAt)
    .run();
}

/** Guarded user write. Returns the D1 `changes` count (1 committed, 0 refused). */
async function guardedUserWrite(
  db: D1Database,
  userId: string,
  presentedStamp: string,
  route: string,
): Promise<number> {
  const res = await db
    .prepare(singleLine(`UPDATE users SET name = ?5 WHERE ${stampGuardWhere()};`))
    .bind(userId, presentedStamp, NOW, route, `n-${presentedStamp.slice(0, 8)}`)
    .run();
  return res.meta.changes ?? 0;
}

async function guardedDeviceWrite(
  db: D1Database,
  userId: string,
  identifier: string,
  presentedStamp: string,
  route: string,
): Promise<number> {
  const res = await db
    .prepare(
      singleLine(`UPDATE devices SET push_token = ?5 WHERE user_id = ?1 AND identifier = ?6 AND EXISTS
        (SELECT 1 FROM users WHERE ${stampGuardWhere()});`),
    )
    .bind(userId, presentedStamp, NOW, route, "push.tok", identifier)
    .run();
  return res.meta.changes ?? 0;
}

describe("MT-6 guard survival", () => {
  it("P6: revoking batch commits, then a guarded edit with the old stamp is refused", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const next = uid("s");
    const revoke = await db
      .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
      .bind(id, next, stamp)
      .run();
    expect(revoke.meta.changes).toBe(1);
    expect(await guardedUserWrite(db, id, stamp, PUT_CIPHER)).toBe(0);
    expect(await guardedUserWrite(db, id, next, PUT_CIPHER)).toBe(1);
  });

  it("P7: no guarded write commits after the revoke at any of the 21 positions", async () => {
    const db = getTestDb();
    await setupSchema(db);
    for (let pos = 0; pos <= 20; pos += 1) {
      const { id, stamp } = await mkUser(db);
      const next = uid("s");
      for (let k = 0; k < pos; k += 1) {
        expect(await guardedUserWrite(db, id, stamp, PUT_CIPHER)).toBe(1);
      }
      const revoke = await db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp)
        .run();
      expect(revoke.meta.changes, `position ${pos}: revoke commits`).toBe(1);
      for (let k = pos; k < 20; k += 1) {
        expect(await guardedUserWrite(db, id, stamp, PUT_CIPHER), `position ${pos}`).toBe(0);
      }
    }
  });

  it("P7 burst: 20 concurrent guarded writes plus one revoke stay consistent", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const next = uid("s");
    const outcomes = await Promise.all([
      ...Array.from({ length: 20 }, () => guardedUserWrite(db, id, stamp, PUT_CIPHER)),
      db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp)
        .run()
        .then((r) => r.meta.changes ?? 0),
    ]);
    // The revoke always commits (edits never rotate the stamp); every edit is
    // accepted or cleanly refused, nothing errors, nothing half-applies.
    expect(outcomes[20]).toBe(1);
    for (const o of outcomes.slice(0, 20)) expect([0, 1]).toContain(o);
    const row = await db
      .prepare("SELECT security_stamp AS s FROM users WHERE id = ?1;")
      .bind(id)
      .all<{ s: string }>();
    expect(row.results[0]?.s).toBe(next);
    expect(await guardedUserWrite(db, id, stamp, PUT_CIPHER)).toBe(0);
    expect(await guardedUserWrite(db, id, next, PUT_CIPHER)).toBe(1);
  });

  it("P8: abort guard rolls the whole batch back on a stale stamp", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const stale = uid("s");
    const guardedBatch = (presented: string) =>
      db.batch([
        db
          .prepare(
            singleLine(`INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS
              (SELECT 1 FROM users WHERE ${stampGuardWhere()});`),
          )
          .bind(id, presented, NOW, PUT_CIPHER),
        db.prepare("UPDATE users SET name = 'changed' WHERE id = ?1;").bind(id),
      ]);
    await expect(guardedBatch(stale)).rejects.toThrow(/CHECK|CONSTRAINT/i);
    const row = await db
      .prepare("SELECT name AS n FROM users WHERE id = ?1;")
      .bind(id)
      .all<{ n: string | null }>();
    expect(row.results[0]?.n, "stale batch rolled back").toBe(null);
    await guardedBatch(stamp);
    const row2 = await db
      .prepare("SELECT name AS n FROM users WHERE id = ?1;")
      .bind(id)
      .all<{ n: string | null }>();
    expect(row2.results[0]?.n, "fresh batch commits").toBe("changed");
  });

  it("P9: two concurrent revoking batches, exactly one wins", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const revoke = (next: string) =>
      db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp)
        .run()
        .then((r) => r.meta.changes ?? 0);
    const outcomes = await Promise.all([revoke(uid("a")), revoke(uid("b"))]);
    expect([...outcomes].sort()).toEqual([0, 1]);
  });

  it("P10: stamp exception authorizes exactly its routes until expiry", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const next = uid("s");
    // Password-change batch: exception row plus stamp rotation, atomically.
    await db.batch([
      db
        .prepare(
          "INSERT INTO user_stamp_exceptions (user_id, old_stamp, routes, expires_at) VALUES (?1, ?2, ?3, ?4);",
        )
        .bind(id, stamp, JSON.stringify([POST_ROTATEKEY]), NOW + 120_000_000),
      db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp),
    ]);
    expect(await guardedUserWrite(db, id, stamp, POST_ROTATEKEY)).toBe(1);
    expect(await guardedUserWrite(db, id, stamp, PUT_CIPHER)).toBe(0);
    expect(await guardedUserWrite(db, id, uid("s"), POST_ROTATEKEY)).toBe(0);
    // A second user whose stamp rotated and whose exception already expired:
    // the direct match fails and the expired exception cannot authorize.
    const other = await mkUser(db);
    await db
      .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1;")
      .bind(other.id, uid("s"))
      .run();
    await mkException(db, other.id, other.stamp, [POST_ROTATEKEY], NOW - 1);
    expect(await guardedUserWrite(db, other.id, other.stamp, POST_ROTATEKEY)).toBe(0);
  });

  it("P11 conditional flip: clean flip commits on the real ciphers table", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const nowMs = Math.floor(NOW / 1000);
    await db.exec(
      "CREATE TABLE mt6_staging (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, data TEXT NULL, updated_at INTEGER NOT NULL) STRICT;",
    );
    try {
      await db
        .prepare(
          "INSERT INTO ciphers (id, user_id, type, name, data, created_at, updated_at) VALUES (?1, ?2, 1, 'old', 'old-data', ?3, ?3);",
        )
        .bind("cipher-p11", id, NOW)
        .run();
      await db
        .prepare(
          "INSERT INTO mt6_staging (id, user_id, name, data, updated_at) VALUES (?1, ?2, 'new', 'new-data', ?3);",
        )
        .bind("cipher-p11", id, NOW)
        .run();
      await buildConditionalFlipBatch({
        guard: { userId: id, presentedStamp: stamp, nowUs: NOW, route: POST_ROTATEKEY },
        ownerUserId: id,
        pairs: [
          { liveTable: "ciphers", stagingTable: "mt6_staging", valueColumns: ["name", "data"] },
        ],
        userKey: { akey: "wrapped-new" },
        nowUs: NOW,
        nowMs,
      }).run(db);
      const live = await db
        .prepare("SELECT name AS n, data AS d FROM ciphers WHERE id = 'cipher-p11';")
        .all<{ n: string; d: string }>();
      expect(live.results[0]).toMatchObject({ n: "new", d: "new-data" });
      const staged = await db
        .prepare("SELECT COUNT(*) AS c FROM mt6_staging;")
        .all<{ c: number }>();
      expect(staged.results[0]?.c).toBe(0);
      const key = await db
        .prepare("SELECT akey AS a FROM users WHERE id = ?1;")
        .bind(id)
        .all<{ a: string }>();
      expect(key.results[0]?.a).toBe("wrapped-new");
    } finally {
      await db.exec("DROP TABLE mt6_staging;");
    }
  });

  it("P11 conditional flip: stale staged snapshot aborts with no mixed state", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const nowMs = Math.floor(NOW / 1000);
    await db.exec(
      "CREATE TABLE mt6_staging (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, data TEXT NULL, updated_at INTEGER NOT NULL) STRICT;",
    );
    try {
      await db
        .prepare(
          "INSERT INTO ciphers (id, user_id, type, name, data, created_at, updated_at) VALUES (?1, ?2, 1, 'old', 'old-data', ?3, ?3);",
        )
        .bind("cipher-p11", id, NOW)
        .run();
      await db
        .prepare(
          "INSERT INTO mt6_staging (id, user_id, name, data, updated_at) VALUES (?1, ?2, 'new', 'new-data', ?3);",
        )
        .bind("cipher-p11", id, NOW)
        .run();
      // Another device edits the live row after the payload was staged.
      await db
        .prepare("UPDATE ciphers SET data = 'evil', updated_at = ?2 WHERE id = 'cipher-p11';")
        .bind(id, NOW + 1)
        .run();
      await expect(
        buildConditionalFlipBatch({
          guard: { userId: id, presentedStamp: stamp, nowUs: NOW, route: POST_ROTATEKEY },
          ownerUserId: id,
          pairs: [
            { liveTable: "ciphers", stagingTable: "mt6_staging", valueColumns: ["name", "data"] },
          ],
          userKey: { akey: "wrapped-new" },
          nowUs: NOW,
          nowMs,
        }).run(db),
      ).rejects.toThrow();
      const live = await db
        .prepare("SELECT name AS n, data AS d FROM ciphers WHERE id = 'cipher-p11';")
        .all<{ n: string; d: string }>();
      expect(live.results[0]).toMatchObject({ n: "old", d: "evil" });
      const staged = await db
        .prepare("SELECT COUNT(*) AS c FROM mt6_staging;")
        .all<{ c: number }>();
      expect(staged.results[0]?.c).toBe(1);
    } finally {
      await db.exec("DROP TABLE mt6_staging;");
    }
  });

  it("P12: login and refresh grants are guarded; the unguarded gap stays visible", async () => {
    const db = getTestDb();
    await setupSchema(db);
    const { id, stamp } = await mkUser(db);
    const device = uid("d");
    const rt0 = new Uint8Array([1, 2, 3, 4]);
    await db
      .prepare(
        "INSERT INTO devices (user_id, identifier, refresh_token_hash, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4);",
      )
      .bind(id, device, rt0, NOW)
      .run();

    // (a) control: guarded login write commits.
    expect(await guardedDeviceWrite(db, id, device, stamp, PUT_CIPHER)).toBe(1);

    // Revoke: rotate stamp and refresh token together (rule 4 shape).
    const next = uid("s");
    const rt1 = new Uint8Array([5, 6, 7, 8]);
    await db.batch([
      db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp),
      db
        .prepare(
          "UPDATE devices SET refresh_token_hash = ?3 WHERE user_id = ?1 AND identifier = ?2;",
        )
        .bind(id, device, rt1),
    ]);

    // (b) baseline gap: an unguarded write after the revoke still commits.
    // This is the gap R6 found; it documents why every write must be guarded.
    const gap = await db
      .prepare("UPDATE devices SET push_token = 'gap' WHERE user_id = ?1 AND identifier = ?2;")
      .bind(id, device)
      .run();
    expect(gap.meta.changes).toBe(1);

    // (c) the same write, guarded, is refused.
    expect(await guardedDeviceWrite(db, id, device, stamp, PUT_CIPHER)).toBe(0);

    // (d) refresh compare-and-swap on the rotated token is refused.
    const cas = await db
      .prepare(
        "UPDATE devices SET refresh_token_hash = ?4 WHERE user_id = ?1 AND identifier = ?2 AND refresh_token_hash = ?3;",
      )
      .bind(id, device, rt0, new Uint8Array([9, 9, 9, 9]))
      .run();
    expect(cas.meta.changes).toBe(0);

    // (e) two concurrent refreshes presenting the same token: exactly one wins.
    await db
      .prepare("UPDATE devices SET refresh_token_hash = ?3 WHERE user_id = ?1 AND identifier = ?2;")
      .bind(id, device, rt0)
      .run();
    const race = await Promise.all(
      [new Uint8Array([10]), new Uint8Array([11])].map((tok) =>
        db
          .prepare(
            "UPDATE devices SET refresh_token_hash = ?4 WHERE user_id = ?1 AND identifier = ?2 AND refresh_token_hash = ?3;",
          )
          .bind(id, device, rt0, tok)
          .run()
          .then((r) => r.meta.changes ?? 0),
      ),
    );
    expect([...race].sort()).toEqual([0, 1]);

    // (f) a guarded 2FA-remember write after the revoke is refused.
    const remember = await db
      .prepare(
        singleLine(`UPDATE devices SET twofactor_remember_hash = ?5 WHERE user_id = ?1 AND identifier = ?6
          AND EXISTS (SELECT 1 FROM users WHERE ${stampGuardWhere()});`),
      )
      .bind(id, stamp, NOW, PUT_CIPHER, new Uint8Array([12]), device)
      .run();
    expect(remember.meta.changes).toBe(0);
  });

  it("P12 race sweep: no guarded login write commits after the revoke", async () => {
    const db = getTestDb();
    await setupSchema(db);
    for (let pos = 0; pos <= 10; pos += 1) {
      const { id, stamp } = await mkUser(db);
      const device = uid("d");
      await db
        .prepare(
          "INSERT INTO devices (user_id, identifier, created_at, updated_at) VALUES (?1, ?2, ?3, ?3);",
        )
        .bind(id, device, NOW)
        .run();
      const next = uid("s");
      for (let k = 0; k < pos; k += 1) {
        expect(await guardedDeviceWrite(db, id, device, stamp, PUT_CIPHER)).toBe(1);
      }
      await db
        .prepare("UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;")
        .bind(id, next, stamp)
        .run();
      for (let k = pos; k < 10; k += 1) {
        expect(await guardedDeviceWrite(db, id, device, stamp, PUT_CIPHER)).toBe(0);
      }
    }
  });
});
