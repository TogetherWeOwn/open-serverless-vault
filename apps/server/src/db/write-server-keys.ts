// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `server_keys` writes: lazy generation and the roll rule (ADR-008 §8.4.1).
 *
 * These are the only statements that mutate `server_keys`. Every write is
 * concurrency-guarded by the schema itself — the `server_keys_one_active`
 * partial unique index for inserts, `AND retired_at IS NULL` for the
 * retire — never by a read-then-write in the caller. The roll goes through
 * one `batch()` call (retire-then-insert); D1 runs the batch atomically, so
 * no explicit transaction framing appears here (R6 consistency: no `BEGIN`).
 * Callers pass explicit timestamps; nothing here clock-reads.
 */

import type { StoredServerKey } from "./read";

/** A new signing-key row, fully populated by the caller (auth/keys). */
export interface ServerKeyInsert {
  kid: string;
  alg: string;
  publicJwk: string;
  privateWrapped: string;
  wrapKid: string;
  createdAt: number;
}

function toStored(row: ServerKeyInsert): StoredServerKey {
  return {
    kid: row.kid,
    alg: row.alg,
    publicJwk: row.publicJwk,
    wrapKid: row.wrapKid,
    createdAt: row.createdAt,
    retiredAt: null,
    revokedAt: null,
  };
}

/** True when the error is a uniqueness violation (a lost generation race). */
export function isUniqueViolation(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /UNIQUE constraint failed/i.test(message);
}

function insertPart(row: ServerKeyInsert) {
  return {
    sql: "INSERT INTO server_keys (kid, alg, public_jwk, private_wrapped, wrap_kid, created_at, retired_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL);",
    params: [
      row.kid,
      row.alg,
      row.publicJwk,
      row.privateWrapped,
      row.wrapKid,
      row.createdAt,
    ] as unknown[],
  };
}

/**
 * Lazy generation insert. Returns the winner: `true` when this row won,
 * `false` when a concurrent isolate won first (unique-index loss); the
 * caller re-reads the set instead of retrying.
 */
export async function insertServerKey(
  database: D1Database,
  row: ServerKeyInsert,
): Promise<StoredServerKey | null> {
  const part = insertPart(row);
  try {
    await database
      .prepare(part.sql)
      .bind(...part.params)
      .run();
    return toStored(row);
  } catch (error) {
    if (isUniqueViolation(error)) return null;
    throw error;
  }
}

/**
 * The roll batch (ADR-008 §8.4.1 roll rule step 2): retire exactly the key
 * this isolate read, then insert its replacement, atomically. Returns
 * `"rolled"` on success, `"lost-race"` when another isolate already rolled
 * (the guarded update matched nothing, or the insert hit the one-active
 * index and D1 rolled the batch back) — the caller re-reads and starts
 * again from the settle check, and never retires a key it did not read.
 */
export async function rollServerKey(
  database: D1Database,
  kidRead: string,
  replacement: ServerKeyInsert,
  nowUs: number,
): Promise<"rolled" | "lost-race"> {
  const retire = {
    sql: "UPDATE server_keys SET retired_at = ?2 WHERE kid = ?1 AND retired_at IS NULL;",
    params: [kidRead, nowUs] as unknown[],
  };
  const insert = insertPart(replacement);
  try {
    await database.batch([
      database.prepare(retire.sql).bind(...retire.params),
      database.prepare(insert.sql).bind(...insert.params),
    ]);
    // No throw means both statements applied atomically: the read key is
    // retired (unless someone else already retired it, in which case there
    // was no active key and the insert just restored one) and the
    // replacement is active.
    return "rolled";
  } catch (error) {
    if (isUniqueViolation(error)) return "lost-race";
    throw error;
  }
}
