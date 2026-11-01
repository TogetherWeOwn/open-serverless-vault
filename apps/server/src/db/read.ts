// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Primary reads for request admission (A3 §4.1, R6 rule 1).
 *
 * Everything here is a read: the only D1 statements are `SELECT`s against
 * the primary. The one place that extracts the handle from the Worker env
 * lives here, so no other module names the binding (arch rule: `DB` is only
 * reachable from `src/db/`). Callers pass explicit timestamps; nothing here
 * clock-reads (R6 consistency).
 */
import type { Env } from "../env";

/**
 * The single site that reads the D1 primary binding out of the Worker env.
 * `auth/` reaches the database only through `auth/keys.resolveDatabase`,
 * which forwards to this function — `http/` never names the binding.
 */
export function dbFromEnv(env: Env): D1Database {
  return env.DB;
}

/** Rule-1 auth context for one `(user, device)` pair (R6 rule 1, A3 §4.1). */
export interface Rule1Context {
  userId: string;
  enabled: boolean;
  /** Stored security stamp; null only for rows that predate stamps. */
  stamp: string | null;
  email: string;
  emailVerified: boolean;
  name: string | null;
  /** Whether the `(user_id, identifier)` device row exists. */
  deviceFound: boolean;
}

interface Rule1Row {
  user_id: string;
  enabled: number;
  stamp: string | null;
  email: string;
  email_verified: number;
  name: string | null;
  device_found: number;
}

/**
 * Read the rule-1 context on the primary: user row plus device-row
 * existence in one statement. Returns null when the user does not exist.
 */
export async function readRule1Context(
  database: D1Database,
  userId: string,
  deviceId: string,
): Promise<Rule1Context | null> {
  const row = await database
    .prepare(
      "SELECT u.id AS user_id, u.enabled AS enabled, u.security_stamp AS stamp, " +
        "u.email AS email, u.email_verified AS email_verified, u.name AS name, " +
        "EXISTS (SELECT 1 FROM devices d WHERE d.user_id = u.id AND d.identifier = ?2) AS device_found " +
        "FROM users u WHERE u.id = ?1;",
    )
    .bind(userId, deviceId)
    .first<Rule1Row>();
  if (row === null) return null;
  return {
    userId: row.user_id,
    enabled: row.enabled === 1,
    stamp: row.stamp,
    email: row.email,
    emailVerified: row.email_verified === 1,
    name: row.name,
    deviceFound: row.device_found === 1,
  };
}

/**
 * Whether a stamp-exception row excuses the presented stamp on this exact
 * route right now: same user, same old stamp, unexpired, route listed.
 */
export async function readStampException(
  database: D1Database,
  userId: string,
  oldStamp: string,
  nowUs: number,
  route: string,
): Promise<boolean> {
  const row = await database
    .prepare(
      "SELECT 1 AS ok FROM user_stamp_exceptions e " +
        "WHERE e.user_id = ?1 AND e.old_stamp = ?2 AND e.expires_at > ?3 " +
        "AND EXISTS (SELECT 1 FROM json_each(e.routes) WHERE value = ?4);",
    )
    .bind(userId, oldStamp, nowUs, route)
    .first<{ ok: number }>();
  return row !== null;
}

/** One `server_keys` row as stored (ADR-008 §8.4.1). Timestamps are epoch µs. */
export interface StoredServerKey {
  kid: string;
  alg: string;
  publicJwk: string;
  wrapKid: string;
  createdAt: number;
  retiredAt: number | null;
  revokedAt: number | null;
}

interface ServerKeyRow {
  kid: string;
  alg: string;
  public_jwk: string;
  wrap_kid: string;
  created_at: number;
  retired_at: number | null;
  revoked_at: number | null;
}

/**
 * Re-read one row's wrapped private half for signing (roll path only).
 * Kept separate from the set read so verification never fetches wrapped
 * private material it does not need.
 */
export async function readServerKeyPrivate(
  database: D1Database,
  kid: string,
): Promise<{ privateWrapped: string; wrapKid: string } | null> {
  const row = await database
    .prepare("SELECT private_wrapped, wrap_kid FROM server_keys WHERE kid = ?1;")
    .bind(kid)
    .first<{ private_wrapped: string; wrap_kid: string }>();
  if (row === null) return null;
  return { privateWrapped: row.private_wrapped, wrapKid: row.wrap_kid };
}

/** Read the whole server key set. Small table; the verifier filters in CPU. */
export async function readServerKeySet(database: D1Database): Promise<StoredServerKey[]> {
  const res = await database
    .prepare(
      "SELECT kid, alg, public_jwk, wrap_kid, created_at, retired_at, revoked_at " +
        "FROM server_keys;",
    )
    .all<ServerKeyRow>();
  return (res.results ?? []).map((row) => ({
    kid: row.kid,
    alg: row.alg,
    publicJwk: row.public_jwk,
    wrapKid: row.wrap_kid,
    createdAt: row.created_at,
    retiredAt: row.retired_at,
    revokedAt: row.revoked_at,
  }));
}
