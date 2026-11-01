// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Stamp predicate and abort guard (R6 §2.4 pattern 7, A1 Annex A pattern 7).
 *
 * Every write from an authenticated session re-checks the session inside its
 * own transaction, because the rule 1 auth check at the start of a request
 * and the request's later writes are separate statements and a revocation can
 * commit in between. The canonical predicate, with our schema's column names
 * (`users.id`; R6 writes `uuid`):
 *
 *   EXISTS (SELECT 1 FROM users WHERE id = ?1 AND enabled = 1
 *           AND (security_stamp = ?2 OR <stamp-exception match>))
 *
 * The exception match holds only when the stored exception row lists this
 * exact route name, holds this exact presented stamp, and has not expired
 * (R6 rule 1; expiry is compared in epoch microseconds, as all `*_at`
 * columns are). Bind order is fixed: `?1` user id, `?2` presented stamp,
 * `?3` now (µs), `?4` exact route name. Multi-statement batches open with an
 * abort guard instead of repeating the predicate per statement, so a batch
 * where some statements matched and others did not is impossible (R6 P8).
 */

export interface StampContext {
  /** `users.id` of the session (or verification) subject. */
  userId: string;
  /**
   * Stamp the caller presents: the JWT `sstamp` for session writes, or the
   * stamp read at verification for credential-issuing grants that hold no JWT
   * yet (R6 rules 2 and 3, B6).
   */
  presentedStamp: string;
  /** Request time as epoch microseconds. Passed in; builders never clock-read. */
  nowUs: number;
  /** Exact route name being served (e.g. `"put_cipher"`). */
  route: string;
}

/** One D1 statement: SQL plus its positional binds (`?1`-based per statement). */
export interface BatchPart {
  sql: string;
  params: unknown[];
}

/**
 * Canonical stamp predicate over the `users` row itself, for `WHERE` clauses
 * that already target `users` (e.g. `UPDATE users SET ... WHERE <this>`).
 * Consumes `?1`..`?4`; statement-specific binds continue at `?5`.
 */
export function stampPredicateSql(): string {
  return (
    "id = ?1 AND enabled = 1 AND (security_stamp = ?2 OR EXISTS " +
    "(SELECT 1 FROM user_stamp_exceptions e " +
    "WHERE e.user_id = users.id AND e.old_stamp = ?2 AND e.expires_at > ?3 " +
    "AND EXISTS (SELECT 1 FROM json_each(e.routes) WHERE value = ?4)))"
  );
}

/**
 * Canonical stamp predicate as an `EXISTS` clause, for `WHERE` clauses on
 * other tables (e.g. `UPDATE devices SET ... WHERE user_id = ?1 AND ...
 * AND <this>`). Same `?1`..`?4` bind order as {@link stampPredicateSql}.
 */
export function stampExistsSql(): string {
  return `EXISTS (SELECT 1 FROM users WHERE ${stampPredicateSql()})`;
}

/** Positional binds for either stamp fragment: `[userId, stamp, nowUs, route]`. */
export function stampParams(ctx: StampContext): unknown[] {
  return [ctx.userId, ctx.presentedStamp, ctx.nowUs, ctx.route];
}

/**
 * Abort-guard statement for the head of a multi-statement batch: inserts a
 * row only when the stamp predicate is false, which violates
 * `abort_guard.x CHECK (x = 0)` and rolls the whole batch back (R6 P8).
 */
export function stampAbortGuardPart(ctx: StampContext): BatchPart {
  return {
    sql: `INSERT INTO abort_guard SELECT 1 WHERE NOT ${stampExistsSql()};`,
    params: stampParams(ctx),
  };
}

/**
 * Compare-and-swap abort guard: the batch aborts unless the named row still
 * holds the expected value (R6 rule 3 refresh-token rotation; P12d/P12e).
 * `testSql` is a scalar `SELECT` fragment such as
 * `SELECT 1 FROM devices WHERE user_id = ?1 AND refresh_token_hash = ?2`.
 */
export function compareAndSwapGuardPart(testSql: string, params: unknown[]): BatchPart {
  return {
    sql: `INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS (${testSql});`,
    params,
  };
}

/** Table/column names embedded in SQL must be static identifiers. */
const SAFE_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Throws unless `name` is a plain SQL identifier (no quoting, no keywords). */
export function assertSafeIdentifier(name: string, what: string): void {
  if (!SAFE_IDENTIFIER.test(name)) {
    throw new Error(`db/write: unsafe ${what} identifier: ${JSON.stringify(name)}`);
  }
}
