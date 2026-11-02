// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Guarded batch builders (R6 §2.4 patterns 1, 4 and 7, §2.5 rules 2–4 and 9).
 *
 * `db/write` exposes only guarded batch builders: an authenticated batch
 * cannot be built without a stamp guard (pattern 7), and an org-scoped one
 * without a `policy` predicate (pattern 1). Revision bumps (ADR-003 §3.1) are
 * added by the builder, not by callers. There is no raw-batch export: every
 * path through this module opens with an abort guard.
 *
 * Conventions: each `BatchPart` carries its own `?1`-based binds; builders
 * take explicit `nowUs`/`nowMs` (epoch microseconds/milliseconds) and never
 * read the clock, so probes pin time. BLOB hashes (refresh tokens,
 * 2FA-remember) travel as `Uint8Array`, matching the STRICT schema.
 */

import { personalOwnerParams, personalOwnerSql } from "../policy/personal";
import {
  assertSafeIdentifier,
  type BatchPart,
  compareAndSwapGuardPart,
  type StampContext,
  stampAbortGuardPart,
  stampParams,
  stampPredicateSql,
} from "./guards";
import {
  type OrgGuardAction,
  type PolicyPredicate,
  type PolicyPredicateHook,
  requirePolicyHook,
} from "./policy-hook";
import { type BumpTargets, revisionBumpPart } from "./revision";

/** A fully guarded batch: abort guard(s) first, callers' writes, bump last. */
export interface BuiltBatch {
  readonly parts: BatchPart[];
  readonly guard: StampContext;
  toStatements(db: D1Database): D1PreparedStatement[];
  run(db: D1Database): Promise<D1Result[]>;
}

function sealBatch(guard: StampContext, parts: BatchPart[]): BuiltBatch {
  // Deep-frozen copies: callers hold the returned array but cannot drop the
  // abort guard (`parts.shift()`) or rewrite a statement, and `run()` reads
  // the same frozen copies — never the caller's input array.
  const frozen = Object.freeze(
    parts.map((p) => Object.freeze({ sql: p.sql, params: Object.freeze([...p.params]) })),
  ) as BatchPart[];
  return {
    parts: frozen,
    guard,
    toStatements(db: D1Database): D1PreparedStatement[] {
      return frozen.map((p) => db.prepare(p.sql).bind(...p.params));
    },
    run(db: D1Database): Promise<D1Result[]> {
      return db.batch(frozen.map((p) => db.prepare(p.sql).bind(...p.params)));
    },
  };
}

export interface AuthenticatedBatchInput {
  /** Required: the batch refuses to exist without it. */
  guard: StampContext;
  /** Caller writes, each with its own `?1`-based binds. */
  parts: BatchPart[];
  /** Whom to bump; defaults to the guard subject (M1 personal scope). */
  bump?: BumpTargets;
  nowMs: number;
}

/**
 * Generic authenticated batch: stamp abort guard, caller writes, revision
 * bump. Single-statement callers that already carry the stamp predicate in
 * their `WHERE` (via {@link stampPredicateSql}/{@link stampExistsSql}) still
 * route through here so the bump and the guard travel together.
 */
export function buildAuthenticatedBatch(input: AuthenticatedBatchInput): BuiltBatch {
  return sealBatch(input.guard, [
    stampAbortGuardPart(input.guard),
    ...input.parts,
    revisionBumpPart(input.bump ?? { kind: "ids", userIds: [input.guard.userId] }, input.nowMs),
  ]);
}

/**
 * Single-statement user write (`UPDATE users SET ... WHERE <stamp
 * predicate>`). `setClause`/`params` use `?5`-based binds: `?1`..`?4` are the
 * stamp binds, prepended automatically.
 */
export function guardedUserUpdatePart(
  guard: StampContext,
  setClause: string,
  params: unknown[],
): BatchPart {
  return {
    sql: `UPDATE users SET ${setClause} WHERE ${stampPredicateSql()};`,
    params: [...stampParams(guard), ...params],
  };
}

export interface RevocationInput {
  /** Caller session (self-service) whose current stamp guards the batch. */
  guard: StampContext;
  targetUserId: string;
  /** Current stamp the revocation compares against (P9: exactly one wins). */
  expectedStamp: string;
  newStamp: string;
  /** Per-device replacement refresh-token hashes (rule 4 rotates every one). */
  deviceTokens: { identifier: string; newHash: Uint8Array }[];
  /** Delete device rows instead of rotating (deauth/admin-deauth shape). */
  deleteDevices?: boolean;
  /**
   * Password change only: the stamp-exception row (old stamp, exact routes,
   * `expires_at`) written atomically with the rotation. Every other
   * revocation passes nothing and the builder deletes any existing
   * exception row (rule 4).
   */
  exception?: { oldStamp: string; routes: string[]; expiresAtUs: number };
  nowUs: number;
  nowMs: number;
}

/**
 * Rule 4 revoking batch, guarded on the caller's own stamp: new
 * `security_stamp` (CAS abort guard: two concurrent revocations cannot both
 * win, P9 — a bare conditional UPDATE would commit the rest of the batch on
 * a stale stamp), every device's refresh token rotated or cleared (listed
 * devices rotated; any device the caller did not list is swept to NULL by a
 * single `json_each` bind — an empty list sweeps every device, so
 * device-free accounts rotate fine — closing the
 * token-surviving-a-revocation gap), 2FA-remember cleared, exception written
 * (password change) or deleted (everything else), target revision bumped.
 */
export function buildRevocationBatch(input: RevocationInput): BuiltBatch {
  const parts: BatchPart[] = [stampAbortGuardPart(input.guard)];
  // CAS as an abort guard, not a bare conditional UPDATE: a stale
  // `expectedStamp` must roll the whole batch back, not report success while
  // the target's newer stamp survives.
  parts.push(
    compareAndSwapGuardPart("SELECT 1 FROM users WHERE id = ?1 AND security_stamp = ?2", [
      input.targetUserId,
      input.expectedStamp,
    ]),
  );
  parts.push({
    sql: "UPDATE users SET security_stamp = ?2 WHERE id = ?1 AND security_stamp = ?3;",
    params: [input.targetUserId, input.newStamp, input.expectedStamp],
  });
  if (input.deleteDevices === true) {
    parts.push({
      sql: "DELETE FROM devices WHERE user_id = ?1;",
      params: [input.targetUserId],
    });
  } else {
    for (const d of input.deviceTokens) {
      parts.push({
        sql: "UPDATE devices SET refresh_token_hash = ?3, twofactor_remember_hash = NULL, updated_at = ?4 WHERE user_id = ?1 AND identifier = ?2;",
        params: [input.targetUserId, d.identifier, d.newHash, input.nowUs],
      });
    }
    // Rule 4 sweep: clear tokens on devices the caller did not list — e.g. a
    // login that committed between the caller's device-list read and this
    // batch. Without it the unlisted device's token survives the revocation.
    // One JSON bind, not one bind per device: D1 caps bound parameters per
    // statement at 100, and `json_each('[]')` yields no rows, so an empty
    // list sweeps every device instead of throwing.
    parts.push({
      sql: "UPDATE devices SET refresh_token_hash = NULL, twofactor_remember_hash = NULL, updated_at = ?2 WHERE user_id = ?1 AND identifier NOT IN (SELECT value FROM json_each(?3));",
      params: [
        input.targetUserId,
        input.nowUs,
        JSON.stringify(input.deviceTokens.map((d) => d.identifier)),
      ],
    });
  }
  if (input.exception !== undefined) {
    parts.push({
      sql: "INSERT INTO user_stamp_exceptions (user_id, old_stamp, routes, expires_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (user_id) DO UPDATE SET old_stamp = excluded.old_stamp, routes = excluded.routes, expires_at = excluded.expires_at;",
      params: [
        input.targetUserId,
        input.exception.oldStamp,
        JSON.stringify(input.exception.routes),
        input.exception.expiresAtUs,
      ],
    });
  } else {
    parts.push({
      sql: "DELETE FROM user_stamp_exceptions WHERE user_id = ?1;",
      params: [input.targetUserId],
    });
  }
  parts.push(revisionBumpPart({ kind: "ids", userIds: [input.targetUserId] }, input.nowMs));
  return sealBatch(input.guard, parts);
}

export interface CredentialGrantInput {
  /** Stamp read at verification — the grant holds no JWT yet (rules 2–3). */
  verification: { userId: string; stampAtVerification: string };
  route: string;
  deviceIdentifier: string;
  refreshTokenHash: Uint8Array;
  /** 2FA-remember issuance sets this; login leaves the stored value alone. */
  rememberHash?: Uint8Array;
  /** Caller extras (KDF upgrade, event write) once those tables land. */
  extraParts?: BatchPart[];
  nowUs: number;
  nowMs: number;
}

/**
 * B6 credential-issuance batch (password, `client_credentials`, 2FA-remember
 * issuance): the stamp abort guard uses the verification read, so a password
 * change committing between verification and write aborts the batch and no
 * device row or token is issued (P12a/c/f/g). Guard failure surfaces as the
 * grant's normal `invalid_grant`, never as a token.
 */
export function buildCredentialGrantBatch(input: CredentialGrantInput): BuiltBatch {
  const guard: StampContext = {
    userId: input.verification.userId,
    presentedStamp: input.verification.stampAtVerification,
    nowUs: input.nowUs,
    route: input.route,
  };
  const setRemember =
    input.rememberHash !== undefined
      ? ", twofactor_remember_hash = excluded.twofactor_remember_hash"
      : "";
  const parts: BatchPart[] = [
    stampAbortGuardPart(guard),
    {
      sql: `INSERT INTO devices (user_id, identifier, refresh_token_hash, twofactor_remember_hash, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT (user_id, identifier) DO UPDATE SET refresh_token_hash = excluded.refresh_token_hash${setRemember}, updated_at = excluded.updated_at;`,
      params: [
        input.verification.userId,
        input.deviceIdentifier,
        input.refreshTokenHash,
        input.rememberHash ?? null,
        input.nowUs,
      ],
    },
    ...(input.extraParts ?? []),
    revisionBumpPart({ kind: "ids", userIds: [input.verification.userId] }, input.nowMs),
  ];
  return sealBatch(guard, parts);
}

export interface RefreshGrantInput {
  verification: { userId: string; stampAtVerification: string };
  route: string;
  deviceIdentifier: string;
  /** Presented token: the batch aborts unless the device still holds it. */
  presentedRefreshHash: Uint8Array;
  newRefreshHash: Uint8Array;
  nowUs: number;
  nowMs: number;
}

/**
 * B6 refresh-token grant batch (rule 3): two abort guards — the verification
 * stamp, then a compare-and-swap on the presented token — then the rotation.
 * Without the second guard two concurrent refreshes with the same token could
 * both succeed (P12e); without the first, a refresh that read before a
 * revoke could install a fresh token after it (P12d).
 */
export function buildRefreshGrantBatch(input: RefreshGrantInput): BuiltBatch {
  const guard: StampContext = {
    userId: input.verification.userId,
    presentedStamp: input.verification.stampAtVerification,
    nowUs: input.nowUs,
    route: input.route,
  };
  return sealBatch(guard, [
    stampAbortGuardPart(guard),
    compareAndSwapGuardPart(
      "SELECT 1 FROM devices WHERE user_id = ?1 AND identifier = ?2 AND refresh_token_hash = ?3",
      [input.verification.userId, input.deviceIdentifier, input.presentedRefreshHash],
    ),
    {
      sql: "UPDATE devices SET refresh_token_hash = ?3, updated_at = ?4 WHERE user_id = ?1 AND identifier = ?2;",
      params: [
        input.verification.userId,
        input.deviceIdentifier,
        input.newRefreshHash,
        input.nowUs,
      ],
    },
    revisionBumpPart({ kind: "ids", userIds: [input.verification.userId] }, input.nowMs),
  ]);
}

export interface FlipPairSpec {
  liveTable: string;
  stagingTable: string;
  idColumn?: string;
  userIdColumn?: string;
  updatedColumn?: string;
  /** Payload columns copied staged → live. */
  valueColumns: string[];
}

export interface ConditionalFlipInput {
  /** Stamp-or-exception guard (rule 9 guard (a)). */
  guard: StampContext;
  ownerUserId: string;
  pairs: FlipPairSpec[];
  /** New wrapped user key applied by the flip (rule 9). */
  userKey?: { akey: string };
  /** Rule 4 stamp rotation applied by the flip (rule 9). */
  rotateStampTo?: string;
  /** Flip-bookkeeping row to mark `flipped` (the `ops` machinery, R6 rule 9). */
  opId?: string;
  nowUs: number;
  nowMs: number;
}

interface FlipPair {
  live: string;
  staging: string;
  id: string;
  user: string;
  updated: string;
  values: string[];
}

function normalizePair(spec: FlipPairSpec): FlipPair {
  assertSafeIdentifier(spec.liveTable, "live table");
  assertSafeIdentifier(spec.stagingTable, "staging table");
  const id = spec.idColumn ?? "id";
  const user = spec.userIdColumn ?? "user_id";
  const updated = spec.updatedColumn ?? "updated_at";
  for (const name of [id, user, updated, ...spec.valueColumns]) {
    assertSafeIdentifier(name, "flip column");
  }
  if (spec.valueColumns.length === 0) {
    throw new Error("db/write: conditional flip needs at least one value column");
  }
  return {
    live: spec.liveTable,
    staging: spec.stagingTable,
    id,
    user,
    updated,
    values: [...spec.valueColumns],
  };
}

/**
 * R6 rule 9 conditional flip (pattern 4): abort guards re-check everything
 * the staged payload was derived from — (a) the caller's stamp (or its
 * rule 1 exception for `post_rotatekey`), (b) the id set in both directions,
 * (c) every replaced row's `updated_at` — then the flip applies the staged
 * rows (advancing each replaced row's version past `nowUs`, so a second
 * rotation staged from the old snapshot aborts on guard (c) instead of
 * overwriting the flipped payload), the new user key and the stamp rotation
 * (which sweeps every device credential in the same batch, rule 4), and
 * deletes the staging. Any guard failure rolls the batch back: no mixed
 * state, and the caller gets a 400 resync-and-retry (P11).
 */
export function buildConditionalFlipBatch(input: ConditionalFlipInput): BuiltBatch {
  if (input.pairs.length === 0) {
    throw new Error("db/write: conditional flip needs at least one table pair");
  }
  // The flip writes the owner's rows (`WHERE user_id = ownerUserId`) under
  // the guard subject's stamp: the two must be the same caller, otherwise a
  // guard for A could authorize writes to B's rows.
  if (input.ownerUserId !== input.guard.userId) {
    throw new Error("db/write: conditional flip owner must equal the guard subject");
  }
  const pairs = input.pairs.map(normalizePair);
  const parts: BatchPart[] = [stampAbortGuardPart(input.guard)];
  for (const p of pairs) {
    // (b) id set unchanged in both directions: no live row without a staged
    // replacement, no staged row whose target is gone. Each occurrence gets
    // its own placeholder: D1 counts unique `?N` indices against the binds.
    parts.push({
      sql: `INSERT INTO abort_guard SELECT 1 WHERE EXISTS (SELECT 1 FROM ${p.live} l WHERE l.${p.user} = ?1 AND NOT EXISTS (SELECT 1 FROM ${p.staging} s WHERE s.${p.id} = l.${p.id} AND s.${p.user} = ?2));`,
      params: [input.ownerUserId, input.ownerUserId],
    });
    parts.push({
      sql: `INSERT INTO abort_guard SELECT 1 WHERE EXISTS (SELECT 1 FROM ${p.staging} s WHERE s.${p.user} = ?1 AND NOT EXISTS (SELECT 1 FROM ${p.live} l WHERE l.${p.id} = s.${p.id} AND l.${p.user} = ?2));`,
      params: [input.ownerUserId, input.ownerUserId],
    });
    // (c) every replaced row's updated_at equals its staged snapshot.
    parts.push({
      sql: `INSERT INTO abort_guard SELECT 1 WHERE EXISTS (SELECT 1 FROM ${p.live} l JOIN ${p.staging} s ON s.${p.id} = l.${p.id} WHERE l.${p.user} = ?1 AND s.${p.user} = ?2 AND l.${p.updated} <> s.${p.updated});`,
      params: [input.ownerUserId, input.ownerUserId],
    });
  }
  for (const p of pairs) {
    // Advance each replaced row's version alongside its payload (the ADR-003
    // §3.1 idiom: MAX(now, version + 1), strictly increasing even when two
    // flips share a microsecond). Guard (c) above already ran against the
    // staged snapshots; the advance only invalidates older snapshots.
    const sets = p.values.map((c) => `${c} = s.${c}`).join(", ");
    parts.push({
      sql: `UPDATE ${p.live} AS l SET ${sets}, ${p.updated} = MAX(?3, l.${p.updated} + 1) FROM ${p.staging} AS s WHERE s.${p.id} = l.${p.id} AND l.${p.user} = ?1 AND s.${p.user} = ?2;`,
      params: [input.ownerUserId, input.ownerUserId, input.nowUs],
    });
  }
  if (input.userKey !== undefined || input.rotateStampTo !== undefined) {
    const sets: string[] = [];
    const params: unknown[] = [];
    if (input.userKey !== undefined) {
      sets.push(`akey = ?${params.length + 2}`);
      params.push(input.userKey.akey);
    }
    if (input.rotateStampTo !== undefined) {
      sets.push(`security_stamp = ?${params.length + 2}`);
      params.push(input.rotateStampTo);
    }
    parts.push({
      sql: `UPDATE users SET ${sets.join(", ")} WHERE id = ?1;`,
      params: [input.ownerUserId, ...params],
    });
  }
  if (input.rotateStampTo !== undefined) {
    // Rule 4: the stamp rotation invalidates every device credential, so the
    // flip sweeps them in the same batch — unconditional, since the flip
    // issues no replacement tokens (unlike the revocation rotation above).
    parts.push({
      sql: "UPDATE devices SET refresh_token_hash = NULL, twofactor_remember_hash = NULL, updated_at = ?2 WHERE user_id = ?1;",
      params: [input.ownerUserId, input.nowUs],
    });
  }
  for (const p of pairs) {
    parts.push({
      sql: `DELETE FROM ${p.staging} WHERE ${p.user} = ?1;`,
      params: [input.ownerUserId],
    });
  }
  if (input.opId !== undefined) {
    parts.push({
      sql: "UPDATE ops SET status = 'flipped' WHERE op_id = ?1 AND user_id = ?2;",
      params: [input.opId, input.ownerUserId],
    });
  }
  parts.push(revisionBumpPart({ kind: "ids", userIds: [input.ownerUserId] }, input.nowMs));
  return sealBatch(input.guard, parts);
}

/**
 * Abort guard embedding a `policy/` permission predicate (pattern 1).
 * Fail-closed on a NULL predicate: a scalar subquery that finds no row is
 * NULL, and `NOT NULL` is NULL (no row inserted, the write commits), so the
 * fragment is wrapped in `COALESCE(..., 0)` — no permission row means the
 * batch rolls back.
 */
export function policyAbortGuardPart(fragment: PolicyPredicate): BatchPart {
  return {
    sql: `INSERT INTO abort_guard SELECT 1 WHERE NOT COALESCE((${fragment.sql}), 0);`,
    params: [...fragment.params],
  };
}

export interface OrgScopedBatchInput {
  /**
   * Typed `policy` predicate hook. Null until the A2 predicates exist (M2+):
   * the builder refuses to build rather than emit an unguarded batch.
   */
  policy: PolicyPredicateHook | null | undefined;
  action: OrgGuardAction;
  guard: StampContext;
  parts: BatchPart[];
  bump?: BumpTargets;
  nowMs: number;
}

/**
 * Org-scoped batch: stamp abort guard, `policy/` permission abort guard
 * (pattern 1, same definition as the point check), caller writes, bump.
 * Refuses to build until the A2 predicates exist.
 */
export function buildOrgScopedBatch(input: OrgScopedBatchInput): BuiltBatch {
  const hook = requirePolicyHook(input.policy, input.action);
  return sealBatch(input.guard, [
    stampAbortGuardPart(input.guard),
    policyAbortGuardPart(hook(input.action)),
    ...input.parts,
    revisionBumpPart(input.bump ?? { kind: "ids", userIds: [input.guard.userId] }, input.nowMs),
  ]);
}

export interface PersonalTarget {
  /** Table holding the row (e.g. `folders`). */
  table: string;
  /** Row id column (default `id`). */
  idColumn?: string;
  /** The row's id. */
  rowId: unknown;
  /** Owner column holding the row's user id (default `user_id`). */
  ownerColumn?: string;
}

export interface PersonalBatchInput {
  /** Required: the batch refuses to exist without it. */
  guard: StampContext;
  /**
   * Row owner. Must equal the guard subject: a guard for A cannot
   * authorize writes to B's rows (same rationale as the conditional flip).
   */
  ownerUserId: string;
  /** The row the owner check runs against. */
  target: PersonalTarget;
  /** Caller writes, each with its own `?1`-based binds. */
  parts: BatchPart[];
  /** Whom to bump; defaults to the guard subject (M1 personal scope). */
  bump?: BumpTargets;
  nowMs: number;
}

/**
 * Owner-equals-caller abort guard for one personal row (pattern 1, A2 §4.8):
 * the batch aborts unless the named row is owned by `ownerUserId`. The
 * embedded fragment is {@link personalOwnerSql} — the same definition the
 * point check compiles from — so the batch guard and the handler's point
 * check cannot disagree (A2 AZ-D2/AZ-R6).
 */
export function personalOwnerAbortGuardPart(
  ownerUserId: string,
  target: PersonalTarget,
): BatchPart {
  assertSafeIdentifier(target.table, "personal table");
  const idColumn = target.idColumn ?? "id";
  const ownerColumn = target.ownerColumn ?? "user_id";
  assertSafeIdentifier(idColumn, "personal id column");
  assertSafeIdentifier(ownerColumn, "personal owner column");
  return {
    // EXISTS is boolean by construction: no COALESCE wrapper needed, unlike
    // the nullable scalar subquery in policyAbortGuardPart.
    sql: `INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM ${target.table} WHERE ${idColumn} = ?2 AND ${personalOwnerSql(ownerColumn)});`,
    params: [...personalOwnerParams(ownerUserId), target.rowId],
  };
}

/**
 * Personal batch: stamp abort guard, owner abort guard (pattern 1, same
 * definition as the point check), caller writes, bump. The owner abort guard
 * above is the enforcement point for the *target* row: a missing or foreign
 * target row rolls the whole batch back. Caller writes in `parts` are
 * server-authored — route handlers compose them, client input never becomes
 * SQL (the same trust model as the M1 org/authenticated builders) — and
 * each carries its own owner-scoped `WHERE` composed with
 * {@link personalOwnerSql} as defense-in-depth (narrowing the write, never
 * widening it): the fragment reserves `?1` for the owner, so the owner bind
 * comes first. Refuses to build when the owner and the guard subject differ.
 */
export function buildPersonalBatch(input: PersonalBatchInput): BuiltBatch {
  if (input.ownerUserId !== input.guard.userId) {
    throw new Error("db/write: personal batch owner must equal the guard subject");
  }
  return sealBatch(input.guard, [
    stampAbortGuardPart(input.guard),
    personalOwnerAbortGuardPart(input.ownerUserId, input.target),
    ...input.parts,
    revisionBumpPart(input.bump ?? { kind: "ids", userIds: [input.guard.userId] }, input.nowMs),
  ]);
}
