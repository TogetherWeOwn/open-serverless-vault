// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Revision bumps (ADR-003 §3.1–§3.2, R6 pattern 3).
 *
 * Account revision `R(u)` lives in `users.revision_ms` and is strictly
 * increasing. The decided monotonic rule is
 * `revision_ms = MAX(now_ms, revision_ms + 1)`, so two changes in the same
 * millisecond, or a clock step backwards, still produce a new value. The
 * bump is part of the write batch, so a client can never see a new `R(u)`
 * before the data, nor the data without a new `R(u)` (R6 pattern 3).
 *
 * The affected-user set is computed inside the batch: either an explicit id
 * list (M1 personal scope) or a subquery over memberships/collections/groups
 * on the same snapshot (ADR-003 §3.2; the subquery form is how org writes
 * keep a concurrent membership change fully before or fully after the bump).
 */

import type { BatchPart } from "./guards";

/** Whom the bump applies to: explicit ids, or a snapshot subquery. */
export type BumpTargets =
  | { kind: "ids"; userIds: string[] }
  | { kind: "subquery"; sql: string; params: unknown[] };

/**
 * `revision_ms = MAX(now_ms, revision_ms + 1)` as an `UPDATE` fragment.
 * Consumes `?1` for `now_ms`; id-list binds continue at `?2`.
 */
export function revisionBumpPart(targets: BumpTargets, nowMs: number): BatchPart {
  if (!Number.isInteger(nowMs) || nowMs < 0) {
    throw new Error(`db/write: nowMs must be a non-negative integer, got ${nowMs}`);
  }
  if (targets.kind === "ids") {
    if (targets.userIds.length === 0) {
      throw new Error("db/write: revision bump needs at least one user id");
    }
    const holes = targets.userIds.map((_, i) => `?${i + 2}`).join(", ");
    return {
      sql: `UPDATE users SET revision_ms = MAX(?1, revision_ms + 1) WHERE id IN (${holes});`,
      params: [nowMs, ...targets.userIds],
    };
  }
  return {
    // The subquery carries its own ?-numbering: shift it past our ?1.
    sql: `UPDATE users SET revision_ms = MAX(?1, revision_ms + 1) WHERE id IN (${shiftPlaceholders(targets.sql, 1)});`,
    params: [nowMs, ...targets.params],
  };
}

/**
 * Shift every `?N` placeholder in `sql` up by `by`, so an embedded fragment
 * keeps its bind order when composed after outer binds.
 */
export function shiftPlaceholders(sql: string, by: number): string {
  if (!Number.isInteger(by) || by < 0) {
    throw new Error(`db/write: placeholder shift must be a non-negative integer, got ${by}`);
  }
  if (by === 0) return sql;
  return sql.replace(/\?(\d+)/g, (_m, n: string) => `?${Number(n) + by}`);
}
