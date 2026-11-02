// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Guard-failure re-read error mapper (R6 §2.4 patterns 1, 2 and 7,
 * A1 §6.2.1, A2 §6.5).
 *
 * When a guarded write fails — `meta.changes = 0`, or the abort-guard `CHECK`
 * error — the server re-reads on the D1 primary to decide which guard failed,
 * and maps in this precedence:
 *
 *   401 (stamp predicate false, pattern 7)
 *     → 503 (backup write freeze active and the batch is freeze-guarded)
 *     → 404/409/400 (permission, pattern 1)
 *     → 400 (optimistic concurrency, pattern 2)
 *
 * The re-read evaluates the guards in that order and returns at the first
 * failure. The freeze slot reads `system_state.write_freeze_until`; nothing
 * in M1 sets it (the freeze arrives with the backup card), so M1 batches
 * evaluate it as inactive while the precedence stays fixed.
 */

import type { StampContext } from "./guards";
import { stampExistsSql, stampParams } from "./guards";

/**
 * Status for an authorization-guard (pattern 1 permission) failure.
 *
 * **One table entry (m1-spec §3.5, answered by AZ-D14).** A visible-but-
 * forbidden denial returns this status (400); an invisible one returns 404
 * via the `missing` position above; never 403. The owner's D-1 answer landed
 * here as the working value and T-1 owns any future flip: either answer
 * stays a one-line change to this constant.
 */
export const AUTHORIZATION_GUARD_STATUS = 400 as const;

export type GuardFailureStatus = 401 | 503 | 404 | 409 | 400;

/**
 * What the primary re-read found. `target` is the permission re-read for the
 * write's target (evaluated by the caller, and by `policy/` visibility
 * predicates from M2): `missing` when the caller cannot see it or it is gone,
 * `forbidden` when it is visible but the role is too low, `conflict` when the
 * write itself conflicts (e.g. a uniqueness clash). `stale` is the pattern 2
 * optimistic-concurrency mismatch.
 *
 * Personal routes (owner-equals-caller) must derive `target` from
 * `decidePersonalOwner`/`decideAccountSelf` as `missing` for foreign or
 * absent rows — never `forbidden`: personal rows are visible only to their
 * owner, so a foreign row reported as `forbidden` would turn the 400/404
 * table entry into a cross-user distinguisher.
 */
export interface GuardReread {
  stampOk: boolean;
  freezeActive: boolean;
  target: "ok" | "missing" | "forbidden" | "conflict";
  stale: boolean;
}

/**
 * Pure precedence mapping. Order: 401 → 503 → 404/409 → 400. The `ok`
 * fallthrough (every guard holds on re-read, e.g. the row vanished between
 * the write and the re-read) returns 400 so the client resyncs and retries
 * instead of spinning on a guard that no longer fails.
 */
export function mapGuardFailureToStatus(reread: GuardReread): GuardFailureStatus {
  if (!reread.stampOk) return 401;
  if (reread.freezeActive) return 503;
  if (reread.target === "missing") return 404;
  if (reread.target === "forbidden") return AUTHORIZATION_GUARD_STATUS;
  if (reread.target === "conflict") return 409;
  return 400;
}

export interface GuardFailureContext {
  /** The guard the failed batch carried. */
  guard: StampContext;
  /** Permission re-read for the write's target (caller/`policy/` supplied). */
  target: GuardReread["target"];
  /** Whether the pattern 2 concurrency check mismatched. */
  stale: boolean;
}

/**
 * Re-reads the stamp predicate and the freeze flag on the D1 primary and
 * maps the failure. The permission inputs (`target`, `stale`) come from the
 * caller — from M2, from `policy/` point checks over facts read on P.
 */
export async function resolveGuardFailure(
  db: D1Database,
  ctx: GuardFailureContext,
): Promise<GuardFailureStatus> {
  const stampRow = await db
    .prepare(`SELECT 1 AS ok WHERE ${stampExistsSql()};`)
    .bind(...stampParams(ctx.guard))
    .first<{ ok: number }>();
  const freezeRow = await db
    .prepare("SELECT write_freeze_until AS f FROM system_state WHERE id = 1;")
    .first<{ f: number | null }>()
    .catch(() => null);
  const freezeAt = freezeRow?.f ?? null;
  return mapGuardFailureToStatus({
    stampOk: stampRow?.ok === 1,
    freezeActive: freezeAt != null && freezeAt > ctx.guard.nowUs,
    target: ctx.target,
    stale: ctx.stale,
  });
}
