// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Personal-vault authorization: owner-equals-caller (A2 §4.8, AZ-R16) with
 * the deny-shape table (§3.9, AZ-D14 working value).
 *
 * Decision paths compile to the M1 guarded-batch predicates: the point
 * check below and the SQL owner fragment are one definition — batch
 * builders in `db/` embed the fragment as the write guard, so the check
 * the handler ran and the guard the batch carries cannot disagree
 * (A2 AZ-D2/AZ-R6, R6 pattern 1).
 *
 * This module is pure: no internal imports (A1 §1.3 `policy/` row — it may
 * read `db/read` only, and this file needs not even that). SQL text is
 * built with a local identifier check so the contract holds by
 * construction, whatever the lint's submodule granularity permits.
 */

/** User-scoped personal resources (A2 §4.8). */
export const PERSONAL_RESOURCES = [
  "folder",
  "device",
  "auth-request",
  "send",
  "cipher",
  "account-self",
] as const;

/** One user-scoped personal resource. */
export type PersonalResource = (typeof PERSONAL_RESOURCES)[number];

/** Personal deny kind (A2 §7, AZ-R18). */
export type PersonalDenyKind = "not_found" | "forbidden";

/**
 * Point decision for one user-scoped row (A2 AZ-R16): the stored owner must
 * be the caller. A foreign or nonexistent row is `not_found` — the two are
 * never distinguished (AZ-R18; byte-identity is asserted in N-70). There is
 * no visible-but-forbidden outcome on the owner check itself: personal
 * rows are visible only to their owner, so every cross-user reference
 * denies exactly like a missing row.
 */
export function decidePersonalOwner(
  callerUserId: string,
  storedOwnerUserId: string | null | undefined,
): "allow" | "not_found" {
  if (typeof storedOwnerUserId !== "string" || storedOwnerUserId.length === 0) return "not_found";
  return storedOwnerUserId === callerUserId ? "allow" : "not_found";
}

/**
 * Point decision for `account.self.*`: the target is the caller. These
 * routes take no user id from the client; any user id in the path or body
 * that is not the caller's is `not_found` (A2 §4.8).
 */
export function decideAccountSelf(
  callerUserId: string,
  presentedUserId: string | null | undefined,
): "allow" | "not_found" {
  if (presentedUserId === null || presentedUserId === undefined) return "allow";
  return decidePersonalOwner(callerUserId, presentedUserId);
}

/** Table/column names embedded in SQL must be static identifiers. */
const SAFE_COLUMN = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Compiled owner-equals-caller predicate for a guarded batch `WHERE` or
 * abort guard: `(column = ?1)`, bound with {@link personalOwnerParams}.
 * The `?1` slot keeps the fragment composable with the stamp binds, which
 * the batch builder prepends or carries in its own parts.
 */
export function personalOwnerSql(column: string): string {
  if (!SAFE_COLUMN.test(column)) {
    throw new Error(`policy/personal: unsafe owner column: ${JSON.stringify(column)}`);
  }
  return `${column} = ?1`;
}

/** Binds for {@link personalOwnerSql}: the caller, in the `?1` slot. */
export function personalOwnerParams(callerUserId: string): unknown[] {
  return [callerUserId];
}

/** One rendered personal deny: status plus the E1 message text. */
export interface PersonalDenyShape {
  status: 400 | 404;
  /**
   * The E1 message (e.g. `"Invalid folder"`). Routes wrap it in the E1
   * envelope when they land; this table owns the status and the text.
   */
  body: string;
}

/**
 * Parity bodies that override the kind mapping for every denial on the
 * route, foreign or nonexistent (A2 §7 route exceptions).
 */
const PARITY_BODIES: Record<string, string> = {
  folder: "Invalid folder",
  device: "No device found",
  "auth-request": "AuthRequest doesn't exist",
  send: "Send not found",
};

/**
 * Renders a personal deny per §3.9 with AZ-D14 as the working value:
 * invisible → 404, visible-but-forbidden → `forbiddenStatus`, never 403.
 * The §7 route exceptions above render 400 for both kinds.
 *
 * `forbiddenStatus` is a required parameter — not a defaulted second table
 * entry — so the owner's D-1 answer stays the one-line flip in `db/mapper`:
 * callers pass `AUTHORIZATION_GUARD_STATUS` (owned by T-1), and this table
 * never names 403 in any position.
 */
export function renderPersonalDeny(
  resource: PersonalResource,
  kind: PersonalDenyKind,
  forbiddenStatus: 400 | 404,
): PersonalDenyShape {
  const parity = PARITY_BODIES[resource];
  if (kind === "not_found") {
    if (parity !== undefined) return { status: 400, body: parity };
    return { status: 404, body: "Resource not found." };
  }
  if (parity !== undefined) return { status: 400, body: parity };
  return { status: forbiddenStatus, body: "You don't have permission to perform this action." };
}
