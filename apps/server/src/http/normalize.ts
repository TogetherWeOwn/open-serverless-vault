// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Request-path normalization (admission step 3, AT-09).
 *
 * Only canonical absolute paths reach a route: no empty segments, no `.`
 * or `..` segments, no trailing slash (except the root), no backslashes,
 * and no percent-encoded `/`, `.` or `\` — encoded or decoded, `//` and
 * `/a/../b` must never collapse onto a route the router did not declare.
 * Anything else is rejected with 400 before authentication runs, so a
 * non-canonical path can never slip past a guard.
 */

/** Non-canonical shapes: traversal, empty segments, separators, encodings. */
const NON_CANONICAL = /(^|\/)\.\.(\/|$)|(^|\/)\.(\/|$)|\/\/|\\|%2f|%2e|%5c/i;

/**
 * Whether the raw request pathname is canonical and routable. The root
 * path `/` is canonical; every other path must not end in `/`.
 */
export function isCanonicalPath(pathname: string): boolean {
  if (!pathname.startsWith("/")) return false;
  if (pathname.length > 1 && pathname.endsWith("/")) return false;
  return !NON_CANONICAL.test(pathname);
}
