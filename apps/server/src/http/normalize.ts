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

/**
 * Worker-edge rewrite (runs in `index.ts` before routing, after the
 * `DOMAIN` prefix strip): tolerate one trailing slash on an otherwise
 * canonical path, so `/alive/` and `/api/config/` reach their routes (the
 * baseline serves both; contract OBS-01/OBS-02). Returns the path to route,
 * or `null` when `pathname` is outside `basePath` (unprefixed miss on a
 * subpath install: the edge answers 404 itself).
 *
 * Pure string surgery on the RAW path — never `new URL().pathname`, which
 * would decode `%2e` dot segments and collapse `..` before the guard sees
 * them. Anything non-canonical passes through untouched for the guard
 * (400) or the router (404); `index.ts` additionally refuses to forward a
 * rewrite whose stripped path is not canonical, so a `/vw/../...` prefix
 * strip can never smuggle a traversal past the prefix gate.
 */
export function rewriteRequestTarget(pathname: string, basePath: string): string | null {
  let path = pathname;
  if (basePath !== "") {
    if (path === basePath) {
      path = "/";
    } else if (path.startsWith(`${basePath}/`)) {
      path = path.slice(basePath.length);
    } else {
      return null;
    }
  }
  if (
    path.length > 1 &&
    path.endsWith("/") &&
    !path.includes("//") &&
    isCanonicalPath(path.slice(0, -1))
  ) {
    path = path.slice(0, -1);
  }
  return path;
}
