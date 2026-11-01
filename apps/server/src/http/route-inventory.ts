// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Route-auth inventory: every route the Worker serves, with the auth class
 * that guards it (deny-by-default router; each route accepts exactly one
 * token kind).
 *
 * The inventory test (`test/route-inventory.test.ts`) always checks that
 * every entry here is served by the router with a matching guard, and — once
 * {@link INVENTORY_STRICT} is true — that every route the router serves is
 * listed here. The authentication framework card adds the authenticated
 * routes and flips the flag; until then the inventory covers the scaffold
 * router and the flag stays false.
 */

export const AUTH_CLASSES = ["public", "authenticated", "admin"] as const;

/** Auth class guarding one route. Extended with per-kind classes when auth lands. */
export type AuthClass = (typeof AUTH_CLASSES)[number];

export interface RouteAuthEntry {
  method: string;
  path: string;
  auth: AuthClass;
}

/** The full route inventory. One entry per served route. */
export const ROUTE_INVENTORY: readonly RouteAuthEntry[] = [
  { method: "GET", path: "/alive", auth: "public" },
  { method: "GET", path: "/admin/setup", auth: "public" },
  { method: "POST", path: "/admin/setup", auth: "public" },
  { method: "GET", path: "/admin/login", auth: "public" },
  { method: "POST", path: "/admin/api/login", auth: "public" },
  { method: "GET", path: "/admin", auth: "admin" },
  { method: "GET", path: "/admin/api/session", auth: "admin" },
  { method: "POST", path: "/admin/api/session/keepalive", auth: "admin" },
  { method: "POST", path: "/admin/api/signout", auth: "admin" },
  { method: "GET", path: "/admin/api/diagnostics", auth: "admin" },
  { method: "GET", path: "/admin/app.js", auth: "public" },
  { method: "GET", path: "/admin/styles.css", auth: "public" },
];

/**
 * Completeness gate. `false` while only the scaffold router exists: the test
 * verifies listed routes but tolerates unlisted ones. The authentication
 * framework card flips this to `true` and nothing else changes.
 */
export const INVENTORY_STRICT = false;
