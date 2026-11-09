// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Route-auth inventory: every route the Worker serves, with the auth class
 * that guards it (deny-by-default router; each route accepts exactly one
 * token kind).
 *
 * The inventory test (`test/route-inventory.test.ts`) always checks that
 * every entry here is served by the router with a matching guard, and —
 * since {@link INVENTORY_STRICT} is true — that every route the router
 * serves is listed here.
 */

export const AUTH_CLASSES = ["public", "authenticated", "admin"] as const;

/** Auth class guarding one route. Extended with per-kind classes when auth lands. */
export type AuthClass = (typeof AUTH_CLASSES)[number];

export interface RouteAuthEntry {
  method: string;
  path: string;
  auth: AuthClass;
}

/**
 * The full route inventory. One entry per served route: the client
 * first-contact slice (M1-9) plus the admin slice (M1-10); authenticated
 * routes land with their own cards.
 */
export const ROUTE_INVENTORY: readonly RouteAuthEntry[] = [
  { method: "GET", path: "/alive", auth: "public" },
  { method: "HEAD", path: "/alive", auth: "public" },
  { method: "GET", path: "/api/alive", auth: "public" },
  { method: "OPTIONS", path: "/api/alive", auth: "public" },
  { method: "GET", path: "/api/now", auth: "public" },
  { method: "OPTIONS", path: "/api/now", auth: "public" },
  { method: "GET", path: "/api/version", auth: "public" },
  { method: "OPTIONS", path: "/api/version", auth: "public" },
  { method: "GET", path: "/api/config", auth: "public" },
  { method: "OPTIONS", path: "/api/config", auth: "public" },
  { method: "GET", path: "/", auth: "public" },
  { method: "HEAD", path: "/", auth: "public" },
  { method: "GET", path: "/index.html", auth: "public" },
  { method: "GET", path: "/app-id.json", auth: "public" },
  { method: "GET", path: "/.well-known/apple-app-site-association", auth: "public" },
  { method: "GET", path: "/admin/setup", auth: "public" },
  { method: "POST", path: "/admin/setup", auth: "public" },
  // SI-06 404s: every extra `/admin/setup*` shape the router serves.
  // Non-canonical paths never reach these entries — admission step 3
  // rejects them with its generic 400 first, identically in every state.
  { method: "ALL", path: "/admin/setup/*", auth: "public" },
  { method: "PUT", path: "/admin/setup", auth: "public" },
  { method: "PATCH", path: "/admin/setup", auth: "public" },
  { method: "DELETE", path: "/admin/setup", auth: "public" },
  { method: "OPTIONS", path: "/admin/setup", auth: "public" },
  { method: "GET", path: "/admin/login", auth: "public" },
  { method: "POST", path: "/admin/api/login", auth: "public" },
  { method: "GET", path: "/admin", auth: "admin" },
  { method: "GET", path: "/admin/api/session", auth: "admin" },
  { method: "POST", path: "/admin/api/session/keepalive", auth: "admin" },
  { method: "POST", path: "/admin/api/signout", auth: "admin" },
  { method: "GET", path: "/admin/api/diagnostics", auth: "admin" },
  { method: "GET", path: "/admin/api/config/sections/:section", auth: "admin" },
  { method: "PUT", path: "/admin/api/config/sections/:section", auth: "admin" },
  { method: "POST", path: "/admin/api/config/sections/:section/reset", auth: "admin" },
  { method: "GET", path: "/admin/api/diagnostics/error-pages", auth: "admin" },
  { method: "GET", path: "/admin/app.js", auth: "public" },
  { method: "GET", path: "/admin/styles.css", auth: "public" },
];

/**
 * Completeness gate. `true` since the authentication framework landed: the
 * test verifies listed routes and rejects any served route the inventory
 * does not declare. Every route is registered through `registerRoute`,
 * which is the only way to serve one.
 */
export const INVENTORY_STRICT = true;
