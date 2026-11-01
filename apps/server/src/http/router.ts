// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deny-by-default route registration (R6 §6.1).
 *
 * This is the only way to serve a route: every handler is registered
 * behind the admission guard for its inventoried auth class, so a route
 * cannot be added without a guard and an unlisted path is never served
 * (the app-level `notFound` answers those). Registering per route with
 * `app.on` (not `app.use('*')`) keeps `app.routes` exactly the served
 * routes, which is what the inventory test asserts.
 */
import type { Handler, Hono } from "hono";
import type { AuthContext } from "../auth/verifier";
import type { Env } from "../env";
import { admissionGuard } from "./admission";
import type { RouteAuthEntry } from "./route-inventory";

/** Request env for guarded routes: bindings plus the verified auth context. */
export interface GuardedEnv {
  Bindings: Env;
  Variables: { auth?: AuthContext };
}

/**
 * Serve one inventoried route behind its admission guard. Throws at
 * startup when the entry has no handler — fail closed, never serve bare.
 */
export function registerRoute(
  app: Hono<GuardedEnv>,
  entry: RouteAuthEntry,
  handler: Handler<GuardedEnv>,
): void {
  app.on(entry.method, entry.path, admissionGuard(entry), handler);
}
