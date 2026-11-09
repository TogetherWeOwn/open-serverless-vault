// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin route handlers keyed by inventoried route (Hono only).
 *
 * This module maps the auth flows and read-only HTTP diagnostics from
 * `"<METHOD> <path>"` to a `Handler<GuardedEnv>` for the shell (`app.ts`),
 * which serves each one through `registerRoute` behind its inventoried auth
 * class. It reads no binding and runs no domain logic, so the `http/` layer
 * never touches the database directly (A1 §1.3). Served paths are declared
 * in `route-inventory.ts`.
 */

import type { Handler } from "hono";
import {
  type AdminSite,
  adminSetupWildcard,
  handleAdminGet,
  handleDiagnosticsGet,
  handleKeepalivePost,
  handleLoginGet,
  handleLoginPost,
  handleSessionGet,
  handleSetupGet,
  handleSetupPost,
  handleSignoutPost,
} from "../auth/admin-flows";
import { adminHeaders } from "../auth/admin-guard";
import { APP_JS } from "../auth/admin-ui/app-js";
import { STYLES_CSS } from "../auth/admin-ui/styles";
import type { Env } from "../env";
import { parseDomainVar } from "../services/config";
import { adminConfigHandlers } from "./admin-config-routes";
import { handleErrorPagesGet } from "./admin-error-pages";
import type { GuardedEnv } from "./router";

// biome-ignore lint/suspicious/noExplicitAny: handler contexts vary by route.
type AnyHandler = (c: any, env: Env, site: AdminSite | null) => Response | Promise<Response>;

/**
 * The serving site from `DOMAIN`: its origin (scheme, host and port, what a
 * same-origin browser sends as `Origin`) and its path prefix. Null when
 * `DOMAIN` is invalid, so the handlers' Origin checks fail closed.
 */
function adminSite(env: Env): AdminSite | null {
  try {
    const { origin, basePath } = parseDomainVar(env.DOMAIN);
    return { origin, basePath };
  } catch {
    return null;
  }
}

function wrap(fn: AnyHandler): Handler<GuardedEnv> {
  return (c) => {
    const env = c.env as Env;
    return fn(c, env, adminSite(env));
  };
}

function staticAsset(body: string, contentType: string): Handler<GuardedEnv> {
  return (c) => {
    return c.body(body, 200, {
      ...adminHeaders(),
      "Content-Type": contentType,
    });
  };
}

/** Admin handlers by inventoried route. One entry per served admin route. */
export const ADMIN_HANDLERS: Record<string, Handler<GuardedEnv> | undefined> = {
  ...adminConfigHandlers(adminSite),
  "GET /admin/app.js": staticAsset(APP_JS, "text/javascript; charset=utf-8"),
  "GET /admin/styles.css": staticAsset(STYLES_CSS, "text/css; charset=utf-8"),

  "GET /admin/setup": wrap(handleSetupGet),
  "POST /admin/setup": wrap(handleSetupPost),
  // SI-06: every `/admin/setup*` path that is not the setup route itself
  // answers the byte-identical S7 404 (with the admin CSP), not the generic
  // `notFound`. Non-canonical shapes never reach these: admission step 3
  // rejects them with its generic 400 first, identically in every state.
  "ALL /admin/setup/*": wrap(adminSetupWildcard),
  "PUT /admin/setup": wrap(adminSetupWildcard),
  "PATCH /admin/setup": wrap(adminSetupWildcard),
  "DELETE /admin/setup": wrap(adminSetupWildcard),
  "OPTIONS /admin/setup": wrap(adminSetupWildcard),

  "GET /admin/login": wrap(handleLoginGet),
  "POST /admin/api/login": wrap(handleLoginPost),

  "GET /admin": wrap(handleAdminGet),
  "GET /admin/api/session": wrap(handleSessionGet),
  "POST /admin/api/session/keepalive": wrap(handleKeepalivePost),
  "POST /admin/api/signout": wrap(handleSignoutPost),
  "GET /admin/api/diagnostics": wrap(handleDiagnosticsGet),
  "GET /admin/api/diagnostics/error-pages": handleErrorPagesGet,
};
