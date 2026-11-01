// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin route wiring (Hono only). Every handler lives in
 * `auth/admin-flows.ts`; this module maps paths to handlers and serves the
 * static admin bundle (`auth/admin-ui/`). It reads no binding and runs no
 * domain logic, so the `http/` layer never touches the database directly
 * (A1 §1.3). Served paths are declared in `route-inventory.ts`.
 */

import type { Hono } from "hono";
import {
  adminHeaders,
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
import { APP_JS } from "../auth/admin-ui/app-js";
import { STYLES_CSS } from "../auth/admin-ui/styles";
import type { Env } from "../env";

export function registerAdminRoutes(app: Hono<{ Bindings: Env }>): void {
  app.get("/admin/app.js", (c) => {
    return c.body(APP_JS, 200, {
      ...adminHeaders(),
      "Content-Type": "text/javascript; charset=utf-8",
    });
  });

  app.get("/admin/styles.css", (c) => {
    return c.body(STYLES_CSS, 200, {
      ...adminHeaders(),
      "Content-Type": "text/css; charset=utf-8",
    });
  });

  app.get("/admin/setup", (c) => handleSetupGet(c, c.env as Env));
  app.post("/admin/setup", (c) => handleSetupPost(c, c.env as Env));
  // SI-06: every `/admin/setup*` path answers the byte-identical S7 404
  // (with the admin CSP), not the generic no-CSP `notFound`.
  app.all("/admin/setup/*", (c) => adminSetupWildcard(c));
  app.put("/admin/setup", (c) => adminSetupWildcard(c));
  app.patch("/admin/setup", (c) => adminSetupWildcard(c));
  app.delete("/admin/setup", (c) => adminSetupWildcard(c));
  app.options("/admin/setup", (c) => adminSetupWildcard(c));

  app.get("/admin/login", (c) => handleLoginGet(c, c.env as Env));
  app.post("/admin/api/login", (c) => handleLoginPost(c, c.env as Env));

  app.get("/admin", (c) => handleAdminGet(c, c.env as Env));
  app.get("/admin/api/session", (c) => handleSessionGet(c, c.env as Env));
  app.post("/admin/api/session/keepalive", (c) => handleKeepalivePost(c, c.env as Env));
  app.post("/admin/api/signout", (c) => handleSignoutPost(c, c.env as Env));
  app.get("/admin/api/diagnostics", (c) => handleDiagnosticsGet(c, c.env as Env));
}
