// SPDX-License-Identifier: AGPL-3.0-or-later
// The Worker shell: Hono app. Feature routes mount here on their own cards.
import { Hono } from "hono";
import type { Env } from "./env";
import { registerAdminRoutes } from "./http/admin-routes";
import { PRODUCT } from "./product";

export function createApp() {
  const app = new Hono<{ Bindings: Env }>();

  registerAdminRoutes(app);

  app.get("/alive", (c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ status: "ok", product: PRODUCT.name });
  });

  app.notFound((c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ error: "not_found" }, 404);
  });

  return app;
}

export type App = ReturnType<typeof createApp>;
