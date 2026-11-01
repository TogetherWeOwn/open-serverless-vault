// SPDX-License-Identifier: AGPL-3.0-or-later
// The Worker shell: Hono app. Feature routes mount here on their own cards,
// each one through `registerRoute` behind its inventoried auth class.

import type { Handler } from "hono";
import { Hono } from "hono";
import { ADMIN_HANDLERS } from "./http/admin-routes";
import { ROUTE_INVENTORY } from "./http/route-inventory";
import { type GuardedEnv, registerRoute } from "./http/router";
import { PRODUCT } from "./product";

const HANDLERS: Record<string, Handler<GuardedEnv> | undefined> = {
  "GET /alive": (c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ status: "ok", product: PRODUCT.name });
  },
  ...ADMIN_HANDLERS,
};

export function createApp() {
  const app = new Hono<GuardedEnv>();

  for (const entry of ROUTE_INVENTORY) {
    const handler = HANDLERS[`${entry.method} ${entry.path}`];
    if (!handler) {
      throw new Error(`inventoried route has no handler: ${entry.method} ${entry.path}`);
    }
    registerRoute(app, entry, handler);
  }

  app.notFound((c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ error: "not_found" }, 404);
  });

  return app;
}

export type App = ReturnType<typeof createApp>;
