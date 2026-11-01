// SPDX-License-Identifier: AGPL-3.0-or-later
// The Worker shell: Hono app. Feature routes mount here on their own cards,
// each one through `registerRoute` behind its inventoried auth class.

import type { Handler } from "hono";
import { Hono } from "hono";
import { ADMIN_HANDLERS } from "./http/admin-routes";
import {
  aliveHandler,
  apiAliveHandler,
  apiAliveOptionsHandler,
  apiConfigHandler,
  apiConfigOptionsHandler,
  apiNowHandler,
  apiNowOptionsHandler,
  apiVersionHandler,
  apiVersionOptionsHandler,
  appIdHandler,
  appleAssociationHandler,
  indexRedirectHandler,
  notFoundHandler,
  onErrorHandler,
  vaultRootHandler,
} from "./http/first-contact";
import { ROUTE_INVENTORY } from "./http/route-inventory";
import { type GuardedEnv, registerRoute } from "./http/router";

// HEAD entries map to the GET handlers: Hono serves HEAD on the GET route,
// and the handlers branch to the bodiless answer themselves.
const HANDLERS: Record<string, Handler<GuardedEnv> | undefined> = {
  "GET /alive": aliveHandler,
  "HEAD /alive": aliveHandler,
  "GET /api/alive": apiAliveHandler,
  "OPTIONS /api/alive": apiAliveOptionsHandler,
  "GET /api/now": apiNowHandler,
  "OPTIONS /api/now": apiNowOptionsHandler,
  "GET /api/version": apiVersionHandler,
  "OPTIONS /api/version": apiVersionOptionsHandler,
  "GET /api/config": apiConfigHandler,
  "OPTIONS /api/config": apiConfigOptionsHandler,
  "GET /": vaultRootHandler,
  "HEAD /": vaultRootHandler,
  "GET /index.html": indexRedirectHandler,
  "GET /app-id.json": appIdHandler,
  "GET /.well-known/apple-app-site-association": appleAssociationHandler,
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

  app.notFound((c) => notFoundHandler(c));
  app.onError((err, c) => onErrorHandler(err, c));

  return app;
}

export type App = ReturnType<typeof createApp>;
