// SPDX-License-Identifier: AGPL-3.0-or-later
// Route auth-class inventory test: every served route declares its guard,
// and every declared route is served with a matching guard. The completeness
// direction (every served route is declared) activates when INVENTORY_STRICT
// flips true with the authentication framework; nothing else changes.
import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import migration0001 from "../migrations/0001_initial.sql?raw";
import migration0002 from "../migrations/0002_admin_audit.sql?raw";
import { createApp } from "../src/app";
import type { Env } from "../src/env";
import { AUTH_CLASSES, INVENTORY_STRICT, ROUTE_INVENTORY } from "../src/http/route-inventory";
import { applySqlScript } from "./migrations/harness";

const key = (method: string, path: string) => `${method} ${path}`;

// The admin probes read D1, so the SELF worker needs the schema. Probes
// write nothing (refusals land before any write; GETs are read-only).
beforeAll(async () => {
  await applySqlScript((env as Env).DB, migration0001);
  await applySqlScript((env as Env).DB, migration0002);
});

describe("route auth inventory", () => {
  it("declares a known auth class exactly once per route", () => {
    const seen = new Set<string>();
    for (const entry of ROUTE_INVENTORY) {
      expect([...AUTH_CLASSES] as string[]).toContain(entry.auth);
      const k = key(entry.method, entry.path);
      expect(seen.has(k), `duplicate inventory entry: ${k}`).toBe(false);
      seen.add(k);
    }
  });

  it("serves every inventoried route with its declared guard", async () => {
    const app = createApp();
    const served = new Set(app.routes.map((r) => key(r.method, r.path)));
    for (const entry of ROUTE_INVENTORY) {
      const k = key(entry.method, entry.path);
      expect(served.has(k), `inventoried route not served: ${k}`).toBe(true);
      // `ALL` is not a fetchable method: probe the wildcard with GET, which
      // the `ALL` route also serves.
      const probeMethod = entry.method === "ALL" ? "GET" : entry.method;
      if (entry.auth === "public") {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: probeMethod,
          redirect: "manual",
        });
        // A bare probe carries no Origin, so state-gated public routes
        // answer with their documented guard (403 admission, 404 S7) rather
        // than 2xx. Anything below 500 proves the route is served.
        expect(res.status, `${k} is public but not served`).toBeLessThan(500);
      } else {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: probeMethod,
          redirect: "manual",
        });
        // Unauthenticated callers never reach an admin handler: the
        // admission guard refuses with 401 (403 stays possible for future
        // rule-1 denials). Anything else means the guard is missing.
        expect(
          [401, 403].includes(res.status),
          `${k} declares ${entry.auth} but answers ${res.status} unauthenticated`,
        ).toBe(true);
      }
    }
  });

  it("serves no uninventoried route once strict", () => {
    const app = createApp();
    const declared = new Set(ROUTE_INVENTORY.map((e) => key(e.method, e.path)));
    const unlisted = app.routes.map((r) => key(r.method, r.path)).filter((k) => !declared.has(k));
    if (!INVENTORY_STRICT) {
      if (unlisted.length > 0)
        console.warn(`unlisted routes (tolerated until strict): ${unlisted.join(", ")}`);
      return;
    }
    expect(unlisted, `uninventoried routes served while strict: ${unlisted.join(", ")}`).toEqual(
      [],
    );
  });
});
