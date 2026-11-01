// SPDX-License-Identifier: AGPL-3.0-or-later
// Route auth-class inventory test: every served route declares its guard,
// and every declared route is served with a matching guard. The completeness
// direction (every served route is declared) activates when INVENTORY_STRICT
// flips true with the authentication framework; nothing else changes.
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app";
import { AUTH_CLASSES, INVENTORY_STRICT, ROUTE_INVENTORY } from "../src/http/route-inventory";

const key = (method: string, path: string) => `${method} ${path}`;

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
      if (entry.auth === "public") {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: entry.method,
        });
        expect(res.status, `${k} is public but not reachable`).toBeLessThan(400);
      } else {
        const res = await SELF.fetch(`https://example.com${entry.path}`, {
          method: entry.method,
        });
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
