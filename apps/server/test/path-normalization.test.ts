// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Path normalization (AT-09): only canonical absolute paths reach a
 * route. Non-canonical shapes are rejected — with 400 when they match a
 * route and reach the guard (wildcard routes), with 404 when they match
 * nothing — and never slip past a guard.
 */
import { SELF } from "cloudflare:test";
import { Hono } from "hono";
import { beforeEach, describe, expect, it } from "vitest";
import { clearFallbackLimits } from "../src/http/admission";
import { isCanonicalPath } from "../src/http/normalize";
import { type GuardedEnv, registerRoute } from "../src/http/router";

function wildApp() {
  let handlerRuns = 0;
  const app = new Hono<GuardedEnv>();
  registerRoute(app, { method: "GET", path: "/wild/*", auth: "public" }, (c) => {
    handlerRuns += 1;
    return c.json({ wild: true });
  });
  return { app, runs: () => handlerRuns };
}

beforeEach(() => {
  clearFallbackLimits();
});

describe("isCanonicalPath", () => {
  it("accepts canonical paths", () => {
    for (const path of ["/", "/alive", "/api/ciphers/123", "/a-b_c~d"]) {
      expect(isCanonicalPath(path), path).toBe(true);
    }
  });

  it("rejects traversal, empty segments, separators and encodings", () => {
    const bad = [
      "//alive",
      "/alive/",
      "/a//b",
      "/a/./b",
      "/a/../b",
      "/..",
      "/.",
      "/a\\b",
      "/%2f",
      "/a%2fb",
      "/%2e%2e/x",
      "/a/%2e/b",
      "/a/%5c/b",
      "/a/%2F/b",
      "alive",
      "",
    ];
    for (const path of bad) {
      expect(isCanonicalPath(path), path || "(empty)").toBe(false);
    }
  });
});

describe("served behavior", () => {
  it("serves the canonical route", async () => {
    const res = await SELF.fetch("https://example.com/alive");
    expect(res.status).toBe(200);
  });

  it("never routes non-canonical paths to a handler", async () => {
    const { app, runs } = wildApp();
    // Reach the guard through a wildcard route: rejected 400, handler cold.
    const bad = ["/wild/%2f", "/wild//x", "/wild/x/"];
    for (const path of bad) {
      const res = await app.request(`https://example.com${path}`, {}, {
        DB: undefined,
        RL_GLOBAL: undefined,
        RL_CLIENT: undefined,
      } as never);
      expect(res.status, path).toBe(400);
      expect(await res.json(), path).toEqual({ error: "bad_request" });
    }
    // Traversal never even matches: the router answers 404 first.
    for (const path of ["/wild/%2e%2e/x", "/wild/../x"]) {
      const res = await app.request(`https://example.com${path}`, {}, {
        DB: undefined,
        RL_GLOBAL: undefined,
        RL_CLIENT: undefined,
      } as never);
      expect(res.status, path).toBe(404);
    }
    expect(runs()).toBe(0);
  });

  it("answers 404 for paths that match no route", async () => {
    // `/alive/` is served: a trailing slash reaches the route per the 1.37.4
    // baseline (contract OBS-02). The Worker edge strips it before routing
    // while `isCanonicalPath` above still rejects it for direct matches, so
    // the traversal and encoding guards keep their exact behaviour.
    //
    // The traversal case is double-encoded: a spec-compliant client (undici
    // under `SELF.fetch`, Cloudflare's edge, browsers) applies WHATWG URL
    // dot-segment removal to `/%2e%2e` before sending, so the worker would
    // only ever see `/` — which the placeholder vault shell serves by design.
    // `/%252e%252e` arrives at the worker as the raw `/%2e%2e` and must 404.
    for (const path of ["//alive", "/%252e%252e", "/no-such-route"]) {
      const res = await SELF.fetch(`https://example.com${path}`);
      expect(res.status, path).toBe(404);
    }
  });
});
