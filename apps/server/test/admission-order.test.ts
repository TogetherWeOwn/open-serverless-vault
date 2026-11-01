// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 §6.1 admission order: global rate limit, then per-client rate limit,
 * then path syntax, then credentials — then the rule-1 read. A forged
 * token with a warm verify cache causes zero D1 reads, and random `kid`s
 * cannot turn the CPU-only step into D1 load.
 */
import { env } from "cloudflare:test";
import { Hono } from "hono";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { clearSubkeyCache, clearVerifySetCache, getVerifyKeys } from "../src/auth/keys";
import { base64urlEncode } from "../src/crypto/jwt";
import type { Env } from "../src/env";
import {
  checkFallbackLimit,
  clearFallbackLimits,
  clientPrefixKey,
  extractBearerToken,
  FALLBACK_MAX_WINDOWS,
  fallbackLimitCount,
} from "../src/http/admission";
import type { RouteAuthEntry } from "../src/http/route-inventory";
import { type GuardedEnv, registerRoute } from "../src/http/router";
import {
  countingDb,
  mintAccessToken,
  mintTestSigningKey,
  resetAuthDb,
  seedServerKey,
  seedValidSession,
  type TestSigningKey,
  throwingDb,
} from "./auth-helpers";

let key: TestSigningKey;
let db: D1Database;

const AUTH_ENTRY: RouteAuthEntry = { method: "GET", path: "/probe", auth: "authenticated" };
const PUBLIC_ENTRY: RouteAuthEntry = { method: "GET", path: "/open", auth: "public" };

function probeApp() {
  const app = new Hono<GuardedEnv>();
  registerRoute(app, AUTH_ENTRY, (c) => c.json({ user: c.get("auth")?.userId ?? null }));
  registerRoute(app, PUBLIC_ENTRY, (c) => c.json({ open: true }));
  registerRoute(app, { method: "GET", path: "/admin-probe", auth: "admin" }, (c) =>
    c.json({ admin: true }),
  );
  // Wildcard route: the only shape where a request both matches a route and
  // carries a non-canonical path into the guard (exact routes never do).
  registerRoute(app, { method: "GET", path: "/wild/*", auth: "authenticated" }, (c) =>
    c.json({ wild: true }),
  );
  return app;
}

interface StubLimit {
  calls: string[];
  succeed: boolean;
  binding: { limit: (options: { key: string }) => Promise<{ success: boolean }> };
}

function stubLimit(succeed: boolean): StubLimit {
  const stub: StubLimit = {
    calls: [],
    succeed,
    binding: {
      limit: async (options: { key: string }) => {
        stub.calls.push(options.key);
        return { success: stub.succeed };
      },
    },
  };
  return stub;
}

function testEnv(overrides: Record<string, unknown> = {}): Env {
  return { ...(env as unknown as Record<string, unknown>), ...overrides } as unknown as Env;
}

beforeAll(async () => {
  key = await mintTestSigningKey();
});

beforeEach(async () => {
  clearVerifySetCache();
  clearSubkeyCache();
  clearFallbackLimits();
  db = await resetAuthDb();
  await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
  await seedValidSession(db);
});

describe("rate-limit order", () => {
  it("a global refusal never consults the client limiter", async () => {
    const global = stubLimit(false);
    const client = stubLimit(true);
    const res = await probeApp().request(
      "https://example.com/probe",
      {},
      testEnv({ DB: db, RL_GLOBAL: global.binding, RL_CLIENT: client.binding }),
    );
    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: "rate_limited" });
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(global.calls).toHaveLength(1);
    expect(client.calls).toHaveLength(0);
  });

  it("a client refusal answers 429 after the global pass", async () => {
    const global = stubLimit(true);
    const client = stubLimit(false);
    const res = await probeApp().request(
      "https://example.com/probe",
      {},
      testEnv({ DB: db, RL_GLOBAL: global.binding, RL_CLIENT: client.binding }),
    );
    expect(res.status).toBe(429);
    expect(res.headers.get("Retry-After")).toBe("10");
    expect(global.calls).toHaveLength(1);
    expect(client.calls).toHaveLength(1);
  });

  it("both limits run before path syntax: a bad path still burns quota", async () => {
    const global = stubLimit(true);
    const client = stubLimit(true);
    const res = await probeApp().request(
      "https://example.com/wild/%2f",
      {},
      testEnv({ DB: db, RL_GLOBAL: global.binding, RL_CLIENT: client.binding }),
    );
    expect(res.status).toBe(400);
    expect(global.calls).toHaveLength(1);
    expect(client.calls).toHaveLength(1);
  });
});

describe("credentials after syntax", () => {
  async function authed(token: string | null, path = "/probe", query = "") {
    const headers: Record<string, string> = {};
    if (token !== null) headers.Authorization = `Bearer ${token}`;
    return probeApp().request(
      `https://example.com${path}${query}`,
      { headers },
      testEnv({ DB: db }),
    );
  }

  function liveToken() {
    return mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      origin: "https://example.com",
      nowSec: Math.floor(Date.now() / 1000),
    });
  }

  it("serves a valid token and exposes the auth context", async () => {
    const res = await authed(await liveToken());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ user: "user-1" });
  });

  it("rejects missing, malformed and non-Bearer credentials with 401", async () => {
    expect((await authed(null)).status).toBe(401);
    const app = probeApp();
    const cases: Array<[string, Record<string, string>]> = [
      ["no header", {}],
      ["empty bearer", { Authorization: "Bearer " }],
      ["basic scheme", { Authorization: "Basic dXNlcjpwYXNz" }],
      ["no scheme", { Authorization: "sometoken" }],
      ["embedded space", { Authorization: "Bearer a b" }],
    ];
    for (const [name, headers] of cases) {
      const res = await app.request("https://example.com/probe", { headers }, testEnv({ DB: db }));
      expect(res.status, name).toBe(401);
      expect(res.headers.get("WWW-Authenticate"), name).toBe("Bearer");
      expect(await res.json(), name).toEqual({ error: "unauthorized" });
    }
  });

  it("rejects a query-string token even when it is valid (no hub path here)", async () => {
    const token = await liveToken();
    const res = await authed(token, "/probe", `?access_token=${encodeURIComponent(token)}`);
    expect(res.status).toBe(401);
  });

  it("denies the admin stub with 401 even for a valid token", async () => {
    const res = await authed(await liveToken(), "/admin-probe");
    expect(res.status).toBe(401);
  });

  it("leaves public routes open with or without credentials", async () => {
    const open = await probeApp().request("https://example.com/open", {}, testEnv({ DB: db }));
    expect(open.status).toBe(200);
    const withGarbage = await probeApp().request(
      "https://example.com/open",
      { headers: { Authorization: "Bearer garbage" } },
      testEnv({ DB: db }),
    );
    expect(withGarbage.status).toBe(200);
  });
});

describe("no D1 read before the signature checks pass", () => {
  it("a syntactically bad token touches no D1 even with a cold cache", async () => {
    const app = probeApp();
    const res = await app.request(
      "https://example.com/probe",
      { headers: { Authorization: "Bearer not-a-jwt" } },
      testEnv({ DB: throwingDb() }),
    );
    expect(res.status).toBe(401);
  });

  it("CR-M1-07: an oversize Authorization header costs no D1 and no signature check", async () => {
    const global = stubLimit(true);
    const client = stubLimit(true);
    const tracked = countingDb(db);
    const verifySpy = vi.spyOn(crypto.subtle, "verify");
    try {
      const before = tracked.calls();
      const res = await probeApp().request(
        "https://example.com/probe",
        { headers: { Authorization: `Bearer ${"A".repeat(1024 * 1024)}` } },
        testEnv({ DB: tracked.db, RL_GLOBAL: global.binding, RL_CLIENT: client.binding }),
      );
      expect(res.status).toBe(401);
      expect(tracked.calls() - before).toBe(0);
      expect(verifySpy).not.toHaveBeenCalled();
      // The attempt still burned rate-limit quota.
      expect(global.calls).toHaveLength(1);
      expect(client.calls).toHaveLength(1);
    } finally {
      verifySpy.mockRestore();
    }
  });

  it("CR-M1-07: a 100 KiB JWT header segment costs no D1 and no signature check", async () => {
    const global = stubLimit(true);
    const client = stubLimit(true);
    const tracked = countingDb(db);
    const verifySpy = vi.spyOn(crypto.subtle, "verify");
    try {
      const live = await mintAccessToken({
        privateKey: key.privateKey,
        kid: key.kid,
        origin: "https://example.com",
        nowSec: Math.floor(Date.now() / 1000),
      });
      const [, body, signature] = live.split(".");
      const bigHeader = base64urlEncode(
        new TextEncoder().encode(
          JSON.stringify({ alg: "RS256", kid: key.kid, typ: "JWT", pad: "x".repeat(100 * 1024) }),
        ),
      );
      expect(`${bigHeader}.${body}.${signature}`.length).toBeGreaterThan(8192);
      const before = tracked.calls();
      const res = await probeApp().request(
        "https://example.com/probe",
        { headers: { Authorization: `Bearer ${bigHeader}.${body}.${signature}` } },
        testEnv({ DB: tracked.db, RL_GLOBAL: global.binding, RL_CLIENT: client.binding }),
      );
      expect(res.status).toBe(401);
      expect(tracked.calls() - before).toBe(0);
      expect(verifySpy).not.toHaveBeenCalled();
      expect(global.calls).toHaveLength(1);
      expect(client.calls).toHaveLength(1);
    } finally {
      verifySpy.mockRestore();
    }
  });

  it("a forged token with a warm cache causes zero D1 reads", async () => {
    // Warm with the live clock: the requests below run on `Date.now()`, and a
    // fixture-frozen warm would already be past the 60 s cache age.
    await getVerifyKeys(db, Date.now());
    const tracked = countingDb(db);
    const other = await mintTestSigningKey();
    const forged = await mintAccessToken({
      privateKey: other.privateKey,
      kid: key.kid,
      origin: "https://example.com",
      nowSec: Math.floor(Date.now() / 1000),
    });
    const app = probeApp();
    const before = tracked.calls();
    const res = await app.request(
      "https://example.com/probe",
      { headers: { Authorization: `Bearer ${forged}` } },
      testEnv({ DB: tracked.db }),
    );
    expect(res.status).toBe(401);
    expect(tracked.calls()).toBe(before);
  });

  it("a flood of unknown kids costs at most one early refresh", async () => {
    await getVerifyKeys(db, Date.now());
    const tracked = countingDb(db);
    const before = tracked.calls();
    const app = probeApp();
    for (let i = 0; i < 8; i++) {
      const other = await mintTestSigningKey();
      const token = await mintAccessToken({
        privateKey: other.privateKey,
        kid: other.kid,
        origin: "https://example.com",
        nowSec: Math.floor(Date.now() / 1000),
      });
      const res = await app.request(
        "https://example.com/probe",
        { headers: { Authorization: `Bearer ${token}` } },
        testEnv({ DB: tracked.db }),
      );
      expect(res.status).toBe(401);
    }
    expect(tracked.calls() - before).toBeLessThanOrEqual(1);
  });

  it("concurrent unknown kids share a single early refresh", async () => {
    await getVerifyKeys(db, Date.now());
    const tracked = countingDb(db);
    const app = probeApp();
    // Mint first: only the requests race, so all eight overlap in flight.
    const tokens: string[] = [];
    for (let i = 0; i < 8; i++) {
      const other = await mintTestSigningKey();
      tokens.push(
        await mintAccessToken({
          privateKey: other.privateKey,
          kid: other.kid,
          origin: "https://example.com",
          nowSec: Math.floor(Date.now() / 1000),
        }),
      );
    }
    const before = tracked.calls();
    const results = await Promise.all(
      tokens.map((token) =>
        app.request(
          "https://example.com/probe",
          { headers: { Authorization: `Bearer ${token}` } },
          testEnv({ DB: tracked.db }),
        ),
      ),
    );
    for (const res of results) expect(res.status).toBe(401);
    expect(tracked.calls() - before).toBeLessThanOrEqual(1);
  });
});

describe("client keying and bearer parsing", () => {
  it("keys IPv4 by /32 and IPv6 by /64", () => {
    expect(clientPrefixKey("203.0.113.7")).toBe("v4:203.0.113.7");
    expect(clientPrefixKey("2001:db8:abcd:12::1")).toBe("v6:2001:db8:abcd:12");
    expect(clientPrefixKey("2001:0DB8:ABCD:0012:0000:0000:0000:0001")).toBe("v6:2001:db8:abcd:12");
    expect(clientPrefixKey("::1")).toBe("v6:0:0:0:0");
    expect(clientPrefixKey("::ffff:203.0.113.7")).toBe("v6:0:0:0:0");
    expect(clientPrefixKey(null)).toBe("unknown");
    expect(clientPrefixKey("")).toBe("unknown");
    expect(clientPrefixKey("not-an-ip")).toBe("v4:not-an-ip");
    expect(clientPrefixKey("2001:::1")).toBe("unknown");
  });

  it("extracts only well-formed Bearer tokens", () => {
    expect(extractBearerToken(null)).toBeNull();
    expect(extractBearerToken("Basic abc")).toBeNull();
    expect(extractBearerToken("Bearer")).toBeNull();
    expect(extractBearerToken("bearer tok123")).toBe("tok123");
    expect(extractBearerToken("Bearer tok123")).toBe("tok123");
    expect(extractBearerToken("Bearer a b")).toBeNull();
  });

  it("falls back to a same-process window when bindings are absent", () => {
    clearFallbackLimits();
    const now = Date.now();
    for (let i = 0; i < 100; i++) expect(checkFallbackLimit("k", now, 100, 10_000)).toBe(true);
    expect(checkFallbackLimit("k", now, 100, 10_000)).toBe(false);
    expect(checkFallbackLimit("k", now + 10_001, 100, 10_000)).toBe(true);
  });

  it("evicts expired fallback windows instead of retaining them", () => {
    clearFallbackLimits();
    const now = Date.now();
    for (let i = 0; i < FALLBACK_MAX_WINDOWS + 100; i++) {
      expect(checkFallbackLimit(`gone:${i}`, now, 100, 10_000)).toBe(true);
    }
    expect(fallbackLimitCount()).toBe(FALLBACK_MAX_WINDOWS);
    // Every window above expired; the next admission sweeps them instead
    // of growing the map without bound.
    expect(checkFallbackLimit("fresh", now + 60_000, 100, 10_000)).toBe(true);
    expect(fallbackLimitCount()).toBe(1);
  });

  it("caps live fallback windows at the bound, oldest first", () => {
    clearFallbackLimits();
    const now = Date.now();
    for (let i = 0; i < FALLBACK_MAX_WINDOWS + 50; i++) {
      expect(checkFallbackLimit(`live:${i}`, now, 100, 10_000)).toBe(true);
    }
    expect(fallbackLimitCount()).toBe(FALLBACK_MAX_WINDOWS);
  });
});
