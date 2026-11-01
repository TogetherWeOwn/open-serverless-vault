// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Tier 2 policy vectors (A3 §8 row "Admin login"). Pure: no D1, no clock —
 * the atomic increments live in `db/admin.ts` (mirroring the delays here)
 * and refusals in `admin-flows.ts` via `evaluateThrottle`.
 */
import { describe, expect, it } from "vitest";
import {
  ceilingDelaySeconds,
  deriveSubKey,
  evaluateThrottle,
  parseRoot,
  prefixDelaySeconds,
  throttleRowKey,
} from "../../src/auth/admin-throttle";

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function root() {
  return {
    kid: "testkek1",
    text: `testkek1.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`,
  };
}

describe("parseRoot", () => {
  it("accepts kid.key and refuses every other shape", () => {
    expect(parseRoot(root().text)).not.toBe(null);
    expect(parseRoot(undefined)).toBe(null);
    expect(parseRoot("no-dot")).toBe(null);
    expect(parseRoot("TOOLONGKID.abc")).toBe(null);
    expect(parseRoot("testkek1.short")).toBe(null);
    expect(parseRoot("testkek1.!!!not-base64url!!!")).toBe(null);
  });
});

describe("sub-key and row keys", () => {
  // Known-answer vector for the HKDF-SHA256 sub-key (zero salt, label as
  // info), computed off-platform with Python hmac/hashlib and cross-checked
  // with node:crypto. Pins the C-1 WebCrypto-agreement surface: a wrong salt,
  // info framing or hash choice fails here.
  it("matches the pinned HKDF sub-key vector", async () => {
    const rootKey = { kid: "KAT", key: new Uint8Array([...Array(32).keys()]) };
    const sub = await deriveSubKey(rootKey, "auth-kek:throttle-hmac:v1");
    expect([...sub].map((b) => b.toString(16).padStart(2, "0")).join("")).toBe(
      "1c130e5d7b76f10dab246f07941a064adf3818ae842114b50fbe5e4d362b0097",
    );
  });

  it("derives a stable 32-byte key and distinct row keys", async () => {
    const parsed = parseRoot(root().text);
    if (!parsed) throw new Error("bad test root");
    const sub = await deriveSubKey(parsed, "auth-kek:throttle-hmac:v1");
    expect(sub).toHaveLength(32);
    expect(await deriveSubKey(parsed, "auth-kek:throttle-hmac:v1")).toEqual(sub);
    const a = await throttleRowKey(sub, "admin-login", "admin", "1.2.3.0/24");
    const b = await throttleRowKey(sub, "admin-login", "admin", "5.6.7.0/24");
    const g = await throttleRowKey(sub, "admin-login", "admin", "global");
    expect(a).toHaveLength(32);
    expect(a).not.toEqual(b);
    expect(a).not.toEqual(g);
  });
});

describe("prefixDelaySeconds", () => {
  it("gives 5 free failures, then 1s doubling to a 15-minute cap", () => {
    expect([0, 1, 2, 3, 4, 5].map(prefixDelaySeconds)).toEqual([0, 0, 0, 0, 0, 0]);
    expect(prefixDelaySeconds(6)).toBe(1);
    expect(prefixDelaySeconds(7)).toBe(2);
    expect(prefixDelaySeconds(8)).toBe(4);
    expect(prefixDelaySeconds(100)).toBe(900);
  });
});

describe("ceilingDelaySeconds", () => {
  it("trips at 50 failures with a 1-hour delay", () => {
    expect(ceilingDelaySeconds(49)).toBe(0);
    expect(ceilingDelaySeconds(50)).toBe(3600);
    expect(ceilingDelaySeconds(500)).toBe(3600);
  });
});

describe("evaluateThrottle", () => {
  const now = 1_000_000_000_000_000;

  it("allows untouched prefixes", () => {
    expect(evaluateThrottle(null, null, now)).toEqual({ retryAfterS: null });
  });

  it("refuses while a prefix delay runs, then releases", () => {
    const row = { count: 6, windowStart: now - 1_000_000, delayUntil: now + 1_000_000 };
    expect(evaluateThrottle(row, null, now).retryAfterS).toBe(1);
    expect(evaluateThrottle(row, null, now + 2_000_000)).toEqual({ retryAfterS: null });
  });

  it("refuses on the global ceiling and restarts rows older than 24h", () => {
    const ceiling = { count: 50, windowStart: now, delayUntil: now + 3_600_000_000 };
    expect(evaluateThrottle(null, ceiling, now).retryAfterS).toBe(3600);
    const stale = { count: 50, windowStart: now - 25 * 3_600_000_000, delayUntil: null };
    expect(evaluateThrottle(null, stale, now)).toEqual({ retryAfterS: null });
  });

  it("never hard-locks: counts keep a finite delay", () => {
    expect(prefixDelaySeconds(40)).toBe(900);
    expect(ceilingDelaySeconds(10_000)).toBe(3600);
  });
});
