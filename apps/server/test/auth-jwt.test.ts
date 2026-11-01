// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Access-token verification (A3 §4.1): negatives AN-JWT-02/04/05 with
 * harness-minted tokens, the full claim contract, and the rule-1 primary
 * read. Every rejection is `{ ok: false }`; the caller answers a
 * detail-free 401.
 */
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clearSubkeyCache, clearVerifySetCache } from "../src/auth/keys";
import { type VerifyAccessTokenOptions, verifyAccessToken } from "../src/auth/verifier";
import { base64urlDecode, base64urlEncode, JwtSyntaxError } from "../src/crypto/jwt";
import {
  countingDb,
  lenientBase64urlDecode,
  mintAccessToken,
  mintTestSigningKey,
  nonCanonicalBase64url,
  resetAuthDb,
  seedServerKey,
  seedStampException,
  seedUser,
  seedValidSession,
  TEST_NOW_SEC,
  TEST_NOW_US,
  TEST_ORIGIN,
  TEST_ROUTE,
  type TestSigningKey,
  throwingDb,
} from "./auth-helpers";

let key: TestSigningKey;
let db: D1Database;

type VerifyOverrides = Partial<Omit<VerifyAccessTokenOptions, "token" | "database">>;

async function verify(token: string, overrides: VerifyOverrides = {}) {
  return verifyAccessToken({
    database: db,
    origin: TEST_ORIGIN,
    nowSec: TEST_NOW_SEC,
    route: TEST_ROUTE,
    ...overrides,
    token,
  });
}

beforeAll(async () => {
  key = await mintTestSigningKey();
});

beforeEach(async () => {
  clearVerifySetCache();
  clearSubkeyCache();
  db = await resetAuthDb();
  await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
  await seedValidSession(db);
});

describe("accept path", () => {
  it("accepts a well-formed token for a live session", async () => {
    const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid });
    const result = await verify(token);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.context).toMatchObject({
        userId: "user-1",
        deviceId: "device-1",
        email: "user@example.test",
        stamp: "stamp-1",
        clientId: "test-cli",
      });
      expect(result.context.scope).toEqual(["api"]);
    }
  });

  it("accepts email_verified false: the claim is boolean, not must-be-true", async () => {
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      claims: { email_verified: false },
    });
    expect((await verify(token)).ok).toBe(true);
  });

  it("accepts a stamp covered by a live exception row on this route", async () => {
    await seedStampException(db, {
      userId: "user-1",
      oldStamp: "rotated-stamp",
      routes: [TEST_ROUTE],
      expiresAt: TEST_NOW_US + 60_000_000,
    });
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sstamp: "rotated-stamp",
    });
    expect((await verify(token)).ok).toBe(true);
  });
});

describe("AN-JWT-02 algorithm and key confusion", () => {
  it("rejects alg none with an empty signature", async () => {
    const encoder = new TextEncoder();
    const b64 = (value: unknown) =>
      btoa(String.fromCharCode(...encoder.encode(JSON.stringify(value))))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
    const none = `${b64({ alg: "none", typ: "JWT" })}.${b64({ sub: "user-1" })}.`;
    expect((await verify(none)).ok).toBe(false);
  });

  it("rejects an HS256 header even over a valid RS256 signature", async () => {
    // The algorithm is pinned: swapping the header `alg` to HS256 must fail
    // the header check before any key or claim is consulted.
    const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid });
    const [head, body, signature] = token.split(".");
    const header = JSON.parse(new TextDecoder().decode(base64urlDecode(head ?? ""))) as Record<
      string,
      unknown
    >;
    header.alg = "HS256";
    const swapped = `${base64urlEncode(new TextEncoder().encode(JSON.stringify(header)))}.${body}.${signature}`;
    expect((await verify(swapped)).ok).toBe(false);
  });

  it("rejects a non-RS256 asymmetric alg", async () => {
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      header: { alg: "RS384" },
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects embedded jwk and jku headers", async () => {
    const jwkJson = JSON.parse(key.publicJwk) as Record<string, unknown>;
    const withJwk = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      header: { jwk: jwkJson },
    });
    const withJku = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      header: { jku: "https://keys.example.test/set.json" },
    });
    expect((await verify(withJwk)).ok).toBe(false);
    expect((await verify(withJku)).ok).toBe(false);
  });

  it("rejects an unknown kid", async () => {
    const other = await mintTestSigningKey();
    const token = await mintAccessToken({ privateKey: other.privateKey, kid: other.kid });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects garbage, truncated and wrong-shape tokens", async () => {
    for (const bad of ["", "not-a-jwt", "a.b", "a.b.c.d", "....", "%%%"]) {
      expect((await verify(bad)).ok, bad || "(empty)").toBe(false);
    }
  });
});

describe("AN-JWT-04 expiry leeway", () => {
  it("rejects exp 31 s past, accepts exp 29 s past", async () => {
    const past31 = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      claims: { exp: TEST_NOW_SEC - 31 },
    });
    const past29 = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      claims: { exp: TEST_NOW_SEC - 29 },
    });
    expect((await verify(past31)).ok).toBe(false);
    expect((await verify(past29)).ok).toBe(true);
  });

  it("rejects nbf 31 s in the future, accepts nbf 29 s out", async () => {
    const future31 = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      claims: { nbf: TEST_NOW_SEC + 31 },
    });
    const future29 = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      claims: { nbf: TEST_NOW_SEC + 29 },
    });
    expect((await verify(future31)).ok).toBe(false);
    expect((await verify(future29)).ok).toBe(true);
  });
});

describe("AN-JWT-05 signature integrity", () => {
  it("rejects a token with one flipped signature byte", async () => {
    const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid });
    const parts = token.split(".");
    const sig = [...(parts[2] ?? "")];
    sig[10] = sig[10] === "A" ? "B" : "A";
    expect((await verify(`${parts[0]}.${parts[1]}.${sig.join("")}`)).ok).toBe(false);
  });

  it("rejects a token signed by a different key under the same kid", async () => {
    const other = await mintTestSigningKey();
    const token = await mintAccessToken({ privateKey: other.privateKey, kid: key.kid });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects a non-canonical signature encoding with the same generic failure", async () => {
    const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid });
    const parts = token.split(".");
    const signature = parts[2] ?? "";
    const variant = `${parts[0]}.${parts[1]}.${nonCanonicalBase64url(signature)}`;
    expect(variant).not.toBe(token);
    // Same 256 bytes under a lenient decoder: an RS256 signature leaves 4
    // spare bits, so each token has 16 string forms that must all fail.
    expect(lenientBase64urlDecode(variant.split(".")[2] ?? "")).toEqual(
      lenientBase64urlDecode(signature),
    );
    expect((await verify(variant)).ok).toBe(false);
  });
});

describe("canonical base64url", () => {
  it("round-trips canonical output and refuses non-canonical forms", () => {
    const samples = [
      new Uint8Array([]),
      new Uint8Array([1]),
      new Uint8Array([1, 2]),
      new Uint8Array([1, 2, 3]),
      crypto.getRandomValues(new Uint8Array(64)),
      crypto.getRandomValues(new Uint8Array(256)),
    ];
    for (const bytes of samples) {
      const encoded = base64urlEncode(bytes);
      expect(base64urlDecode(encoded)).toEqual(bytes);
      // Lengths that are a multiple of 4 carry no spare bits; every other
      // length has a non-canonical twin the decoder must refuse.
      if (encoded.length % 4 !== 0) {
        const variant = nonCanonicalBase64url(encoded);
        expect(variant).not.toBe(encoded);
        expect(lenientBase64urlDecode(variant)).toEqual(bytes);
        expect(() => base64urlDecode(variant)).toThrow(JwtSyntaxError);
      }
    }
  });
});

describe("claim contract", () => {
  const claimCases: Array<[string, Record<string, unknown>]> = [
    ["wrong aud", { aud: "osv-refresh" }],
    ["missing aud", { aud: undefined }],
    ["wrong iss suffix", { iss: `${TEST_ORIGIN}|refresh` }],
    ["wrong iss origin", { iss: "https://evil.example.test|login" }],
    ["missing sub", { sub: undefined }],
    ["premium false", { premium: false }],
    ["missing name", { name: undefined }],
    ["missing email", { email: undefined }],
    ["email_verified non-boolean", { email_verified: "yes" }],
    ["missing sstamp", { sstamp: undefined }],
    ["missing device", { device: undefined }],
    ["missing devicetype", { devicetype: undefined }],
    ["missing client_id", { client_id: undefined }],
    ["scope not an array", { scope: "api" }],
    ["scope with non-string", { scope: ["api", 7] }],
    ["amr not Application", { amr: ["Password"] }],
    ["amr with extra method", { amr: ["Application", "Password"] }],
    ["missing iat", { iat: undefined }],
    ["missing jti", { jti: undefined }],
    ["non-numeric exp", { exp: "tomorrow" }],
  ];

  for (const [name, claims] of claimCases) {
    it(`rejects: ${name}`, async () => {
      const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid, claims });
      expect((await verify(token)).ok).toBe(false);
    });
  }
});

describe("rule 1 on the primary", () => {
  it("rejects an unknown user", async () => {
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sub: "no-such-user",
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects a disabled user", async () => {
    await db.prepare("UPDATE users SET enabled = 0 WHERE id = 'user-1';").run();
    const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects an unknown device row", async () => {
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      device: "no-such-device",
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects a stamp mismatch with no exception", async () => {
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sstamp: "stale-stamp",
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects an expired exception row", async () => {
    await seedStampException(db, {
      userId: "user-1",
      oldStamp: "rotated-stamp",
      routes: [TEST_ROUTE],
      expiresAt: TEST_NOW_US - 1,
    });
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sstamp: "rotated-stamp",
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects an exception row that does not list this route", async () => {
    await seedStampException(db, {
      userId: "user-1",
      oldStamp: "rotated-stamp",
      routes: ["other_route"],
      expiresAt: TEST_NOW_US + 60_000_000,
    });
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sstamp: "rotated-stamp",
    });
    expect((await verify(token)).ok).toBe(false);
  });

  it("rejects an exception row for another user", async () => {
    await seedUser(db, { userId: "user-2", email: "second@example.test" });
    await seedStampException(db, {
      userId: "user-2",
      oldStamp: "rotated-stamp",
      routes: [TEST_ROUTE],
      expiresAt: TEST_NOW_US + 60_000_000,
    });
    const token = await mintAccessToken({
      privateKey: key.privateKey,
      kid: key.kid,
      sstamp: "rotated-stamp",
    });
    expect((await verify(token)).ok).toBe(false);
  });
});

describe("CR-M1-08(d) hostile kids", () => {
  it("rejects traversal, quote, NUL and off-shape kids with no D1 read", async () => {
    const hostile = [
      "../etc/passwd",
      "../../kid",
      "..\\..\\kid",
      "a'b\"c",
      "a\u0000b",
      "",
      "NOT-HEX-AT-ALL",
      "ABCDEF0123456789",
      `${key.kid}x`,
    ];
    for (const kid of hostile) {
      const token = await mintAccessToken({ privateKey: key.privateKey, kid });
      // `throwingDb` explodes on any statement: passing the call proves the
      // rejection is CPU-only, before any key lookup.
      const result = await verifyAccessToken({
        database: throwingDb(),
        origin: TEST_ORIGIN,
        nowSec: TEST_NOW_SEC,
        route: TEST_ROUTE,
        token,
      });
      expect(result.ok, JSON.stringify(kid)).toBe(false);
    }
  });
});

describe("CR-M1-08(e) claim failures cost zero D1 reads", () => {
  it("a valid signature with bad exp, nbf, iss or aud never touches D1", async () => {
    const cases: Array<[string, Record<string, unknown>]> = [
      ["expired", { exp: TEST_NOW_SEC - 3600 }],
      ["nbf in the future", { nbf: TEST_NOW_SEC + 3600 }],
      ["wrong iss origin", { iss: "https://evil.example.test|login" }],
      ["wrong aud", { aud: "osv-refresh" }],
    ];
    for (const [name, claims] of cases) {
      const tracked = countingDb(db);
      const token = await mintAccessToken({ privateKey: key.privateKey, kid: key.kid, claims });
      const before = tracked.calls();
      const result = await verifyAccessToken({
        database: tracked.db,
        origin: TEST_ORIGIN,
        nowSec: TEST_NOW_SEC,
        route: TEST_ROUTE,
        token,
      });
      expect(result.ok, name).toBe(false);
      expect(tracked.calls() - before, name).toBe(0);
    }
  });
});
