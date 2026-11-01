// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Server key set (ADR-008 §§8.2–8.4.1): wrap-root parsing, wrap/unwrap
 * round-trip, lazy generation, the roll rule, and the verification cache.
 */
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  buildWrapAad,
  clearSubkeyCache,
  clearVerifySetCache,
  deriveWrapSubkey,
  ensureActiveKey,
  getVerifyKeys,
  JWT_VERIFY_GRACE_SEC,
  KEY_SETTLE_WINDOW_SEC,
  KeyUnwrapError,
  newSigningKid,
  parseWrapRoot,
  refreshVerifyKeysForUnknownKid,
  unwrapServerPrivateKey,
  WrapConfigError,
  type WrapRoot,
  wrapServerPrivateKey,
} from "../src/auth/keys";
import { base64urlDecode, base64urlEncode } from "../src/crypto/jwt";
import { readServerKeySet } from "../src/db/read";
import {
  countingDb,
  lenientBase64urlDecode,
  mintTestSigningKey,
  nonCanonicalBase64url,
  randomKid,
  resetAuthDb,
  seedServerKey,
  TEST_NOW_US,
  type TestSigningKey,
  testWrapRootValue,
} from "./auth-helpers";

let db: D1Database;
let key: TestSigningKey;
let rootValue: string;
let root: WrapRoot;

beforeAll(async () => {
  key = await mintTestSigningKey();
});

beforeEach(async () => {
  clearVerifySetCache();
  clearSubkeyCache();
  db = await resetAuthDb();
  rootValue = testWrapRootValue();
  root = parseWrapRoot(rootValue);
});

describe("wrap roots", () => {
  it("accepts root format and rejects anything else", () => {
    expect(parseWrapRoot(rootValue).kid).toBe("testwrap");
    const bad = [
      undefined,
      "",
      "no-dot-here",
      `ABCDEF12.${"A".repeat(43)}`,
      `short.${"A".repeat(43)}`,
      `toolongkid1.${"A".repeat(43)}`,
      `testwrap.${"A".repeat(42)}`,
      `testwrap.${"A".repeat(44)}`,
      `testwrap.${"!".repeat(43)}`,
      "generate-with-README-command",
    ];
    for (const value of bad) {
      expect(() => parseWrapRoot(value), String(value)).toThrow(WrapConfigError);
    }
  });

  it("round-trips a wrap and fails closed on any mismatch", async () => {
    const plaintext = crypto.getRandomValues(new Uint8Array(64));
    const sealed = await wrapServerPrivateKey(root, "signing-kid-1", plaintext);
    expect(sealed.startsWith(`v1.${root.kid}.`)).toBe(true);
    expect(await unwrapServerPrivateKey(root, "signing-kid-1", sealed)).toEqual(plaintext);

    const otherRoot = parseWrapRoot(testWrapRootValue().replace(/^testwrap/, "otheroot"));
    await expect(unwrapServerPrivateKey(otherRoot, "signing-kid-1", sealed)).rejects.toThrow(
      KeyUnwrapError,
    );
    await expect(unwrapServerPrivateKey(root, "different-kid", sealed)).rejects.toThrow(
      KeyUnwrapError,
    );
    await expect(
      unwrapServerPrivateKey(root, "signing-kid-1", `${sealed.slice(0, -2)}AB`),
    ).rejects.toThrow(KeyUnwrapError);
    await expect(unwrapServerPrivateKey(root, "signing-kid-1", "v2.x.y")).rejects.toThrow(
      KeyUnwrapError,
    );
  });

  it("refuses a non-canonical blob encoding with the generic unwrap error", async () => {
    const plaintext = crypto.getRandomValues(new Uint8Array(64));
    const sealed = await wrapServerPrivateKey(root, "signing-kid-1", plaintext);
    const dot = sealed.lastIndexOf(".");
    const payload = sealed.slice(dot + 1);
    const variant = `${sealed.slice(0, dot + 1)}${nonCanonicalBase64url(payload)}`;
    expect(variant).not.toBe(sealed);
    // Same bytes on the wire: only unused low bits differ, so a lenient
    // decoder cannot tell the two strings apart.
    expect(lenientBase64urlDecode(variant.slice(dot + 1))).toEqual(lenientBase64urlDecode(payload));
    await expect(unwrapServerPrivateKey(root, "signing-kid-1", variant)).rejects.toThrow(
      KeyUnwrapError,
    );
  });

  it("refuses a non-canonical wrap root with the generic config error", () => {
    const encoded = "A".repeat(43);
    const variant = `${"A".repeat(42)}B`;
    // Same 32-byte key under a lenient decoder: the last character's low
    // bits are unused for a 32-byte (43-char) encoding.
    expect(lenientBase64urlDecode(variant)).toEqual(lenientBase64urlDecode(encoded));
    expect(parseWrapRoot(`testwrap.${encoded}`).key).toEqual(new Uint8Array(32));
    expect(() => parseWrapRoot(`testwrap.${variant}`)).toThrow(WrapConfigError);
  });

  it("fails closed when the nonce is flipped or the tag is truncated", async () => {
    const plaintext = crypto.getRandomValues(new Uint8Array(48));
    const sealed = await wrapServerPrivateKey(root, "signing-kid-1", plaintext);
    const dot = sealed.lastIndexOf(".");
    const head = sealed.slice(0, dot + 1);
    const payload = base64urlDecode(sealed.slice(dot + 1));
    // Flip a bit in the 12-byte nonce.
    const flippedNonce = new Uint8Array(payload);
    flippedNonce[0] = (flippedNonce[0] ?? 0) ^ 1;
    await expect(
      unwrapServerPrivateKey(root, "signing-kid-1", head + base64urlEncode(flippedNonce)),
    ).rejects.toThrow(KeyUnwrapError);
    // Truncate the 16-byte tag by one byte: still long enough to parse, but
    // GCM authentication fails.
    const truncated = payload.slice(0, payload.length - 1);
    await expect(
      unwrapServerPrivateKey(root, "signing-kid-1", head + base64urlEncode(truncated)),
    ).rejects.toThrow(KeyUnwrapError);
  });

  it("uses a fresh random 96-bit nonce per wrap", async () => {
    const plaintext = crypto.getRandomValues(new Uint8Array(48));
    const first = await wrapServerPrivateKey(root, "signing-kid-1", plaintext);
    const second = await wrapServerPrivateKey(root, "signing-kid-1", plaintext);
    expect(second).not.toBe(first);
    const nonceOf = (blob: string): Uint8Array =>
      base64urlDecode(blob.slice(blob.lastIndexOf(".") + 1)).slice(0, 12);
    const nonce1 = nonceOf(first);
    const nonce2 = nonceOf(second);
    expect(nonce1).toHaveLength(12);
    expect(nonce2).toHaveLength(12);
    expect(nonce2).not.toEqual(nonce1);
    expect(await unwrapServerPrivateKey(root, "signing-kid-1", first)).toEqual(plaintext);
    expect(await unwrapServerPrivateKey(root, "signing-kid-1", second)).toEqual(plaintext);
  });

  it("refuses AAD fields that would truncate the 16-bit length", () => {
    expect(() => buildWrapAad("label", ["x".repeat(65536)])).toThrow();
    expect(buildWrapAad("label", ["x".repeat(65535)]).length).toBeGreaterThan(0);
  });

  it("derives the sub-key once per (kid, label) pair", async () => {
    const first = await deriveWrapSubkey(root, "jwt-key-wrap:aead:v1");
    const second = await deriveWrapSubkey(root, "jwt-key-wrap:aead:v1");
    expect(second).toBe(first);
    const otherLabel = await deriveWrapSubkey(root, "other:label:v1");
    expect(otherLabel).not.toBe(first);
  });
});

describe("lazy generation and the roll rule", () => {
  it("generates on first need and reuses the active key", async () => {
    const first = await ensureActiveKey(db, rootValue, TEST_NOW_US);
    expect(first.status).toBe("ok");
    if (first.status !== "ok") return;
    expect(first.key.kid).toMatch(/^[0-9a-f]{16}$/);
    const rows = await readServerKeySet(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.wrapKid).toBe(root.kid);

    const second = await ensureActiveKey(db, rootValue, TEST_NOW_US);
    expect(second.status).toBe("ok");
    if (second.status !== "ok") return;
    expect(second.key.kid).toBe(first.key.kid);
    expect(await readServerKeySet(db)).toHaveLength(1);

    // The returned private half really signs.
    const data = new TextEncoder().encode("probe");
    const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", second.key.privateKey, data);
    expect(
      await crypto.subtle.verify("RSASSA-PKCS1-v1_5", second.key.publicKey, signature, data),
    ).toBe(true);
  });

  it("settles inside the window instead of rolling", async () => {
    await seedServerKey(db, {
      kid: newSigningKid(),
      publicJwk: key.publicJwk,
      wrapKid: "oldroot1",
      createdAt: TEST_NOW_US,
    });
    const outcome = await ensureActiveKey(db, rootValue, TEST_NOW_US);
    expect(outcome).toEqual({ status: "settle", retryAfterSec: 30 });
    const rows = await readServerKeySet(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.retiredAt).toBeNull();
  });

  it("rolls after the window: retire-plus-insert, old key still verifies", async () => {
    const oldKid = newSigningKid();
    await seedServerKey(db, {
      kid: oldKid,
      publicJwk: key.publicJwk,
      wrapKid: "oldroot1",
      createdAt: TEST_NOW_US - (KEY_SETTLE_WINDOW_SEC + 60) * 1_000_000,
    });
    const outcome = await ensureActiveKey(db, rootValue, TEST_NOW_US);
    expect(outcome.status).toBe("ok");
    if (outcome.status !== "ok") return;
    expect(outcome.key.kid).not.toBe(oldKid);

    const rows = await readServerKeySet(db);
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.kid === oldKid)?.retiredAt).toBe(TEST_NOW_US);
    const active = rows.find((r) => r.retiredAt === null);
    expect(active?.wrapKid).toBe(root.kid);

    // The retired key is inside its verify grace.
    const nowMs = TEST_NOW_US / 1000;
    const verifySet = await getVerifyKeys(db, nowMs);
    expect(verifySet.has(oldKid)).toBe(true);
    expect(verifySet.has(active?.kid ?? "")).toBe(true);
  });

  it("a losing generation racer re-reads the winner", async () => {
    const [first, second] = await Promise.all([
      ensureActiveKey(db, rootValue, TEST_NOW_US),
      ensureActiveKey(db, rootValue, TEST_NOW_US),
    ]);
    expect(first.status).toBe("ok");
    expect(second.status).toBe("ok");
    if (first.status !== "ok" || second.status !== "ok") return;
    expect(second.key.kid).toBe(first.key.kid);
    expect(await readServerKeySet(db)).toHaveLength(1);
  });
});

describe("verification cache", () => {
  it("excludes revoked keys and keys retired past the grace", async () => {
    const nowMs = TEST_NOW_US / 1000;
    const graceUs = JWT_VERIFY_GRACE_SEC * 1_000_000;
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    // Malformed but retired, so the one-active index still holds: the row
    // must be skipped, never fatal to the healthy key.
    await seedServerKey(db, {
      kid: randomKid(),
      publicJwk: "{not json",
      createdAt: TEST_NOW_US - 10,
      retiredAt: TEST_NOW_US - 5,
    });
    await seedServerKey(db, {
      kid: randomKid(),
      publicJwk: key.publicJwk,
      createdAt: TEST_NOW_US - graceUs - 1,
      retiredAt: TEST_NOW_US - graceUs - 1,
    });
    await seedServerKey(db, {
      kid: randomKid(),
      publicJwk: key.publicJwk,
      createdAt: TEST_NOW_US - 10,
      revokedAt: TEST_NOW_US - 5,
      retiredAt: TEST_NOW_US - 5,
    });
    const verifySet = await getVerifyKeys(db, nowMs);
    expect(verifySet.has(key.kid)).toBe(true);
    expect(verifySet.size).toBe(1);
  });

  it("skips non-RSA and sub-2048-bit rows, retired but inside the grace", async () => {
    const nowMs = TEST_NOW_US / 1000;
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    // Retired a moment ago: inside the verify grace, so each row would
    // verify if it were imported — but neither may be.
    await seedServerKey(db, {
      kid: randomKid(),
      publicJwk: JSON.stringify({ kty: "EC", crv: "P-256", x: "a", y: "b" }),
      createdAt: TEST_NOW_US - 10,
      retiredAt: TEST_NOW_US - 5,
    });
    await seedServerKey(db, {
      kid: randomKid(),
      publicJwk: JSON.stringify({ kty: "RSA", n: base64urlEncode(new Uint8Array(128)), e: "AQAB" }),
      createdAt: TEST_NOW_US - 10,
      retiredAt: TEST_NOW_US - 5,
    });
    const verifySet = await getVerifyKeys(db, nowMs);
    expect(verifySet.has(key.kid)).toBe(true);
    expect(verifySet.size).toBe(1);
  });

  it("holds for at most 60 s after the row disappears", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    expect((await getVerifyKeys(db, nowMs)).has(key.kid)).toBe(true);
    await db.prepare("DELETE FROM server_keys;").run();
    expect((await getVerifyKeys(db, nowMs + 59_000)).has(key.kid)).toBe(true);
    expect((await getVerifyKeys(db, nowMs + 61_000)).has(key.kid)).toBe(false);
  });

  it("lets one unknown kid force one early refresh per minute", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    const tracked = countingDb(db);
    await getVerifyKeys(tracked.db, nowMs);
    const readsAfterWarm = tracked.calls();
    expect(readsAfterWarm).toBe(1);

    expect(await refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs)).toBeNull();
    const readsAfterFirstUnknown = tracked.calls();
    expect(readsAfterFirstUnknown).toBe(readsAfterWarm + 1);

    for (let i = 0; i < 20; i++) {
      expect(await refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs)).toBeNull();
    }
    expect(tracked.calls()).toBe(readsAfterFirstUnknown);
  });

  it("retries an early refresh after a failed load instead of holding the 60 s claim", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    const tracked = countingDb(db);
    await getVerifyKeys(tracked.db, nowMs);
    const readsAfterWarm = tracked.calls();
    expect(readsAfterWarm).toBe(1);

    // D1 fails during the early refresh: the failure propagates, and the
    // failed attempt must not consume the unknown-kid budget, or valid
    // tokens for a rotated key would 401 until the cache TTL lapses.
    const failing = new Proxy(tracked.db, {
      get(target, prop) {
        if (prop === "prepare" || prop === "batch" || prop === "exec") {
          return () => {
            throw new Error("d1 down");
          };
        }
        const value = Reflect.get(target, prop);
        return typeof value === "function" ? value.bind(target) : value;
      },
    }) as D1Database;
    await expect(refreshVerifyKeysForUnknownKid(failing, randomKid(), nowMs)).rejects.toThrow(
      "d1 down",
    );
    // The failure throws before reaching D1, so the counting layer sees
    // no new read; the rejects assertion above proves the load ran.
    const readsAfterFailure = tracked.calls();
    expect(readsAfterFailure).toBe(readsAfterWarm);

    // An immediate re-request still holds the short retry backoff: no D1
    // hammer while the outage lasts.
    expect(await refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs)).toBeNull();
    expect(tracked.calls()).toBe(readsAfterFailure);

    // Past the retry backoff but inside the 60 s budget, the next unknown
    // kid retries the load instead of serving the stale miss.
    expect(await refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs + 6_000)).toBeNull();
    expect(tracked.calls()).toBe(readsAfterFailure + 1);
  });

  it("shares one load across concurrent TTL reloads", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    const tracked = countingDb(db);
    await getVerifyKeys(tracked.db, nowMs);
    expect(tracked.calls()).toBe(1);
    // All past the 60 s TTL at once: one shared D1 read, every caller
    // seeing the reloaded set.
    const expired = nowMs + 61_000;
    const sets = await Promise.all(
      Array.from({ length: 8 }, () => getVerifyKeys(tracked.db, expired)),
    );
    expect(tracked.calls()).toBe(2);
    for (const set of sets) expect(set.has(key.kid)).toBe(true);
  });

  it("shares one early refresh across concurrent unknown kids", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    const tracked = countingDb(db);
    await getVerifyKeys(tracked.db, nowMs);
    expect(tracked.calls()).toBe(1);
    const results = await Promise.all(
      Array.from({ length: 8 }, () =>
        refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs),
      ),
    );
    expect(tracked.calls()).toBe(2);
    for (const result of results) expect(result).toBeNull();
  });

  it("shares one load across concurrent cold-isolate unknown kids", async () => {
    await seedServerKey(db, { kid: key.kid, publicJwk: key.publicJwk });
    const nowMs = TEST_NOW_US / 1000;
    const tracked = countingDb(db);
    const results = await Promise.all(
      Array.from({ length: 8 }, () =>
        refreshVerifyKeysForUnknownKid(tracked.db, randomKid(), nowMs),
      ),
    );
    expect(tracked.calls()).toBe(1);
    for (const result of results) expect(result).toBeNull();
  });
});
