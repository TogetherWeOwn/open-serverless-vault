// SPDX-License-Identifier: AGPL-3.0-or-later
// OSV-AUTH-029: synthetic offline contract coverage only; no runtime or client parity.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { verifyAccessAssertion } from "../src/auth/access-assertion";
import {
  base64urlDecode,
  base64urlEncode,
  importRsaPublicKey,
  verifyRs256,
} from "../src/crypto/jwt";

const NOW = 1800000000;
const MAX_SECOND = 253402300799;
const CONFIG = Object.freeze({
  issuer: "https://access.example.invalid",
  audience: "synthetic-app",
});
const REJECTED = { ok: false, reason: "assertion_rejected" };
const UNAVAILABLE = { ok: false, reason: "trust_unavailable" };
const INVALID = { ok: false, reason: "config_invalid" };
const encoder = new TextEncoder();

type Fields = Record<string, unknown>;
interface SigningKey {
  readonly privateKey: CryptoKey;
  readonly jwk: Fields;
}
let oldKey: SigningKey;
let newKey: SigningKey;
let validToken: string;
let validBundle: string;

async function signingKey(kid: string, modulusLength = 2048): Promise<SigningKey> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    false,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  return {
    privateKey: pair.privateKey,
    jwk: {
      kid,
      kty: "RSA",
      alg: "RS256",
      use: "sig",
      key_ops: ["verify"],
      n: publicJwk.n,
      e: publicJwk.e,
    },
  };
}

function envelope(overrides: Fields = {}): Fields {
  return {
    version: 1,
    revision: "synthetic_1",
    issuer: CONFIG.issuer,
    issuedAt: NOW - 100,
    expiresAt: NOW + 3600,
    keys: [oldKey.jwk],
    ...overrides,
  };
}

function claims(overrides: Fields = {}): Fields {
  return {
    iss: CONFIG.issuer,
    aud: CONFIG.audience,
    iat: NOW - 100,
    exp: NOW + 3600,
    ...overrides,
  };
}

function encode(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

async function signRaw(header: string, payload: string, key = oldKey): Promise<string> {
  const input = `${header}.${payload}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key.privateKey,
    encoder.encode(input),
  );
  return `${input}.${base64urlEncode(new Uint8Array(signature))}`;
}

async function token(
  payload: unknown = claims(),
  header: unknown = { alg: "RS256", kid: "old" },
  key = oldKey,
): Promise<string> {
  return signRaw(encode(header), encode(payload), key);
}

function verify(overrides: Fields = {}) {
  return verifyAccessAssertion({
    assertion: validToken,
    config: CONFIG,
    trustBundle: validBundle,
    nowSec: NOW,
    ...overrides,
  });
}

beforeAll(async () => {
  oldKey = await signingKey("old");
  newKey = await signingKey("new");
  validToken = await token();
  validBundle = JSON.stringify(envelope());
}, 30000);

// Every matrix row has an independent positive control, including mocked-failure rows.
beforeEach(async () => {
  expect(await verify()).toEqual({ ok: true });
});
afterEach(() => vi.restoreAllMocks());

describe("offline Access positive controls", () => {
  it("returns only a boolean proof, never identity or reusable authority", async () => {
    for (const aud of [CONFIG.audience, ["another-app", CONFIG.audience]]) {
      for (const header of [
        { alg: "RS256", kid: "old" },
        { alg: "RS256", kid: "old", typ: "JWT", metadata: true },
      ]) {
        const assertion = await token(
          claims({
            aud,
            nbf: NOW,
            email: "synthetic@example.invalid",
            role: "admin",
            admin: true,
            sub: "synthetic",
          }),
          header,
        );
        expect(await verify({ assertion })).toEqual({ ok: true });
      }
    }
  });

  it("accepts exact issuer, audience, kid and revision bounds", async () => {
    const kid = "!".repeat(128);
    const config = {
      issuer: `https://${"a".repeat(63)}.${"b".repeat(63)}.example.invalid`,
      audience: "!".repeat(256),
    };
    const trustBundle = JSON.stringify(
      envelope({ issuer: config.issuer, revision: "_".repeat(64), keys: [{ ...oldKey.jwk, kid }] }),
    );
    const assertion = await token(claims({ iss: config.issuer, aud: config.audience }), {
      alg: "RS256",
      kid,
    });
    expect(await verify({ config, trustBundle, assertion })).toEqual({ ok: true });
  });

  it("accepts four distinct keys including 4096 bits and rejects a fifth", async () => {
    const third = await signingKey("third");
    const largest = await signingKey("largest", 4096);
    const trustBundle = JSON.stringify(
      envelope({ keys: [oldKey.jwk, newKey.jwk, third.jwk, largest.jwk] }),
    );
    expect(await verify({ trustBundle })).toEqual({ ok: true });
    const assertion = await token(claims(), { alg: "RS256", kid: "largest" }, largest);
    expect(await verify({ trustBundle, assertion })).toEqual({ ok: true });
    const fifth = await signingKey("fifth");
    const fiveKeys = JSON.stringify(
      envelope({ keys: [oldKey.jwk, newKey.jwk, third.jwk, largest.jwk, fifth.jwk] }),
    );
    expect(await verify({ trustBundle: fiveKeys, assertion })).toEqual(UNAVAILABLE);
  }, 30000);

  it("accepts exactly 8192 ASCII token bytes and rejects one more", async () => {
    let assertion = "";
    for (let spaces = 0; spaces < 3 && !assertion; spaces++) {
      const header = base64urlEncode(
        encoder.encode(`${JSON.stringify({ alg: "RS256", kid: "old" })}${" ".repeat(spaces)}`),
      );
      for (let length = 5500; length < 6100; length++) {
        const payload = encode(claims({ padding: "a".repeat(length) }));
        if (header.length + payload.length + 2 + 342 === 8192) {
          assertion = await signRaw(header, payload);
          break;
        }
      }
    }
    expect(assertion.length).toBe(8192);
    expect(await verify({ assertion })).toEqual({ ok: true });
    expect(await verify({ assertion: `${assertion}A` })).toEqual(REJECTED);
  });

  it("does not mutate frozen config or consult network, logging, random or clock", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(() => {
      throw new Error("network forbidden");
    });
    const clockSpy = vi.spyOn(Date, "now").mockImplementation(() => {
      throw new Error("clock forbidden");
    });
    const logSpies = ["log", "info", "warn", "error", "debug"].map((method) =>
      vi.spyOn(console, method as "log").mockImplementation(() => {
        throw new Error("log forbidden");
      }),
    );
    const randomSpy = vi.spyOn(Math, "random").mockImplementation(() => {
      throw new Error("random forbidden");
    });
    const input = Object.freeze({
      assertion: validToken,
      config: CONFIG,
      trustBundle: validBundle,
      nowSec: NOW,
    });
    expect(await verifyAccessAssertion(input)).toEqual({ ok: true });
    expect(await verifyAccessAssertion({ ...input, assertion: "bad" })).toEqual(REJECTED);
    expect(input).toEqual({
      assertion: validToken,
      config: CONFIG,
      trustBundle: validBundle,
      nowSec: NOW,
    });
    for (const spy of [fetchSpy, clockSpy, randomSpy, ...logSpies])
      expect(spy).not.toHaveBeenCalled();
  });
});

describe("closed config and failure precedence", () => {
  it.each([
    undefined,
    null,
    "1800000000",
    1.5,
    Number.NaN,
    Infinity,
    -1,
    MAX_SECOND + 1,
    Number.MAX_SAFE_INTEGER,
  ])("rejects invalid clock %s first", async (nowSec) => {
    expect(await verify({ nowSec, config: null, trustBundle: null, assertion: null })).toEqual({
      ok: false,
      reason: "clock_invalid",
    });
  });

  it.each([
    null,
    undefined,
    [],
    "config",
    {},
    { issuer: CONFIG.issuer },
    { audience: CONFIG.audience },
    { ...CONFIG, required: false },
    { ...CONFIG, audience: "" },
    { ...CONFIG, audience: "a b" },
    { ...CONFIG, audience: "a\tb" },
    { ...CONFIG, audience: "é" },
    { ...CONFIG, audience: "a".repeat(257) },
    { ...CONFIG, audience: [CONFIG.audience] },
    { ...CONFIG, audience: null },
    ...[
      "http://access.example.invalid",
      "https://access.example.invalid/",
      "https://access.example.invalid/path",
      "https://access.example.invalid?x=1",
      "https://access.example.invalid#fragment",
      "https://user@access.example.invalid",
      "https://access.example.invalid:443",
      "https://access.example.invalid:8443",
      "https://127.0.0.1",
      "https://[::1]",
      "https://2130706433",
      "https://0x7f000001",
      "https://ACCESS.example.invalid",
      "https://ä.example.invalid",
      "https://-bad.example.invalid",
      "https://access.example.invalid.",
      `https://${"a".repeat(64)}.invalid`,
      `https://${"a".repeat(505)}`,
    ].map((issuer) => ({ ...CONFIG, issuer })),
  ])("rejects invalid config %# before trust or token", async (config) => {
    expect(await verify({ config, trustBundle: null, assertion: null })).toEqual(INVALID);
  });

  it("rejects hostile data objects without invoking accessors", async () => {
    let called = false;
    const accessor = {
      ...CONFIG,
      get audience() {
        called = true;
        throw new Error("private diagnostic");
      },
    };
    const proxy = new Proxy(
      {},
      {
        ownKeys() {
          throw new Error("private diagnostic");
        },
      },
    );
    const inherited = Object.create(CONFIG);
    for (const config of [accessor, proxy, inherited, { ...CONFIG, [Symbol("extra")]: true }]) {
      expect(await verify({ config })).toEqual(INVALID);
    }
    expect(called).toBe(false);
    expect(await verify({ assertion: proxy })).toEqual(REJECTED);
    expect(await verify({ trustBundle: proxy })).toEqual(UNAVAILABLE);
    expect(await verifyAccessAssertion(null as never)).toEqual({
      ok: false,
      reason: "clock_invalid",
    });
    const hostileInput = {
      get nowSec() {
        throw new Error("private diagnostic");
      },
    };
    expect(await verifyAccessAssertion(hostileInput as never)).toEqual({
      ok: false,
      reason: "clock_invalid",
    });
  });

  it("validates and imports the entire bundle before binding issuer or reading assertion", async () => {
    const mismatch = envelope({ issuer: "https://other.example.invalid" });
    expect(await verify({ trustBundle: JSON.stringify(mismatch), assertion: null })).toEqual(
      INVALID,
    );
    expect(
      await verify({
        trustBundle: JSON.stringify({
          ...mismatch,
          keys: [oldKey.jwk, { ...newKey.jwk, d: "private-forbidden" }],
        }),
        assertion: null,
      }),
    ).toEqual(UNAVAILABLE);
    vi.spyOn(crypto.subtle, "importKey").mockRejectedValue(new Error("private import diagnostic"));
    expect(await verify({ trustBundle: JSON.stringify(mismatch), assertion: null })).toEqual(
      UNAVAILABLE,
    );
  });
});

describe("whole offline bundle validation", () => {
  it.each([
    undefined,
    null,
    "",
    "{}",
    "[]",
    "null",
    "not json",
    " ".repeat(32769),
    `${" ".repeat(32768)}{}`,
    JSON.stringify({ extra: "é".repeat(16384) }),
  ])("rejects unusable raw bundle %#", async (trustBundle) => {
    expect(await verify({ trustBundle, assertion: null })).toEqual(UNAVAILABLE);
  });

  it.each([
    { version: 2 },
    { version: "1" },
    { revision: "" },
    { revision: "a".repeat(65) },
    { revision: "bad revision" },
    { revision: null },
    { issuer: "http://access.example.invalid" },
    { issuer: "https://access.example.invalid/" },
    { issuedAt: NOW + 1 },
    { expiresAt: NOW },
    { issuedAt: NOW, expiresAt: NOW },
    { issuedAt: NOW - 86400, expiresAt: NOW + 1 },
    { issuedAt: -1 },
    { expiresAt: MAX_SECOND + 1 },
    { issuedAt: 1.5 },
    { expiresAt: "1800003600" },
    { issuedAt: null },
    { expiresAt: null },
    { keys: [] },
    { keys: null },
    { keys: {} },
    { unknown: true },
  ])("rejects envelope condition %#", async (override) => {
    expect(await verify({ trustBundle: JSON.stringify(envelope(override)) })).toEqual(UNAVAILABLE);
  });

  it("rejects every missing envelope member", async () => {
    for (const name of Object.keys(envelope())) {
      const candidate = envelope();
      delete candidate[name];
      expect(await verify({ trustBundle: JSON.stringify(candidate) }), name).toEqual(UNAVAILABLE);
    }
  });

  it("accepts raw byte limit, rejects one more byte, and counts UTF-8 bytes", async () => {
    const padded = `${validBundle}${" ".repeat(32768 - encoder.encode(validBundle).length)}`;
    expect(await verify({ trustBundle: padded })).toEqual({ ok: true });
    expect(await verify({ trustBundle: `${padded} ` })).toEqual(UNAVAILABLE);
    // The final revision wins, leaving an otherwise valid parsed bundle.
    const withDuplicateRevision = (count: number) =>
      `{"revision":"${"é".repeat(count)}",${validBundle.slice(1)}`;
    expect(await verify({ trustBundle: withDuplicateRevision(10000) })).toEqual({ ok: true });
    const multiByte = withDuplicateRevision(16384);
    expect(multiByte.length).toBeLessThan(32768);
    expect(encoder.encode(multiByte).length).toBeGreaterThan(32768);
    expect(await verify({ trustBundle: multiByte })).toEqual(UNAVAILABLE);
  });

  it("uses zero bundle skew and a maximum 86400-second window", async () => {
    const trustBundle = JSON.stringify(envelope({ issuedAt: NOW, expiresAt: NOW + 86400 }));
    expect(await verify({ trustBundle })).toEqual({ ok: true });
    expect(await verify({ trustBundle, nowSec: NOW - 1 })).toEqual(UNAVAILABLE);
    expect(await verify({ trustBundle, nowSec: NOW + 86400 })).toEqual(UNAVAILABLE);
    expect(
      await verify({
        trustBundle: JSON.stringify(envelope({ issuedAt: NOW, expiresAt: NOW + 86401 })),
      }),
    ).toEqual(UNAVAILABLE);
    const exp = NOW + 100;
    expect(
      await verify({
        assertion: await token(claims({ exp })),
        trustBundle: JSON.stringify(envelope({ expiresAt: exp })),
        nowSec: exp,
      }),
    ).toEqual(UNAVAILABLE);
  });

  it("requires 1..4 unique kids and public material, never a valid subset", async () => {
    for (const keys of [
      [oldKey.jwk, oldKey.jwk],
      [oldKey.jwk, { ...newKey.jwk, kid: "old" }],
      [oldKey.jwk, { ...oldKey.jwk, kid: "alias" }],
      [oldKey.jwk, null],
    ]) {
      expect(await verify({ trustBundle: JSON.stringify(envelope({ keys })) })).toEqual(
        UNAVAILABLE,
      );
    }
  });

  it.each([
    { kid: "" },
    { kid: "a".repeat(129) },
    { kid: "with space" },
    { kid: "é" },
    { kid: null },
    { kty: "EC" },
    { alg: "HS256" },
    { use: "enc" },
    { key_ops: ["sign"] },
    { key_ops: ["verify", "verify"] },
    { key_ops: "verify" },
    { key_ops: [] },
    { e: "Aw" },
    { e: "AAEAAQ" },
    { e: "AQAB=" },
    { n: "" },
    { n: "A" },
    { n: "AA" },
    { n: "AAAB" },
    { n: null },
    ...["d", "p", "q", "dp", "dq", "qi", "oth", "jku", "jwk", "x5u", "x5c", "extra"].map(
      (name) => ({ [name]: "forbidden" }),
    ),
  ])("rejects JWK condition %# across the entire set", async (override) => {
    const keys = [oldKey.jwk, { ...newKey.jwk, ...override }];
    expect(await verify({ trustBundle: JSON.stringify(envelope({ keys })) })).toEqual(UNAVAILABLE);
  });

  it("requires every JWK field, canonical integers and actual modulus bit bounds", async () => {
    for (const name of Object.keys(oldKey.jwk)) {
      const candidate = { ...oldKey.jwk };
      delete candidate[name];
      expect(
        await verify({ trustBundle: JSON.stringify(envelope({ keys: [candidate] })) }),
        name,
      ).toEqual(UNAVAILABLE);
    }
    const modulus = base64urlDecode(oldKey.jwk.n as string);
    const leadingZero = new Uint8Array(modulus.length + 1);
    leadingZero.set(modulus, 1);
    const short = new Uint8Array(256).fill(1);
    short[0] = 0x40; // 2047 actual bits, despite a 256-byte encoding.
    const long = new Uint8Array(513).fill(1); // 4097 actual bits.
    const noncanonical = (oldKey.jwk.n as string).slice(0, -1) + "R";
    for (const n of [
      base64urlEncode(leadingZero),
      base64urlEncode(short),
      base64urlEncode(long),
      `${oldKey.jwk.n}=`,
      noncanonical,
    ]) {
      expect(
        await verify({ trustBundle: JSON.stringify(envelope({ keys: [{ ...oldKey.jwk, n }] })) }),
      ).toEqual(UNAVAILABLE);
    }
  });

  it("imports all keys as nonextractable verify-only and discards failed replacement", async () => {
    const importSpy = vi.spyOn(crypto.subtle, "importKey");
    expect(
      await verify({ trustBundle: JSON.stringify(envelope({ keys: [oldKey.jwk, newKey.jwk] })) }),
    ).toEqual({ ok: true });
    expect(importSpy).toHaveBeenCalledTimes(2);
    for (const call of importSpy.mock.calls) {
      expect(call[0]).toBe("jwk");
      expect(call[2]).toEqual({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" });
      expect(call[3]).toBe(false);
      expect(call[4]).toEqual(["verify"]);
    }
    importSpy.mockRejectedValueOnce(new Error("import unavailable"));
    expect(await verify()).toEqual(UNAVAILABLE);
    importSpy.mockRestore();
    expect(await verify({ trustBundle: null })).toEqual(UNAVAILABLE);
    expect(await verify()).toEqual({ ok: true });
  });

  it("rotation, removal and revision changes never reuse a previous trust set", async () => {
    const newToken = await token(claims(), { alg: "RS256", kid: "new" }, newKey);
    const overlap = JSON.stringify(envelope({ keys: [oldKey.jwk, newKey.jwk] }));
    expect(await verify({ trustBundle: overlap })).toEqual({ ok: true });
    expect(await verify({ trustBundle: overlap, assertion: newToken })).toEqual({ ok: true });
    expect(await verify({ assertion: newToken })).toEqual(REJECTED);
    const replacement = JSON.stringify(envelope({ keys: [newKey.jwk], revision: "synthetic_2" }));
    expect(await verify({ trustBundle: replacement })).toEqual(REJECTED);
    expect(await verify({ trustBundle: replacement, assertion: newToken })).toEqual({ ok: true });
    expect(
      await verify({
        trustBundle: JSON.stringify(envelope({ revision: "synthetic_3", expiresAt: NOW })),
      }),
    ).toEqual(UNAVAILABLE);
    expect(await verify({ trustBundle: null })).toEqual(UNAVAILABLE);
  });
});

describe("compact syntax, header and signature", () => {
  it.each([
    undefined,
    null,
    42,
    {},
    [],
    "",
    " ",
    "bad",
    "a.b",
    "a.b.c.d",
    "a.b.",
    "a..b",
    ".a.b",
    "a".repeat(8193),
    "a,b,c",
    "é.a.b",
  ])("rejects token shape %#", async (assertion) => {
    expect(await verify({ assertion })).toEqual(REJECTED);
  });

  it("rejects whitespace, comma joins, padding and noncanonical base64url in every segment", async () => {
    for (const assertion of [` ${validToken}`, `${validToken}\n`, `${validToken},${validToken}`]) {
      expect(await verify({ assertion })).toEqual(REJECTED);
    }
    const parts = validToken.split(".");
    for (let i = 0; i < 3; i++) {
      for (const bad of [`${parts[i]}=`, "%%%", "A"]) {
        const changed = [...parts];
        changed[i] = bad;
        expect(await verify({ assertion: changed.join(".") })).toEqual(REJECTED);
      }
    }
    const signature = parts[2] ?? "";
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = alphabet.indexOf(signature.slice(-1));
    const noncanonical = signature.slice(0, -1) + alphabet[last + 1];
    expect(await verify({ assertion: `${parts[0]}.${parts[1]}.${noncanonical}` })).toEqual(
      REJECTED,
    );
  });

  it("requires fatal UTF-8 JSON objects in both segments, preserving exact signing bytes", async () => {
    for (const value of [null, [], true, "text", 42]) {
      expect(await verify({ assertion: await token(claims(), value) })).toEqual(REJECTED);
      expect(await verify({ assertion: await token(value) })).toEqual(REJECTED);
    }
    const badJson = base64urlEncode(encoder.encode("{"));
    expect(await verify({ assertion: await signRaw(badJson, encode(claims())) })).toEqual(REJECTED);
    expect(
      await verify({ assertion: await signRaw(encode({ alg: "RS256", kid: "old" }), badJson) }),
    ).toEqual(REJECTED);
    const validHeader = { alg: "RS256", kid: "old", metadata: "é" };
    const validPayload = claims({ metadata: "é" });
    expect(await verify({ assertion: await token(validPayload, validHeader) })).toEqual({
      ok: true,
    });
    const invalidMetadata = (value: Fields) => {
      const bytes = encoder.encode(JSON.stringify(value));
      const index = bytes.indexOf(0xc3);
      expect(index).toBeGreaterThan(-1);
      bytes[index] = 0xc0;
      bytes[index + 1] = 0xaf;
      return base64urlEncode(bytes);
    };
    expect(
      await verify({
        assertion: await signRaw(invalidMetadata(validHeader), encode(validPayload)),
      }),
    ).toEqual(REJECTED);
    expect(
      await verify({
        assertion: await signRaw(encode(validHeader), invalidMetadata(validPayload)),
      }),
    ).toEqual(REJECTED);
    const header = base64urlEncode(encoder.encode('{ "kid" : "old", "alg" : "RS256" }'));
    const payload = base64urlEncode(encoder.encode(` \n${JSON.stringify(claims())}\n `));
    expect(await verify({ assertion: await signRaw(header, payload) })).toEqual({ ok: true });
  });

  it.each([
    { alg: "none" },
    { alg: "HS256" },
    { alg: "RS384" },
    { alg: undefined },
    { alg: 1 },
    { kid: undefined },
    { kid: "unknown" },
    { kid: "OLD" },
    { kid: "" },
    { kid: "with space" },
    { kid: "a".repeat(129) },
    { typ: null },
    { typ: "jwt" },
    { typ: "other" },
    ...["crit", "b64", "jku", "jwk", "x5u", "x5c"].map((name) => ({ [name]: null })),
  ])("rejects header policy %# without embedded-key or URL fallback", async (override) => {
    const assertion = await token(claims(), { alg: "RS256", kid: "old", ...override });
    expect(await verify({ assertion })).toEqual(REJECTED);
  });

  it("rejects wrong keys, changed input, short/long/corrupt signatures and crypto failures", async () => {
    expect(
      await verify({ assertion: await token(claims(), { alg: "RS256", kid: "old" }, newKey) }),
    ).toEqual(REJECTED);
    const parts = validToken.split(".");
    const signature = base64urlDecode(parts[2] ?? "");
    const corrupt = signature.slice();
    corrupt[0] = (corrupt[0] ?? 0) ^ 1;
    for (const bytes of [signature.slice(1), new Uint8Array(signature.length + 1), corrupt]) {
      expect(
        await verify({ assertion: `${parts[0]}.${parts[1]}.${base64urlEncode(bytes)}` }),
      ).toEqual(REJECTED);
    }
    expect(
      await verify({
        assertion: `${encode({ alg: "RS256", kid: "old", typ: "JWT" })}.${parts[1]}.${parts[2]}`,
      }),
    ).toEqual(REJECTED);
    expect(
      await verify({ assertion: `${parts[0]}.${encode(claims({ exp: NOW + 3601 }))}.${parts[2]}` }),
    ).toEqual(REJECTED);
    vi.spyOn(crypto.subtle, "verify").mockRejectedValue(new Error("private verify diagnostic"));
    expect(await verify()).toEqual(REJECTED);
  });
});

describe("signed issuer, audience and numeric claim policy", () => {
  it.each([
    { iss: undefined },
    { iss: null },
    { iss: 1 },
    { iss: `${CONFIG.issuer}/` },
    { iss: `${CONFIG.issuer}.evil` },
    { iss: "https://ACCESS.example.invalid" },
    { iss: `prefix${CONFIG.issuer}` },
    { aud: undefined },
    { aud: null },
    { aud: 1 },
    { aud: "osv-access" },
    { aud: `${CONFIG.audience}-suffix` },
    { aud: [] },
    { aud: [CONFIG.audience, CONFIG.audience] },
    { aud: [CONFIG.audience, 1] },
    { aud: [CONFIG.audience, "bad space"] },
    { aud: [CONFIG.audience, ""] },
    { aud: [CONFIG.audience, "é"] },
    { aud: [CONFIG.audience, "a".repeat(257)] },
    { aud: ["wrong-app"] },
    { aud: [CONFIG.audience, ...Array.from({ length: 16 }, (_, i) => `other-${i}`)] },
    { iat: undefined },
    { exp: undefined },
    { iat: NOW + 3600 },
    { nbf: NOW + 3600 },
    { exp: NOW - 100 },
    { iat: NOW - 86401, exp: NOW },
  ])("rejects claim condition %# after valid signature", async (override) => {
    expect(await verify({ assertion: await token(claims(override)) })).toEqual(REJECTED);
  });

  it("rejects each noninteger/out-of-range time claim, including nonfinite raw JSON", async () => {
    for (const name of ["iat", "exp", "nbf"]) {
      for (const value of [null, "1800000000", 1.5, -1, MAX_SECOND + 1, true]) {
        expect(
          await verify({ assertion: await token(claims({ [name]: value })) }),
          `${name}: ${value}`,
        ).toEqual(REJECTED);
      }
      const payload = JSON.stringify(claims({ [name]: "NONFINITE" })).replace(
        '"NONFINITE"',
        "1e400",
      );
      expect(
        await verify({
          assertion: await signRaw(
            encode({ alg: "RS256", kid: "old" }),
            base64urlEncode(encoder.encode(payload)),
          ),
        }),
      ).toEqual(REJECTED);
    }
  });

  it("uses the exact +60/+61 and expiry +59/+60 inequalities", async () => {
    for (const name of ["iat", "nbf"]) {
      expect(await verify({ assertion: await token(claims({ [name]: NOW + 60 })) })).toEqual({
        ok: true,
      });
      expect(await verify({ assertion: await token(claims({ [name]: NOW + 61 })) })).toEqual(
        REJECTED,
      );
    }
    const assertion = await token(claims({ exp: NOW }));
    expect(await verify({ assertion, nowSec: NOW + 59 })).toEqual({ ok: true });
    expect(await verify({ assertion, nowSec: NOW + 60 })).toEqual(REJECTED);
    expect(
      await verify({ assertion: await token(claims({ iat: NOW, exp: NOW + 86400 })) }),
    ).toEqual({ ok: true });
    expect(
      await verify({ assertion: await token(claims({ iat: NOW, exp: NOW + 86401 })) }),
    ).toEqual(REJECTED);
    const aud = [CONFIG.audience, ...Array.from({ length: 15 }, (_, i) => `other-${i}`)];
    expect(await verify({ assertion: await token(claims({ aud })) })).toEqual({ ok: true });
  });

  it("accepts inclusive numeric bounds without unit guessing or OSV-key fallback", async () => {
    for (const nowSec of [0, MAX_SECOND - 1]) {
      const iat = nowSec;
      const exp = nowSec + 1;
      const assertion = await token(claims({ iat, exp, nbf: iat }));
      const trustBundle = JSON.stringify(envelope({ issuedAt: iat, expiresAt: exp }));
      expect(await verify({ nowSec, trustBundle, assertion })).toEqual({ ok: true });
    }
    expect(await verify({ nowSec: MAX_SECOND, trustBundle: null })).toEqual(UNAVAILABLE);
    expect(
      await verify({
        assertion: await token(claims({ iat: NOW * 1000, exp: (NOW + 100) * 1000 })),
      }),
    ).toEqual(REJECTED);
    expect(
      await verify({
        assertion: await token(claims({ aud: "osv-access" }), { alg: "RS256", kid: "server-kid" }),
      }),
    ).toEqual(REJECTED);
  });
});

describe("deterministic lexically last duplicate JSON members", () => {
  it("validates only the last bundle/config JSON value", async () => {
    const good = JSON.stringify(envelope());
    expect(
      await verify({ trustBundle: good.replace('"version":1', '"version":2,"version":1') }),
    ).toEqual({ ok: true });
    expect(
      await verify({ trustBundle: good.replace('"version":1', '"version":1,"version":2') }),
    ).toEqual(UNAVAILABLE);
    expect(
      await verify({
        config: JSON.parse(
          `{"issuer":"http://bad.invalid","issuer":"${CONFIG.issuer}","audience":"${CONFIG.audience}"}`,
        ),
      }),
    ).toEqual({ ok: true });
    expect(
      await verify({
        config: JSON.parse(
          `{"issuer":"${CONFIG.issuer}","issuer":"http://bad.invalid","audience":"${CONFIG.audience}"}`,
        ),
      }),
    ).toEqual(INVALID);
  });

  it("uses the same last alg/iss/aud/exp values for signature input and policy", async () => {
    const goodHeader = '{"alg":"HS256","alg":"RS256","kid":"old"}';
    const badHeader = '{"alg":"RS256","alg":"HS256","kid":"old"}';
    const head = (text: string) => base64urlEncode(encoder.encode(text));
    expect(await verify({ assertion: await signRaw(head(goodHeader), encode(claims())) })).toEqual({
      ok: true,
    });
    expect(await verify({ assertion: await signRaw(head(badHeader), encode(claims())) })).toEqual(
      REJECTED,
    );
    for (const [name, good, bad] of [
      ["iss", CONFIG.issuer, "wrong"],
      ["aud", CONFIG.audience, "wrong"],
      ["exp", NOW + 3600, NOW - 3600],
    ] as const) {
      const base = JSON.stringify(claims({ [name]: undefined })).slice(0, -1);
      const lastGood = `${base},"${name}":${JSON.stringify(bad)},"${name}":${JSON.stringify(good)}}`;
      const lastBad = `${base},"${name}":${JSON.stringify(good)},"${name}":${JSON.stringify(bad)}}`;
      expect(
        await verify({
          assertion: await signRaw(encode({ alg: "RS256", kid: "old" }), head(lastGood)),
        }),
      ).toEqual({ ok: true });
      expect(
        await verify({
          assertion: await signRaw(encode({ alg: "RS256", kid: "old" }), head(lastBad)),
        }),
      ).toEqual(REJECTED);
    }
  });
});

describe("standard RS256 primitive control", () => {
  it("verifies RFC 7515 Appendix A.2 and rejects a tampered message", async () => {
    // Public n/e and compact JWS only: https://www.rfc-editor.org/rfc/rfc7515#appendix-A.2
    // The standard payload intentionally is not an Access-policy token.
    const n = [
      "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx",
      "HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs",
      "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH",
      "SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV",
      "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8",
      "NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
    ].join("");
    const payload =
      "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    const signature = [
      "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7",
      "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4",
      "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K",
      "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv",
      "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB",
      "p0igcN_IoypGlUPQGe77Rw",
    ].join("");
    const publicKey = await importRsaPublicKey({ kty: "RSA", n, e: "AQAB" });
    const input = `eyJhbGciOiJSUzI1NiJ9.${payload}`;
    const bytes = base64urlDecode(signature);
    expect(await verifyRs256(publicKey, input, bytes)).toBe(true);
    expect(await verifyRs256(publicKey, `${input}A`, bytes)).toBe(false);
  });
});
