// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Unit tests for the shared §10.5 EncString validator and the SPKI
 * public-key check (CR-M2-02/CR-M2-03, TM-04, R-2 helper half).
 *
 * Every reject below must stay a rejection: route cards map a `false` here
 * to a route-level 400 that builds no batch and writes nothing. Reads are
 * out of scope for this module — it answers boolean, so a stored legacy
 * value round-trips byte-identically (validation never normalises).
 */
import { beforeAll, describe, expect, it } from "vitest";
import {
  ENCSTRING_CLASSES,
  validateEncString,
  validateKeySharingEncString,
  validateSpkiPublicKey,
  validateSymmetricEncString,
} from "../src/crypto/encstring";

function bytes(n: number, fill?: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  if (fill !== undefined) out.fill(fill);
  return out;
}

function b64(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** `2.iv|ct|mac` wire order with the given part lengths (16/16/32 is valid). */
function sym(ivLen: number, ctLen: number, macLen: number): string {
  return `2.${b64(bytes(ivLen))}|${b64(bytes(ctLen))}|${b64(bytes(macLen))}`;
}

const VALID_SYM = () => sym(16, 16, 32);

describe("symmetric class (CR-M2-02)", () => {
  it("accepts 2. with 16-byte IV, 32-byte MAC and 16/32-byte ciphertext", () => {
    expect(validateSymmetricEncString(sym(16, 16, 32))).toBe(true);
    expect(validateSymmetricEncString(sym(16, 32, 32))).toBe(true);
    expect(validateSymmetricEncString(sym(16, 48, 32))).toBe(true);
  });

  it("uses the client wire order iv|ct|mac, not iv|mac|ct (OSV-CRYPTO-003)", () => {
    const iv = b64(bytes(16));
    const ct = b64(bytes(48));
    const mac = b64(bytes(32));
    // The ciphertext is 48 bytes on purpose: under the swapped order the
    // 48-byte part would read as the MAC and reject, so this vector
    // discriminates the two orders instead of passing under both.
    expect(validateSymmetricEncString(`2.${iv}|${ct}|${mac}`)).toBe(true);
    expect(validateSymmetricEncString(`2.${iv}|${mac}|${ct}`)).toBe(false);
  });

  it("rejects every other type number, including 7. before V2", () => {
    const rest = VALID_SYM().slice(2);
    for (const n of ["0", "1", "5", "6", "7", "99", "23"]) {
      expect(validateSymmetricEncString(`${n}.${rest}`), `type ${n}`).toBe(false);
    }
  });

  it("rejects headerless 2- and 3-part values (clients parse those as type 0)", () => {
    expect(validateSymmetricEncString("aGVsbG8=|d29ybGQ=")).toBe(false);
    expect(validateSymmetricEncString("aGVsbG8=|d29ybGQ=|eHh4")).toBe(false);
    expect(validateSymmetricEncString(".|d29ybGQ=|eHh4")).toBe(false);
  });

  it("rejects empty values, wrong part counts and non-strings", () => {
    const [second, third] = VALID_SYM().slice(2).split("|").slice(1);
    expect(validateSymmetricEncString("")).toBe(false);
    expect(validateSymmetricEncString(`2.${second}|${third}`)).toBe(false);
    expect(validateSymmetricEncString(`2.${second}|${third}|${second}|${third}`)).toBe(false);
    expect(validateSymmetricEncString(`2.|${second}|${third}`)).toBe(false);
    for (const bad of [null, undefined, 42, {}, []] as unknown[]) {
      expect(validateSymmetricEncString(bad)).toBe(false);
    }
  });

  it("rejects non-canonical base64 (whitespace, URL-safe alphabet, bad padding)", () => {
    const good = VALID_SYM();
    // "Ah==" decodes but does not re-encode: non-zero trailing bits.
    expect(validateSymmetricEncString(good.replace(/^2\.[^|]+/, "2.Ah=="))).toBe(false);
    expect(validateSymmetricEncString(`${good} `)).toBe(false);
    const urlHostile = `2.${b64(bytes(16, 0xfb))}|${b64(bytes(32))}|${b64(bytes(16))}`;
    expect(urlHostile).toContain("+");
    expect(validateSymmetricEncString(urlHostile.replace("+", "-"))).toBe(false);
  });

  it("rejects short or misaligned parts (IV 16, MAC 32, ct >= 16 and % 16)", () => {
    expect(validateSymmetricEncString(sym(8, 16, 32))).toBe(false);
    expect(validateSymmetricEncString(sym(16, 16, 16))).toBe(false);
    expect(validateSymmetricEncString(sym(16, 8, 32))).toBe(false);
    expect(validateSymmetricEncString(sym(16, 24, 32))).toBe(false);
    expect(validateSymmetricEncString(sym(16, 0, 32))).toBe(false);
  });
});

describe("key-sharing class (CR-M2-03)", () => {
  const blob256 = () => b64(bytes(256));

  it("accepts 4. and 3. decoding to exactly 256 bytes", () => {
    expect(validateKeySharingEncString(`4.${blob256()}`, false)).toBe(true);
    expect(validateKeySharingEncString(`3.${blob256()}`, false)).toBe(true);
  });

  it("rejects any other length or shape", () => {
    expect(validateKeySharingEncString(`4.${b64(bytes(255))}`, false)).toBe(false);
    expect(validateKeySharingEncString(`4.${b64(bytes(257))}`, false)).toBe(false);
    expect(validateKeySharingEncString(`5.${blob256()}`, false)).toBe(false);
    expect(validateKeySharingEncString(`2.${blob256()}`, false)).toBe(false);
    expect(validateKeySharingEncString(`4.${blob256()}|${blob256()}`, false)).toBe(false);
    expect(validateKeySharingEncString(blob256(), false)).toBe(false);
    expect(validateKeySharingEncString("", false)).toBe(false);
  });
});

describe("auth-request approval fields (AN-LWD-15)", () => {
  const blob256 = () => b64(bytes(256));

  it("accepts 4. only: 3. is rejected even at exactly 256 bytes", () => {
    expect(validateKeySharingEncString(`4.${blob256()}`, true)).toBe(true);
    expect(validateKeySharingEncString(`3.${blob256()}`, true)).toBe(false);
    expect(validateKeySharingEncString(`4.${b64(bytes(255))}`, true)).toBe(false);
  });
});

describe("dispatcher", () => {
  it("routes each class to its check and rejects unknown input", () => {
    expect(validateEncString(sym(16, 16, 32), "symmetric")).toBe(true);
    expect(validateEncString(`4.${b64(bytes(256))}`, "key-sharing")).toBe(true);
    expect(validateEncString(`4.${b64(bytes(256))}`, "auth-request")).toBe(true);
    expect(validateEncString(`3.${b64(bytes(256))}`, "auth-request")).toBe(false);
    expect(validateEncString("junk", "symmetric")).toBe(false);
    expect(ENCSTRING_CLASSES).toEqual(["symmetric", "key-sharing", "auth-request", "public-key"]);
  });
});

// Minimal DER writer: only for crafting negative SPKI vectors below.
function tlv(tag: number, content: Uint8Array): Uint8Array {
  const len =
    content.length < 128
      ? Uint8Array.of(content.length)
      : content.length < 256
        ? Uint8Array.of(0x81, content.length)
        : Uint8Array.of(0x82, content.length >> 8, content.length & 0xff);
  const out = new Uint8Array(1 + len.length + content.length);
  out[0] = tag;
  out.set(len, 1);
  out.set(content, 1 + len.length);
  return out;
}

/** Non-minimal length encodings (short length forced into long form). */
function nonMinimalTlv(tag: number, content: Uint8Array): Uint8Array {
  const out = new Uint8Array(3 + content.length);
  out[0] = tag;
  out[1] = 0x81;
  out[2] = content.length;
  out.set(content, 3);
  return out;
}

function nonMinimalTlv2(tag: number, content: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + content.length);
  out[0] = tag;
  out[1] = 0x82;
  out[2] = 0x00;
  out[3] = content.length;
  out.set(content, 4);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/**
 * SPKI export. The worker `SubtleCrypto` types return a union here (unlike
 * the DOM's per-format overloads); "spki" always yields bytes.
 */
async function exportSpki(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array((await crypto.subtle.exportKey("spki", key)) as ArrayBuffer);
}

/** Minimal unsigned INTEGER encoding (prepends 0x00 only when needed). */
function derInt(value: Uint8Array): Uint8Array {
  let v = value;
  if (((v[0] ?? 0) & 0x80) !== 0) v = concat(Uint8Array.of(0x00), v);
  return tlv(0x02, v);
}

const RSA_OID_CONTENT = Uint8Array.of(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01);

function derSpki(modulus: Uint8Array, exponent: Uint8Array): Uint8Array {
  const alg = tlv(0x30, concat(tlv(0x06, RSA_OID_CONTENT), tlv(0x05, new Uint8Array(0))));
  const inner = tlv(0x30, concat(derInt(modulus), derInt(exponent)));
  return tlv(0x30, concat(alg, tlv(0x03, concat(Uint8Array.of(0x00), inner))));
}

describe("SPKI public keys (R-2 helper half)", () => {
  let goodSpki: string;
  let goodDer: Uint8Array;
  let exp3Spki: string;
  let rsa1024Spki: string;
  let ecSpki: string;

  beforeAll(async () => {
    // generateKey resolves CryptoKeyPair for these algorithms/usages; the
    // cast pins the pair shape the DOM overloads leave as a union.
    const good = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    goodDer = await exportSpki(good.publicKey);
    goodSpki = b64(goodDer);
    const exp3 = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x03]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    exp3Spki = b64(await exportSpki(exp3.publicKey));
    const small = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 1024,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    rsa1024Spki = b64(await exportSpki(small.publicKey));
    const ec = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    ecSpki = b64(await exportSpki(ec.publicKey));
  });

  it("accepts a real RSA-2048/e65537 SPKI", () => {
    expect(validateSpkiPublicKey(goodSpki)).toBe(true);
    expect(validateEncString(goodSpki, "public-key")).toBe(true);
  });

  it("rejects non-SPKI and non-RSA material", () => {
    expect(validateSpkiPublicKey("!!!not-base64!!!")).toBe(false);
    expect(validateSpkiPublicKey(b64(new TextEncoder().encode("hello world!!!!!!")))).toBe(false);
    expect(validateSpkiPublicKey("")).toBe(false);
    expect(validateSpkiPublicKey(null)).toBe(false);
    // Hand-built PKCS#1 (bare RSAPublicKey, no AlgorithmIdentifier).
    const pkcs1 = tlv(0x30, concat(derInt(bytes(256)), derInt(Uint8Array.of(0x01, 0x00, 0x01))));
    expect(validateSpkiPublicKey(b64(pkcs1))).toBe(false);
    // EC P-256 SPKI: right container, wrong algorithm.
    expect(validateSpkiPublicKey(ecSpki)).toBe(false);
  });

  it("rejects wrong modulus sizes and exponents", () => {
    // 1024-bit modulus.
    expect(validateSpkiPublicKey(rsa1024Spki)).toBe(false);
    // e=3.
    expect(validateSpkiPublicKey(exp3Spki)).toBe(false);
    // Hand-built 255- and 257-byte moduli (top bit set, minimal encoding).
    const top = bytes(255);
    top.set([(top[0] ?? 0) | 0x80], 0);
    expect(validateSpkiPublicKey(b64(derSpki(top, Uint8Array.of(0x01, 0x00, 0x01))))).toBe(false);
    const wide = bytes(257);
    wide.set([(wide[0] ?? 0) | 0x80], 0);
    expect(validateSpkiPublicKey(b64(derSpki(wide, Uint8Array.of(0x01, 0x00, 0x01))))).toBe(false);
    // 256-byte modulus with the top bit clear (non-minimal/negative).
    const low = bytes(256);
    low.set([0x01], 0);
    expect(validateSpkiPublicKey(b64(derSpki(low, Uint8Array.of(0x01, 0x00, 0x01))))).toBe(false);
    // Real key with the exponent's last byte flipped (...,01 -> ...,03).
    const tampered = goodDer.slice();
    tampered.set([0x03], tampered.length - 1);
    expect(validateSpkiPublicKey(b64(tampered))).toBe(false);
  });

  it("rejects structural tampering and trailing bytes", () => {
    const badTag = goodDer.slice();
    badTag.set([0x31], 0);
    expect(validateSpkiPublicKey(b64(badTag))).toBe(false);
    expect(validateSpkiPublicKey(b64(concat(goodDer, Uint8Array.of(0x00, 0x00))))).toBe(false);
    expect(validateSpkiPublicKey(b64(goodDer.slice(0, goodDer.length - 10)))).toBe(false);
  });

  it("rejects non-minimal DER length encodings", () => {
    // A 9-byte OID length forced into 0x81 long form (must be short form).
    const badOid = nonMinimalTlv(0x06, RSA_OID_CONTENT);
    const badAlg = tlv(0x30, concat(badOid, tlv(0x05, new Uint8Array(0))));
    const mod = bytes(256);
    mod.set([(mod[0] ?? 0) | 0x80], 0);
    const badInner = tlv(0x30, concat(derInt(mod), derInt(Uint8Array.of(0x01, 0x00, 0x01))));
    const badSpki = tlv(0x30, concat(badAlg, tlv(0x03, concat(Uint8Array.of(0x00), badInner))));
    expect(validateSpkiPublicKey(b64(badSpki))).toBe(false);
    // Same OID length forced into a 2-byte long form with a leading zero.
    const badOid2 = nonMinimalTlv2(0x06, RSA_OID_CONTENT);
    const badAlg2 = tlv(0x30, concat(badOid2, tlv(0x05, new Uint8Array(0))));
    const badSpki2 = tlv(0x30, concat(badAlg2, tlv(0x03, concat(Uint8Array.of(0x00), badInner))));
    expect(validateSpkiPublicKey(b64(badSpki2))).toBe(false);
  });

  it("rejects non-minimal DER INTEGER encodings", () => {
    // Exponent with a redundant leading zero (0x01 needs no 0x00 prefix).
    const mod = bytes(256);
    mod.set([(mod[0] ?? 0) | 0x80], 0);
    const badExp = tlv(0x02, Uint8Array.of(0x00, 0x01, 0x00, 0x01));
    const badInner = tlv(0x30, concat(derInt(mod), badExp));
    const alg = tlv(0x30, concat(tlv(0x06, RSA_OID_CONTENT), tlv(0x05, new Uint8Array(0))));
    expect(
      validateSpkiPublicKey(
        b64(tlv(0x30, concat(alg, tlv(0x03, concat(Uint8Array.of(0x00), badInner))))),
      ),
    ).toBe(false);
  });

  it("rejects non-canonical EncString type headers", () => {
    const rest = sym(16, 16, 32).slice(2);
    expect(validateSymmetricEncString(`02.${rest}`)).toBe(false);
    expect(validateSymmetricEncString(`002.${rest}`)).toBe(false);
  });
});

describe("purity: validation never normalises (R-3)", () => {
  it("is a pure boolean predicate: deterministic, no mutation, no throws", () => {
    // R-3 scopes the validator to write-side syntax: it returns a boolean and
    // holds no state, so a valid value round-trips byte-identically (nothing
    // rewrites it) and a stored legacy value is returned unchanged on reads —
    // only writes reject it. Determinism across calls pins the statelessness.
    const valid = VALID_SYM();
    expect(validateSymmetricEncString(valid)).toBe(true);
    expect(validateSymmetricEncString(valid)).toBe(true);
    const legacy = `0.${b64(bytes(48))}`;
    expect(validateSymmetricEncString(legacy)).toBe(false);
    expect(validateSymmetricEncString(legacy)).toBe(false);
    expect(() => validateSymmetricEncString("2.\ud800|bad|input")).not.toThrow();
  });
});
