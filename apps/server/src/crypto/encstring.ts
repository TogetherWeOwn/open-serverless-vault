// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared EncString write validator (A3 §10.5) and SPKI public-key check.
 *
 * One allow list per field class; everything else is rejected on write.
 * Clients parse a value with no `N.` header as type 0, so headerless values
 * and unknown type numbers are rejected, never defaulted. Rejection is
 * always a route-level 400 with nothing written; stored legacy values are
 * returned unchanged on read (this module never normalises: it answers
 * boolean, so a valid value round-trips byte-identically).
 *
 * This module is pure: canonical base64 over `atob`/`btoa`, a minimal DER
 * reader for the SPKI check, no key use, no I/O, no internal imports
 * (A1 §1.3 `crypto/` row). The only caller outside tests is the route-field
 * dispatcher in `auth/`; per-route wiring lands with the route cards.
 */

export const ENCSTRING_CLASSES = [
  "symmetric",
  "key-sharing",
  "auth-request",
  "public-key",
] as const;

/** §10.5 field class of one inventoried request field. */
export type EncStringClass = (typeof ENCSTRING_CLASSES)[number];

/** Canonical standard-base64 alphabet (padding only at the end, at most 2). */
const CANONICAL_B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

function base64Encode(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Strict standard-base64 decode. Rejects empty input, lengths that are not
 * a multiple of 4, non-alphabet characters (including whitespace and the
 * URL-safe `-_`), bad padding, and non-canonical encodings (re-encoding
 * must reproduce the input exactly, so no two strings decode to one blob).
 */
export function decodeCanonicalBase64(input: string): Uint8Array | null {
  if (input.length === 0 || input.length % 4 !== 0) return null;
  if (!CANONICAL_B64_RE.test(input)) return null;
  let binary: string;
  try {
    binary = atob(input);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  if (base64Encode(out) !== input) return null;
  return out;
}

interface SplitHeader {
  typeNum: number;
  rest: string;
}

/**
 * Splits the `N.` header. Returns null for headerless values (no `.`),
 * empty or non-canonical type numbers (leading zeros such as `02.` are
 * rejected; only `0` itself may start with zero). Unknown numbers are
 * rejected by the class checks below.
 */
function splitHeader(value: string): SplitHeader | null {
  const dot = value.indexOf(".");
  if (dot <= 0) return null;
  const typeText = value.slice(0, dot);
  if (!/^(0|[1-9][0-9]*)$/.test(typeText)) return null;
  return { typeNum: Number(typeText), rest: value.slice(dot + 1) };
}

/**
 * Symmetric class: user `akey`, wrapped user/org private keys, every
 * encrypted cipher/folder/Send/collection/org/attachment-metadata field,
 * `cipher.key`, attachment `akey`, `sends.akey`.
 *
 * Accepts `2.` only: three pipe-separated parts of canonical standard
 * base64 in client wire order `iv|ct|mac`, with IV = 16 bytes, MAC = 32
 * bytes, ciphertext ≥ 16 bytes and a multiple of 16. Type `7.` stays rejected until V2 lands (A3 §10.5);
 * admitting it is a lab-owned change (T-4), never a silent widening here.
 */
export function validateSymmetricEncString(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  const header = splitHeader(value);
  if (header === null || header.typeNum !== 2) return false;
  const parts = header.rest.split("|");
  if (parts.length !== 3) return false;
  const [ivText, ctText, macText] = parts;
  if (ivText === undefined || ctText === undefined || macText === undefined) return false;
  const iv = decodeCanonicalBase64(ivText);
  const ct = decodeCanonicalBase64(ctText);
  const mac = decodeCanonicalBase64(macText);
  if (iv === null || ct === null || mac === null) return false;
  return iv.length === 16 && mac.length === 32 && ct.length >= 16 && ct.length % 16 === 0;
}

/**
 * Key-sharing class: membership `akey`, `key_encrypted`,
 * `reset_password_key`. Accepts `4.` and `3.`: one part (no pipes) of
 * canonical standard base64 decoding to exactly 256 bytes (RSA-2048).
 *
 * Auth-request approval fields (`key`, `masterPasswordHash`) use the same
 * 256-byte rule but accept `4.` **only**: current clients send type 4 and
 * requests live for minutes, so no legacy `3.` value needs admission
 * (A3 §10.5 auth-request row, AN-LWD-15).
 */
export function validateKeySharingEncString(value: unknown, authRequestOnly: boolean): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  const header = splitHeader(value);
  if (header === null) return false;
  if (authRequestOnly ? header.typeNum !== 4 : header.typeNum !== 3 && header.typeNum !== 4) {
    return false;
  }
  if (header.rest.includes("|")) return false;
  const raw = decodeCanonicalBase64(header.rest);
  return raw !== null && raw.length === 256;
}

/**
 * DER tag-length-value cursor. Lengths use short or long form only, capped
 * at two long-form bytes: anything at or above 64 KiB is rejected. That cap
 * is intentional (RSA-2048 SPKI material is far smaller) and fail-closed —
 * do not widen it into permissiveness.
 */
interface Tlv {
  tag: number;
  contentOffset: number;
  contentLength: number;
  totalLength: number;
}

function readTlv(der: Uint8Array, offset: number): Tlv | null {
  if (offset + 2 > der.length) return null;
  const tag = der[offset];
  const lengthByte = der[offset + 1];
  if (tag === undefined || lengthByte === undefined) return null;
  let contentLength: number;
  let headerLength: number;
  if (lengthByte < 0x80) {
    contentLength = lengthByte;
    headerLength = 2;
  } else {
    // Indefinite form (0x80) is never valid here. DER also requires the
    // shortest length encoding: short form below 128, no leading zero bytes,
    // and one long-form byte only from 128 (two only from 256).
    const count = lengthByte & 0x7f;
    if (count === 0 || count > 2 || offset + 2 + count > der.length) return null;
    contentLength = 0;
    for (let i = 0; i < count; i++) {
      const lengthPart = der[offset + 2 + i];
      if (lengthPart === undefined) return null;
      contentLength = contentLength * 256 + lengthPart;
    }
    if (der[offset + 2] === 0x00) return null;
    if (count === 1 && contentLength < 0x80) return null;
    if (count === 2 && contentLength < 0x100) return null;
    headerLength = 2 + count;
  }
  if (offset + headerLength + contentLength > der.length) return null;
  return {
    tag,
    contentOffset: offset + headerLength,
    contentLength,
    totalLength: headerLength + contentLength,
  };
}

/** Minimal non-negative INTEGER value bytes (DER requires minimal encoding). */
function readIntegerValue(
  der: Uint8Array,
  offset: number,
): { value: Uint8Array; next: number } | null {
  const tlv = readTlv(der, offset);
  if (tlv === null || tlv.tag !== 0x02 || tlv.contentLength === 0) return null;
  let value = der.slice(tlv.contentOffset, tlv.contentOffset + tlv.contentLength);
  const first = value[0];
  if (first === undefined) return null;
  if (first === 0x00) {
    // Leading zero is legal only to keep a 2048-bit-class value positive.
    const second = value[1];
    if (value.length === 1 || second === undefined || (second & 0x80) === 0) return null;
    value = value.slice(1);
  } else if ((first & 0x80) !== 0) {
    return null;
  }
  return { value, next: offset + tlv.totalLength };
}

const RSA_ENCRYPTION_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

function bytesEqual(a: Uint8Array, b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === undefined || a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * SPKI check for user/org `publicKey` and auth-request `publicKey` fields:
 * canonical base64 of a DER `SubjectPublicKeyInfo` whose algorithm is
 * RSA (OID 1.2.840.113549.1.1.1) with NULL parameters, wrapping an
 * `RSAPublicKey` with a 2048-bit modulus and exponent 65537. Every TLV is
 * consumed exactly: trailing bytes, PKCS#1, EC keys, 255/257-byte moduli
 * and wrong exponents all fail. Shared with the keys routes (R-2).
 */
export function validateSpkiPublicKey(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  const der = decodeCanonicalBase64(value);
  if (der === null) return false;
  const outer = readTlv(der, 0);
  if (
    outer === null ||
    outer.tag !== 0x30 ||
    outer.contentOffset + outer.contentLength !== der.length
  ) {
    return false;
  }
  let cursor = outer.contentOffset;
  const end = cursor + outer.contentLength;
  // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption, NULL }.
  const alg = readTlv(der, cursor);
  if (alg === null || alg.tag !== 0x30) return false;
  const algEnd = alg.contentOffset + alg.contentLength;
  const oid = readTlv(der, alg.contentOffset);
  if (
    oid === null ||
    oid.tag !== 0x06 ||
    !bytesEqual(
      der.slice(oid.contentOffset, oid.contentOffset + oid.contentLength),
      RSA_ENCRYPTION_OID,
    )
  ) {
    return false;
  }
  const params = readTlv(der, alg.contentOffset + oid.totalLength);
  if (
    params === null ||
    params.tag !== 0x05 ||
    params.contentLength !== 0 ||
    params.contentOffset + params.contentLength !== algEnd
  ) {
    return false;
  }
  cursor += alg.totalLength;
  // subjectPublicKey: BIT STRING with zero unused bits wrapping RSAPublicKey.
  const bitString = readTlv(der, cursor);
  if (bitString === null || bitString.tag !== 0x03 || bitString.contentLength < 1) return false;
  const unusedBits = der[bitString.contentOffset];
  if (unusedBits === undefined || unusedBits !== 0x00) return false;
  if (bitString.contentOffset + bitString.contentLength !== end) return false;
  const keyBytes = der.slice(
    bitString.contentOffset + 1,
    bitString.contentOffset + bitString.contentLength,
  );
  const inner = readTlv(keyBytes, 0);
  if (
    inner === null ||
    inner.tag !== 0x30 ||
    inner.contentOffset + inner.contentLength !== keyBytes.length
  ) {
    return false;
  }
  const modulus = readIntegerValue(keyBytes, inner.contentOffset);
  if (modulus === null) return false;
  const exponent = readIntegerValue(keyBytes, modulus.next);
  if (exponent === null || exponent.next !== inner.contentOffset + inner.contentLength)
    return false;
  const modulusFirst = modulus.value[0];
  return (
    modulus.value.length === 256 &&
    modulusFirst !== undefined &&
    (modulusFirst & 0x80) !== 0 &&
    bytesEqual(exponent.value, [0x01, 0x00, 0x01])
  );
}

/** One shared entry point: validates `value` against its §10.5 class. */
export function validateEncString(value: unknown, cls: EncStringClass): boolean {
  switch (cls) {
    case "symmetric":
      return validateSymmetricEncString(value);
    case "key-sharing":
      return validateKeySharingEncString(value, false);
    case "auth-request":
      return validateKeySharingEncString(value, true);
    case "public-key":
      return validateSpkiPublicKey(value);
  }
}
