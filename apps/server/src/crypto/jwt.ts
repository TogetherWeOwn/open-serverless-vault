// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Minimal JWT helpers over WebCrypto (A3 §4.1, R6 §6.1 step 3).
 *
 * This module is pure: base64url, strict JWT parsing and pinned RS256
 * verification. It holds no keys, performs no I/O and imports nothing
 * internal (A1 §1.3 `crypto/` row). Key selection by `kid`, claim checks
 * and the D1 rule-1 read live in `auth/`; the only caller of `verify`
 * outside tests is the admission guard.
 */

const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** base64url (no padding) encode. */
export function base64urlEncode(data: Uint8Array): string {
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** base64url (no padding) decode. Throws `JwtSyntaxError` on bad input. */
export function base64urlDecode(input: string): Uint8Array {
  if (!B64URL_RE.test(input) || input.length % 4 === 1) {
    throw new JwtSyntaxError("bad base64url");
  }
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new JwtSyntaxError("bad base64url");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  // Reject non-canonical encodings: when the decoded length is not a
  // multiple of 3 bytes the final character carries unused low bits, and
  // decoders ignore them — so several strings would decode to the same
  // bytes (malleable wrap blobs, wrap roots and JWT signatures). Canonical
  // output re-encodes to the identical string.
  if (base64urlEncode(out) !== input) {
    throw new JwtSyntaxError("bad base64url");
  }
  return out;
}

/** Strict JWT syntax failure (admission step 3 rejects before any I/O). */
export class JwtSyntaxError extends Error {
  override name = "JwtSyntaxError";
}

export interface ParsedJwt {
  readonly header: Record<string, unknown>;
  readonly payload: Record<string, unknown>;
  /** ASCII `headerB64.payloadB64` — the exact bytes the signature covers. */
  readonly signingInput: string;
  readonly signature: Uint8Array;
}

function parseSegment(segment: string, what: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder().decode(base64urlDecode(segment)));
  } catch {
    throw new JwtSyntaxError(`bad ${what}`);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new JwtSyntaxError(`bad ${what}`);
  }
  return value as Record<string, unknown>;
}

/**
 * Strictly parse `headerB64.payloadB64.signatureB64`. Rejects anything that
 * is not three base64url segments decoding to JSON objects — including
 * `alg: none` shapes (empty signature) and JWS JSON serialization.
 */
export function parseJwt(token: string): ParsedJwt {
  if (typeof token !== "string" || token.length === 0 || token.length > 8192) {
    throw new JwtSyntaxError("bad token shape");
  }
  const parts = token.split(".");
  if (parts.length !== 3) throw new JwtSyntaxError("bad token shape");
  const [headerB64, payloadB64, signatureB64] = parts;
  if (!headerB64 || !payloadB64 || !signatureB64) throw new JwtSyntaxError("bad token shape");
  return {
    header: parseSegment(headerB64, "header"),
    payload: parseSegment(payloadB64, "payload"),
    signingInput: `${headerB64}.${payloadB64}`,
    signature: base64urlDecode(signatureB64),
  };
}

/** Import an RSA public JWK for RS256 verification. */
export async function importRsaPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
}

/** Pinned-algorithm RS256 verification over the exact signing input. */
export async function verifyRs256(
  publicKey: CryptoKey,
  signingInput: string,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    return await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      signature,
      new TextEncoder().encode(signingInput),
    );
  } catch {
    return false;
  }
}
