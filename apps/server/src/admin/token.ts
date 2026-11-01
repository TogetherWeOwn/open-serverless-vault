// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Setup-token handling (ADR-008 §8.6, m1-spec §3.2).
 *
 * The token is 100 random bits shown as 20 Crockford base32 characters
 * (5 groups of 4). D1 keeps only the generation hash; the server compares
 * SHA-256 digests with `timingSafeEqual` so at most 5 comparisons ever
 * happen per token (the reservation caps attempts at 5).
 *
 * This module is dependency-free: no env, no D1, no imports beside the
 * WebCrypto global. The admin UI ships its own mirror of `canonicalize`
 * (string ops only); the two share vectors in `test/admin/token.test.ts`.
 */

/** Crockford base32 without I, L, O, U (confusables map onto 0/1, U is refused). */
export const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Canonical form: uppercase, whitespace and hyphens stripped, O→0, I/L→1. */
export function canonicalize(raw: string): string {
  return raw
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

/** True when the canonical input is a well-formed 20-character code. */
export function isCanonicalCode(canonical: string): boolean {
  if (canonical.length !== 20) return false;
  for (const ch of canonical) {
    if (!CROCKFORD_ALPHABET.includes(ch)) return false;
  }
  return true;
}

/** 100 bits of CSPRNG as 20 Crockford characters. Throws when asked for anything else. */
export function generateToken(randomBytes: Uint8Array): string {
  if (randomBytes.length * 8 < 100) {
    throw new Error("generateToken needs at least 100 bits");
  }
  let acc = 0;
  let bits = 0;
  let out = "";
  for (const byte of randomBytes) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 20) {
      bits -= 5;
      out += CROCKFORD_ALPHABET[(acc >>> bits) & 31];
    }
    if (out.length >= 20) break;
    acc &= (1 << bits) - 1;
  }
  if (out.length !== 20) throw new Error("generateToken produced a short code");
  return out;
}

/** Display form: 5 groups of 4 joined with hyphens (terminal and UI only). */
export function groupToken(canonical: string): string {
  return [0, 4, 8, 12, 16].map((i) => canonical.slice(i, i + 4)).join("-");
}

function taggedHashInput(canonical: string): Uint8Array {
  const prefix = new TextEncoder().encode("admin-setup-gen:v1");
  const body = new TextEncoder().encode(canonical);
  const out = new Uint8Array(prefix.length + 1 + body.length);
  out.set(prefix, 0);
  out[prefix.length] = 0;
  out.set(body, prefix.length + 1);
  return out;
}

/**
 * Generation hash: hex SHA-256 of `"admin-setup-gen:v1" ‖ 0x00 ‖ canonical`.
 * Identifies which token the counters belong to (ADR-008 §8.4.2). The
 * `admin:recover` CLI carries this value to D1, never the token.
 */
export async function generationHash(canonical: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", taggedHashInput(canonical));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 of the canonical input, for the constant-time comparison. */
export async function codeDigest(canonical: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return new Uint8Array(digest);
}

/** Constant-time byte equality (lengths are always equal here; mismatch is false). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}
