// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin passphrase verifier (ADR-008 §8.2 row 6, A3 §3 as amended by TWO-555).
 *
 * PBKDF2-HMAC-SHA256, 600,000 iterations, 32-byte salt, alg tag
 * `pbkdf2-sha256`. WebCrypto only (CR-M1-10: server crypto is WebCrypto-only;
 * there is no `node:crypto` import anywhere under `src/`). The C-1 gate
 * (AN-VER-08, verification deploy) decides whether this construction stands
 * or a vetted non-WebCrypto implementation replaces it at unchanged
 * parameters — parameters are pinned here and never lowered.
 *
 * The passphrase opens only the admin pages. It never unlocks a vault.
 */

export const VERIFIER_ALG = "pbkdf2-sha256";
export const VERIFIER_ITERATIONS = 600_000;
export const VERIFIER_SALT_BYTES = 32;
export const VERIFIER_HASH_BYTES = 32;

/** At least 16 code points after NFC, at most 1,024 UTF-8 bytes (A-1). */
export type PassphraseRule = "too_short" | "too_long" | "mismatch";

export function checkPassphraseRules(passphrase: string, confirm?: string): PassphraseRule | null {
  const nfc = passphrase.normalize("NFC");
  if ([...nfc].length < 16) return "too_short";
  if (new TextEncoder().encode(nfc).length > 1024) return "too_long";
  if (confirm !== undefined && confirm !== passphrase) return "mismatch";
  return null;
}

/** Copy for a rule failure (UX §5 S2–S4; also returned by the server 400). */
export function passphraseRuleCopy(rule: PassphraseRule, passphrase: string): string {
  const n = [...passphrase.normalize("NFC")].length;
  if (rule === "too_short") {
    return `Use at least 16 characters. This one has ${n}. This didn't use up a try.`;
  }
  if (rule === "too_long") {
    return "That's too long. Use at most 1,024 bytes (about 1,000 plain letters). This didn't use up a try.";
  }
  return "The passphrases don't match. Type it again.";
}

export interface VerifierRecord {
  alg: string;
  iterations: number;
  salt: Uint8Array;
  hash: Uint8Array;
}

/**
 * Raw PBKDF2-HMAC-SHA256 via WebCrypto. Exported so the known-answer tests
 * pin the module's own `deriveBits` path (RFC 7914 §11 vectors need 64-byte
 * outputs; production verifiers always use `VERIFIER_HASH_BYTES`).
 */
export async function pbkdf2(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  bytes: number = VERIFIER_HASH_BYTES,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase.normalize("NFC")),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

/** Derive a fresh verifier (fresh 32-byte salt). CPU-heavy by design (~1 s). */
export async function deriveVerifier(passphrase: string): Promise<VerifierRecord> {
  const salt = crypto.getRandomValues(new Uint8Array(VERIFIER_SALT_BYTES));
  const hash = await pbkdf2(passphrase, salt, VERIFIER_ITERATIONS);
  return { alg: VERIFIER_ALG, iterations: VERIFIER_ITERATIONS, salt, hash };
}

/** Verify against a stored record. Unknown alg/iterations fail closed. */
export async function verifyPassphrase(
  passphrase: string,
  record: VerifierRecord,
): Promise<boolean> {
  if (record.alg !== VERIFIER_ALG) return false;
  if (record.iterations !== VERIFIER_ITERATIONS) return false;
  if (record.salt.length !== VERIFIER_SALT_BYTES) return false;
  if (record.hash.length !== VERIFIER_HASH_BYTES) return false;
  const candidate = await pbkdf2(passphrase, record.salt, record.iterations);
  let diff = 0;
  for (let i = 0; i < VERIFIER_HASH_BYTES; i += 1) {
    diff |= (candidate[i] ?? 0) ^ (record.hash[i] ?? 0);
  }
  return diff === 0;
}
