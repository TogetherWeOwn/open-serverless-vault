// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Tier 2 exact counters for admin login (`rate_counters`, ADR-008 §8.4.3,
 * A3 §8 row "Admin login").
 *
 * Row keys are `HMAC(throttle-hmac, purpose ‖ 0x00 ‖ subject ‖ 0x00 ‖ prefix)`
 * where the HMAC key is the `auth-kek:throttle-hmac:v1` HKDF-SHA256 sub-key
 * of `AUTH_KEK` — the counter table never holds a plaintext subject. Only
 * the current `AUTH_KEK` kid is ever used (§8.3). A missing or malformed
 * `AUTH_KEK` fails closed: the caller must refuse the login, never run the
 * KDF unthrottled.
 *
 * Policy (mirrors the A3 grant row for the admin class):
 * - per (admin, prefix): after 5 failures, delays of 1 s, 2 s, 4 s, …
 *   capped at 15 min. Checked before PBKDF2; the request refused by the
 *   counter never reaches the KDF.
 * - global admin ceiling: 50 failures in 24 h → a 1 h delay for every
 *   prefix. One success clears the per-prefix row, never the ceiling.
 * - never a hard lockout: delays expire, and rows older than 24 h restart.
 * M1 subset: no success-marker exemption (A3 markers stay M2, §8.4.3).
 */

export const THROTTLE_HMAC_LABEL = "auth-kek:throttle-hmac:v1";
export const ADMIN_LOGIN_PURPOSE = "admin-login";
export const ADMIN_LOGIN_SUBJECT = "admin";

const PROGRESSIVE_BASE_S = 1;
const PROGRESSIVE_CAP_S = 15 * 60;
const PREFIX_FAILURES_BEFORE_DELAY = 5;
const CEILING_FAILURES = 50;
const CEILING_WINDOW_US = 24 * 60 * 60 * 1_000_000;
const CEILING_DELAY_S = 60 * 60;

/** Parsed `<kid>.<key>` root (ADR-008 §8.2 root format). */
export interface RootKey {
  kid: string;
  key: Uint8Array;
}

export function parseRoot(secret: string | undefined): RootKey | null {
  if (!secret) return null;
  const dot = secret.indexOf(".");
  if (dot < 0) return null;
  const kid = secret.slice(0, dot);
  const keyText = secret.slice(dot + 1);
  if (!/^[a-z0-9]{8}$/.test(kid)) return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(keyText)) return null;
  let b64 = keyText.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  try {
    const bin = atob(b64);
    if (bin.length !== 32) return null;
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) key[i] = bin.charCodeAt(i);
    return { kid, key };
  } catch {
    return null;
  }
}

/**
 * `HKDF-SHA256(IKM = root key, salt = 32 zero bytes, info = label)`, 32 bytes,
 * derived per isolate per (root kid, label) (ADR-008 §8.3). No root is ever
 * used raw — including for HMAC.
 */
export async function deriveSubKey(root: RootKey, label: string): Promise<Uint8Array> {
  const ikm = await crypto.subtle.importKey(
    "raw",
    root.key as BufferSource,
    { name: "HKDF", hash: "SHA-256" },
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: new TextEncoder().encode(label),
    },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

/** HMAC-SHA256 row key for `rate_counters.key` (BLOB PK). */
export async function throttleRowKey(
  hmacKey: Uint8Array,
  purpose: string,
  subject: string,
  prefix: string,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    hmacKey as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const input = new TextEncoder().encode(`${purpose}\0${subject}\0${prefix}`);
  const sig = await crypto.subtle.sign("HMAC", key, input);
  return new Uint8Array(sig);
}

/** Delay in seconds for a per-prefix counter holding `count` failures. */
export function prefixDelaySeconds(count: number): number {
  if (count <= PREFIX_FAILURES_BEFORE_DELAY) return 0;
  const shift = count - PREFIX_FAILURES_BEFORE_DELAY - 1;
  const delay = PROGRESSIVE_BASE_S * 2 ** Math.min(shift, 20);
  return Math.min(delay, PROGRESSIVE_CAP_S);
}

export interface ThrottleDecision {
  /** Refuse with 429 when set (seconds, for `Retry-After`). */
  retryAfterS: number | null;
}

/**
 * Pure policy evaluation over the two counter rows (null when no row yet).
 * Times are epoch microseconds. Keeps the D1 reads/writes in `db/admin.ts`
 * and the policy here so the delays are unit-testable without a database.
 */
export function evaluateThrottle(
  prefix: { count: number; windowStart: number; delayUntil: number | null } | null,
  ceiling: { count: number; windowStart: number; delayUntil: number | null } | null,
  nowUs: number,
): ThrottleDecision {
  const remaining = (delayUntil: number | null): number | null => {
    if (delayUntil === null || delayUntil <= nowUs) return null;
    return Math.max(1, Math.ceil((delayUntil - nowUs) / 1_000_000));
  };
  const prefixWait = prefix ? remaining(prefix.delayUntil) : null;
  if (prefixWait !== null) return { retryAfterS: prefixWait };
  // A ceiling row older than 24 h restarts instead of refusing.
  if (ceiling && ceiling.windowStart + CEILING_WINDOW_US > nowUs) {
    const ceilingWait = remaining(ceiling.delayUntil);
    if (ceilingWait !== null) return { retryAfterS: ceilingWait };
  }
  return { retryAfterS: null };
}

export interface ThrottleIncrement {
  count: number;
  windowStart: number;
  delayUntil: number | null;
}

/** Next per-prefix row after one more wrong passphrase. */
export function nextPrefixRow(
  current: { count: number; windowStart: number } | null,
  nowUs: number,
): ThrottleIncrement {
  const count = (current?.count ?? 0) + 1;
  const windowStart = current?.windowStart ?? nowUs;
  const delayS = prefixDelaySeconds(count);
  return {
    count,
    windowStart,
    delayUntil: delayS > 0 ? nowUs + delayS * 1_000_000 : null,
  };
}

/** Next global-ceiling row after one more wrong passphrase. */
export function nextCeilingRow(
  current: { count: number; windowStart: number } | null,
  nowUs: number,
): ThrottleIncrement {
  let count = (current?.count ?? 0) + 1;
  let windowStart = current?.windowStart ?? nowUs;
  if (windowStart + CEILING_WINDOW_US <= nowUs) {
    count = 1;
    windowStart = nowUs;
  }
  return {
    count,
    windowStart,
    delayUntil: count >= CEILING_FAILURES ? nowUs + CEILING_DELAY_S * 1_000_000 : null,
  };
}
