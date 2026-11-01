// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin session cookies, CSRF tokens and lifetimes (ADR-008 §8.7).
 *
 * - Cookie: `__Host-admin_session=<base64url(32B)>; Path=/; Secure;
 *   HttpOnly; SameSite=Strict; Max-Age=28800`. No `Domain`, so it is
 *   host-only. Cleared with `Max-Age=0`.
 * - D1 keeps only SHA-256 of the secret (`admin_sessions.id_hash`).
 * - CSRF: `base64url(HMAC-SHA256(key = session secret, "admin-csrf:v1"))`,
 *   derived — nothing stored. Required as `X-CSRF-Token` on every
 *   state-changing request.
 * - Lifetime enforced server-side: 20 min idle, 8 h absolute.
 *   `Max-Age` only helps the browser forget the cookie.
 */

export const SESSION_COOKIE = "__Host-admin_session";
export const CSRF_HEADER = "X-CSRF-Token";
export const CSRF_CONTEXT = "admin-csrf:v1";

/** 20 minutes idle, 8 hours absolute (m1-spec §3.2), in milliseconds. */
export const SESSION_IDLE_MS = 20 * 60 * 1000;
export const SESSION_ABSOLUTE_MS = 8 * 60 * 60 * 1000;

export interface IssuedSession {
  /** Raw 32-byte secret. Only ever travels in the Set-Cookie value. */
  secret: Uint8Array;
  idHash: Uint8Array;
  csrfToken: string;
  createdAtMs: number;
  idleExpiresAtMs: number;
  absoluteExpiresAtMs: number;
}

function base64urlEncode(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  const b64 = btoa(s);
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(text)) return null;
  let b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4 !== 0) b64 += "=";
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

async function sha256Hex(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return new Uint8Array(digest);
}

/** Derive the CSRF synchronizer token for a session secret. */
export async function deriveCsrfToken(secret: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    secret as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(CSRF_CONTEXT));
  return base64urlEncode(new Uint8Array(sig));
}

/** Issue a fresh session after the passphrase verifies (no pre-auth cookie). */
export async function issueSession(nowMs: number): Promise<IssuedSession> {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const idHash = await sha256Hex(secret);
  return {
    secret,
    idHash,
    csrfToken: await deriveCsrfToken(secret),
    createdAtMs: nowMs,
    idleExpiresAtMs: nowMs + SESSION_IDLE_MS,
    absoluteExpiresAtMs: nowMs + SESSION_ABSOLUTE_MS,
  };
}

/** Serialize the session cookie (or its clearing form with `clear: true`). */
export function serializeSessionCookie(secret: Uint8Array, opts: { clear?: boolean } = {}): string {
  if (opts.clear) {
    return `${SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`;
  }
  return (
    `${SESSION_COOKIE}=${base64urlEncode(secret)}; Path=/; Secure; ` +
    `HttpOnly; SameSite=Strict; Max-Age=28800`
  );
}

/** Parse the session secret from a Cookie header. First match wins. */
export function parseSessionCookie(cookieHeader: string | null | undefined): Uint8Array | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() !== SESSION_COOKIE) continue;
    const decoded = base64urlDecode(part.slice(eq + 1).trim());
    if (decoded && decoded.length === 32) return decoded;
  }
  return null;
}

/**
 * Client IP prefix for rate limiting and audit (A3 §8: only
 * `CF-Connecting-IP`, never `X-Forwarded-For`). IPv4 → /24, IPv6 → /64,
 * anything else → `"unknown"`.
 */
export function clientPrefix(ip: string | null): string {
  if (!ip) return "unknown";
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (v4) {
    const octets = [v4[1], v4[2], v4[3], v4[4]].map(Number);
    if (octets.every((n) => n >= 0 && n <= 255)) {
      return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
    }
    return "unknown";
  }
  if (ip.includes(":")) {
    const expanded = expandIPv6(ip.trim());
    if (!expanded) return "unknown";
    return `${expanded.slice(0, 4).join(":")}::/64`;
  }
  return "unknown";
}

/** Expand a literal IPv6 address to 8 hextets, or null when malformed. */
export function expandIPv6(ip: string): string[] | null {
  const zone = ip.indexOf("%");
  const addr = (zone < 0 ? ip : ip.slice(0, zone)).toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(addr) || addr.includes(":::")) return null;
  // Embedded IPv4 tail (e.g. ::ffff:192.0.2.1).
  let tail: string[] = [];
  let head = addr;
  const lastColon = addr.lastIndexOf(":");
  if (lastColon >= 0 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr.slice(lastColon + 1));
    if (!v4) return null;
    const octets = [v4[1], v4[2], v4[3], v4[4]].map(Number);
    if (!octets.every((n) => n >= 0 && n <= 255)) return null;
    const [o0 = 0, o1 = 0, o2 = 0, o3 = 0] = octets;
    tail = [((o0 << 8) | o1).toString(16), ((o2 << 8) | o3).toString(16)];
    head = addr.slice(0, lastColon);
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] === "" || halves[0] === undefined ? [] : halves[0].split(":");
  const rightHalf = halves.length === 2 ? halves[1] : undefined;
  const right = rightHalf === "" || rightHalf === undefined ? [] : rightHalf.split(":");
  const all = [...left, ...right];
  if (halves.length === 1 && all.length + tail.length !== 8) return null;
  if (!all.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const zeros = 8 - tail.length - all.length;
  if (halves.length === 2 && zeros < 1) return null;
  if (halves.length === 1 && zeros !== 0) return null;
  const groups = [
    ...left,
    ...Array<string>(halves.length === 2 ? zeros : 0).fill("0"),
    ...right,
    ...tail,
  ];
  if (groups.length !== 8) return null;
  return groups.map((g) => g.replace(/^0+([0-9a-f]+)$/, "$1"));
}
