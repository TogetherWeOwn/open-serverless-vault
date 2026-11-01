// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin-class admission check (m1-spec §3.2, ADR-008 §8.4.3).
 *
 * This is the `admin` verifier for the admission guard (`http/admission.ts`,
 * R6 §6.1 step 3 credentials): the cookie session is live when the cookie
 * parses, its D1 row exists, and neither the idle nor the absolute limit has
 * passed. The check is read-only — no timer slides, no audit rows, no
 * counters — and its 401 is byte-identical to the handlers' `unauthorized`
 * (`auth/admin-flows.ts`), so a refusal looks the same whether the guard or
 * a handler says no.
 *
 * Layering: the guard answers *who* is calling (session liveness). CSRF and
 * Origin stay with the state-changing handlers (A-5/A-3), next to the
 * synchronizer token they consume — checking them twice would only risk
 * drift, and the handlers' refusal matrix is unchanged by this move.
 */

// biome-ignore lint/suspicious/noExplicitAny: Hono context type varies by call site.
type Ctx = any;

import { readSession } from "../db/admin";
import type { Env } from "../env";
import { parseSessionCookie } from "./admin-session";

const FULL_CSP =
  "default-src 'none'; style-src 'self'; script-src 'self'; " +
  "img-src 'self'; connect-src 'self'; frame-ancestors 'none'; " +
  "base-uri 'none'; form-action 'self'";

export function adminHeaders(): Record<string, string> {
  return { "Cache-Control": "no-store", "Content-Security-Policy": FULL_CSP };
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return new Uint8Array(digest);
}

/**
 * Live admin session, or null-shaped. Cookie parses, row exists, both
 * lifetimes unexpired — computed against `nowMs`, stored against micros.
 */
export async function verifyAdminSession(
  env: Env,
  cookieHeader: string | null | undefined,
  nowMs: number,
): Promise<boolean> {
  const secret = parseSessionCookie(cookieHeader);
  if (!secret) return false;
  const row = await readSession(env, await sha256Bytes(secret));
  if (!row) return false;
  const now = nowMs * 1000;
  if (row.idleExpiresAt <= now || row.absoluteExpiresAt <= now) return false;
  return true;
}

/** The guard's refusal: same status, body and headers as the handlers'. */
export function adminUnauthorized(c: Ctx): Response {
  return c.json({ error: "unauthorized" }, 401, adminHeaders());
}
