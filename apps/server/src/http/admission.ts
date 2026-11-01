// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The admission guard: every request served by the router passes R6 §6.1
 * in order — global rate limit, per-client rate limit, path syntax, then
 * credentials — before any handler runs.
 *
 * Rate limits bind to the `RL_GLOBAL` / `RL_CLIENT` namespaces; when a
 * binding is absent or unusable (local runs, tests) a same-process
 * fixed-window fallback applies the same defaults. Limits stay at the
 * wrangler placeholders until the rate-numbers card sets them.
 *
 * Auth classes: `public` serves after admission; `authenticated` requires
 * a header-only Bearer access token verified by `auth/verifier`
 * (query-string tokens are rejected — there is no hub upgrade path in
 * this milestone); `admin` requires the cookie session verified by
 * `auth/admin-guard` (liveness only — CSRF/Origin stay with the handlers).
 */
import type { MiddlewareHandler } from "hono";
import { adminUnauthorized, verifyAdminSession } from "../auth/admin-guard";
import { resolveDatabase } from "../auth/keys";
import { type AuthContext, verifyAccessToken } from "../auth/verifier";
import type { Env } from "../env";
import { isCanonicalPath } from "./normalize";
import type { RouteAuthEntry } from "./route-inventory";

/** Global rate-limit defaults (per wrangler.jsonc placeholders). */
const GLOBAL_LIMIT = 1000;
const GLOBAL_WINDOW_MS = 60_000;
/** Per-client rate-limit defaults (per wrangler.jsonc placeholders). */
const CLIENT_LIMIT = 100;
const CLIENT_WINDOW_MS = 10_000;

interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

function isRateLimitBinding(value: unknown): value is RateLimitBinding {
  return (
    typeof value === "object" &&
    value !== null &&
    "limit" in value &&
    typeof (value as { limit?: unknown }).limit === "function"
  );
}

interface FallbackWindow {
  count: number;
  resetMs: number;
}

/** Same-process fallback for absent/unusable bindings (tests, local runs). */
const fallbackWindows = new Map<string, FallbackWindow>();

/**
 * Upper bound on retained fallback windows. Expired entries are swept
 * first; if live entries still exceed the cap the oldest-inserted are
 * dropped and their counters restart. This only binds in degraded mode
 * (no usable rate-limit binding); provisioned deployments never touch it.
 */
export const FALLBACK_MAX_WINDOWS = 1024;

/** Test hook: drop all fallback windows. */
export function clearFallbackLimits(): void {
  fallbackWindows.clear();
}

/** Test hook: count retained fallback windows. */
export function fallbackLimitCount(): number {
  return fallbackWindows.size;
}

function evictOverflowFallbackWindows(nowMs: number): void {
  if (fallbackWindows.size <= FALLBACK_MAX_WINDOWS) return;
  // Over the cap: sweep every expired entry (deleting during Map
  // iteration is safe), so one-shot clients can never accumulate.
  for (const [key, window] of fallbackWindows) {
    if (nowMs >= window.resetMs) fallbackWindows.delete(key);
  }
  // Still over the cap with live windows: drop oldest-inserted first so
  // memory stays bounded; their counters restart (degraded mode only).
  while (fallbackWindows.size > FALLBACK_MAX_WINDOWS) {
    const oldest = fallbackWindows.keys().next();
    if (oldest.done) break;
    fallbackWindows.delete(oldest.value);
  }
}

export function checkFallbackLimit(
  key: string,
  nowMs: number,
  max: number,
  windowMs: number,
): boolean {
  const current = fallbackWindows.get(key);
  let allowed: boolean;
  if (!current || nowMs >= current.resetMs) {
    fallbackWindows.set(key, { count: 1, resetMs: nowMs + windowMs });
    allowed = true;
  } else if (current.count >= max) {
    allowed = false;
  } else {
    current.count += 1;
    allowed = true;
  }
  evictOverflowFallbackWindows(nowMs);
  return allowed;
}

async function checkLimit(
  binding: unknown,
  key: string,
  nowMs: number,
  max: number,
  windowMs: number,
): Promise<boolean> {
  if (isRateLimitBinding(binding)) {
    try {
      return (await binding.limit({ key })).success;
    } catch {
      // Unusable binding (e.g. an unprovisioned namespace): fall through
      // to the same-process window rather than fail open or closed.
    }
  }
  return checkFallbackLimit(key, nowMs, max, windowMs);
}

/**
 * Per-client key: the full address for IPv4 (/32); the /64 prefix for
 * IPv6, per R6 §6.1. Missing or unparseable addresses key together as
 * `unknown` — still globally limited, never exempt.
 */
export function clientPrefixKey(ip: string | null | undefined): string {
  const raw = (ip ?? "").trim().split("%")[0];
  if (!raw) return "unknown";
  if (!raw.includes(":")) return `v4:${raw}`;
  if (!/^[0-9a-fA-F:.]+$/.test(raw)) return "unknown";
  const halves = raw.split("::");
  if (halves.length > 2) return "unknown";
  const expand = (part: string): string[] | null => {
    const out: string[] = [];
    if (!part) return out;
    for (const group of part.split(":")) {
      // An empty group outside `::` is never valid.
      if (!group) return null;
      if (group.includes(".")) {
        // Dotted-quad tail: four bytes = two hextets.
        const bytes = group.split(".").map(Number);
        const [b0 = NaN, b1 = NaN, b2 = NaN, b3 = NaN] = bytes;
        if (
          bytes.length !== 4 ||
          [b0, b1, b2, b3].some((b) => !Number.isInteger(b) || b < 0 || b > 255)
        ) {
          return null;
        }
        out.push(((b0 << 8) | b1).toString(16));
        out.push(((b2 << 8) | b3).toString(16));
      } else if (/^[0-9a-fA-F]{1,4}$/.test(group)) {
        out.push(group);
      } else {
        return null;
      }
    }
    return out;
  };
  const head = expand(halves[0] ?? "");
  const tail = halves.length > 1 ? expand(halves[1] ?? "") : [];
  if (!head || !tail) return "unknown";
  const stated = head.length + tail.length;
  // `::` must compress at least one group; without it all eight are stated.
  if (halves.length === 1 ? stated !== 8 : stated > 7) return "unknown";
  const full = [...head, ...Array<string>(8 - stated).fill("0"), ...tail];
  const prefix = full
    .slice(0, 4)
    .map((g) => g.toLowerCase().replace(/^0+/, "") || "0")
    .join(":");
  return `v6:${prefix}`;
}

/** Header-only Bearer extraction. Anything else is "no credentials". */
export function extractBearerToken(header: string | null | undefined): string | null {
  if (!header) return null;
  const space = header.indexOf(" ");
  if (space < 0) return null;
  if (!/^Bearer$/i.test(header.slice(0, space))) return null;
  const token = header.slice(space + 1);
  if (!token || /[\s]/.test(token)) return null;
  return token;
}

/**
 * Build the admission guard for one inventoried route. Steps run in R6
 * §6.1 order and short-circuit: later steps never run after an earlier
 * rejection.
 */
export function admissionGuard(
  entry: RouteAuthEntry,
): MiddlewareHandler<{ Bindings: Env; Variables: { auth?: AuthContext } }> {
  const routeName = `${entry.method} ${entry.path}`;
  return async (c, next) => {
    const nowMs = Date.now();
    // Baseline cache-control for dynamic responses; handlers serving
    // immutable or public content overwrite it (M1-9 first contact).
    c.header("Cache-Control", "no-cache, no-store, max-age=0");

    // Step 1: global rate limit.
    if (!(await checkLimit(c.env.RL_GLOBAL, "g:api", nowMs, GLOBAL_LIMIT, GLOBAL_WINDOW_MS))) {
      c.header("Retry-After", "60");
      return c.json({ error: "rate_limited" }, 429);
    }

    // Step 2: per-client rate limit.
    const prefix = clientPrefixKey(c.req.header("CF-Connecting-IP"));
    if (
      !(await checkLimit(c.env.RL_CLIENT, `c:${prefix}`, nowMs, CLIENT_LIMIT, CLIENT_WINDOW_MS))
    ) {
      c.header("Retry-After", "10");
      return c.json({ error: "rate_limited" }, 429);
    }

    // Step 3 (syntax): only canonical paths reach a route or a credential.
    if (!isCanonicalPath(new URL(c.req.url).pathname)) {
      return c.json({ error: "bad_request" }, 400);
    }

    // Step 3 (credentials) + step 4 (rule 1).
    if (entry.auth === "public") return next();
    if (entry.auth === "admin") {
      // The admin card's verifier (m1-spec §3.2): cookie session, idle and
      // absolute limits, read-only. CSRF/Origin on state changes stay with
      // the handlers (`auth/admin-flows.ts`), which re-check everything.
      const live = await verifyAdminSession(c.env, c.req.header("Cookie"), nowMs);
      if (!live) return adminUnauthorized(c);
      return next();
    }
    if (entry.auth !== "authenticated") {
      // Any future class without a verifier: deny, so the route cannot be
      // served half-guarded before its card lands.
      return c.json({ error: "unauthorized" }, 401);
    }
    const url = new URL(c.req.url);
    if (url.searchParams.has("access_token")) return c.json({ error: "unauthorized" }, 401);
    const token = extractBearerToken(c.req.header("Authorization"));
    if (!token) {
      c.header("WWW-Authenticate", "Bearer");
      return c.json({ error: "unauthorized" }, 401);
    }
    const verified = await verifyAccessToken({
      database: resolveDatabase(c.env),
      token,
      origin: url.origin,
      nowSec: Math.floor(nowMs / 1000),
      route: routeName,
    });
    if (!verified.ok) {
      c.header("WWW-Authenticate", "Bearer");
      return c.json({ error: "unauthorized" }, 401);
    }
    c.set("auth", verified.context);
    return next();
  };
}
