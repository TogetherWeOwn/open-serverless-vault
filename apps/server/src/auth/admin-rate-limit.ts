// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Tier 1 rate limiting for the admin setup and login classes (A3 §8 tiers).
 *
 * Uses the `RL_GLOBAL`/`RL_CLIENT` Workers Rate Limiting bindings when they
 * are usable (provisioned namespace), and an in-isolate fixed-window map
 * otherwise — the placeholder namespace ids in `wrangler.jsonc` mean local
 * runs and this card's tests exercise the fallback. The fallback is
 * approximate per isolate, exactly like the auth framework's; the exact
 * security control is the Tier 2 D1 counter (setup burn, login delays).
 * The rate-limit numbers card owns the limits; these defaults are
 * placeholders in the shape of the A3 table.
 */

export interface ClassLimits {
  /** Requests per window for one client prefix. */
  perPrefix: { limit: number; windowS: number };
  /** Requests per window across all prefixes. */
  global: { limit: number; windowS: number };
}

export const SETUP_LIMITS: ClassLimits = {
  perPrefix: { limit: 10, windowS: 60 },
  global: { limit: 100, windowS: 300 },
};

/** A3 §8 row "Admin login": 3 per 300 s (parity `ADMIN_RATELIMIT`). */
export const LOGIN_LIMITS: ClassLimits = {
  perPrefix: { limit: 3, windowS: 300 },
  global: { limit: 30, windowS: 300 },
};

export interface LimitOutcome {
  allowed: boolean;
  retryAfterS: number;
}

interface Window {
  count: number;
  resetMs: number;
}

const fallbackState = new Map<string, Window>();

function fallbackCheck(key: string, limit: number, windowS: number, nowMs: number): LimitOutcome {
  if (fallbackState.size > 4096) {
    const now = nowMs;
    for (const [k, w] of fallbackState) {
      if (w.resetMs <= now) fallbackState.delete(k);
    }
  }
  const current = fallbackState.get(key);
  if (!current || current.resetMs <= nowMs) {
    fallbackState.set(key, { count: 1, resetMs: nowMs + windowS * 1000 });
    return { allowed: true, retryAfterS: 0 };
  }
  if (current.count < limit) {
    current.count += 1;
    return { allowed: true, retryAfterS: 0 };
  }
  return { allowed: false, retryAfterS: Math.max(1, Math.ceil((current.resetMs - nowMs) / 1000)) };
}

interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

function asBinding(value: unknown): RateLimitBinding | null {
  if (!value || typeof value !== "object") return null;
  if (typeof (value as { limit?: unknown }).limit !== "function") return null;
  return value as RateLimitBinding;
}

/**
 * Fixed-window check: per-prefix first, then global. A binding failure (or
 * an unprovisioned placeholder namespace) falls back to the in-isolate map
 * rather than failing open or closed.
 */
export async function checkClassLimits(
  bindings: { global: unknown; client: unknown },
  routeClass: string,
  prefix: string,
  limits: ClassLimits,
  nowMs: number,
): Promise<LimitOutcome> {
  const scopes: Array<{ binding: unknown; key: string; limit: number; windowS: number }> = [
    {
      binding: bindings.client,
      key: `osv-admin-v1:${routeClass}:prefix:${prefix}`,
      limit: limits.perPrefix.limit,
      windowS: limits.perPrefix.windowS,
    },
    {
      binding: bindings.global,
      key: `osv-admin-v1:${routeClass}:global`,
      limit: limits.global.limit,
      windowS: limits.global.windowS,
    },
  ];
  for (const scope of scopes) {
    const binding = asBinding(scope.binding);
    if (binding) {
      try {
        const outcome = await binding.limit({ key: scope.key });
        if (!outcome.success) {
          return { allowed: false, retryAfterS: scope.windowS };
        }
        continue;
      } catch {
        // Unusable binding (e.g. the unprovisioned placeholder): fall through.
      }
    }
    const fallback = fallbackCheck(
      `${scope.key}:${scope.limit}/${scope.windowS}`,
      scope.limit,
      scope.windowS,
      nowMs,
    );
    if (!fallback.allowed) return fallback;
  }
  return { allowed: true, retryAfterS: 0 };
}

/** Test hook: forget all fallback windows. */
export function resetFallbackForTests(): void {
  fallbackState.clear();
}
