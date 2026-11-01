// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Tier 1 class limits (A3 §8 tiers). The bindings-first path falls back to
 * the in-isolate fixed window when the namespace is a placeholder — local
 * runs and these tests exercise the fallback. Exactness is Tier 2's job.
 */
import { beforeEach, describe, expect, it } from "vitest";
import {
  checkClassLimits,
  LOGIN_LIMITS,
  resetFallbackForTests,
  SETUP_LIMITS,
} from "../../src/auth/admin-rate-limit";

const LIMITS = { perPrefix: { limit: 2, windowS: 60 }, global: { limit: 100, windowS: 60 } };

beforeEach(() => {
  resetFallbackForTests();
});

describe("fallback window", () => {
  it("allows up to the limit, then refuses with Retry-After", async () => {
    const bindings = { global: null, client: null };
    expect((await checkClassLimits(bindings, "t", "p", LIMITS, 0)).allowed).toBe(true);
    expect((await checkClassLimits(bindings, "t", "p", LIMITS, 1_000)).allowed).toBe(true);
    const refused = await checkClassLimits(bindings, "t", "p", LIMITS, 2_000);
    expect(refused.allowed).toBe(false);
    expect(refused.retryAfterS).toBeGreaterThan(0);
    // Another prefix is unaffected.
    expect((await checkClassLimits(bindings, "t", "other", LIMITS, 2_000)).allowed).toBe(true);
  });

  it("recovers when the window passes", async () => {
    const bindings = { global: null, client: null };
    await checkClassLimits(bindings, "t", "p", LIMITS, 0);
    await checkClassLimits(bindings, "t", "p", LIMITS, 1_000);
    expect((await checkClassLimits(bindings, "t", "p", LIMITS, 61_000)).allowed).toBe(true);
  });
});

describe("bindings first", () => {
  it("a throwing binding falls back instead of failing open or closed", async () => {
    const bindings = {
      global: null,
      client: {
        limit: async () => {
          throw new Error("unprovisioned");
        },
      },
    };
    expect((await checkClassLimits(bindings, "t", "p", LIMITS, 0)).allowed).toBe(true);
  });

  it("a refusing binding refuses with the class window", async () => {
    const bindings = {
      global: null,
      client: { limit: async () => ({ success: false }) },
    };
    const out = await checkClassLimits(bindings, "t", "p", LIMITS, 0);
    expect(out.allowed).toBe(false);
    expect(out.retryAfterS).toBe(60);
  });
});

describe("shipped placeholders", () => {
  it("match the A3 shapes until the numbers card sets them", () => {
    expect(SETUP_LIMITS.perPrefix.limit).toBeGreaterThan(0);
    expect(LOGIN_LIMITS.perPrefix).toEqual({ limit: 3, windowS: 300 });
  });
});
