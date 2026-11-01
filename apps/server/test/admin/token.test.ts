// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Setup-token vectors (ADR-008 §8.6). The client mirror in `app.js` shares
 * the canonicalization vectors — both must accept the same spellings and
 * refuse the same shapes, so a typo never costs a try.
 */
import { describe, expect, it } from "vitest";
import {
  CROCKFORD_ALPHABET,
  canonicalize,
  codeDigest,
  generateToken,
  generationHash,
  groupToken,
  isCanonicalCode,
  timingSafeEqual,
} from "../../src/auth/admin-token";

describe("canonicalize", () => {
  it("accepts grouped, lowercase and spaced spellings", () => {
    expect(canonicalize("abcd-efgh-jkmn-prst-vwxyz")).toBe("ABCDEFGHJKMNPRSTVWXYZ");
    expect(canonicalize("  ab12 cd34  ")).toBe("AB12CD34");
  });

  it("maps confusables O->0 and I/L->1, matching the client mirror", () => {
    expect(canonicalize("oil")).toBe("011");
    expect(canonicalize("OIL")).toBe("011");
  });

  it("refuses U and symbols by shape, not by error", () => {
    expect(isCanonicalCode(canonicalize("ABCD-EFGH-JKMN-PRST-VWXUZ"))).toBe(false);
    expect(isCanonicalCode(canonicalize("ABCD!EFGH@JKMN#PRST$VWX"))).toBe(false);
  });

  it("needs exactly 20 Crockford characters", () => {
    expect(isCanonicalCode("A".repeat(19))).toBe(false);
    expect(isCanonicalCode("A".repeat(21))).toBe(false);
    expect(isCanonicalCode("A".repeat(20))).toBe(true);
    for (const ch of CROCKFORD_ALPHABET) {
      expect(isCanonicalCode(ch.repeat(20))).toBe(true);
    }
  });
});

describe("generateToken", () => {
  it("emits 20 Crockford characters from 100 bits", () => {
    const token = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    expect(token).toHaveLength(20);
    expect(isCanonicalCode(token)).toBe(true);
  });

  it("two tokens from fresh entropy differ", () => {
    const a = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    const b = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    expect(a).not.toBe(b);
  });

  it("throws when asked for anything but 100 bits", () => {
    expect(() => generateToken(new Uint8Array(12))).toThrow();
  });

  it("groups as 5x4 for display only", () => {
    const token = generateToken(crypto.getRandomValues(new Uint8Array(13)));
    const grouped = groupToken(token);
    expect(grouped.split("-")).toHaveLength(5);
    expect(canonicalize(grouped)).toBe(token);
  });
});

describe("generationHash", () => {
  // Known-answer vector: SHA-256("admin-setup-gen:v1" ‖ 0x00 ‖ canonical).
  // This also pins the CLI-to-server agreement — scripts/admin-recover.mjs
  // computes the same hash with node:crypto (three-update construction) and
  // its extracted function returns this value for this input. There is no
  // CLI runtime test because the workerd test env has no fs/child_process;
  // the agreement was verified by executing the CLI's own function text.
  it("matches the pinned CLI-agreement vector", async () => {
    expect(await generationHash("0123456789ABCDEFGHJK")).toBe(
      "45b2253978b08f28e370822a4ef4ee016713d5ea0b9434d25ece17ee1996cdd7",
    );
  });

  it("is deterministic per canonical input", async () => {
    const a = await generationHash("ABCD1234EFGH5678JKMN");
    expect(a).toBe(await generationHash("ABCD1234EFGH5678JKMN"));
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });

  it("differs per token, so generations never collide", async () => {
    const a = await generationHash("AAAAAAAAAAAAAAAAAAAA");
    const b = await generationHash("AAAAAAAAAAAAAAAAAAAB");
    expect(a).not.toBe(b);
  });
});

describe("code comparison", () => {
  it("equal digests match, different digests do not", async () => {
    const a = await codeDigest("AAAAAAAAAAAAAAAAAAAA");
    const b = await codeDigest("AAAAAAAAAAAAAAAAAAAA");
    const c = await codeDigest("AAAAAAAAAAAAAAAAAAAB");
    expect(timingSafeEqual(a, b)).toBe(true);
    expect(timingSafeEqual(a, c)).toBe(false);
    expect(timingSafeEqual(a, new Uint8Array(31))).toBe(false);
  });
});
