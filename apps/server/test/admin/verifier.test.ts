// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Passphrase rules and the PBKDF2 verifier (A-1, TWO-555 as amended).
 * Parameters are pinned: 600,000 iterations of HMAC-SHA256, 32-byte salt.
 */
import { describe, expect, it } from "vitest";
import {
  checkPassphraseRules,
  deriveVerifier,
  passphraseRuleCopy,
  VERIFIER_ALG,
  VERIFIER_HASH_BYTES,
  VERIFIER_ITERATIONS,
  VERIFIER_SALT_BYTES,
  verifyPassphrase,
} from "../../src/admin/verifier";

const GOOD = "correct horse battery staple extra words here";

describe("checkPassphraseRules", () => {
  it("counts code points after NFC, not UTF-16 units", () => {
    // e + combining acute: 32 UTF-16 units, 16 code points after NFC.
    expect(checkPassphraseRules("é".repeat(16))).toBe(null);
    // 20 UTF-16 units but only 10 code points: still too short.
    expect(checkPassphraseRules("é".repeat(10))).toBe("too_short");
    expect(checkPassphraseRules("a".repeat(15))).toBe("too_short");
  });

  it("refuses more than 1024 UTF-8 bytes", () => {
    expect(checkPassphraseRules(`${"a".repeat(1021)}€`)).toBe(null);
    expect(checkPassphraseRules(`${"a".repeat(1022)}€`)).toBe("too_long");
  });

  it("flags a mismatched confirmation", () => {
    expect(checkPassphraseRules(GOOD, `${GOOD}x`)).toBe("mismatch");
    expect(checkPassphraseRules(GOOD, GOOD)).toBe(null);
  });

  it("names the count without spending a try (S2–S4)", () => {
    const copy = passphraseRuleCopy("too_short", "a".repeat(15));
    expect(copy).toContain("15");
    expect(copy).toContain("didn't use up a try");
    expect(passphraseRuleCopy("too_long", "x")).toContain("didn't use up a try");
  });
});

describe("pinned parameters", () => {
  it("never lowers the TWO-555 construction", () => {
    expect(VERIFIER_ALG).toBe("pbkdf2-sha256");
    expect(VERIFIER_ITERATIONS).toBe(600_000);
    expect(VERIFIER_SALT_BYTES).toBe(32);
    expect(VERIFIER_HASH_BYTES).toBe(32);
  });
});

describe("derive/verify roundtrip", () => {
  it("accepts the right passphrase and refuses the wrong one", async () => {
    const record = await deriveVerifier(GOOD);
    expect(record.alg).toBe("pbkdf2-sha256");
    expect(record.iterations).toBe(600_000);
    expect(record.salt).toHaveLength(32);
    await expect(verifyPassphrase(GOOD, record)).resolves.toBe(true);
    await expect(verifyPassphrase(`${GOOD} wrong`, record)).resolves.toBe(false);
  }, 30_000);

  it("fails closed on unknown alg, iterations or salt shape", async () => {
    const record = await deriveVerifier(GOOD);
    await expect(verifyPassphrase(GOOD, { ...record, alg: "argon2id" })).resolves.toBe(false);
    await expect(
      verifyPassphrase(GOOD, { ...record, iterations: 1 }),
    ).resolves.toBe(false);
    await expect(
      verifyPassphrase(GOOD, { ...record, salt: new Uint8Array(16) }),
    ).resolves.toBe(false);
  }, 30_000);
});
