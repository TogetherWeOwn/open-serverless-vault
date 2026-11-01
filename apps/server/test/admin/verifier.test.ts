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
  pbkdf2,
  VERIFIER_ALG,
  VERIFIER_HASH_BYTES,
  VERIFIER_ITERATIONS,
  VERIFIER_SALT_BYTES,
  verifyPassphrase,
} from "../../src/auth/admin-verifier";

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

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

describe("known-answer vectors", () => {
  // RFC 7914 §11 PBKDF2-HMAC-SHA256 vectors, run through the module's own
  // `pbkdf2` (WebCrypto `deriveBits`) path. A wrong hash, salt framing or
  // iteration wiring fails here even though roundtrips would still pass.
  it("matches RFC 7914 §11 (passwd/salt/c=1, 64 bytes)", async () => {
    const out = await pbkdf2("passwd", new TextEncoder().encode("salt"), 1, 64);
    expect(hex(out)).toBe(
      "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
    );
  });

  it("matches RFC 7914 §11 (Password/NaCl/c=80000, 64 bytes)", async () => {
    const out = await pbkdf2("Password", new TextEncoder().encode("NaCl"), 80_000, 64);
    expect(hex(out)).toBe(
      "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
    );
  }, 30_000);

  // Real-parameter vector (600k iterations, salt 0x00..0x1f), computed
  // off-platform with Python hashlib and cross-checked with node:crypto.
  it("verifies the pinned 600k record and refuses one flipped byte", async () => {
    const salt = new Uint8Array([...Array(32).keys()]);
    const record = {
      alg: VERIFIER_ALG,
      iterations: VERIFIER_ITERATIONS,
      salt,
      hash: hexToBytes("613a4c3411394e24fffe6c51994307724572e574bcd98ea8cf457c64899bfbfe"),
    };
    await expect(verifyPassphrase("correct horse battery staple", record)).resolves.toBe(true);
    const flipped = new Uint8Array(record.hash);
    flipped[0] = (flipped[0] ?? 0) ^ 1;
    await expect(
      verifyPassphrase("correct horse battery staple", { ...record, hash: flipped }),
    ).resolves.toBe(false);
  }, 30_000);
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
    await expect(verifyPassphrase(GOOD, { ...record, iterations: 1 })).resolves.toBe(false);
    await expect(verifyPassphrase(GOOD, { ...record, salt: new Uint8Array(16) })).resolves.toBe(
      false,
    );
  }, 30_000);
});
