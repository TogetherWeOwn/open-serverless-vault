// SPDX-License-Identifier: AGPL-3.0-or-later
// Offline Ed25519 evidence helpers (test tooling only; nothing in apps/ imports this).
//
// Two independent implementations are compared: Node's crypto (OpenSSL) and
// @noble/curves/ed25519.js (2.0.1) verifying with `zip215: false`. Neither is
// reimplemented here.
//
// Noble, per inspection of the exact 2.0.1 artifact: `zip215: false` rejects
// non-canonical A and R encodings and small-order A, enforces 0 <= S < L, and checks the
// COFACTORED equation (R + kA - SB, times the cofactor, is the identity).
// Node/OpenSSL: its cofactor semantics are not independently specified here; its
// behaviour is only what the per-vector ledger observes. Where the two differ, the ledger
// is the evidence and `verifyManifest` refuses (verifier-disagreement).
//
// Wire contracts: RFC 8410 SPKI/PKCS#8 DER (only the canonical byte layout is accepted)
// and a detached raw 64-byte signature (R || S) over the unaltered manifest bytes.
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSignRaw,
  verify as nodeVerifyRaw,
} from "node:crypto";

/** Group order L of the Ed25519 base point (RFC 8032 section 5.1). */
export const L = 2n ** 252n + 27742317777372353535851937790883648493n;

/** RFC 8410 section 4 / 7: SPKI = this prefix || 32-byte key (OID 1.3.101.112, no params). */
export const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/** RFC 8410 section 7: PKCS#8 v1 = this prefix || 32-byte seed. */
export const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const bytes = (b) => Buffer.from(b);
const startsWith = (b, prefix) =>
  b.length >= prefix.length && b.subarray(0, prefix.length).equals(prefix);

/** The 32-byte key of a canonical Ed25519 SPKI, or throws. Anything else is refused. */
export function rawFromSpki(spki) {
  const b = bytes(spki);
  if (b.length !== SPKI_PREFIX.length + 32 || !startsWith(b, SPKI_PREFIX)) {
    throw new Error("not a canonical RFC 8410 Ed25519 SPKI");
  }
  return b.subarray(SPKI_PREFIX.length);
}

export function spkiFromRaw(raw) {
  if (raw.length !== 32) throw new Error("Ed25519 public key must be 32 bytes");
  return Buffer.concat([SPKI_PREFIX, bytes(raw)]);
}

/** The 32-byte seed of a canonical Ed25519 PKCS#8, or throws. */
export function seedFromPkcs8(pkcs8) {
  const b = bytes(pkcs8);
  if (b.length !== PKCS8_PREFIX.length + 32 || !startsWith(b, PKCS8_PREFIX)) {
    throw new Error("not a canonical RFC 8410 Ed25519 PKCS#8");
  }
  return b.subarray(PKCS8_PREFIX.length);
}

export function pkcs8FromSeed(seed) {
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  return Buffer.concat([PKCS8_PREFIX, bytes(seed)]);
}

/** Node-exported DER for a fresh key pair, to check Node emits the canonical layout. */
export function generateKeyPairDer() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    spki: publicKey.export({ format: "der", type: "spki" }),
    pkcs8: privateKey.export({ format: "der", type: "pkcs8" }),
  };
}

/** Detached raw 64-byte signature over the exact bytes given. */
export function signDetached(pkcs8, message) {
  seedFromPkcs8(pkcs8);
  const key = createPrivateKey({ key: bytes(pkcs8), format: "der", type: "pkcs8" });
  return nodeSignRaw(null, bytes(message), key);
}

/** Node/OpenSSL verification. A malformed key or signature is a rejection. */
export function verifyWithNode(spki, message, signature) {
  try {
    rawFromSpki(spki);
    if (signature.length !== 64) return false;
    const key = createPublicKey({ key: bytes(spki), format: "der", type: "spki" });
    return nodeVerifyRaw(null, bytes(message), key, bytes(signature));
  } catch {
    return false;
  }
}

let nobleModule;
/** Loads @noble/curves lazily; a missing dependency is an error, never a pass. */
export async function loadNoble() {
  nobleModule ??= await import("@noble/curves/ed25519.js");
  return nobleModule.ed25519;
}

/** Strict (RFC 8032, `zip215: false`) verification by the reviewed library. */
export async function verifyWithNoble(rawKey, message, signature) {
  const ed = await loadNoble();
  try {
    return (
      ed.verify(new Uint8Array(signature), new Uint8Array(message), new Uint8Array(rawKey), {
        zip215: false,
      }) === true
    );
  } catch {
    // Decoding failures (non-canonical points, bad lengths) are rejections.
    return false;
  }
}

export async function signWithNoble(seed, message) {
  const ed = await loadNoble();
  return Buffer.from(ed.sign(new Uint8Array(message), new Uint8Array(seed)));
}

export async function publicKeyWithNoble(seed) {
  const ed = await loadNoble();
  return Buffer.from(ed.getPublicKey(new Uint8Array(seed)));
}

/** Little-endian S half of a raw signature as a bigint. */
export const scalarOf = (signature) =>
  BigInt(`0x${Buffer.from(signature.subarray(32)).reverse().toString("hex")}`);

/**
 * Verify a detached signature over encrypted-manifest bytes.
 *
 * The verifying key comes only from `trustedKeys` (key id -> canonical SPKI). A key
 * embedded in the manifest or signature envelope is never consulted. Both Node and
 * strict noble must accept; a disagreement is a refusal.
 * Returns { ok, reason }; `reason` is "ok" only when ok is true.
 */
export async function verifyManifest({ manifestBytes, signature, keyId, trustedKeys }) {
  if (signature == null || signature.length === 0) return refuse("unsigned");
  if (signature.length !== 64) return refuse("signature-not-raw64");
  if (scalarOf(signature) >= L) return refuse("signature-s-not-canonical");
  const spki = keyId === undefined ? undefined : trustedKeys.get(keyId);
  if (spki === undefined) return refuse("unknown-key-id");
  let raw;
  try {
    raw = rawFromSpki(spki);
  } catch {
    return refuse("trusted-key-not-canonical");
  }
  const node = verifyWithNode(spki, manifestBytes, signature);
  const noble = await verifyWithNoble(raw, manifestBytes, signature);
  if (node !== noble) return refuse("verifier-disagreement");
  return node ? { ok: true, reason: "ok" } : refuse("bad-signature");
}

const refuse = (reason) => ({ ok: false, reason });

/**
 * Case shape: { id, source, publicKey (raw32), message, signature,
 * expected: "accept" | "reject" | "either", unsupported?: string }.
 * A verifier is { name, verify(case) -> "accept" | "reject" } and may throw; a throw is
 * an ERROR (or UNSUPPORTED when the error sets `unsupported`), never a PASS.
 * Returns the full per-case ledger plus a summary; `ok` needs every row PASS or EITHER.
 */
export async function runLedger(cases, verifiers) {
  const ledger = [];
  for (const c of cases) {
    for (const v of verifiers) {
      const row = { id: c.id, source: c.source, verifier: v.name, expected: c.expected };
      if (c.unsupported) {
        ledger.push({ ...row, actual: null, status: "UNSUPPORTED", detail: c.unsupported });
        continue;
      }
      try {
        const actual = await v.verify(c);
        if (actual !== "accept" && actual !== "reject") throw new Error(`bad verdict ${actual}`);
        const status = c.expected === "either" ? "EITHER" : actual === c.expected ? "PASS" : "FAIL";
        ledger.push({ ...row, actual, status });
      } catch (e) {
        ledger.push({
          ...row,
          actual: null,
          status: e?.unsupported ? "UNSUPPORTED" : "ERROR",
          detail: String(e?.message ?? e),
        });
      }
    }
  }
  const count = (s) => ledger.filter((r) => r.status === s).length;
  const summary = {
    total: ledger.length,
    pass: count("PASS"),
    either: count("EITHER"),
    fail: count("FAIL"),
    error: count("ERROR"),
    unsupported: count("UNSUPPORTED"),
  };
  return { ledger, summary, ok: summary.fail + summary.error + summary.unsupported === 0 };
}

/** Standard verifiers over the case shape above. */
export const NODE_VERIFIER = {
  name: "node-crypto",
  verify: (c) =>
    verifyWithNode(spkiFromRaw(c.publicKey), c.message, c.signature) ? "accept" : "reject",
};
export const NOBLE_STRICT_VERIFIER = {
  name: "noble-zip215-false",
  verify: async (c) =>
    (await verifyWithNoble(c.publicKey, c.message, c.signature)) ? "accept" : "reject",
};

/**
 * Turn an already-parsed Wycheproof Ed25519 file (testGroups[].publicKey.pk, tests[]
 * with msg/sig/result as hex) into cases. Groups without a raw key are UNSUPPORTED.
 */
export function wycheproofCases(parsed, source = "wycheproof") {
  const hex = (s) => Buffer.from(s, "hex");
  return (parsed.testGroups ?? []).flatMap((g) =>
    (g.tests ?? []).map((t) => {
      const base = { id: `${source}:${t.tcId}`, source, comment: t.comment };
      const pk = g.publicKey?.pk;
      if (typeof pk !== "string")
        return { ...base, expected: "reject", unsupported: "no raw public key" };
      const sig = hex(t.sig);
      // Never let an "acceptable" label excuse a non-canonical S (>= L).
      const sNotCanonical = sig.length === 64 && scalarOf(sig) >= L;
      const expected = sNotCanonical
        ? "reject"
        : { valid: "accept", invalid: "reject", acceptable: "either" }[t.result];
      if (expected === undefined) {
        return { ...base, expected: "reject", unsupported: `unknown result ${t.result}` };
      }
      return {
        ...base,
        expected,
        publicKey: hex(pk),
        message: hex(t.msg),
        signature: sig,
      };
    }),
  );
}
