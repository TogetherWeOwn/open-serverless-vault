// SPDX-License-Identifier: AGPL-3.0-or-later
// Self-tests for the offline Ed25519 evidence helpers. Needs @noble/curves (pinned by
// the workspace); run in CI only.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  generateKeyPairDer,
  L,
  NOBLE_STRICT_VERIFIER,
  NODE_VERIFIER,
  pkcs8FromSeed,
  publicKeyWithNoble,
  rawFromSpki,
  runLedger,
  scalarOf,
  seedFromPkcs8,
  signDetached,
  signWithNoble,
  spkiFromRaw,
  verifyManifest,
  verifyWithNoble,
  wycheproofCases,
} from "./ed25519.mjs";

const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");

// RFC 8032 section 7.1 (Ed25519 test vectors), TEST 1 (empty message) and TEST 2.
const RFC8032 = [
  {
    id: "rfc8032-7.1-test1-empty",
    seed: hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
    publicKey: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    message: hex(""),
    signature: hex(
      `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155
       5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b`,
    ),
  },
  {
    id: "rfc8032-7.1-test2-one-byte",
    seed: hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
    publicKey: hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    message: hex("72"),
    signature: hex(
      `92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da
       085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00`,
    ),
  },
];

const le32 = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex").reverse();

describe("ed25519 published vectors", () => {
  it("Node and strict noble accept, derive and sign identically", async () => {
    for (const v of RFC8032) {
      const spki = spkiFromRaw(v.publicKey);
      assert.deepEqual(rawFromSpki(spki), v.publicKey, v.id);
      assert.deepEqual(await publicKeyWithNoble(v.seed), v.publicKey, v.id);
      assert.deepEqual(signDetached(pkcs8FromSeed(v.seed), v.message), v.signature, v.id);
      assert.deepEqual(await signWithNoble(v.seed, v.message), v.signature, v.id);
      const { ledger, ok } = await runLedger(
        [{ ...v, source: "rfc8032", expected: "accept" }],
        [NODE_VERIFIER, NOBLE_STRICT_VERIFIER],
      );
      assert.equal(ledger.length, 2);
      assert.ok(ok, JSON.stringify(ledger));
    }
  });
});

describe("RFC 8410 encodings", () => {
  it("Node exports exactly the canonical layout", () => {
    const { spki, pkcs8 } = generateKeyPairDer();
    assert.equal(spki.length, 44);
    assert.equal(pkcs8.length, 48);
    assert.deepEqual(spkiFromRaw(rawFromSpki(spki)), spki);
    assert.deepEqual(pkcs8FromSeed(seedFromPkcs8(pkcs8)), pkcs8);
  });

  it("refuses non-canonical SPKI and PKCS#8", () => {
    const good = spkiFromRaw(RFC8032[0].publicKey);
    assert.throws(() => rawFromSpki(Buffer.concat([good, Buffer.from([0])])));
    assert.throws(() => rawFromSpki(good.subarray(0, 43)));
    const x25519 = Buffer.from(good);
    x25519[8] = 0x6e; // OID 1.3.101.110 (X25519), not Ed25519
    assert.throws(() => rawFromSpki(x25519));
    const nullParams = Buffer.concat([hex("302c300706032b65700500032100"), RFC8032[0].publicKey]);
    assert.throws(() => rawFromSpki(nullParams), "explicit NULL parameters");
    const pk8 = pkcs8FromSeed(RFC8032[0].seed);
    assert.throws(() => seedFromPkcs8(Buffer.concat([pk8, Buffer.from([0])])));
    assert.throws(() => seedFromPkcs8(pk8.subarray(0, 47)));
  });
});

describe("manifest verification", () => {
  const v = RFC8032[1];
  const trusted = new Map([["k1", spkiFromRaw(v.publicKey)]]);
  const args = {
    manifestBytes: v.message,
    signature: v.signature,
    keyId: "k1",
    trustedKeys: trusted,
  };

  it("accepts a trusted key id over the unaltered bytes", async () => {
    assert.deepEqual(await verifyManifest(args), { ok: true, reason: "ok" });
  });

  it("refuses unsigned, unknown key id and altered bytes", async () => {
    assert.equal((await verifyManifest({ ...args, signature: undefined })).reason, "unsigned");
    assert.equal(
      (await verifyManifest({ ...args, signature: Buffer.alloc(0) })).reason,
      "unsigned",
    );
    assert.equal((await verifyManifest({ ...args, keyId: "other" })).reason, "unknown-key-id");
    assert.equal((await verifyManifest({ ...args, keyId: undefined })).reason, "unknown-key-id");
    assert.equal(
      (await verifyManifest({ ...args, manifestBytes: Buffer.from([0x73]) })).reason,
      "bad-signature",
    );
  });

  it("ignores an embedded key: a self-signed manifest under an untrusted key is refused", async () => {
    const attacker = RFC8032[0];
    const forged = signDetached(pkcs8FromSeed(attacker.seed), v.message);
    const r = await verifyManifest({
      ...args,
      signature: forged,
      embeddedKey: spkiFromRaw(attacker.publicKey),
    });
    assert.equal(r.ok, false);
    assert.equal(r.reason, "bad-signature");
  });

  it("refuses non-raw64 signatures and a non-canonical trusted key", async () => {
    const der = Buffer.concat([hex("3044"), v.signature]);
    assert.equal((await verifyManifest({ ...args, signature: der })).reason, "signature-not-raw64");
    const bad = new Map([["k1", Buffer.concat([spkiFromRaw(v.publicKey), Buffer.from([0])])]]);
    assert.equal(
      (await verifyManifest({ ...args, trustedKeys: bad })).reason,
      "trusted-key-not-canonical",
    );
  });

  it("refuses S >= L (malleated signature)", async () => {
    const s = scalarOf(v.signature);
    assert.ok(s < L);
    const malleated = Buffer.concat([v.signature.subarray(0, 32), le32(s + L)]);
    assert.equal(
      (await verifyManifest({ ...args, signature: malleated })).reason,
      "signature-s-not-canonical",
    );
    // The reviewed library rejects it independently of the helper's own S check.
    assert.equal(await verifyWithNoble(v.publicKey, v.message, malleated), false);
  });
});

describe("strict decoding by the reviewed library", () => {
  it("rejects a non-canonical point encoding (y = p + 1) as public key", async () => {
    // 2^255 - 18 little-endian: a non-canonical encoding of y = 1 (the identity).
    const nonCanonical = Buffer.concat([
      Buffer.from([0xee]),
      Buffer.alloc(30, 0xff),
      Buffer.from([0x7f]),
    ]);
    const v = RFC8032[0];
    assert.equal(await verifyWithNoble(nonCanonical, v.message, v.signature), false);
  });

  it("rejects a non-canonical R in the signature", async () => {
    const v = RFC8032[0];
    const nonCanonicalR = Buffer.concat([
      Buffer.from([0xee]),
      Buffer.alloc(30, 0xff),
      Buffer.from([0x7f]),
      v.signature.subarray(32),
    ]);
    assert.equal(await verifyWithNoble(v.publicKey, v.message, nonCanonicalR), false);
  });
});

describe("Node and noble interoperate", () => {
  it("each verifies the other's signature on a random key and binary message", async () => {
    const { spki, pkcs8 } = generateKeyPairDer();
    const seed = seedFromPkcs8(pkcs8);
    const raw = rawFromSpki(spki);
    const message = Buffer.from([0, 255, 1, 254, 0, 0, 7]);
    assert.deepEqual(await publicKeyWithNoble(seed), raw);
    const cases = [
      {
        id: "node-signed",
        source: "interop",
        publicKey: raw,
        message,
        signature: signDetached(pkcs8, message),
        expected: "accept",
      },
      {
        id: "noble-signed",
        source: "interop",
        publicKey: raw,
        message,
        signature: await signWithNoble(seed, message),
        expected: "accept",
      },
    ];
    const { ok, ledger } = await runLedger(cases, [NODE_VERIFIER, NOBLE_STRICT_VERIFIER]);
    assert.ok(ok, JSON.stringify(ledger));
  });
});

describe("ledger", () => {
  const good = { ...RFC8032[0], source: "t", expected: "accept" };

  it("records a mismatch as FAIL and a thrown verifier as ERROR, never PASS", async () => {
    const bad = { ...good, id: "tampered", message: Buffer.from([1]) };
    const boom = {
      name: "boom",
      verify: () => {
        throw new Error("no module");
      },
    };
    const r = await runLedger([bad], [NODE_VERIFIER, boom]);
    assert.deepEqual(
      r.ledger.map((x) => x.status),
      ["FAIL", "ERROR"],
    );
    assert.equal(r.ok, false);
    assert.equal(r.summary.pass, 0);
  });

  it("marks unsupported vectors explicitly and lets acceptable cases through as EITHER", async () => {
    const r = await runLedger(
      [
        { id: "u", source: "t", expected: "reject", unsupported: "no raw key" },
        { ...good, id: "e", expected: "either" },
      ],
      [NODE_VERIFIER],
    );
    assert.deepEqual(
      r.ledger.map((x) => x.status),
      ["UNSUPPORTED", "EITHER"],
    );
    assert.equal(r.ok, false);
  });

  it("maps parsed Wycheproof tests to cases", () => {
    const parsed = {
      testGroups: [
        {
          publicKey: { pk: "00".repeat(32) },
          tests: [
            { tcId: 1, comment: "a", msg: "", sig: "00".repeat(64), result: "valid" },
            { tcId: 2, comment: "b", msg: "", sig: "00".repeat(64), result: "invalid" },
            { tcId: 3, comment: "c", msg: "", sig: "00".repeat(64), result: "acceptable" },
            { tcId: 4, comment: "d", msg: "", sig: "00".repeat(64), result: "weird" },
          ],
        },
        { tests: [{ tcId: 5, msg: "", sig: "", result: "valid" }] },
      ],
    };
    const cases = wycheproofCases(parsed);
    assert.deepEqual(
      cases.map((c) => c.expected),
      ["accept", "reject", "either", "reject", "reject"],
    );
    assert.deepEqual(
      cases.map((c) => Boolean(c.unsupported)),
      [false, false, false, true, true],
    );
  });
});
