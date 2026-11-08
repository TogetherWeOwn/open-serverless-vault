// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// npm registry signing key, captured from https://registry.npmjs.org/-/npm/v1/keys.
// Pin changes require review, never trust a key carried alongside a package.
const NPM_KEY_ID = "SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U";
const NPM_KEY = Buffer.from(
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEY6Ya7W++7aUPzvMTrezH6Ycx3c+HOKYCcNGybJZSCJq/fd7Qa8uuAKtdIkUQtQiEKERhAmE5lMMJhP8OkDOa2g==",
  "base64",
);
const [directory] = process.argv.slice(2);
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const inventory = readJson(join(directory, "artifact-inventory.json"));
const key = createPublicKey({ key: NPM_KEY, format: "der", type: "spki" });
// npm's keyid is an external identifier, not a SHA-256 fingerprint of SPKI DER.
// Pin the actual DER bytes separately; never invent a keyid derivation algorithm.
assert.equal(
  createHash("sha256").update(NPM_KEY).digest("base64").replace(/=+$/, ""),
  "+xkKRiEjRDUAy822UZYj5xeenzjYStTpNity0raLYsE",
);
const ledger = inventory.map((artifact, i) => {
  const metadata = readJson(join(directory, `package-${i}`, "metadata.json"));
  const signatures = metadata.dist.signatures.filter((s) => s.keyid === NPM_KEY_ID);
  const message = `${artifact.name}@${artifact.version}:${artifact.sri}`;
  assert.ok(
    signatures.some((s) =>
      verify("sha256", Buffer.from(message), key, Buffer.from(s.sig, "base64")),
    ),
    `registry signature: ${artifact.name}`,
  );
  return {
    name: artifact.name,
    version: artifact.version,
    keyId: NPM_KEY_ID,
    registrySignature: "PASS",
    sourceProvenance:
      artifact.name === "age-encryption"
        ? "separate Sigstore receipt required"
        : "not claimed; authenticated registry artifact only",
  };
});
writeFileSync(join(directory, "registry-signatures.json"), `${JSON.stringify(ledger, null, 2)}\n`);
