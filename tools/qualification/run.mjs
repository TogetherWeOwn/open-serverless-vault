// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { childReceipt, parseVector } from "./age-case.mjs";
import { compareLedger } from "./compare-ledger.mjs";
import {
  generateKeyPairDer,
  NOBLE_STRICT_VERIFIER,
  NODE_VERIFIER,
  runLedger,
  signDetached,
  verifyManifest,
  wycheproofCases,
} from "./ed25519.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const inputs = process.env.QUAL_INPUTS;
const output = process.env.QUAL_OUTPUT;
assert.equal(process.env.GITHUB_ACTIONS, "true", "qualification executes only in GitHub Actions");
mkdirSync(output); // Never silently overwrite prior evidence.
const save = (name, data) =>
  writeFileSync(join(output, name), `${JSON.stringify(data, null, 2)}\n`);
const pins = readJson(join(here, "pins.json"));
const summary = {
  schema: 1,
  head: process.env.QUAL_HEAD_SHA,
  runtime: {
    node: process.version,
    openssl: process.versions.openssl,
    platform: process.platform,
    arch: process.arch,
  },
  qualification: false,
  liveReceipts: {
    actualWorkerBackup: "ABSENT",
    actualRestoreZeroWrite: "ABSENT",
    workersResources: "ABSENT",
    manifestBound: "ABSENT",
    referenceCliAuthenticity: "ABSENT",
  },
};

try {
  // Prove we test the exact published package files, not source, a rebuild or a patch.
  const entrypoints = {
    "@noble/ciphers": "@noble/ciphers/chacha.js",
    "@noble/curves": "@noble/curves/ed25519.js",
    "@noble/hashes": "@noble/hashes/utils.js",
    "@noble/post-quantum": "@noble/post-quantum/hybrid.js",
  };
  const inventory = readJson(join(inputs, "artifact-inventory.json"));
  for (const artifact of inventory) {
    let root = dirname(require.resolve(entrypoints[artifact.name] ?? artifact.name));
    while (
      !existsSync(join(root, "package.json")) ||
      readJson(join(root, "package.json")).name !== artifact.name
    ) {
      const parent = dirname(root);
      assert.notEqual(parent, root, `package root: ${artifact.name}`);
      root = parent;
    }
    for (const [name, hash] of Object.entries(artifact.members)) {
      assert.ok(name.startsWith("package/"));
      assert.equal(
        sha(readFileSync(join(root, name.slice(8)))),
        hash,
        `installed artifact byte mismatch: ${artifact.name}/${name}`,
      );
    }
  }
  summary.installedBytes = "match complete seven-artifact member inventory";
  const controls = spawnSync(
    process.execPath,
    [
      "--max-old-space-size=512",
      join(here, "nonce-controls.mjs"),
      join(output, "nonce-controls.json"),
    ],
    { encoding: "utf8", timeout: 60000, maxBuffer: 1024 * 1024, env: process.env },
  );
  save("nonce-controls-process.json", {
    exitCode: controls.status,
    signal: controls.signal,
    stdout: controls.stdout,
    stderr: controls.stderr,
    error: controls.error ? String(controls.error) : null,
  });
  assert.equal(controls.error, undefined, "nonce controls process fault");
  assert.equal(controls.signal, null, "nonce controls process signal");
  assert.equal(controls.status, 0, "nonce attribution controls must pass before new ledger");
  const { Encrypter, generateX25519Identity, identityToRecipient } = await import("age-encryption");
  const packagedCorpus = await import("cctv-age");

  // Resolve every npm export against both exact source revisions, without assuming equality.
  const oldIndex = pins.sources.findIndex(
    (s) => s.name === "cctv-e9274a7bdbfdcb89623a03c6308aecb1a029095d",
  );
  const currentIndex = pins.sources.findIndex(
    (s) => s.name === "cctv-b88c4b206254ac543df240097e0f1fcc6a664821",
  );
  const current = pins.sources[currentIndex];
  const old = pins.sources[oldIndex];
  const names = new Set([
    ...Object.keys(old.files),
    ...Object.keys(current.files),
    ...Object.keys(packagedCorpus).map((n) => `age/testdata/${n}`),
  ]);
  const mapping = [...names].sort().map((name) => {
    const npmBytes = packagedCorpus[name.slice("age/testdata/".length)];
    const npmSha256 = npmBytes ? sha(npmBytes) : null;
    return {
      name,
      npmSha256,
      oldSourceSha256: old.files[name] ?? null,
      requiredSourceSha256: current.files[name] ?? null,
      npmMatchesOld: npmSha256 !== null && npmSha256 === old.files[name],
      npmMatchesRequired: npmSha256 !== null && npmSha256 === current.files[name],
    };
  });
  save("corpus-mapping.json", mapping);
  summary.corpusMapping = {
    npmExports: Object.keys(packagedCorpus).length,
    oldSource: Object.keys(old.files).length,
    requiredSource: Object.keys(current.files).length,
    npmMatchesOld: mapping.filter((r) => r.npmMatchesOld).length,
    npmMatchesRequired: mapping.filter((r) => r.npmMatchesRequired).length,
  };

  const rows = [];
  for (const [name, inputSha256] of Object.entries(current.files).sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    const path = join(
      inputs,
      `source-${currentIndex}`,
      "vectors",
      name.slice("age/testdata/".length),
    );
    assert.equal(sha(readFileSync(path)), inputSha256);
    for (const mode of ["buffer", "stream", "bytewise"]) {
      const child = spawnSync(
        process.execPath,
        ["--max-old-space-size=512", join(here, "age-case.mjs"), path, mode],
        {
          encoding: "utf8",
          timeout: 30000,
          maxBuffer: 1024 * 1024,
          env: { PATH: process.env.PATH },
        },
      );
      const result = childReceipt(child);
      const row = {
        sourceRevision: current.revision,
        name,
        inputSha256,
        mode,
        expected: parseVector(readFileSync(path)).meta.expect[0],
        actual: null,
        error: null,
        releasedBytes: null,
        releasedSha256: null,
        ...result,
      };
      rows.push(row);
      appendFileSync(join(output, "cctv.jsonl"), `${JSON.stringify(row)}\n`);
      console.log(`${name} ${mode} ${row.status}`);
    }
  }
  assert.equal(rows.length, Object.keys(current.files).length * 3);
  summary.cctv = {
    total: rows.length,
    pass: rows.filter((r) => r.status === "PASS").length,
    fail: rows.filter((r) => r.status === "FAIL").length,
    error: rows.filter((r) => r.status === "ERROR").length,
    skip: rows.filter((r) => r.status === "SKIP").length,
  };

  const baselineBytes = readFileSync(process.env.QUAL_BASELINE);
  assert.equal(
    sha(baselineBytes),
    "f5ff86ddf68acc220ce3d857dde68f4d5490f99d02d29ce33264d7708e2fbaa9",
  );
  const baselineLines = baselineBytes.toString("utf8").trim().split("\n");
  const baseline = baselineLines.map((line) => JSON.parse(line));
  const delta = compareLedger(baseline, rows);
  save("cctv-delta.json", {
    historicalHead: "2036a20d35c8d5271412e161e14c83e661663974",
    historicalArtifact:
      "https://github.com/TogetherWeOwn/open-serverless-vault/actions/runs/42498993150/artifacts/13624309544",
    historicalLedgerSha256: sha(baselineBytes),
    head: process.env.QUAL_HEAD_SHA,
    ...delta,
  });
  summary.historicalCctv = delta.before;
  summary.changedCctvRows = delta.changed;

  const wycheproofIndex = pins.sources.findIndex((s) => s.name === "wycheproof-ed25519_test.json");
  const wycheproofBytes = readFileSync(join(inputs, `source-${wycheproofIndex}`, "input"));
  assert.equal(sha(wycheproofBytes), pins.sources[wycheproofIndex].sha256);
  const corpus = JSON.parse(wycheproofBytes);
  const cases = wycheproofCases(corpus, `wycheproof@${pins.sources[wycheproofIndex].revision}`);
  assert.equal(cases.length, corpus.numberOfTests);
  const ed = await runLedger(cases, [NODE_VERIFIER, NOBLE_STRICT_VERIFIER]);
  save("ed25519-wycheproof.json", ed);
  summary.ed25519 = ed.summary;

  // This is a test-only composition exercise, NOT a Worker or restore implementation.
  const identity = await generateX25519Identity();
  const recipient = await identityToRecipient(identity);
  const encrypt = new Encrypter();
  encrypt.addRecipient(recipient);
  const encryptedManifest = await encrypt.encrypt(
    Buffer.from('{"synthetic":true,"orderedParts":[]}'),
  );
  const pair = generateKeyPairDer();
  const signature = signDetached(pair.pkcs8, encryptedManifest);
  const trustedKeys = new Map([["synthetic-test-key", pair.spki]]);
  const authentic = await verifyManifest({
    manifestBytes: encryptedManifest,
    signature,
    keyId: "synthetic-test-key",
    trustedKeys,
  });
  assert.ok(authentic.ok);
  const altered = new Uint8Array(encryptedManifest);
  altered[altered.length - 1] ^= 1;
  const variants = [
    {
      name: "unaltered encrypted manifest",
      expected: true,
      manifestBytes: encryptedManifest,
      signature,
      keyId: "synthetic-test-key",
    },
    {
      name: "altered bytes",
      expected: false,
      manifestBytes: altered,
      signature,
      keyId: "synthetic-test-key",
    },
    {
      name: "unknown key",
      expected: false,
      manifestBytes: encryptedManifest,
      signature,
      keyId: "unknown",
    },
    {
      name: "unsigned",
      expected: false,
      manifestBytes: encryptedManifest,
      signature: null,
      keyId: "synthetic-test-key",
    },
    {
      name: "truncated signature",
      expected: false,
      manifestBytes: encryptedManifest,
      signature: signature.subarray(1),
      keyId: "synthetic-test-key",
    },
  ];
  const composition = [];
  for (const variant of variants) {
    const result = await verifyManifest({ ...variant, trustedKeys });
    composition.push({
      name: variant.name,
      expected: variant.expected,
      actual: result.ok,
      reason: result.reason,
      status: result.ok === variant.expected ? "PASS" : "FAIL",
    });
  }
  save("encrypted-manifest-signature.json", {
    encryptedManifestSha256: sha(encryptedManifest),
    encoding: "RFC8410 SPKI DER public key; detached RFC8032 raw64 signature",
    rows: composition,
  });

  // Observation seam: delegate to the exact artifact's X25519Recipient; never replace RNG,
  // wrapping, key derivation or encryption. The file key is observed, not a ciphertext proxy.
  const ageEntry = require.resolve("age-encryption");
  const { X25519Recipient } = await import(pathToFileURL(join(dirname(ageEntry), "recipients.js")));
  const realRecipient = new X25519Recipient(recipient);
  const seen = new Set();
  let observations = 0;
  let duplicates = 0;
  const observed = new Encrypter();
  observed.addRecipient({
    wrapFileKey(fileKey) {
      assert.equal(fileKey.length, 16);
      observations++;
      const encoding = Buffer.from(fileKey).toString("hex");
      if (seen.has(encoding)) duplicates++;
      seen.add(encoding);
      return realRecipient.wrapFileKey(fileKey);
    },
  });
  for (let i = 0; i < 10000; i++) await observed.encrypt(Buffer.from(`synthetic part ${i}`));
  const fileKeys = {
    claim: "test-only observed library file-key nonrepetition, not RNG entropy certification",
    seam: "Recipient.wrapFileKey -> exact published X25519Recipient.wrapFileKey",
    parts: 10000,
    observations,
    unique: seen.size,
    duplicates,
    status: observations === 10000 && seen.size === 10000 && duplicates === 0 ? "PASS" : "FAIL",
    rawKeyMaterialPersisted: false,
  };
  save("file-key-observation.json", fileKeys);
  summary.observedChecksPassed =
    summary.cctv.fail + summary.cctv.error === 0 &&
    ed.ok &&
    composition.every((r) => r.status === "PASS") &&
    fileKeys.status === "PASS";
  summary.completeCctvCoverage = summary.cctv.skip === 0;
  summary.offlineOnly = true;
  save("summary.json", summary);
  if (!summary.observedChecksPassed) process.exitCode = 1;
} catch (e) {
  save("summary.json", {
    ...summary,
    observedChecksPassed: false,
    fatal: `${e.name}: ${e.message}`,
  });
  console.error(e);
  process.exitCode = 1;
}
