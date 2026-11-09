// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { executeVector, parseVector } from "./age-case.mjs";
import { NONCE_MESSAGE, pinnedNonceOrigin } from "./nonce-origin.mjs";

assert.equal(process.env.GITHUB_ACTIONS, "true", "controls execute only in GitHub Actions");
const sha = (value) => createHash("sha256").update(value).digest("hex");
const pins = JSON.parse(readFileSync(new URL("pins.json", import.meta.url), "utf8"));
const index = pins.sources.findIndex(
  (s) => s.revision === "b88c4b206254ac543df240097e0f1fcc6a664821",
);
const source = pins.sources[index];
const vector = (name) => {
  const raw = readFileSync(join(process.env.QUAL_INPUTS, `source-${index}`, "vectors", name));
  assert.equal(sha(raw), source.files[`age/testdata/${name}`]);
  return raw;
};
const api = await import("age-encryption");
const origin = await pinnedNonceOrigin(api);
const rows = [];
const directory = mkdtempSync(join(tmpdir(), "nonce-controls-"));
const output = process.argv[2];
let failure = null;
try {
  const path = join(directory, "synthetic");
  const modes = ["buffer", "stream", "bytewise"];
  for (const name of ["stream_no_nonce", "stream_short_nonce"]) {
    writeFileSync(path, vector(name));
    for (const mode of modes) {
      const row = await executeVector(path, mode, api, origin);
      rows.push({ control: name, ...row });
      assert.equal(row.status, "PASS");
      assert.equal(row.error.message, NONCE_MESSAGE);
      assert.equal(row.error.origin.stage, "nonce-setup");
      assert.equal(row.releasedBytes, 0);
      assert.equal(row.releasedSha256, sha(""));
    }
  }
  const raw = vector("stream_no_nonce");
  const { body } = parseVector(raw);
  const metadata = raw.subarray(0, raw.indexOf(Buffer.from("\n\n")) + 2).toString("utf8");
  for (const length of [0, 15, 16]) {
    const expected = length < 16 ? "header failure" : "payload failure";
    writeFileSync(
      path,
      Buffer.concat([
        Buffer.from(metadata.replace("expect: header failure", `expect: ${expected}`)),
        body,
        Buffer.alloc(length),
      ]),
    );
    for (const mode of modes) {
      const row = await executeVector(path, mode, api, origin);
      rows.push({ control: `synthetic-nonce-${length}`, ...row });
      assert.equal(row.status, "PASS");
      assert.equal(row.releasedBytes, 0);
      assert.equal(row.releasedSha256, sha(""));
      if (length < 16) assert.equal(row.error.origin.stage, "nonce-setup");
      else {
        assert.equal(row.actual, "payload failure");
        assert.equal(row.error.origin, undefined);
      }
    }
  }
  for (const name of [
    "stream_no_chunks",
    "stream_missing_tag",
    "stream_short_chunk",
    "stream_bad_tag",
    "stream_bad_tag_second_chunk",
    "stream_bad_tag_second_chunk_full",
    "stream_short_second_chunk",
    "stream_empty_payload",
    "stream_last_chunk_full",
    "stream_two_chunks",
  ]) {
    writeFileSync(path, vector(name));
    for (const mode of modes) {
      const row = await executeVector(path, mode, api, origin);
      rows.push({ control: name, ...row });
      // The existing bytewise size exclusion remains explicit, never PASS.
      if (mode === "bytewise" && row.status === "SKIP") {
        assert.match(row.reason, /1024-byte bound/);
        continue;
      }
      assert.equal(row.status, "PASS");
      assert.equal(row.actual, row.expected);
      assert.equal(row.error?.origin, undefined);
    }
  }
  const decrypter = new api.Decrypter();
  const genuine = rows.find((r) => r.error?.origin)?.error;
  assert.ok(genuine);
  const makeError = () => Object.assign(new Error(NONCE_MESSAGE), { stack: genuine.stack });
  const refuse = (name, error, phase = "header", released = 0, instance = decrypter) => {
    assert.equal(origin(error, phase, released, instance), null, name);
    rows.push({ control: name, status: "PASS", claim: "nonce attribution refused" });
  };
  refuse("wrong-phase", makeError(), "payload");
  refuse("nonzero-release", makeError(), "header", 1);
  refuse(
    "wrong-length",
    Object.assign(makeError(), { message: "stream ended before reading 15 bytes" }),
  );
  refuse(
    "wrong-origin",
    Object.assign(makeError(), {
      stack: "Error: synthetic\n    at unrelated (file:///synthetic.js:91:1)",
    }),
  );
  refuse(
    "wrong-call-site",
    Object.assign(makeError(), {
      stack: genuine.stack.replace("index.js:188:", "index.js:200:"),
    }),
  );
  refuse("unrelated-same-text", new Error(NONCE_MESSAGE));
  refuse("TypeError", Object.assign(new TypeError(NONCE_MESSAGE), { stack: genuine.stack }));
  refuse("unknown-runtime", Object.assign(makeError(), { message: "unknown synthetic failure" }));
  refuse("wrong-api", makeError(), "header", 0, {});
} catch (error) {
  failure = { name: error.name, message: error.message, stack: error.stack };
  process.exitCode = 1;
} finally {
  const receipt = { head: process.env.QUAL_HEAD_SHA, rows, failure };
  writeFileSync(output, `${JSON.stringify(receipt, null, 2)}\n`);
  rmSync(directory, { recursive: true });
}
