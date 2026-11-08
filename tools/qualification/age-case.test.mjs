// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { evaluate, executeVector, parseVector, sourceStream } from "./age-case.mjs";

const sha = (v) => createHash("sha256").update(v).digest("hex");

test("metadata preserves repeated identities and passphrases", () => {
  const vector = parseVector(
    Buffer.from(
      "expect: no match\nidentity: first\nidentity: second\npassphrase: synthetic\n\nbody",
    ),
  );
  assert.deepEqual(vector.meta.identity, ["first", "second"]);
  assert.equal(vector.body.toString(), "body");
  assert.throws(() => parseVector(Buffer.from("no separator")));
  assert.throws(() => parseVector(Buffer.from("expect: invented\n\nbody")));
});

test("failure class and released plaintext mismatches never pass", () => {
  const base = {
    actual: "payload failure",
    expectedReleasedSha256: sha("prefix"),
    releasedSha256: sha("prefix"),
  };
  assert.equal(evaluate("payload failure", "stream", base), "PASS");
  assert.equal(evaluate("HMAC failure", "stream", base), "FAIL");
  assert.equal(evaluate("payload failure", "stream", { ...base, releasedSha256: sha("") }), "FAIL");
  assert.equal(evaluate("success", "stream", base), "FAIL");
  assert.equal(
    evaluate("header failure", "stream", { actual: "header-or-recipient-rejection" }),
    "PASS",
  );
  assert.equal(evaluate("header failure", "stream", { actual: "HMAC failure" }), "FAIL");
  assert.equal(evaluate("armor failure", "buffer", { actual: "HMAC failure" }), "FAIL");
  assert.equal(
    evaluate("payload failure", "buffer", { actual: "header-or-recipient-rejection" }),
    "FAIL",
  );
});

test("stream source is lazy and respects the requested chunk size", async () => {
  const reader = sourceStream(Buffer.from("abc"), 1).getReader();
  for (const character of "abc")
    assert.equal(Buffer.from((await reader.read()).value).toString(), character);
  assert.equal((await reader.read()).done, true);
});

test("harness, API and stream-reader faults never become passing rejection receipts", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qualification-fault-"));
  try {
    const path = join(directory, "vector");
    writeFileSync(path, "expect: header failure\n\nsynthetic");
    await assert.rejects(executeVector(path, "stream", {}), /Decrypter/);
    class MissingMethod {}
    await assert.rejects(executeVector(path, "stream", { Decrypter: MissingMethod }), /decrypt/);
    class BrokenReader {
      async decrypt() {
        return new ReadableStream({
          pull() {
            throw new TypeError("synthetic reader API fault");
          },
        });
      }
    }
    const broken = await executeVector(path, "stream", { Decrypter: BrokenReader });
    assert.equal(broken.status, "ERROR");
    assert.match(broken.error.message, /reader API fault/);
    assert.equal(broken.releasedBytes, 0);
    assert.equal(broken.releasedSha256, sha(""));
    class UnknownError {
      async decrypt() {
        throw new Error("synthetic unreviewed runtime fault");
      }
    }
    const unknown = await executeVector(path, "buffer", { Decrypter: UnknownError });
    assert.equal(unknown.status, "ERROR");
    assert.match(unknown.reason, /unreviewed runtime fault/);
    assert.equal(unknown.actual, null);
    assert.equal(unknown.releasedBytes, 0);
    assert.equal(unknown.releasedSha256, sha(""));
    class PartialFault {
      async decrypt() {
        let emitted = false;
        return new ReadableStream({
          pull(controller) {
            if (!emitted) {
              emitted = true;
              controller.enqueue(Buffer.from("prefix"));
            } else controller.error(new TypeError("synthetic partial reader fault"));
          },
        });
      }
    }
    const partial = await executeVector(path, "stream", { Decrypter: PartialFault });
    assert.equal(partial.status, "ERROR");
    assert.equal(partial.actual, null);
    assert.equal(partial.error.name, "TypeError");
    assert.equal(partial.error.phase, "payload");
    assert.equal(partial.releasedBytes, 6);
    assert.equal(partial.releasedSha256, sha("prefix"));
  } finally {
    rmSync(directory, { recursive: true });
  }
});

test("stream ledger observes plaintext released before an eventual rejection", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qualification-case-"));
  try {
    const path = join(directory, "vector");
    writeFileSync(path, `expect: payload failure\npayload: ${sha("prefix")}\n\nsynthetic`);
    class Decrypter {
      async decrypt() {
        let emitted = false;
        return new ReadableStream({
          pull(controller) {
            if (!emitted) {
              emitted = true;
              controller.enqueue(Buffer.from("prefix"));
            } else controller.error(new Error("invalid tag"));
          },
        });
      }
    }
    const row = await executeVector(path, "stream", { Decrypter });
    assert.equal(row.status, "PASS");
    assert.equal(row.releasedBytes, 6);
    assert.equal(row.releasedSha256, sha("prefix"));
    assert.equal(row.error.phase, "payload");
    writeFileSync(path, "expect: success\nfuture-key: value\n\nsynthetic");
    const skipped = await executeVector(path, "stream", { Decrypter });
    assert.equal(skipped.status, "SKIP");
    assert.match(skipped.reason, /unknown metadata/);
  } finally {
    rmSync(directory, { recursive: true });
  }
});
