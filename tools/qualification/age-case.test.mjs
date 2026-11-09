// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  childReceipt,
  diagnostic,
  evaluate,
  executeVector,
  parseVector,
  sourceStream,
} from "./age-case.mjs";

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
    const missingApi = await executeVector(path, "stream", {});
    assert.equal(missingApi.status, "ERROR");
    assert.equal(missingApi.error.phase, "api");
    assert.match(missingApi.error.message, /Decrypter/);
    assert.equal(missingApi.inputSha256, sha(readFileSync(path)));
    assert.equal(missingApi.releasedBytes, 0);
    assert.equal(missingApi.releasedSha256, sha(""));
    class MissingMethod {}
    const missingMethod = await executeVector(path, "stream", { Decrypter: MissingMethod });
    assert.equal(missingMethod.status, "ERROR");
    assert.match(missingMethod.error.message, /decrypt/);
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

test("unknown nested faults retain phase, input and released prefix", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qualification-causes-"));
  try {
    const path = join(directory, "vector");
    writeFileSync(path, "expect: payload failure\n\nsynthetic");
    const cause = Object.assign(new Error("synthetic original cause"), { code: "TEST_CAUSE" });
    class Decrypter {
      async decrypt() {
        let emitted = false;
        return new ReadableStream({
          pull(controller) {
            if (!emitted) {
              emitted = true;
              controller.enqueue(Buffer.from("prefix"));
            } else controller.error(new Error("synthetic unknown fault", { cause }));
          },
        });
      }
    }
    const row = await executeVector(path, "stream", { Decrypter });
    assert.equal(row.status, "ERROR");
    assert.equal(row.actual, null);
    assert.equal(row.error.phase, "payload");
    assert.equal(row.error.cause.message, cause.message);
    assert.equal(row.error.cause.code, "TEST_CAUSE");
    assert.equal(row.inputSha256, sha(readFileSync(path)));
    assert.equal(row.releasedBytes, 6);
    assert.equal(row.releasedSha256, sha("prefix"));
    writeFileSync(path, "expect: header failure\nidentity: synthetic\n\nbody");
    class BrokenIdentity {
      decrypt() {
        return null;
      }
      addIdentity() {
        throw new Error("invalid header", { cause });
      }
    }
    const setup = await executeVector(path, "buffer", { Decrypter: BrokenIdentity });
    assert.equal(setup.status, "ERROR");
    assert.equal(setup.error.phase, "identity");
    assert.equal(setup.error.cause.message, cause.message);
    assert.equal(setup.releasedSha256, sha(""));
    writeFileSync(path, "malformed metadata");
    const metadata = await executeVector(path, "buffer", {});
    assert.equal(metadata.status, "ERROR");
    assert.equal(metadata.error.phase, "metadata");
    assert.equal(metadata.inputSha256, sha(readFileSync(path)));
    assert.equal(metadata.releasedSha256, sha(""));
    assert.equal(diagnostic(null, "test").message, "null");
    cause.cause = cause;
    assert.equal(diagnostic(cause, "test").cause.name, "CircularCause");
  } finally {
    rmSync(directory, { recursive: true });
  }
});

test("same-text short-read faults without proved nonce origin stay ERROR in every mode", async () => {
  const directory = mkdtempSync(join(tmpdir(), "qualification-nonce-fault-"));
  try {
    const path = join(directory, "synthetic");
    writeFileSync(path, "expect: header failure\n\nsynthetic");
    for (const error of [
      new Error("stream ended before reading 16 bytes"),
      new Error("stream ended before reading 15 bytes"),
      new TypeError("stream ended before reading 16 bytes"),
      new Error("unreviewed runtime failure"),
    ]) {
      class Decrypter {
        async decrypt() {
          throw error;
        }
      }
      for (const mode of ["buffer", "stream", "bytewise"]) {
        const row = await executeVector(path, mode, { Decrypter });
        assert.equal(row.status, "ERROR");
        assert.equal(row.actual, null);
        assert.equal(row.error.message, error.message);
        assert.equal(row.error.stack, error.stack);
        assert.equal(row.releasedBytes, 0);
        assert.equal(row.releasedSha256, sha(""));
      }
    }
  } finally {
    rmSync(directory, { recursive: true });
  }
});

test("child diagnostics survive nonzero exits, signals and malformed output", () => {
  const receipt = {
    status: "ERROR",
    reason: "original child diagnostic",
    error: { name: "TypeError", message: "synthetic fault", phase: "payload" },
    releasedBytes: 6,
    releasedSha256: sha("prefix"),
  };
  const base = {
    stdout: JSON.stringify(receipt),
    stderr: "synthetic stderr",
    status: 1,
    signal: null,
  };
  const failed = childReceipt(base);
  assert.equal(failed.status, "ERROR");
  assert.equal(failed.reason, receipt.reason);
  assert.equal(failed.childReason, receipt.reason);
  assert.equal(failed.exitCode, 1);
  assert.equal(failed.stderr, base.stderr);
  assert.deepEqual(failed.error, receipt.error);
  assert.equal(failed.releasedSha256, sha("prefix"));
  const terminated = childReceipt({
    ...base,
    stdout: JSON.stringify({ ...receipt, status: "PASS" }),
    status: null,
    signal: "SIGTERM",
    error: Object.assign(new Error("deadline reached"), { code: "ETIMEDOUT" }),
  });
  assert.equal(terminated.status, "ERROR");
  assert.equal(terminated.childReason, receipt.reason);
  assert.equal(terminated.signal, "SIGTERM");
  assert.equal(terminated.processError.code, "ETIMEDOUT");
  for (const stdout of ["broken JSON", "null", "{}", '{"status":"invented"}']) {
    const malformed = childReceipt({ ...base, status: 0, stdout });
    assert.equal(malformed.status, "ERROR");
    assert.equal(malformed.reason, "missing or invalid child receipt");
    assert.equal(malformed.stdout, stdout);
    assert.equal(malformed.receiptError.phase, "child-receipt");
  }
  assert.equal(childReceipt({ ...base, status: 0 }).status, "ERROR");
  assert.equal(
    childReceipt({ ...base, status: 0, stdout: JSON.stringify({ status: "PASS" }) }).status,
    "PASS",
  );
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
