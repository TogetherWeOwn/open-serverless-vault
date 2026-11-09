// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { compareLedger } from "./compare-ledger.mjs";

const row = {
  sourceRevision: "synthetic-revision",
  name: "synthetic",
  mode: "buffer",
  inputSha256: "a".repeat(64),
  expected: "header failure",
  status: "FAIL",
  actual: "payload failure",
  error: { name: "Error", message: "synthetic error", phase: "header" },
  releasedBytes: 0,
  releasedSha256: "b".repeat(64),
};

test("ledger comparison preserves each observation and separates additive diagnostics", () => {
  const next = {
    ...row,
    error: { ...row.error, stack: "synthetic stack", origin: { stage: "nonce-setup" } },
  };
  const unchanged = compareLedger([row], [next], 1);
  assert.equal(unchanged.changed, 0);
  assert.deepEqual(unchanged.rows[0].after, next);
  const changed = compareLedger(
    [row],
    [{ ...next, status: "PASS", actual: "header-or-recipient-rejection" }],
    1,
  );
  assert.equal(changed.changed, 1);
  assert.deepEqual(changed.rows[0].changedFields, ["status", "actual"]);
  assert.deepEqual(changed.before, { PASS: 0, FAIL: 1, ERROR: 0, SKIP: 0 });
  const prefix = compareLedger([row], [{ ...row, releasedBytes: 6 }], 1);
  assert.deepEqual(prefix.rows[0].changedFields, ["releasedBytes"]);
});

test("ledger comparison refuses missing, duplicate and changed identities", () => {
  assert.throws(() => compareLedger([row], [], 1), /row count/);
  assert.throws(() => compareLedger([row, row], [row, row], 2), /duplicate/);
  for (const next of [
    { ...row, name: "other" },
    { ...row, sourceRevision: "other" },
    { ...row, mode: "stream" },
    { ...row, inputSha256: "c".repeat(64) },
    { ...row, expected: "success" },
    { ...row, status: "invented" },
  ]) assert.throws(() => compareLedger([row], [next], 1));
  assert.throws(() => compareLedger([row], [row]), /row count/);
});
