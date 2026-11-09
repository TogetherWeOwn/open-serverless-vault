// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const STATUSES = new Set(["PASS", "FAIL", "ERROR", "SKIP"]);
const key = (row) => JSON.stringify([row.sourceRevision, row.name, row.mode]);
const errorFields = (error) =>
  error == null
    ? null
    : {
        name: error.name,
        message: error.message,
        phase: error.phase,
        code: error.code,
        cause: errorFields(error.cause),
      };
const observed = (row) => ({
  status: row.status,
  actual: row.actual ?? null,
  error: errorFields(row.error),
  releasedBytes: row.releasedBytes ?? null,
  releasedSha256: row.releasedSha256 ?? null,
  expectedReleasedSha256: row.expectedReleasedSha256 ?? null,
  reason: row.reason ?? null,
  signal: row.signal ?? null,
  exitCode: row.exitCode ?? null,
});

// A diagnostic comparison, never an alternative qualification gate or a waiver.
export function compareLedger(before, after, expectedRows = 441) {
  const index = (rows) => {
    assert.equal(rows.length, expectedRows, "ledger row count");
    const map = new Map();
    for (const row of rows) {
      assert.ok(STATUSES.has(row.status), "invalid receipt status");
      assert.ok(typeof row.sourceRevision === "string" && row.sourceRevision.length > 0);
      assert.ok(typeof row.name === "string" && row.name.length > 0);
      assert.ok(["buffer", "stream", "bytewise"].includes(row.mode));
      assert.match(row.inputSha256, /^[a-f0-9]{64}$/);
      assert.equal(map.has(key(row)), false, "duplicate ledger identity");
      map.set(key(row), row);
    }
    return map;
  };
  const old = index(before);
  const current = index(after);
  const rows = [];
  for (const [identity, previous] of old) {
    const next = current.get(identity);
    assert.ok(next, `missing identity: ${identity}`);
    assert.equal(next.inputSha256, previous.inputSha256, "input identity changed");
    assert.equal(next.expected, previous.expected, "corpus expectation changed");
    const a = observed(previous);
    const b = observed(next);
    const changedFields = Object.keys(a).filter(
      (field) => JSON.stringify(a[field]) !== JSON.stringify(b[field]),
    );
    rows.push({
      sourceRevision: previous.sourceRevision,
      name: previous.name,
      mode: previous.mode,
      inputSha256: previous.inputSha256,
      expected: previous.expected,
      changedFields,
      before: previous,
      after: next,
    });
  }
  const counts = (ledger) =>
    Object.fromEntries(
      [...STATUSES].map((status) => [status, ledger.filter((r) => r.status === status).length]),
    );
  return {
    claim: "immutable row-by-row diagnostic delta; no qualification acceptance",
    total: rows.length,
    before: counts(before),
    after: counts(after),
    changed: rows.filter((r) => r.changedFields.length > 0).length,
    rows,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const load = (path) => {
    const lines = readFileSync(path, "utf8").trim().split("\n");
    return lines.map((line) => JSON.parse(line));
  };
  const result = compareLedger(load(process.argv[2]), load(process.argv[3]));
  writeFileSync(process.argv[4], `${JSON.stringify(result, null, 2)}\n`);
}
