// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { denyEffects } from "./effects.mjs";

const vectors = JSON.parse(readFileSync(new URL("./cases.json", import.meta.url), "utf8"));
const referenceYear = new Date().getFullYear();
const mode = process.argv[2];
const index = Number(process.argv[3]);
const require = createRequire(import.meta.url);
const attempts = denyEffects();
try {
  // Instrumentation is installed BEFORE either the adapter or the library is loaded.
  const { estimatorBoundary, loadOfflineEstimator } = await import("../src/offline/estimator.ts");
  const { evaluateReports } = await import("../src/offline/report-evaluation.ts");
  const direct = require("zxcvbn");
  const adapter = await loadOfflineEstimator();
  assert.equal(typeof direct, "function");
  assert.equal(adapter.estimatorId, vectors.identity);
  const scores = [];
  const selected =
    mode === "batch"
      ? Array.from({ length: 256 }, (_, i) => vectors.cases[i % vectors.cases.length])
      : [vectors.cases[index]];
  let previousContext;
  for (const vector of selected) {
    assert.ok(vector);
    const password = vector.input.repeat(vector.repeat ?? 1);
    assert.ok(password.length >= 1 && password.length <= 100);
    const score = adapter.estimateScore(password);
    assert.ok(Number.isInteger(score) && score >= 0 && score <= 4);
    // This comparison is interop/forwarding evidence, not independent baseline proof.
    const observed = estimatorBoundary((input, context) => {
      assert.equal(input, password);
      assert.deepEqual(context, []);
      assert.notEqual(context, previousContext);
      previousContext = context;
      return direct(input, context);
    });
    assert.equal(observed.estimateScore(password), score);
    assert.equal(direct(password, []).score, score);
    if (vectors.baselineStatus === "adopted") {
      assert.equal(
        referenceYear,
        vectors.referenceYear,
        "reference year changed: requalify, do not freeze Date",
      );
      assert.equal(score, vector.score);
    }
    scores.push({ id: vector.id, score });
  }
  // A→B→A under the same real module-load year; names never become context.
  const a = adapter.estimateScore("synthetic-weak-a");
  adapter.estimateScore("synthetic-unique-b");
  assert.equal(adapter.estimateScore("synthetic-weak-a"), a);
  for (const input of ["", null, 1, "x".repeat(101), "😀".repeat(51), "\ud800"])
    assert.equal(adapter.estimateScore(input), undefined);
  const unavailable = [
    () => {
      throw new Error("synthetic failure");
    },
    () => ({
      get score() {
        throw new Error("synthetic getter");
      },
    }),
    () => ({ score: NaN }),
  ];
  for (const callable of unavailable)
    assert.equal(estimatorBoundary(callable).estimateScore("synthetic"), undefined);
  if (mode === "batch") {
    let calls = 0;
    const services = {
      ...adapter,
      estimateScore: (value) => {
        calls++;
        return adapter.estimateScore(value);
      },
      domainResolverId: "injected-registrable-domain-v1",
      registrableDomain: () => null,
    };
    const items = selected.map((vector, i) => ({
      id: `item-${i}`,
      name: `synthetic-name-${255 - i}`,
      ownerSubjectId: "subject",
      organizationId: null,
      shared: false,
      trash: false,
      archived: false,
      data: {
        state: "decrypted",
        type: "login",
        password: vector.input.repeat(vector.repeat ?? 1),
        uris: [],
        authenticator: "not-stored",
      },
    }));
    const report = evaluateReports(
      { kind: "oc5-synthetic-v1", subjectId: "subject", items, directory: null },
      services,
    );
    assert.equal(report.ok, true);
    assert.equal(calls, 256);
    assert.equal(report.weak.items.length, 256);
    assert.ok(report.weak.items.every((entry) => entry.state === "checked"));
    assert.ok(!JSON.stringify(report).includes('"password":'));
    assert.ok(!JSON.stringify(report).includes('"score":'));
  }
  assert.equal(attempts.length, 0);
  assert.equal(new Date().getFullYear(), referenceYear, "year rollover requires rerun");
  process.stdout.write(
    `${JSON.stringify({ mode, referenceYear, node: process.version, loader: "Node native TypeScript + CommonJS lib/main.js", identity: adapter.estimatorId, scores, effectsAttempts: attempts, baselineStatus: vectors.baselineStatus })}\n`,
  );
} catch {
  process.stdout.write(
    `${JSON.stringify({ status: "FAIL", mode, referenceYear, effectsAttempts: attempts })}\n`,
  );
  process.exitCode = 1;
}
