// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { parse } from "yaml";

describe("offline estimator qualification wiring", () => {
  it("does not mask acquisition or policy probe failures through tee", () => {
    const workflow = parse(readFileSync(".github/workflows/ci.yml", "utf8"));
    const step = workflow.jobs.contract.steps.find((entry) =>
      entry.run?.includes("policy_probe.py"),
    );
    assert.equal(step.shell, "bash");
    assert.ok(step.run.startsWith("set -euo pipefail\n"));
  });
  it("records caught browser, network, filesystem and process effect attempts (fault injection)", () => {
    const output = execFileSync(
      process.execPath,
      ["tools/contract/qualification/effects-control.mjs"],
      { encoding: "utf8", timeout: 10000 },
    );
    const result = JSON.parse(output);
    assert.equal(result.status, "PASS");
    assert.equal(result.faultInjection, true);
    assert.equal(result.attempts.length, 10);
  });
  it("guards every oracle activation and teardown step without disabling normal triggers", () => {
    const workflow = parse(readFileSync(".github/workflows/differential.yml", "utf8"));
    assert.ok(workflow.on.schedule);
    assert.ok(Object.hasOwn(workflow.on, "workflow_dispatch"));
    for (const path of [
      "oracle/**",
      "tools/contract/**",
      ".github/workflows/differential.yml",
      ".github/workflows/ci.yml",
      ".github/actions/setup/action.yml",
      "pnpm-workspace.yaml",
      "scripts/check-install-policy.mjs",
      "scripts/check-supply-chain.mjs",
      "scripts/oracle-scope.mjs",
    ])
      assert.ok(workflow.on.pull_request.paths.includes(path), `missing PR trigger: ${path}`);
    const steps = workflow.jobs.differential.steps;
    assert.ok(steps.find((entry) => entry.id === "scope"));
    for (const step of steps.filter((entry) =>
      /oracle\/|--target oracle|contract diff/.test(entry.run ?? ""),
    ))
      assert.ok(step.if.includes("steps.scope.outputs.requires-oracle == 'true'"));
  });
});
