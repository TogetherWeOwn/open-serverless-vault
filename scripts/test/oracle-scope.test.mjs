// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { requiresOracle } from "../oracle-scope.mjs";

const before = { devDependencies: { vitest: "5.0.5" } };
const after = { devDependencies: { vitest: "5.0.5", zxcvbn: "4.4.2" } };
describe("offline-only oracle activation boundary", () => {
  it("does not activate the reference for the exact tooling dependency and offline files", () => {
    assert.equal(
      requiresOracle(
        [
          "tools/contract/package.json",
          "tools/contract/src/offline/estimator.ts",
          "tools/contract/qualification/case.mjs",
          ".github/workflows/differential.yml",
        ],
        before,
        after,
      ),
      false,
    );
  });
  it("retains reference execution for online changes, unknown scope and other dependencies", () => {
    for (const paths of [
      ["tools/contract/src/run.ts"],
      ["oracle/up.sh"],
      ["apps/server/src/http/routes.ts"],
      [],
    ])
      assert.equal(requiresOracle(paths, before, after), true);
    assert.equal(
      requiresOracle(["tools/contract/package.json"], before, {
        devDependencies: { ...after.devDependencies, vitest: "changed" },
      }),
      true,
    );
    assert.equal(
      requiresOracle(["tools/contract/package.json"], before, {
        devDependencies: { ...after.devDependencies, zxcvbn: "latest" },
      }),
      true,
    );
  });
});
