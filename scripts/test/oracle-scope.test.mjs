// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  estimatorOnlyLockChange,
  pullRequestRequiresOracle,
  requiresOracle,
} from "../oracle-scope.mjs";

const before = { devDependencies: { vitest: "5.0.5" } };
const after = { devDependencies: { vitest: "5.0.5", zxcvbn: "4.4.2" } };
const baseLock = `lockfileVersion: '9.0'
importers:
  tools/contract:
    devDependencies:
      vitest:
        specifier: 5.0.5
        version: 5.0.5
packages:
  vitest@5.0.5:
    resolution: {integrity: synthetic-one}
snapshots:
  vitest@5.0.5: {}
`;
const integrity =
  "sha512-Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==";
const pinnedLock = baseLock
  .replace(
    "      vitest:",
    "      zxcvbn:\n        specifier: 4.4.2\n        version: 4.4.2\n      vitest:",
  )
  .replace("snapshots:", `  zxcvbn@4.4.2:\n    resolution: {integrity: ${integrity}}\nsnapshots:`)
  .concat("  zxcvbn@4.4.2: {}\n");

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
  it("accepts only the pinned importer/package/snapshot lock delta", () => {
    assert.equal(estimatorOnlyLockChange(baseLock, pinnedLock), true);
    assert.equal(estimatorOnlyLockChange(pinnedLock, pinnedLock), true);
    const paths = ["pnpm-lock.yaml", "tools/contract/qualification/README.md"];
    assert.equal(requiresOracle(paths, before, after, baseLock, pinnedLock), false);
    for (const changed of [
      pinnedLock.replace("synthetic-one", "synthetic-two"),
      pinnedLock.replace("specifier: 4.4.2", "specifier: latest"),
      pinnedLock.replace(integrity, "synthetic-unreviewed"),
      `${pinnedLock}  unrelated@1.0.0: {}\n`,
    ])
      assert.equal(requiresOracle(paths, before, after, baseLock, changed), true);
    assert.equal(requiresOracle(paths, before, after), true);
  });
  it("uses one merge base even when main independently advances the tooling manifest", () => {
    const base = "b".repeat(40);
    const head = "d".repeat(40);
    const mergeBase = "c".repeat(40);
    const calls = [];
    const git = (...args) => {
      calls.push(args);
      if (args[0] === "merge-base") return `${mergeBase}\n`;
      if (args[0] === "diff") {
        assert.equal(args.at(-1), `${mergeBase}..${head}`);
        return "tools/contract/package.json\0tools/contract/qualification/README.md\0";
      }
      if (args[1] === `${mergeBase}:tools/contract/package.json`) return JSON.stringify(before);
      if (args[1] === `${head}:tools/contract/package.json`) return JSON.stringify(after);
      if (args[1] === `${base}:tools/contract/package.json`)
        return JSON.stringify({ devDependencies: { vitest: "changed-on-main" } });
      throw new Error("unexpected synthetic Git read");
    };
    assert.equal(pullRequestRequiresOracle(git, base, head), false);
    assert.ok(!calls.some((args) => args[1] === `${base}:tools/contract/package.json`));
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
