// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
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

// Immutable base blob identities; no history fetch or reference execution is needed.
const infrastructure = {
  ".github/workflows/differential.yml": "727b1194dcae1a1345af6a5bcebc6eb6ad0f22ba",
  ".github/workflows/ci.yml": "053dbf759786c95d5e9bfd297535658ff8c66897",
  ".github/actions/setup/action.yml": "291e72457ce1012205bdbf0f8de15ec579579cbf",
  "pnpm-workspace.yaml": "19a68b5acf3c88c4f229838ec09f73003f0c3bcd",
  "scripts/check-install-policy.mjs": null,
  "scripts/check-supply-chain.mjs": "75e86ec863551e2c2630ea96dddea6c304042847",
  "scripts/oracle-scope.mjs": null,
};
// First-party bytes captured at 05cf0d1; never refresh with current infrastructure.
const admittedFiles = Object.freeze(
  JSON.parse(
    readFileSync(
      new URL("../../tools/contract/qualification/oracle-infrastructure.json", import.meta.url),
      "utf8",
    ),
  ).files,
);
const admittedContent = (path) => admittedFiles[path];
const gitBlob = (text) =>
  createHash("sha1")
    .update(`blob ${Buffer.byteLength(text)}\0${text}`)
    .digest("hex");

describe("offline-only oracle activation boundary", () => {
  it("does not activate the reference for the exact tooling dependency and offline files", () => {
    assert.equal(
      requiresOracle(
        [
          "tools/contract/package.json",
          "tools/contract/src/offline/estimator.ts",
          "tools/contract/qualification/case.mjs",
        ],
        before,
        after,
      ),
      false,
    );
  });
  it("admits the recorded infrastructure delta, not later operational edits", () => {
    const mutations = {
      ".github/workflows/differential.yml": (text) =>
        text.replace("pnpm contract diff --start", "pnpm contract diff --broken"),
      ".github/workflows/ci.yml": (text) => text.replace("name: CI", "name: changed-ci"),
      ".github/actions/setup/action.yml": (text) =>
        text.replace("pnpm install --frozen-lockfile", "pnpm install --no-frozen-lockfile"),
      "pnpm-workspace.yaml": (text) => text.replace("ignoreScripts: true", "ignoreScripts: false"),
      "scripts/check-install-policy.mjs": (text) => `${text}\n// changed policy\n`,
      "scripts/check-supply-chain.mjs": (text) => `${text}\n// changed guard\n`,
      "scripts/oracle-scope.mjs": (text) => text.replace("return false;", "return true;"),
    };
    for (const [path, mutate] of Object.entries(mutations)) {
      const original = infrastructure[path];
      const admitted = admittedContent(path);
      const changed = mutate(admitted);
      assert.notEqual(changed, admitted, path);
      const classify = (left, right) =>
        requiresOracle([path], before, after, undefined, undefined, {
          [path]: { beforeBlob: left, after: right },
        });
      assert.equal(classify(original, admitted), false, `admitted ${path}`);
      assert.equal(classify(gitBlob(admitted), changed), true, `later edit ${path}`);
      assert.equal(classify(original, changed), true, `changed admission ${path}`);
      assert.equal(classify(gitBlob(admitted), admitted), true, `different base ${path}`);
      assert.equal(requiresOracle([path], before, after), true, `missing evidence ${path}`);
      assert.equal(classify(original, null), true, `deleted ${path}`);
    }
  });
  const classifyRecordedPullRequest = (files, baseBlobs = infrastructure) => {
    const base = "b".repeat(40);
    const head = "d".repeat(40);
    const mergeBase = "c".repeat(40);
    const paths = [...Object.keys(infrastructure), "tools/contract/package.json", "pnpm-lock.yaml"];
    const git = (...args) => {
      if (args[0] === "merge-base") return mergeBase;
      if (args[0] === "diff") return paths.join("\0");
      if (args[0] === "ls-tree") {
        const path = args.at(-1);
        assert.ok(path in infrastructure);
        assert.ok([mergeBase, head].includes(args[2]));
        return args[2] === mergeBase
          ? (baseBlobs[path] ?? "")
          : gitBlob(files[path]);
      }
      if (args[0] === "show") {
        const [ref, path] = args[1].split(":");
        assert.ok([mergeBase, head].includes(ref));
        if (path === "tools/contract/package.json")
          return JSON.stringify(ref === mergeBase ? before : after);
        if (path === "pnpm-lock.yaml") return ref === mergeBase ? baseLock : pinnedLock;
        assert.equal(ref, head);
        return files[path];
      }
      throw new Error("unexpected synthetic Git read");
    };
    return pullRequestRequiresOracle(git, base, head);
  };
  it("keeps the complete admitted PR offline using immutable fixture content", () => {
    assert.equal(classifyRecordedPullRequest(admittedFiles), false);
  });
  it("keeps historical fixtures valid while later infrastructure edits require the reference", () => {
    const laterBase = Object.fromEntries(
      Object.entries(admittedFiles).map(([path, text]) => [path, gitBlob(text)]),
    );
    for (const path of [".github/actions/setup/action.yml", ".github/workflows/ci.yml"]) {
      const historical = admittedContent(path);
      const laterFiles = { ...admittedFiles, [path]: `${historical}\n# Later maintenance edit\n` };
      assert.equal(classifyRecordedPullRequest(laterFiles), true, `changed admission ${path}`);
      assert.equal(classifyRecordedPullRequest(laterFiles, laterBase), true, `later edit ${path}`);
      assert.equal(admittedContent(path), historical, `unchanged historical bytes ${path}`);
      assert.equal(classifyRecordedPullRequest(admittedFiles), false, `historical PR ${path}`);
    }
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
