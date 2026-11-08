// SPDX-License-Identifier: AGPL-3.0-or-later
// Self-tests for the CI guards: every detector must fire on a real violation shape
// and stay silent on the legitimate shapes the repo actually contains (clean-room
// prose, agent model routes).
//
// Denylisted words are assembled at runtime so this file passes its own scan.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  findEnvViolations,
  findImportViolations,
  findLockfileViolations,
  findManifestViolations,
  findUrlViolations,
} from "../check-builder-independence.mjs";
import {
  checkNpmrcPolicy,
  checkPins,
  checkPnpmPackagePolicy,
  checkPnpmPolicy,
  checkRenovatePolicy,
  checkWorkflow,
} from "../check-supply-chain.mjs";

const join = (...parts) => parts.join("");

describe("builder-independence", () => {
  it("flags a denylisted package in any manifest section", () => {
    const problems = findManifestViolations([
      { path: "package.json", json: { dependencies: { [join("vault", "warden-api")]: "1.0.0" } } },
    ]);
    assert.equal(problems.length, 1);
  });

  it("accepts the scaffold's manifests", () => {
    const problems = findManifestViolations([
      {
        path: "package.json",
        json: { dependencies: { hono: "4.13.14" }, devDependencies: { yaml: "2.9.1" } },
      },
    ]);
    assert.deepEqual(problems, []);
  });

  it("flags a denylisted lockfile entry, including transitive packages", () => {
    const bad = join("node", "warden-client");
    const scopedBad = `@${join("vault", "warden")}/${join("cli", "proxy")}-shim`;
    const lock = [
      "lockfileVersion: '9.0'",
      "",
      "packages:",
      "",
      "  hono@4.13.14:",
      "    resolution: {integrity: sha512-abc}",
      `  ${bad}@2.0.0:`,
      "    resolution: {integrity: sha512-def}",
      `  '${scopedBad}@1.0.0':`,
      "    resolution: {integrity: sha512-xyz}",
      "",
      "snapshots:",
      "",
      "  hono@4.13.14:",
      "    dependencies: {}",
      "",
      "importers:",
      "",
      "  apps/server:",
      "    dependencies:",
      "      hono:",
      "        specifier: 4.13.14",
      "        version: 4.13.14",
      `      '${scopedBad}':`,
      "        specifier: 1.0.0",
      "        version: 1.0.0",
    ].join("\n");
    const problems = findLockfileViolations(lock);
    assert.ok(
      problems.some((p) => p.includes(bad)),
      problems.join("\n"),
    );
    assert.ok(
      problems.some((p) => p.includes(scopedBad)),
      problems.join("\n"),
    );
    assert.ok(!problems.some((p) => p.includes("hono@")), problems.join("\n"));
  });

  it("reports a missing lockfile", () => {
    assert.ok(findLockfileViolations(null).some((p) => p.includes("missing")));
  });

  it("flags denylisted module specifiers but not relative or platform imports", () => {
    const badSpec = join("vault", "warden-sync");
    const badSdk = join("cli", "proxy-sdk");
    const bareBad = join("hind", "sight-agent");
    const files = [
      {
        path: "src/db.ts",
        text: [
          `import { x } from "${badSpec}";`,
          `import "${bareBad}";`,
          `import { y } from "../lib/y";`,
          `import { z } from "node:fs";`,
          `const w = await import("${badSdk}");`,
        ].join("\n"),
      },
    ];
    const problems = findImportViolations(files);
    assert.equal(problems.length, 3);
  });

  it("ignores clean-room prose and agent model routes", () => {
    const files = [
      {
        path: "CONTRIBUTING.md",
        text: "Never read or copy Vaultwarden, NodeWarden or Vaultur source.",
      },
      { path: ".claude/agents/builder.md", text: "model: claude/claude-sonnet-5-5" },
    ];
    assert.deepEqual(findImportViolations(files), []);
    assert.deepEqual(findUrlViolations(files), []);
  });

  it("flags a denylisted host but not a denylisted path segment", () => {
    const host = `${join("paper", "clip")}.example.com`;
    const files = [
      { path: "src/a.ts", text: `fetch("https://${host}/x");` },
      { path: "docs/b.md", text: "See https://github.com/org/vaultwarden-notes for context." },
    ];
    const problems = findUrlViolations(files);
    assert.equal(problems.length, 1);
    assert.ok(problems[0].includes(host));
  });

  it("flags builder env names but not prose", () => {
    const env = join("CLAUDE_", "CODE_");
    const files = [{ path: "src/a.ts", text: `process.env.${env}TASK; // reads builder env` }];
    assert.equal(findEnvViolations(files).length, 1);
    assert.deepEqual(
      findEnvViolations([{ path: "x.md", text: "Never change Paperclip issues." }]),
      [],
    );
  });
});

describe("supply-chain", () => {
  const goodPnpm = [
    "packages:",
    "  - 'apps/*'",
    "onlyBuiltDependencies:",
    "  - esbuild",
    "  - workerd",
    "minimumReleaseAge: 4320",
    "strictDepBuilds: true",
    "ignoreScripts: true",
    "",
  ].join("\n");

  it("accepts the repo pnpm policy", () => {
    assert.deepEqual(checkPnpmPolicy(goodPnpm), []);
  });

  it("rejects a missing allowlist and a young release age", () => {
    const problems = checkPnpmPolicy("minimumReleaseAge: 60\nstrictDepBuilds: true\n");
    assert.ok(problems.some((p) => p.includes("allowlist")));
    assert.ok(problems.some((p) => p.includes("minimumReleaseAge")));
  });

  it("enforces ignoreScripts, the release age threshold and a well-formed policy", () => {
    const has = (yaml, text) => checkPnpmPolicy(yaml).some((p) => p.includes(text));
    const without = goodPnpm.replace("ignoreScripts: true\n", "");
    assert.ok(has(without, "ignoreScripts"), "missing ignoreScripts");
    assert.ok(has(without + "ignoreScripts: false\n", "ignoreScripts"), "false ignoreScripts");
    assert.ok(has(without + "ignoreScripts: 'true'\n", "ignoreScripts"), "string ignoreScripts");
    assert.ok(has(goodPnpm.replace("4320", "4319"), "minimumReleaseAge"), "below threshold");
    assert.ok(has(goodPnpm.replace("4320", "'9999'"), "minimumReleaseAge"), "string age");
    assert.deepEqual(checkPnpmPolicy(goodPnpm.replace("4320", "4321")), []);
    assert.deepEqual(checkPnpmPolicy(goodPnpm), [], "exact threshold passes");
    assert.ok(has("packages: [unclosed", "invalid YAML"));
    assert.ok(has("- a\n- b\n", "mapping"));
    assert.ok(has("just a string\n", "mapping"));
    assert.ok(has("minimumReleaseAge: 4320\nstrictDepBuilds: true\n", "ignoreScripts"));
  });

  it("detects ignoreScripts bypass in package.json and .npmrc", () => {
    assert.ok(
      checkPnpmPackagePolicy(JSON.stringify({ pnpm: { ignoreScripts: false } })).some((p) =>
        p.includes("ignoreScripts"),
      ),
    );
    for (const line of ["ignore-scripts=false", "ignoreScripts=false", "ignore_scripts = false"]) {
      assert.ok(
        checkNpmrcPolicy(`${line}\n`).some((p) => p.includes(".npmrc")),
        line,
      );
    }
  });

  it("rejects build-script bypass flags in the workspace", () => {
    const base = [
      "packages:",
      "  - 'apps/*'",
      "onlyBuiltDependencies:",
      "  - esbuild",
      "  - workerd",
      "minimumReleaseAge: 4320",
      "strictDepBuilds: true",
      "ignoreScripts: true",
    ].join("\n");
    assert.ok(
      checkPnpmPolicy(`${base}\ndangerouslyAllowAllBuilds: true\n`).some((p) =>
        p.includes("dangerouslyAllowAllBuilds"),
      ),
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nminimumReleaseAgeExclude:\n  - '*'\n`).some((p) =>
        p.includes("minimumReleaseAgeExclude"),
      ),
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nminimumReleaseAgeExclude:\n  - some-unreviewed-pkg\n`).some((p) =>
        p.includes("minimumReleaseAgeExclude"),
      ),
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nminimumReleaseAgeExclude: []\n`).some((p) =>
        p.includes("minimumReleaseAgeExclude"),
      ),
      "minimumReleaseAgeExclude is not allow-listed, even when empty",
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nminimumReleaseAgeExclude:\n  - esbuild\n`).some((p) =>
        p.includes("minimumReleaseAgeExclude"),
      ),
      "age exemptions use a separate (empty) allow-list, not the build list",
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nonlyBuiltDependenciesFile: ./allowlist\n`).some((p) =>
        p.includes("onlyBuiltDependenciesFile"),
      ),
    );
  });

  it("rejects allowBuilds and any other unknown workspace key", () => {
    const base = [
      "packages:",
      "  - 'apps/*'",
      "onlyBuiltDependencies:",
      "  - esbuild",
      "  - workerd",
      "minimumReleaseAge: 4320",
      "strictDepBuilds: true",
      "ignoreScripts: true",
    ].join("\n");
    assert.ok(
      checkPnpmPolicy(`${base}\nallowBuilds:\n  evil: true\n`).some((p) =>
        p.includes("allowBuilds"),
      ),
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nallowBuilds:\n  esbuild: true\n`).some((p) =>
        p.includes("allowBuilds"),
      ),
      "allowBuilds is not allow-listed even for reviewed packages",
    );
    assert.ok(
      checkPnpmPolicy(`${base}\nsomeFuturePnpmKnob: true\n`).some((p) =>
        p.includes("someFuturePnpmKnob"),
      ),
    );
  });

  it("rejects pnpm build/age keys in package.json and .npmrc", () => {
    assert.deepEqual(checkPnpmPackagePolicy(JSON.stringify({ name: "x" })), []);
    assert.deepEqual(checkPnpmPackagePolicy(null), []);
    assert.ok(
      checkPnpmPackagePolicy(JSON.stringify({ pnpm: { onlyBuiltDependencies: ["esbuild"] } })).some(
        (p) => p.includes("onlyBuiltDependencies"),
      ),
    );
    assert.ok(
      checkPnpmPackagePolicy(JSON.stringify({ pnpm: { minimumReleaseAgeExclude: ["*"] } })).some(
        (p) => p.includes("minimumReleaseAgeExclude"),
      ),
    );
    assert.ok(
      checkPnpmPackagePolicy(JSON.stringify({ pnpm: { allowBuilds: { evil: true } } })).some((p) =>
        p.includes("allowBuilds"),
      ),
    );
    assert.deepEqual(checkNpmrcPolicy(null), []);
    assert.deepEqual(checkNpmrcPolicy("registry=https://registry.npmjs.org/\n"), []);
    assert.ok(
      checkNpmrcPolicy("dangerously-allow-all-builds=true\n").some((p) => p.includes(".npmrc")),
    );
    assert.ok(
      checkNpmrcPolicy("minimum-release-age-exclude=*\n").some((p) => p.includes(".npmrc")),
    );
    assert.ok(
      checkNpmrcPolicy("only-built-dependencies[]=evil\n").some((p) => p.includes(".npmrc")),
    );
  });

  it("requires a Renovate minimum age", () => {
    assert.deepEqual(checkRenovatePolicy(JSON.stringify({ minimumReleaseAge: "3 days" })), []);
    assert.equal(checkRenovatePolicy("{}").length, 1);
  });

  it("rejects privileged triggers and accepts the allow-list", () => {
    const good = {
      on: { pull_request: null, push: null },
      permissions: { contents: "read" },
      jobs: {},
    };
    assert.deepEqual(checkWorkflow("ci.yml", JSON.stringify(good)), []);
    for (const trigger of [
      join("pull_request", "_target"),
      join("work", "flow_run"),
      join("issue", "_comment"),
      join("pull_request", "_review"),
      join("pull_request_review", "_comment"),
      join("discussion", "_comment"),
    ]) {
      const problems = checkWorkflow(
        "ci.yml",
        JSON.stringify({ on: trigger, permissions: { contents: "read" }, jobs: {} }),
      );
      assert.ok(
        problems.some((p) => p.includes(trigger)),
        `expected ${trigger} to be rejected: ${problems.join("\n")}`,
      );
    }
  });

  it("rejects pull_request_target, loose permissions and unpinned actions", () => {
    const trigger = join("pull_request", "_target");
    const wf = {
      on: trigger,
      permissions: { contents: "write" },
      jobs: { build: { "runs-on": "ubuntu-latest", steps: [{ uses: "actions/checkout@v4" }] } },
    };
    const problems = checkWorkflow("ci.yml", JSON.stringify(wf));
    assert.ok(problems.some((p) => p.includes("pull_request_target")));
    assert.ok(problems.some((p) => p.includes("contents: read")));
    assert.ok(problems.some((p) => p.includes("not pinned")));
  });

  it("accepts pinned SHAs and local actions", () => {
    const sha = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    const problems = checkPins("ci.yml", {
      jobs: {
        a: { steps: [{ uses: `actions/checkout@${sha}` }, { uses: "./.github/actions/setup" }] },
      },
    });
    assert.deepEqual(problems, []);
  });
});
