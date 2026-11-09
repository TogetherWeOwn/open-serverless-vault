// SPDX-License-Identifier: AGPL-3.0-or-later
// Avoid activating the optional reference job for the admitted offline-only slice.
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const offlineFiles = new Set([
  ".github/actions/setup/action.yml",
  ".github/workflows/ci.yml",
  ".github/workflows/differential.yml",
  "pnpm-workspace.yaml",
  "pnpm-lock.yaml",
  "scripts/check-install-policy.mjs",
  "scripts/check-supply-chain.mjs",
  "scripts/oracle-scope.mjs",
  "scripts/test/checks.test.mjs",
  "scripts/test/install-policy.test.mjs",
  "scripts/test/oracle-scope.test.mjs",
  "scripts/test/estimator-workflow.test.mjs",
  "tools/contract/package.json",
  "tools/contract/test/estimator.test.ts",
]);

export function requiresOracle(paths, before, after) {
  if (
    !paths.length ||
    paths.some(
      (path) =>
        !offlineFiles.has(path) &&
        !path.startsWith("tools/contract/src/offline/") &&
        !path.startsWith("tools/contract/qualification/"),
    )
  )
    return true;
  if (paths.includes("tools/contract/package.json")) {
    if (after.devDependencies?.zxcvbn !== "4.4.2") return true;
    const normalize = (value) => {
      const copy = structuredClone(value);
      delete copy.devDependencies?.zxcvbn;
      return JSON.stringify(copy);
    };
    if (normalize(before) !== normalize(after)) return true;
  }
  return false;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let required = true;
  if (process.env.EVENT_NAME === "pull_request") {
    const base = process.env.PR_BASE_SHA;
    const head = process.env.PR_HEAD_SHA;
    if (!/^[a-f0-9]{40}$/.test(base ?? "") || !/^[a-f0-9]{40}$/.test(head ?? ""))
      throw new Error("missing pinned PR scope");
    const git = (...args) => execFileSync("git", args, { encoding: "utf8" });
    const paths = git("diff", "--name-only", "--no-renames", "-z", `${base}...${head}`)
      .split("\0")
      .filter(Boolean);
    const manifest = (ref) => JSON.parse(git("show", `${ref}:tools/contract/package.json`));
    required = requiresOracle(paths, manifest(base), manifest(head));
  }
  appendFileSync(process.env.GITHUB_OUTPUT, `requires-oracle=${required}\n`);
}
