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

const estimatorIntegrity =
  "sha512-Bq0B+ixT/DMyG8kgX2xWcI5jUvCwqrMxSFam7m0lAf78nf04hv6lNCsyLYdyYTrCVMqNDY/206K7eExYCeSyUQ==";

/** Strip only the admitted dependency-free estimator's canonical lockfile-v9 entries. */
export function estimatorOnlyLockChange(before, after) {
  if (typeof before !== "string" || typeof after !== "string") return false;
  const normalize = (text) => {
    const lines = text.split("\n");
    const kept = [];
    const counts = [0, 0, 0];
    let section = "";
    let importer = "";
    let group = "";
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      if (/^[a-zA-Z]+:$/.test(line)) section = line;
      if (section === "importers:" && /^  \S.*:$/.test(line)) {
        importer = line;
        group = "";
      }
      if (section === "importers:" && /^    \S.*:$/.test(line)) group = line;
      if (
        section === "importers:" &&
        importer === "  tools/contract:" &&
        group === "    devDependencies:" &&
        line === "      zxcvbn:" &&
        lines[index + 1] === "        specifier: 4.4.2" &&
        lines[index + 2] === "        version: 4.4.2"
      ) {
        counts[0]++;
        index += 2;
        continue;
      }
      if (
        section === "packages:" &&
        line === "  zxcvbn@4.4.2:" &&
        lines[index + 1] === `    resolution: {integrity: ${estimatorIntegrity}}`
      ) {
        counts[1]++;
        index++;
        continue;
      }
      if (section === "snapshots:" && line === "  zxcvbn@4.4.2: {}") {
        counts[2]++;
        continue;
      }
      if (line.trim()) kept.push(line);
    }
    return { text: kept.join("\n"), counts };
  };
  const left = normalize(before);
  const right = normalize(after);
  return (
    (left.counts.every((count) => count === 0) || left.counts.every((count) => count === 1)) &&
    right.counts.every((count) => count === 1) &&
    left.text === right.text
  );
}

export function requiresOracle(paths, before, after, beforeLock, afterLock) {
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
  if (paths.includes("pnpm-lock.yaml") && !estimatorOnlyLockChange(beforeLock, afterLock))
    return true;
  return false;
}

export function pullRequestRequiresOracle(git, base, head) {
  const mergeBase = git("merge-base", base, head).trim();
  if (!/^[a-f0-9]{40}$/.test(mergeBase)) throw new Error("missing pinned merge base");
  const paths = git("diff", "--name-only", "--no-renames", "-z", `${mergeBase}..${head}`)
    .split("\0")
    .filter(Boolean);
  const manifest = (ref) => JSON.parse(git("show", `${ref}:tools/contract/package.json`));
  const lock = (ref) =>
    paths.includes("pnpm-lock.yaml") ? git("show", `${ref}:pnpm-lock.yaml`) : undefined;
  return requiresOracle(paths, manifest(mergeBase), manifest(head), lock(mergeBase), lock(head));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let required = true;
  if (process.env.EVENT_NAME === "pull_request") {
    const base = process.env.PR_BASE_SHA;
    const head = process.env.PR_HEAD_SHA;
    if (!/^[a-f0-9]{40}$/.test(base ?? "") || !/^[a-f0-9]{40}$/.test(head ?? ""))
      throw new Error("missing pinned PR scope");
    const git = (...args) => execFileSync("git", args, { encoding: "utf8" });
    required = pullRequestRequiresOracle(git, base, head);
  }
  appendFileSync(process.env.GITHUB_OUTPUT, `requires-oracle=${required}\n`);
}
