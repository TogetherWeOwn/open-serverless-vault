// SPDX-License-Identifier: AGPL-3.0-or-later
// Avoid activating the optional reference job for the admitted offline-only slice.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// Infrastructure is admitted only as this exact base Git blob / head SHA-256 pair,
// never by path. Null means the file was absent from the admitted base.
// For this file alone, zero the single admittedScopeHash declaration before hashing
// to avoid a circular digest. All other bytes, including these pins, remain covered.
const admittedScopeHash = "f2aaf7fcc7ac1ee6e0a243cbdc5cadd34dc0df79bc441c254aa62df1530560af";
const admittedInfrastructure = new Map([
  [
    ".github/actions/setup/action.yml",
    [
      "291e72457ce1012205bdbf0f8de15ec579579cbf",
      "e70a0debaf1a0bd358ba370d6a2dc85c95def5a01cc6b829702e663041c483eb",
    ],
  ],
  [
    ".github/workflows/ci.yml",
    [
      "053dbf759786c95d5e9bfd297535658ff8c66897",
      "b6285aaa3d46f6bf5033449247119d302608bd2dded11d0309da1c399bba6df7",
    ],
  ],
  [
    ".github/workflows/differential.yml",
    [
      "727b1194dcae1a1345af6a5bcebc6eb6ad0f22ba",
      "e9c677bc7151ea9ac0517ec5a55804b7cbb04bafd29b37e13d0c8f65927c4bc5",
    ],
  ],
  [
    "pnpm-workspace.yaml",
    [
      "19a68b5acf3c88c4f229838ec09f73003f0c3bcd",
      "bcfec4e7da0a404e831633768d9d78884ebede9816ddc7ae3c8a425b4463a35b",
    ],
  ],
  [
    "scripts/check-install-policy.mjs",
    [null, "9b39dc4d37e6b5358484d692debdabd64fe207b41a4712d887f3dc362280c29d"],
  ],
  [
    "scripts/check-supply-chain.mjs",
    [
      "75e86ec863551e2c2630ea96dddea6c304042847",
      "d23ec760811dca2f44bf6222e4fe5ec0bad6af0a93c768f73f38b237e7d453ff",
    ],
  ],
  ["scripts/oracle-scope.mjs", [null, admittedScopeHash]],
]);

function infrastructureOnlyChange(path, change) {
  if (!change || typeof change.after !== "string") return false;
  const digest = (text) => {
    if (text === null) return null;
    if (typeof text !== "string") return undefined;
    if (path === "scripts/oracle-scope.mjs")
      text = text.replace(
        /^const admittedScopeHash = "[a-f0-9]{64}";$/m,
        `const admittedScopeHash = "${"0".repeat(64)}";`,
      );
    return createHash("sha256").update(text).digest("hex");
  };
  const [before, after] = admittedInfrastructure.get(path);
  return change.beforeBlob === before && digest(change.after) === after;
}

const offlineFiles = new Set([
  "pnpm-lock.yaml",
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

export function requiresOracle(
  paths,
  before,
  after,
  beforeLock,
  afterLock,
  infrastructureChanges = {},
) {
  if (
    !paths.length ||
    paths.some(
      (path) =>
        !offlineFiles.has(path) &&
        !admittedInfrastructure.has(path) &&
        !path.startsWith("tools/contract/src/offline/") &&
        !path.startsWith("tools/contract/qualification/"),
    )
  )
    return true;
  if (
    paths.some(
      (path) =>
        admittedInfrastructure.has(path) &&
        !infrastructureOnlyChange(path, infrastructureChanges[path]),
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
  const blob = (ref, path) =>
    git("ls-tree", "--format=%(objectname)", ref, "--", path).trim() || null;
  const infrastructureChanges = Object.fromEntries(
    paths
      .filter((path) => admittedInfrastructure.has(path))
      .map((path) => [
        path,
        {
          beforeBlob: blob(mergeBase, path),
          after: blob(head, path) ? git("show", `${head}:${path}`) : null,
        },
      ]),
  );
  return requiresOracle(
    paths,
    manifest(mergeBase),
    manifest(head),
    lock(mergeBase),
    lock(head),
    infrastructureChanges,
  );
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
