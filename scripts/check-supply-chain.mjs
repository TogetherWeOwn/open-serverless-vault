// SPDX-License-Identifier: AGPL-3.0-or-later
// Supply-chain policy (threat model C-SUPPLY; R9 AT-73): a reviewed build-script
// allow-list, a minimum release age in pnpm and Renovate, and workflows that pin every
// action by commit SHA, default to read-only permissions and run only on
// allow-listed triggers.
import { readdirSync } from "node:fs";
import { parse } from "yaml";
import { isMain, readText, report, repoTextFiles } from "./lib/repo.mjs";

/** Packages whose install scripts were reviewed. Extend only with a reviewed PR. */
export const REVIEWED_BUILDS = ["esbuild", "workerd"];
export const MIN_RELEASE_AGE_MINUTES = 4320;

/** Packages exempt from the minimum release age. Empty: no exemptions reviewed. */
export const MINIMUM_RELEASE_AGE_EXCLUDE_ALLOWLIST = [];

/** Top-level pnpm-workspace.yaml keys the guard understands. Anything else fails closed. */
export const PNPM_WORKSPACE_SAFE_KEYS = new Set([
  "packages",
  "onlyBuiltDependencies",
  "minimumReleaseAge",
  "strictDepBuilds",
  "ignoreScripts",
]);

/** Triggers that run in a safe context. Everything else is rejected. */
export const ALLOWED_TRIGGERS = [
  "pull_request",
  "push",
  "merge_group",
  "schedule",
  "workflow_dispatch",
];

/** pnpm settings that control install scripts or release age (workspace + package.json). */
const PNPM_POLICY_KEYS = [
  "onlyBuiltDependencies",
  "neverBuiltDependencies",
  "onlyBuiltDependenciesFile",
  "allowBuilds",
  "dangerouslyAllowAllBuilds",
  "minimumReleaseAge",
  "minimumReleaseAgeExclude",
  "strictDepBuilds",
  "ignoreScripts",
];

/** Normalized .npmrc keys for the same settings (kebab-case, no separators). */
const NPMRC_POLICY_KEYS = new Set(
  PNPM_POLICY_KEYS.map((k) => k.toLowerCase().replace(/[-_.]/g, "")),
);

export function checkPnpmPolicy(workspaceYaml) {
  let ws;
  try {
    ws = parse(workspaceYaml ?? "") ?? {};
  } catch {
    return ["pnpm-workspace.yaml: invalid YAML"];
  }
  if (ws === null || typeof ws !== "object" || Array.isArray(ws)) {
    return ["pnpm-workspace.yaml: must be a mapping"];
  }
  const builds = ws.onlyBuiltDependencies;
  const ageExclude = ws.minimumReleaseAgeExclude;
  const ageExcludeProblems =
    ageExclude === undefined
      ? []
      : !Array.isArray(ageExclude) ||
          ageExclude.some((n) => !MINIMUM_RELEASE_AGE_EXCLUDE_ALLOWLIST.includes(n))
        ? ['"*" or unreviewed entries in minimumReleaseAgeExclude bypass the release age']
        : [];
  const allowBuilds = ws.allowBuilds;
  const allowBuildsProblems =
    allowBuilds === undefined
      ? []
      : allowBuilds !== null && typeof allowBuilds === "object" && !Array.isArray(allowBuilds)
        ? Object.entries(allowBuilds)
            .filter(([, v]) => v)
            .map(
              ([n]) =>
                !REVIEWED_BUILDS.includes(n) &&
                `"${n}" in allowBuilds may run build scripts unreviewed`,
            )
            .filter(Boolean)
        : ["allowBuilds must not be enabled; list builds in onlyBuiltDependencies"];
  const unknownKeys = Object.keys(ws).filter((k) => !PNPM_WORKSPACE_SAFE_KEYS.has(k));
  return [
    !(Number.isFinite(ws.minimumReleaseAge) && ws.minimumReleaseAge >= MIN_RELEASE_AGE_MINUTES) &&
      `minimumReleaseAge must be a number >= ${MIN_RELEASE_AGE_MINUTES}`,
    ws.ignoreScripts !== true && "ignoreScripts must be true",
    ws.strictDepBuilds !== true && "strictDepBuilds must be true",
    !Array.isArray(builds) && "the onlyBuiltDependencies allowlist is missing",
    ...(Array.isArray(builds) ? builds : []).map(
      (n) => !REVIEWED_BUILDS.includes(n) && `"${n}" may run build scripts unreviewed`,
    ),
    ws.dangerouslyAllowAllBuilds !== undefined &&
      ws.dangerouslyAllowAllBuilds !== false &&
      "dangerouslyAllowAllBuilds must not be enabled",
    ws.onlyBuiltDependenciesFile !== undefined &&
      "onlyBuiltDependenciesFile must not be used; list builds in onlyBuiltDependencies",
    ...ageExcludeProblems,
    ...allowBuildsProblems,
    ...unknownKeys.map(
      (k) => `unknown top-level key "${k}" is not allow-listed; remove it or extend the guard`,
    ),
  ]
    .filter(Boolean)
    .map((p) => `pnpm-workspace.yaml: ${p}`);
}

/** The root package.json must not carry pnpm build/age keys; the workspace owns them. */
export function checkPnpmPackagePolicy(packageJsonText) {
  if (packageJsonText == null) return [];
  let json;
  try {
    json = JSON.parse(packageJsonText);
  } catch {
    return ["package.json: invalid JSON"];
  }
  const pnpm = json?.pnpm;
  if (pnpm == null) return [];
  return PNPM_POLICY_KEYS.filter((k) => pnpm[k] !== undefined).map(
    (k) => `package.json: pnpm.${k} must live in pnpm-workspace.yaml, not package.json`,
  );
}

/** A repo .npmrc must not carry pnpm build/age keys; the workspace owns them. */
export function checkNpmrcPolicy(npmrcText) {
  if (npmrcText == null) return [];
  const problems = [];
  for (const line of npmrcText.split("\n")) {
    const stripped = line.split("#")[0].trim();
    if (!stripped) continue;
    const key = stripped
      .split(/[\s=:]+/)[0]
      .trim()
      .toLowerCase()
      .replace(/[-_.]/g, "")
      .replace(/\[\]$/, "");
    if (NPMRC_POLICY_KEYS.has(key)) {
      problems.push(
        `.npmrc: ${stripped.split(/[\s=:]+/)[0].trim()} must live in pnpm-workspace.yaml`,
      );
    }
  }
  return problems;
}

export function checkRenovatePolicy(renovateJson) {
  const config = JSON.parse(renovateJson ?? "{}");
  const rules = [config, ...(config.packageRules ?? [])];
  return rules.some((r) => r.minimumReleaseAge) ? [] : ["renovate.json: no minimumReleaseAge"];
}

const grantsWrite = (perms) =>
  typeof perms === "string"
    ? perms.includes("write")
    : Object.values(perms ?? {}).includes("write");

export function checkWorkflow(path, text) {
  const wf = parse(text) ?? {};
  const problems = [];
  const on = wf.on ?? {};
  const triggers = typeof on === "string" ? [on] : Array.isArray(on) ? on : Object.keys(on);
  for (const trigger of triggers) {
    if (!ALLOWED_TRIGGERS.includes(trigger)) {
      problems.push(`${path}: trigger "${trigger}" is not allow-listed`);
    }
  }
  if (JSON.stringify(wf.permissions) !== '{"contents":"read"}') {
    problems.push(`${path}: top-level permissions must be exactly "contents: read"`);
  }
  for (const [name, job] of Object.entries(wf.jobs ?? {})) {
    if (grantsWrite(job?.permissions)) problems.push(`${path}: job "${name}" grants write`);
  }
  return [...problems, ...checkPins(path, wf)];
}

/** Every `uses:` in a parsed workflow or composite action is local or pinned to an immutable ref. */
export function checkPins(path, doc) {
  const refs = (node, at) =>
    node && typeof node === "object"
      ? Object.entries(node).flatMap(([k, v]) =>
          k === "uses" ? [[at, String(v)]] : refs(v, at ? `${at}.${k}` : k),
        )
      : [];
  return refs(doc, "")
    .filter(([, ref]) => !ref.startsWith("./"))
    .filter(([, ref]) =>
      ref.startsWith("docker://")
        ? !/@sha256:[0-9a-f]{64}$/.test(ref)
        : !/@[0-9a-f]{40}$/.test(ref),
    )
    .map(([at, ref]) => `${path}: ${at} uses "${ref}", which is not pinned to a full SHA`);
}

if (isMain(import.meta.url)) {
  const dir = ".github/workflows";
  const workflows = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
  const actions = repoTextFiles().filter((f) =>
    /^\.github\/actions\/.+\/action\.ya?ml$/.test(f.path),
  );
  report("supply-chain", [
    ...checkPnpmPolicy(readText("pnpm-workspace.yaml") ?? ""),
    ...checkPnpmPackagePolicy(readText("package.json")),
    ...checkNpmrcPolicy(readText(".npmrc")),
    ...checkRenovatePolicy(readText("renovate.json")),
    ...workflows.flatMap((f) => checkWorkflow(`${dir}/${f}`, readText(`${dir}/${f}`) ?? "")),
    ...actions.flatMap((f) => checkPins(f.path, parse(f.text))),
  ]);
}
