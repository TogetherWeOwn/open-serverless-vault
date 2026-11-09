// SPDX-License-Identifier: AGPL-3.0-or-later
// Dependency-free pre-acquisition gate. The full YAML/pin guard remains required after install.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const policyKey = /(?:ignorescripts|ignorepnpmfile|pnpmfile|globalpnpmfile|minimumreleaseage|minimumreleaseageexclude|onlybuiltdependencies|onlybuiltdependenciesfile|neverbuiltdependencies|allowbuilds|dangerouslyallowallbuilds|strictdepbuilds)/;
const normalize = (value) => value.toLowerCase().replace(/[-_.\[\]]/g, "");

export function checkInstallPolicy(workspace, env, files) {
  const problems = [];
  // A narrow canonical subset is deliberate: alternate YAML syntax needs guard review.
  for (const expected of ["ignoreScripts: true", "minimumReleaseAge: 4320", "onlyBuiltDependencies: []", "strictDepBuilds: true"]) {
    const key = expected.split(":")[0];
    const lines = workspace.split("\n").filter((line) => line.startsWith(`${key}:`));
    if (lines.length !== 1 || lines[0] !== expected) problems.push(`canonical ${key} policy required`);
  }
  for (const key of Object.keys(env)) {
    const normalized = normalize(key);
    if (/^(npmconfig|pnpmconfig)/.test(normalized) && (policyKey.test(normalized) || /(?:userconfig|globalconfig|configfile)/.test(normalized)))
      problems.push(`external configuration override: ${key}`);
  }
  for (const [path, text] of files) {
    if (/(?:^|\/)\.?pnpmfile\.(?:cjs|mjs|js)$/.test(path)) problems.push(`pnpm hook refused: ${path}`);
    if (/(?:^|\/)\.npmrc$/.test(path)) {
      for (const line of text.split("\n")) {
        if (/^\s*[#;]/.test(line)) continue;
        if (policyKey.test(normalize(line.split("=")[0] ?? ""))) problems.push(`policy override in ${path}`);
      }
    }
    if (/(?:^|\/)package\.json$/.test(path)) {
      const json = JSON.parse(text);
      for (const key of Object.keys(json.pnpm ?? {}))
        if (policyKey.test(normalize(key))) problems.push(`manifest policy override: ${path}`);
      for (const key of ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepack", "postpack"])
        if (json.scripts?.[key]) problems.push(`first-party lifecycle hook: ${path}:${key}`);
    }
  }
  return problems;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const paths = execFileSync("git", ["ls-files", "-co", "--exclude-standard", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean);
  const files = [...new Set(paths)].filter((path) => /(?:package\.json|\.npmrc|pnpmfile\.(?:cjs|mjs|js))$/.test(path)).map((path) => [path, readFileSync(path, "utf8")]);
  const problems = checkInstallPolicy(readFileSync("pnpm-workspace.yaml", "utf8"), process.env, files);
  if (problems.length) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
  } else console.log("pre-acquisition policy: three days, lifecycle refusal, no hooks/overrides");
}
