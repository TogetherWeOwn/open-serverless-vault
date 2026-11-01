// SPDX-License-Identifier: AGPL-3.0-or-later
// Builder independence (m1-spec AC-3, AC-10): the product must have no runtime
// dependency on the tools it was built with: Paperclip, Claude Code, CLIProxy,
// Hindsight, NodeWarden, Vaultur or Vaultwarden.
//
// Clean-room prose legitimately names these products (CONTRIBUTING, AGENTS.md, the PR
// template, and later the parity matrix and the oracle compose file), so a whole-repo
// word ban would forbid the project's own required documents. This guard therefore
// checks dependency positions only: package manifest names, lockfile entries, module
// specifiers in code, remote hosts in code and config, and builder-shaped environment
// variable names. A mention in prose is not a dependency; an import, an install, a
// fetch, or reading a builder's environment is.
//
// The patterns below are written so they do not match their own source text.
import { isMain, report, repoTextFiles } from "./lib/repo.mjs";

/** Product tokens that must never appear in a dependency position. */
export const DENYLIST = [
  /paper[c]lip/i,
  /cli[-_ ]?pro[x]y/i,
  /hind[s]ight/i,
  /node[w]arden/i,
  /vaul[t]ur/i,
  /vault[w]arden/i,
  // Claude Code and the Claude Agent SDK are installed by the user, never bundled.
  /@anthropic-ai\/claude-(?:code|agent-sdk)\b/i,
];

/** Builder environment names: uppercase tokens that never occur in prose. */
const ENV_PATTERNS = [
  /\bPAPER[C]LIP_[A-Z0-9_]*/,
  /\bCLAUDE_[C]ODE_[A-Z0-9_]*/,
  /\bCLI[P]ROXY_[A-Z0-9_]*/,
  /\bHIND[S]IGHT_[A-Z0-9_]*/,
  /\bNODE[W]ARDEN_[A-Z0-9_]*/,
  /\bVAUL[T]UR_[A-Z0-9_]*/,
  /\bVAULT[W]ARDEN_[A-Z0-9_]*/,
];

/** Match each pattern against `value`; prefix hits with `where`. */
function matchAll(patterns, where, value) {
  return patterns.flatMap((pattern) =>
    pattern.test(value) ? [`${where} matches ${pattern}`] : [],
  );
}

/**
 * package.json dependency names (every dep section) that name a denylisted product.
 * `manifests` is [{ path, json }] with the parsed manifest text.
 */
export function findManifestViolations(manifests) {
  const problems = [];
  for (const { path, json } of manifests) {
    const sections = [
      "dependencies",
      "devDependencies",
      "peerDependencies",
      "optionalDependencies",
    ];
    for (const section of sections) {
      for (const name of Object.keys(json?.[section] ?? {})) {
        problems.push(...matchAll(DENYLIST, `${path}: ${section} "${name}"`, name));
      }
    }
  }
  return problems;
}

/**
 * The package name in a `packages:`/`snapshots:` key (`name@version...` or
 * `@scope/name@version...`). The key may be YAML-quoted; tarball versions may
 * contain `://`, so the name is everything before the version's `@`.
 */
export function lockKeyName(key) {
  const at = key.startsWith("@") ? key.indexOf("@", 1) : key.indexOf("@");
  return at < 0 ? key : key.slice(0, at);
}

/**
 * pnpm-lock.yaml entries that install a denylisted product, transitively included.
 * Checks `packages:`/`snapshots:` keys (`name@version`) and importer dependency names.
 * Scoped keys are YAML-quoted (`'@scope/name@version':`); the quotes are stripped.
 */
export function findLockfileViolations(lockText) {
  const problems = [];
  if (lockText === null) return ["pnpm-lock.yaml is missing"];
  let section = "";
  for (const [i, line] of lockText.split("\n").entries()) {
    if (/^ {0,2}\S[^:]*:$/.test(line) && !line.startsWith(" ")) section = line.slice(0, -1);
    const pkgKey = line.match(/^ {2}'?([^'"]+?)'?:$/);
    if (pkgKey && (section === "packages" || section === "snapshots")) {
      const name = lockKeyName(pkgKey[1]);
      problems.push(...matchAll(DENYLIST, `pnpm-lock.yaml:${i + 1}: package "${name}"`, name));
    }
    const importerDep = line.match(/^ {6}'?([^ :'"]+)'?:$/);
    if (importerDep && section === "importers") {
      problems.push(
        ...matchAll(
          DENYLIST,
          `pnpm-lock.yaml:${i + 1}: dependency "${importerDep[1]}"`,
          importerDep[1],
        ),
      );
    }
  }
  return problems;
}

const CODE_EXT = /\.[cm]?[jt]sx?$/;
const CONFIG_EXT = /\.(?:json|jsonc|ya?ml|toml)$/;

/** Module specifiers in static, side-effect and dynamic imports, and require() calls. */
export function findImportViolations(files) {
  const problems = [];
  const specifier =
    /(?:\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(\s*['"]([^'"]+)['"]|\brequire\s*\(\s*['"]([^'"]+)['"]|\bimport\s*['"]([^'"]+)['"])/g;
  for (const { path, text } of files) {
    if (!CODE_EXT.test(path)) continue;
    for (const m of text.matchAll(specifier)) {
      const name = m[1] ?? m[2] ?? m[3] ?? m[4];
      problems.push(...matchAll(DENYLIST, `${path}: import "${name}"`, name));
    }
  }
  return problems;
}

/** Remote hosts referenced in code and config must not be a denylisted product. */
export function findUrlViolations(files) {
  const problems = [];
  for (const { path, text } of files) {
    if (!(CODE_EXT.test(path) || CONFIG_EXT.test(path))) continue;
    for (const m of text.matchAll(/https?:\/\/([^\s"'`()\]]+)/g)) {
      const host = (m[1].split("/")[0] ?? "").toLowerCase();
      problems.push(...matchAll(DENYLIST, `${path}: URL host "${host}"`, host));
    }
  }
  return problems;
}

/** Builder environment names must not be read anywhere in the repo. */
export function findEnvViolations(files) {
  const problems = [];
  for (const { path, text } of files) {
    text.split("\n").forEach((line, i) => {
      problems.push(...matchAll(ENV_PATTERNS, `${path}:${i + 1}`, line));
    });
  }
  return problems;
}

if (isMain(import.meta.url)) {
  const files = repoTextFiles();
  const manifests = files
    .filter((f) => /(?:^|\/)package\.json$/.test(f.path))
    .flatMap(({ path, text }) => {
      try {
        return [{ path, json: JSON.parse(text) }];
      } catch {
        return [];
      }
    });
  const lock = files.find((f) => f.path === "pnpm-lock.yaml");
  report("builder-independence", [
    ...findManifestViolations(manifests),
    ...findLockfileViolations(lock?.text ?? null),
    ...findImportViolations(files),
    ...findUrlViolations(files),
    ...findEnvViolations(files),
  ]);
}
