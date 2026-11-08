#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Parity matrix tooling. `parity/matrix.json` is the source of truth; `parity/MATRIX.md` is
// generated from it and never edited by hand.
//
//   node scripts/parity.mjs generate   rewrite parity/MATRIX.md
//   node scripts/parity.mjs check      validate the matrix, the generated view and every
//                                      feature ID cited by a test file
//
// Dependency-free on purpose: CI runs it without installing packages.

import { readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const MATRIX_PATH = "parity/matrix.json";
export const VIEW_PATH = "parity/MATRIX.md";

export const STATUSES = [
  "Not researched",
  "Specified",
  "In development",
  "Implemented",
  "Unit-tested",
  "Integration-tested",
  "Client-verified",
  "Security-reviewed",
  "Accepted",
  "Blocked",
];
export const SECURITY_REVIEW = ["Not started", "In review", "Findings open", "Passed"];
export const SIDES = ["S", "C", "S+C"];
export const EVIDENCE = ["V", "U"];
export const TEST_KINDS = ["unit", "integration", "contract", "differential", "client"];
export const DEVIATION_KINDS = ["replaced", "stricter", "timing"];
export const DEVIATION_DECISIONS = ["intended", "proposed"];

const FEATURE_ID = /^OSV-([A-Z]+)-(\d{3})$/;
const DELTA_ID = /^OSV-DELTA-\d{3}$/;
const DOMAIN_WILDCARD = /^OSV-([A-Z]+)-\*$/;
const SCOPE = /^(in|out|OD-\d+|in \(OD-\d+\))$/;
const PARITY_MEASURE = /^(baseline-1\.37\.4|crp-[0-9A-Za-z.-]+|local-only)$/;
const UX_REF = /^(WV|AD)-\d{2}$/;
const MILESTONE = /^M\d+$/;
// Any token shaped like an ID counts as a citation, so a typo is caught, not skipped.
export const CITATION = /\bOSV-[A-Za-z]+-\d+\b/g;

const TEST_FILE = /\.(test|spec)\.[cm]?[jt]sx?$/;
const TEST_DIRS = new Set(["test", "tests", "e2e", "contract", "contracts"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", ".wrangler", "coverage"]);
const TEXT_FILE = /\.([cm]?[jt]sx?|json|ya?ml|txt|md)$/;

const isText = (v) => typeof v === "string" && v.trim() !== "";
const isList = (v) => Array.isArray(v);
const isObject = (v) => typeof v === "object" && v !== null && !isList(v);

/** Validates the matrix document. Returns a list of error strings. */
export function validateMatrix(doc) {
  const errors = [];
  const err = (where, msg) => errors.push(`${where}: ${msg}`);

  if (doc.schema_version !== 1) err("matrix", "schema_version must be 1");
  if (!isList(doc.domains) || !doc.domains.every(isObject)) {
    err("matrix", "domains must be a list of objects");
    return errors;
  }
  const domains = new Set();
  for (const d of doc.domains) {
    if (domains.has(d.prefix)) err(d.prefix, "duplicate domain prefix");
    domains.add(d.prefix);
  }
  if (domains.size === 0) err("matrix", "domains is empty");
  if (!isList(doc.features) || !doc.features.every(isObject)) {
    err("matrix", "features must be a list of objects");
    return errors;
  }
  // Required even when empty, so deleting the key cannot silently drop every deviation.
  if (!isList(doc.deviations) || !doc.deviations.every(isObject)) {
    err("matrix", "deviations must be a list of objects");
    return errors;
  }

  const ids = new Set();
  for (const f of doc.features) {
    if (ids.has(f.id)) err(f.id, "duplicate ID");
    ids.add(f.id);
  }
  const deltas = doc.deviations;
  const deltaIds = new Set();
  for (const d of deltas) {
    if (deltaIds.has(d.id)) err(d.id, "duplicate ID");
    deltaIds.add(d.id);
  }

  for (const f of doc.features) {
    const at = f.id ?? "(row without id)";
    const m = FEATURE_ID.exec(f.id ?? "");
    if (!m) err(at, "id must look like OSV-<DOMAIN>-<NNN>");
    else if (f.domain !== `OSV-${m[1]}`) err(at, `domain must be OSV-${m[1]}`);
    if (!domains.has(f.domain)) err(at, `unknown domain ${f.domain}`);
    for (const k of [
      "name",
      "reference_version",
      "api_endpoints",
      "expected_behaviour",
      "authorization",
      "crypto",
      "supported_clients",
      "implementation_owner",
      "known_limitations",
    ]) {
      if (!isText(f[k])) err(at, `${k} must be non-empty text`);
    }
    if (!SIDES.includes(f.side)) err(at, `side must be one of ${SIDES.join(", ")}`);
    if (!SCOPE.test(f.scope ?? "")) err(at, "scope must be in, out, OD-n or in (OD-n)");
    if (!STATUSES.includes(f.status)) err(at, `unknown status "${f.status}"`);
    if (!EVIDENCE.includes(f.evidence)) err(at, "evidence must be V or U");
    if (!SECURITY_REVIEW.includes(f.security_review)) {
      err(at, `security_review must be one of ${SECURITY_REVIEW.join(", ")}`);
    }
    if (!PARITY_MEASURE.test(f.parity_measure ?? "")) {
      err(at, "parity_measure must be baseline-1.37.4, crp-<version> or local-only");
    }
    if (!isList(f.sources) || f.sources.length === 0 || !f.sources.every(isText)) {
      err(at, "sources must be a non-empty list of text");
    }
    if (!isList(f.depends_on)) err(at, "depends_on must be a list");
    else {
      for (const dep of f.depends_on) {
        const w = DOMAIN_WILDCARD.exec(dep);
        if (w ? !domains.has(`OSV-${w[1]}`) : !ids.has(dep))
          err(at, `depends_on ${dep} is unknown`);
        if (dep === f.id) err(at, "depends_on itself");
      }
    }
    if (!isList(f.ux_ref) || !f.ux_ref.every((r) => UX_REF.test(r))) {
      err(at, "ux_ref must be a list of WV-nn or AD-nn");
    }
    if (f.status === "Blocked" && !isText(f.blocker)) err(at, "a Blocked row needs a blocker");
    if (f.status !== "Not researched" && f.status !== "Specified") {
      if (f.implementation_owner === "unassigned") err(at, `status ${f.status} needs an owner`);
    }
    for (const msg of gateErrors(f)) err(at, msg);
    if (f.target !== undefined) {
      if (!MILESTONE.test(f.target?.milestone ?? "")) err(at, "target.milestone must be M<n>");
      if (!STATUSES.includes(f.target?.status)) err(at, "target.status is not a status");
    }
    if (!isList(f.test_coverage)) err(at, "test_coverage must be a list");
    else {
      for (const t of f.test_coverage) {
        if (!TEST_KINDS.includes(t?.kind)) err(at, `test kind must be one of ${TEST_KINDS}`);
        if (!isText(t?.path)) err(at, "each test_coverage entry needs a path");
      }
    }
  }

  for (const d of deltas) {
    const at = d.id ?? "(deviation without id)";
    if (!DELTA_ID.test(d.id ?? "")) err(at, "id must look like OSV-DELTA-<NNN>");
    if (!DEVIATION_KINDS.includes(d.kind)) err(at, `kind must be one of ${DEVIATION_KINDS}`);
    if (!DEVIATION_DECISIONS.includes(d.decision)) {
      err(at, `decision must be one of ${DEVIATION_DECISIONS}`);
    }
    if (!isText(d.summary)) err(at, "summary must be non-empty text");
    if (!MILESTONE.test(d.milestone ?? "")) err(at, "milestone must be M<n>");
    if (!isList(d.sources) || d.sources.length === 0) err(at, "sources must be a non-empty list");
    if (!isList(d.features) || d.features.length === 0)
      err(at, "features must be a non-empty list");
    else for (const f of d.features) if (!ids.has(f)) err(at, `feature ${f} is unknown`);
  }
  return errors;
}

const rank = (status) => STATUSES.indexOf(status);

/**
 * The machine-checkable part of each status gate (README "Statuses"). A row may skip
 * Unit-tested, so later statuses need integration evidence rather than a unit test.
 * Owner acceptance for Accepted is a human step this check cannot see.
 */
function gateErrors(f) {
  const errors = [];
  if (f.status === "Blocked" || rank(f.status) < rank("Unit-tested")) return errors;
  const kinds = new Set(isList(f.test_coverage) ? f.test_coverage.map((t) => t?.kind) : []);
  const has = (...k) => k.some((x) => kinds.has(x));
  if (f.status === "Unit-tested" && !has("unit")) {
    errors.push("status Unit-tested needs a unit test in test_coverage");
  }
  if (rank(f.status) >= rank("Integration-tested") && !has("integration", "contract")) {
    errors.push(`status ${f.status} needs an integration or contract test in test_coverage`);
  }
  if (rank(f.status) >= rank("Client-verified") && !has("client")) {
    errors.push(`status ${f.status} needs a client test in test_coverage`);
  }
  if (rank(f.status) >= rank("Security-reviewed") && f.security_review !== "Passed") {
    errors.push(`status ${f.status} needs security_review Passed`);
  }
  return errors;
}

/** Every ID a test may cite: feature rows and deviation rows. */
export function knownIds(doc) {
  return new Set([...doc.features.map((f) => f.id), ...doc.deviations.map((d) => d.id)]);
}

function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

/** Test files: `*.test.*` / `*.spec.*` anywhere, and text files under a test directory. */
export function isTestFile(relPath) {
  const parts = relPath.split(sep);
  if (TEST_FILE.test(relPath)) return true;
  return parts.slice(0, -1).some((p) => TEST_DIRS.has(p)) && TEXT_FILE.test(relPath);
}

/** Returns [{ file, line, id }] for every feature-ID-shaped token in the test files under root. */
export function findCitations(root) {
  const found = [];
  for (const abs of walk(root)) {
    const rel = relative(root, abs);
    if (!isTestFile(rel)) continue;
    const lines = readFileSync(abs, "utf8").split("\n");
    lines.forEach((text, i) => {
      for (const m of text.matchAll(CITATION)) found.push({ file: rel, line: i + 1, id: m[0] });
    });
  }
  return found;
}

/** Errors for citations of unknown IDs and for test_coverage paths that do not cite their row. */
export function checkCitations(doc, citations) {
  const errors = [];
  const known = knownIds(doc);
  for (const c of citations) {
    if (!known.has(c.id)) errors.push(`${c.file}:${c.line}: cites unknown feature ID ${c.id}`);
  }
  const citedIn = new Map();
  for (const c of citations) {
    if (!citedIn.has(c.file)) citedIn.set(c.file, new Set());
    citedIn.get(c.file).add(c.id);
  }
  for (const f of doc.features) {
    for (const t of f.test_coverage ?? []) {
      const path = t.path?.split("/").join(sep);
      if (!citedIn.get(path)?.has(f.id)) {
        errors.push(`${f.id}: test_coverage path ${t.path} is not a test file that cites ${f.id}`);
      }
    }
  }
  return errors;
}

const cell = (v) =>
  String(v ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\n/g, " ");
const list = (v, empty = "—") => (v?.length ? v.join(", ") : empty);

/** Renders the human view. Pure function of the matrix document. */
export function render(doc) {
  const out = [];
  const push = (...l) => out.push(...l);
  const deltasFor = new Map();
  for (const d of doc.deviations) {
    for (const f of d.features) {
      if (!deltasFor.has(f)) deltasFor.set(f, []);
      deltasFor.get(f).push(d.id);
    }
  }
  const b = doc.baseline;

  push(
    "<!-- GENERATED FILE. Do not edit. Source: parity/matrix.json. Run `pnpm parity:generate`. -->",
    "",
    "# Parity matrix",
    "",
    `Baseline: ${b.product} ${b.version} (\`${b.commit}\`). ${doc.features.length} feature rows, ` +
      `${doc.deviations.length} deviation rows. How to read and update this matrix: ` +
      "[README](README.md).",
    "",
    "## Status by domain",
    "",
  );
  const used = STATUSES.filter((s) => doc.features.some((f) => f.status === s));
  push(`| Domain | Rows | ${used.join(" | ")} |`, `|---|---|${used.map(() => "---").join("|")}|`);
  for (const d of doc.domains) {
    const rows = doc.features.filter((f) => f.domain === d.prefix);
    const counts = used.map((s) => rows.filter((f) => f.status === s).length || "");
    push(`| \`${d.prefix}\` ${d.name} | ${rows.length} | ${counts.join(" | ")} |`);
  }
  const totals = used.map((s) => doc.features.filter((f) => f.status === s).length);
  push(`| **Total** | **${doc.features.length}** | ${totals.join(" | ")} |`, "");

  const measures = [...new Set(doc.features.map((f) => f.parity_measure))];
  push(
    "Baseline parity, current-release parity and local-only requirements are separate measures. Rows by `parity_measure`: " +
      `${measures.map((m) => `\`${m}\` ${doc.features.filter((f) => f.parity_measure === m).length}`).join(", ")}.`,
    "",
  );

  const targeted = doc.features.filter((f) => f.target);
  const milestones = [...new Set(targeted.map((f) => f.target.milestone))].sort();
  for (const ms of milestones) {
    push(
      `## ${ms} targets`,
      "",
      "| ID | Name | Status now | Target | Owner | Tests | Note |",
      "|---|---|---|---|---|---|---|",
    );
    for (const f of targeted.filter((x) => x.target.milestone === ms)) {
      push(
        `| \`${f.id}\` | ${cell(f.name)} | ${f.status} | ${f.target.status} | ${cell(f.implementation_owner)} | ${f.test_coverage.length} | ${cell(f.target.note ?? "")} |`,
      );
    }
    push("");
  }

  push(
    "## Intended deviations (Δ parity)",
    "",
    "Deliberate differences from the baseline. A difference listed here is not a parity bug.",
    "",
    "| ID | Decision | Kind | Features | Milestone | Behaviour | Sources |",
    "|---|---|---|---|---|---|---|",
  );
  for (const d of doc.deviations) {
    push(
      `| \`${d.id}\` | ${d.decision} | ${d.kind} | ${d.features.map((f) => `\`${f}\``).join(", ")} | ${d.milestone} | ${cell(d.summary)} | ${cell(d.sources.join("; "))} |`,
    );
  }
  push("");

  push(
    "## Rows",
    "",
    "Columns not shown take these values on every row unless the row says otherwise: reference " +
      `version \`${b.version}\`, supported clients \`pending R3\`. Full fields are in ` +
      "`matrix.json`.",
    "",
  );
  for (const d of doc.domains) {
    const rows = doc.features.filter((f) => f.domain === d.prefix);
    push(
      `### \`${d.prefix}\` ${d.name} (${rows.length})`,
      "",
      "| ID | Name | Side | Scope | Status | Ev | Owner | Tests | Security | Measure | UX | Δ | Depends on | API endpoints (candidate) | Expected behaviour | Authorization | Crypto | Known limitations | Sources |",
      "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    );
    for (const f of rows) {
      const tests = f.test_coverage.map((t) => `${t.kind}: \`${t.path}\``);
      const ref = f.reference_version.startsWith(b.version) ? "" : ` (ref ${f.reference_version})`;
      const clients =
        f.supported_clients === "pending R3" ? "" : ` (clients: ${f.supported_clients})`;
      const blocker = f.status === "Blocked" ? ` (blocker: ${f.blocker})` : "";
      push(
        `| \`${f.id}\` | ${cell(f.name + ref + clients)} | ${f.side} | ${f.scope} | ${f.status}${cell(blocker)} | ${f.evidence} | ${cell(f.implementation_owner)} | ${cell(list(tests, "none"))} | ${f.security_review} | ${f.parity_measure} | ${list(f.ux_ref)} | ${list(deltasFor.get(f.id))} | ${cell(list(f.depends_on))} | ${cell(f.api_endpoints)} | ${cell(f.expected_behaviour)} | ${cell(f.authorization)} | ${cell(f.crypto)} | ${cell(f.known_limitations)} | ${cell(f.sources.join("; "))} |`,
      );
    }
    push("");
  }
  return out.join("\n");
}

function load(root) {
  return JSON.parse(readFileSync(join(root, MATRIX_PATH), "utf8"));
}

/** Runs every check against a repo root. Returns a list of error strings. */
export function check(root) {
  let doc;
  try {
    doc = load(root);
  } catch (e) {
    return [`${MATRIX_PATH}: ${e.message}`];
  }
  const errors = validateMatrix(doc);
  if (errors.length) return errors;
  let view = "";
  try {
    view = readFileSync(join(root, VIEW_PATH), "utf8");
  } catch {}
  if (view !== render(doc)) {
    errors.push(`${VIEW_PATH} is out of date or hand-edited. Run \`pnpm parity:generate\`.`);
  }
  return errors.concat(checkCitations(doc, findCitations(root)));
}

function main(cmd) {
  if (cmd === "generate") {
    const doc = load(ROOT);
    const errors = validateMatrix(doc);
    if (errors.length) {
      console.error(errors.join("\n"));
      process.exit(1);
    }
    writeFileSync(join(ROOT, VIEW_PATH), render(doc));
    console.log(`wrote ${VIEW_PATH}`);
  } else if (cmd === "check") {
    const errors = check(ROOT);
    if (errors.length) {
      console.error(`parity check failed (${errors.length}):\n${errors.join("\n")}`);
      process.exit(1);
    }
    const n = findCitations(ROOT).length;
    console.log(`parity check passed (${n} feature-ID citations in tests)`);
  } else {
    console.error("usage: node scripts/parity.mjs generate|check");
    process.exit(2);
  }
}

// Compare real paths: import.meta.url has symlinks resolved, process.argv[1] does not.
const invokedDirectly =
  process.argv[1] && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
if (invokedDirectly) main(process.argv[2]);
