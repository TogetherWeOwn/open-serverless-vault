// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline contract corpus: a manifest of endpoint rows backed by synthetic fixtures.
 *
 * The corpus is documentation-grade evidence only. Loading it never contacts a server,
 * and a clean load does not certify that any endpoint is compliant: `mode` is pinned to
 * `offline-only` and unknown keys (for example a "certified" flag) are rejected.
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export interface CorpusSource {
  id: string;
  revision: string;
  section?: string;
}
export interface CorpusClient {
  id: string;
  version: string;
}
export interface CorpusRowSource {
  id: string;
  revision: string;
  section: string;
  row: string;
}
export interface CorpusRow {
  id: string;
  source: CorpusRowSource;
  method: string;
  path: string;
  features: string[];
  auth: string;
  deny: string;
  fieldClasses: { request: string; response: string };
  fixtureIds: string[];
  gap: string | null;
}
export interface CorpusFixtureRef {
  id: string;
  file: string;
  sha256: string;
  source: { id: string; revision: string; section: string };
  synthetic: true;
}
export interface CorpusManifest {
  schemaVersion: 1;
  mode: "offline-only";
  sources: CorpusSource[];
  clients: CorpusClient[];
  rows: CorpusRow[];
  fixtures: CorpusFixtureRef[];
  successor: string;
  limitations?: string[];
}
export type CorpusMatch = "exact-json" | "projection" | "empty";
export interface CorpusFixture {
  id: string;
  synthetic: true;
  source: { id: string; revision: string; section: string };
  notes: string;
  request: {
    method: string;
    path: string;
    headers?: Record<string, string>;
    json?: unknown;
    form?: Record<string, string>;
  };
  response: {
    status: number;
    match: CorpusMatch;
    headers?: Record<string, string>;
    json?: unknown;
    text?: string;
  };
}
export interface LoadedCorpus {
  manifest: CorpusManifest;
  fixtures: Map<string, CorpusFixture>;
}

/** Returns the raw bytes of a manifest-relative fixture path, or null when absent. */
export type ReadFixture = (file: string) => Uint8Array | null;

export const CORPUS_DIR = fileURLToPath(new URL("../corpus/", import.meta.url));
export const MANIFEST_FILE = resolve(CORPUS_DIR, "manifest.json");
export const MATRIX_FILE = fileURLToPath(new URL("../../../parity/matrix.json", import.meta.url));

const FEATURE_ID = /^(OSV-[A-Z]+-\d{3}|OOS-\d{2})$/;
const SHA256 = /^[0-9a-f]{64}$/;
const METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const PLACEHOLDER_GAP = /^(todo|tbd|n\/?a|none|unknown|\?+|-+)\.?$/i;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0;

function onlyKeys(o: Obj, allowed: string[], where: string, out: string[]): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) out.push(`${where}: unknown key ${k}`);
}

function strMap(v: unknown): boolean {
  return isObj(v) && Object.values(v).every((x) => typeof x === "string");
}

/** True when `file` is a plain relative path that cannot leave the corpus directory. */
export function isSafeCorpusPath(file: unknown): file is string {
  if (!isStr(file) || file.includes("\0") || file.includes("\\")) return false;
  if (file.startsWith("/") || isAbsolute(file) || /^[A-Za-z]:/.test(file)) return false;
  return file.split("/").every((seg) => seg !== ".." && seg !== "." && seg !== "");
}

const stripQuery = (p: string): string => p.split("?")[0] ?? "";
const isTemplateSegment = (seg: string): boolean => /^\{[^{}/]+\}$/.test(seg);

/** True when a fixture path fits a row path; `{name}` row segments match any one segment. */
export function pathMatches(rowPath: string, fixturePath: string): boolean {
  const want = stripQuery(rowPath).split("/");
  const got = stripQuery(fixturePath).split("/");
  if (want.length !== got.length) return false;
  return want.every((seg, i) => {
    const actual = got[i] ?? "";
    return isTemplateSegment(seg) ? actual.length > 0 : seg === actual;
  });
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function checkSource(
  s: unknown,
  where: string,
  revisions: Map<string, string>,
  out: string[],
  keys: string[],
): void {
  if (!isObj(s)) {
    out.push(`${where}: missing provenance (source must be an object)`);
    return;
  }
  onlyKeys(s, keys, `${where}.source`, out);
  for (const k of keys) {
    if (!isStr(s[k])) out.push(`${where}: missing provenance (source.${k})`);
  }
  if (isStr(s.id)) {
    const known = revisions.get(s.id);
    if (known === undefined) out.push(`${where}: unknown source ${s.id}`);
    else if (isStr(s.revision) && s.revision !== known)
      out.push(`${where}: source ${s.id} revision ${s.revision} does not match ${known}`);
  }
}

function checkFixtureShape(f: unknown, where: string, out: string[]): f is CorpusFixture {
  const before = out.length;
  if (!isObj(f)) {
    out.push(`${where}: fixture must be an object`);
    return false;
  }
  onlyKeys(f, ["id", "synthetic", "source", "notes", "request", "response"], where, out);
  if (f.synthetic !== true) out.push(`${where}: synthetic must be true`);
  if (!isStr(f.notes)) out.push(`${where}: notes must be a non-empty string`);
  const req = f.request;
  if (!isObj(req)) out.push(`${where}: request must be an object`);
  else {
    onlyKeys(req, ["method", "path", "headers", "json", "form"], `${where}.request`, out);
    if (!isStr(req.method) || !METHODS.has(req.method))
      out.push(`${where}: request.method invalid`);
    if (!isStr(req.path) || !req.path.startsWith("/")) out.push(`${where}: request.path invalid`);
    if (req.headers !== undefined && !strMap(req.headers))
      out.push(`${where}: request.headers must map strings to strings`);
    if (req.form !== undefined && !strMap(req.form))
      out.push(`${where}: request.form must map strings to strings`);
  }
  const res = f.response;
  if (!isObj(res)) out.push(`${where}: response must be an object`);
  else {
    onlyKeys(res, ["status", "match", "headers", "json", "text"], `${where}.response`, out);
    if (
      !Number.isInteger(res.status) ||
      (res.status as number) < 100 ||
      (res.status as number) > 599
    )
      out.push(`${where}: response.status invalid`);
    if (res.headers !== undefined && !strMap(res.headers))
      out.push(`${where}: response.headers must map strings to strings`);
    if (res.text !== undefined && typeof res.text !== "string")
      out.push(`${where}: response.text must be a string`);
    if (res.match === "exact-json" || res.match === "projection") {
      if (res.json === undefined) out.push(`${where}: response.match ${res.match} requires json`);
      if (res.text !== undefined)
        out.push(`${where}: response.match ${res.match} must not carry text`);
    } else if (res.match === "empty") {
      if (res.text !== "") out.push(`${where}: response.match empty requires text to be ""`);
      if (res.json !== undefined) out.push(`${where}: response.match empty must not carry json`);
    } else out.push(`${where}: response.match must be exact-json, projection or empty`);
  }
  return out.length === before;
}

/**
 * Validates an untrusted manifest and every fixture it names. Never throws on bad input:
 * all problems come back as diagnostics.
 */
export function validateCorpus(
  manifest: unknown,
  knownFeatures: ReadonlySet<string>,
  readFixture: ReadFixture,
): string[] {
  const out: string[] = [];
  if (!isObj(manifest)) return ["manifest must be an object"];
  onlyKeys(
    manifest,
    ["schemaVersion", "mode", "sources", "clients", "rows", "fixtures", "successor", "limitations"],
    "manifest",
    out,
  );
  if (manifest.schemaVersion !== 1) out.push("manifest: schemaVersion must be 1");
  if (manifest.mode !== "offline-only") out.push('manifest: mode must be "offline-only"');
  if (!isStr(manifest.successor)) out.push("manifest: successor must be a non-empty string");
  if (
    manifest.limitations !== undefined &&
    !(Array.isArray(manifest.limitations) && manifest.limitations.every(isStr))
  )
    out.push("manifest: limitations must be an array of non-empty strings");

  // Sources
  const revisions = new Map<string, string>();
  if (!Array.isArray(manifest.sources)) out.push("manifest: sources must be an array");
  else {
    manifest.sources.forEach((s: unknown, i) => {
      const w = `sources[${i}]`;
      if (!isObj(s)) {
        out.push(`${w}: must be an object`);
        return;
      }
      onlyKeys(s, ["id", "revision", "section"], w, out);
      if (!isStr(s.id)) {
        out.push(`${w}: id must be a non-empty string`);
        return;
      }
      if (!isStr(s.revision)) out.push(`${w}: revision must be a non-empty string`);
      if (s.section !== undefined && !isStr(s.section)) out.push(`${w}: bad section`);
      if (revisions.has(s.id)) out.push(`duplicate source id ${s.id}`);
      else revisions.set(s.id, isStr(s.revision) ? s.revision : "");
    });
  }

  // Clients
  if (!Array.isArray(manifest.clients)) out.push("manifest: clients must be an array");
  else {
    const seen = new Set<string>();
    manifest.clients.forEach((c: unknown, i) => {
      const w = `clients[${i}]`;
      if (!isObj(c)) {
        out.push(`${w}: must be an object`);
        return;
      }
      onlyKeys(c, ["id", "version"], w, out);
      if (!isStr(c.id) || !isStr(c.version)) {
        out.push(`${w}: id and version required`);
        return;
      }
      if (seen.has(c.id)) out.push(`duplicate client id ${c.id}`);
      seen.add(c.id);
    });
  }

  // Fixtures
  const fixtureIds = new Set<string>();
  const usedFixtures = new Set<string>();
  const fixtureRequests = new Map<string, { method: string; path: string }>();
  if (!Array.isArray(manifest.fixtures)) out.push("manifest: fixtures must be an array");
  else {
    manifest.fixtures.forEach((r: unknown, i) => {
      const w = `fixtures[${i}]`;
      if (!isObj(r)) {
        out.push(`${w}: must be an object`);
        return;
      }
      onlyKeys(r, ["id", "file", "sha256", "source", "synthetic"], w, out);
      const id = isStr(r.id) ? r.id : null;
      if (id === null) out.push(`${w}: id must be a non-empty string`);
      else if (fixtureIds.has(id)) out.push(`duplicate fixture id ${id}`);
      else fixtureIds.add(id);
      const name = id ?? w;
      if (r.synthetic !== true) out.push(`${name}: synthetic must be true`);
      checkSource(r.source, name, revisions, out, ["id", "revision", "section"]);
      if (typeof r.sha256 !== "string" || !SHA256.test(r.sha256))
        out.push(`${name}: sha256 must be 64 lowercase hex`);
      if (!isSafeCorpusPath(r.file)) {
        out.push(`${name}: unsafe fixture path ${JSON.stringify(r.file)}`);
        return;
      }
      let bytes: Uint8Array | null;
      try {
        bytes = readFixture(r.file);
      } catch (e) {
        out.push(`${name}: cannot read ${r.file}: ${e instanceof Error ? e.message : String(e)}`);
        return;
      }
      if (bytes === null) {
        out.push(`${name}: fixture file missing ${r.file}`);
        return;
      }
      if (typeof r.sha256 === "string" && SHA256.test(r.sha256) && sha256Hex(bytes) !== r.sha256)
        out.push(`${name}: sha256 mismatch for ${r.file}`);
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      } catch (e) {
        out.push(`${name}: ${r.file} is not valid JSON: ${(e as Error).message}`);
        return;
      }
      if (!checkFixtureShape(parsed, `${name} (${r.file})`, out)) return;
      const f = parsed as CorpusFixture;
      if (id !== null && f.id !== id) out.push(`${name}: file id ${String(f.id)} does not match`);
      if (isObj(r.source)) {
        const rs = r.source;
        const fs = f.source as Obj;
        if (!isObj(fs)) out.push(`${name}: fixture file missing provenance`);
        else
          for (const k of ["id", "revision", "section"])
            if (fs[k] !== rs[k]) out.push(`${name}: file source.${k} differs from manifest`);
      }
      if (id !== null) fixtureRequests.set(id, { method: f.request.method, path: f.request.path });
    });
  }

  // Rows
  const rowIds = new Set<string>();
  if (!Array.isArray(manifest.rows)) out.push("manifest: rows must be an array");
  else {
    manifest.rows.forEach((r: unknown, i) => {
      const w = `rows[${i}]`;
      if (!isObj(r)) {
        out.push(`${w}: must be an object`);
        return;
      }
      onlyKeys(
        r,
        [
          "id",
          "source",
          "method",
          "path",
          "features",
          "auth",
          "deny",
          "fieldClasses",
          "fixtureIds",
          "gap",
        ],
        w,
        out,
      );
      const name = isStr(r.id) ? r.id : w;
      if (!isStr(r.id)) out.push(`${w}: id must be a non-empty string`);
      else if (rowIds.has(r.id)) out.push(`duplicate row id ${r.id}`);
      else rowIds.add(r.id);
      checkSource(r.source, name, revisions, out, ["id", "revision", "section", "row"]);
      if (!isStr(r.method) || !METHODS.has(r.method)) out.push(`${name}: method invalid`);
      if (!isStr(r.path) || !r.path.startsWith("/")) out.push(`${name}: path invalid`);
      if (!isStr(r.auth)) out.push(`${name}: auth must be a non-empty string`);
      if (!isStr(r.deny)) out.push(`${name}: deny must be a non-empty string`);
      const fc = r.fieldClasses;
      if (!isObj(fc) || !isStr(fc.request) || !isStr(fc.response))
        out.push(`${name}: fieldClasses needs request and response strings`);
      // Removed routes are cross-cutting negatives, not newly invented product features.
      const removed = isObj(r.source) && r.source.id === "R2" && r.source.section === "H.1";
      if (!Array.isArray(r.features) || (r.features.length === 0 && !removed))
        out.push(`${name}: features must be a non-empty array except for R2 H.1`);
      else
        for (const f of r.features) {
          if (typeof f !== "string" || !FEATURE_ID.test(f))
            out.push(`${name}: malformed feature id ${JSON.stringify(f)}`);
          else if (!knownFeatures.has(f)) out.push(`${name}: unknown feature ${f}`);
        }
      const ids = r.fixtureIds;
      const hasIds = Array.isArray(ids) && ids.length > 0;
      if (!Array.isArray(ids) || !ids.every((x) => typeof x === "string"))
        out.push(`${name}: fixtureIds must be an array of strings`);
      const gap = r.gap;
      if (gap !== null && typeof gap !== "string")
        out.push(`${name}: gap must be a string or null`);
      const hasGap = typeof gap === "string";
      if (hasGap && (gap.trim().length < 10 || PLACEHOLDER_GAP.test(gap.trim())))
        out.push(`${name}: gap must be a concrete explanation`);
      if (hasIds && hasGap) out.push(`${name}: has both fixtures and a gap`);
      if (!hasIds && !hasGap) out.push(`${name}: needs fixtureIds or a concrete gap`);
      if (Array.isArray(ids))
        for (const id of ids) {
          if (typeof id !== "string") continue;
          if (!fixtureIds.has(id)) out.push(`${name}: unknown fixture ${id}`);
          else {
            usedFixtures.add(id);
            const req = fixtureRequests.get(id);
            if (req !== undefined) {
              if (isStr(r.method) && req.method !== r.method)
                out.push(
                  `${name}: fixture ${id} method ${req.method} differs from row ${r.method}`,
                );
              if (isStr(r.path) && !pathMatches(r.path, req.path))
                out.push(`${name}: fixture ${id} path ${req.path} does not match row ${r.path}`);
            }
          }
        }
    });
  }
  for (const id of fixtureIds)
    if (!usedFixtures.has(id)) out.push(`fixture ${id} is not used by any row`);
  return out;
}

/** Known feature ids from the parity matrix. */
export function matrixFeatureIds(matrix: unknown): Set<string> {
  const ids = new Set<string>();
  const features = isObj(matrix) ? matrix.features : undefined;
  if (Array.isArray(features))
    for (const f of features) if (isObj(f) && typeof f.id === "string") ids.add(f.id);
  return ids;
}

/** Loads the shipped corpus and parity matrix; throws every diagnostic at once. */
export function loadCorpus(corpusDir = CORPUS_DIR): LoadedCorpus {
  let manifest: unknown;
  const problems: string[] = [];
  try {
    manifest = JSON.parse(readFileSync(resolve(corpusDir, "manifest.json"), "utf8"));
  } catch (e) {
    throw new Error(`corpus manifest unreadable: ${(e as Error).message}`);
  }
  let known: Set<string>;
  try {
    known = matrixFeatureIds(JSON.parse(readFileSync(MATRIX_FILE, "utf8")));
  } catch (e) {
    throw new Error(`parity matrix unreadable: ${(e as Error).message}`);
  }
  const canonicalDir = realpathSync(corpusDir);
  const readFixture: ReadFixture = (file) => {
    if (!isSafeCorpusPath(file)) throw new Error("unsafe fixture path");
    try {
      const canonicalFile = realpathSync(resolve(canonicalDir, file));
      const rel = relative(canonicalDir, canonicalFile);
      if (rel.startsWith("..") || isAbsolute(rel)) throw new Error("path escapes corpus directory");
      return readFileSync(canonicalFile);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
  };
  problems.push(...validateCorpus(manifest, known, readFixture));
  if (problems.length > 0)
    throw new Error(`contract corpus is invalid:\n- ${problems.join("\n- ")}`);
  const m = manifest as CorpusManifest;
  const fixtures = new Map<string, CorpusFixture>();
  for (const ref of m.fixtures) {
    const bytes = readFixture(ref.file) as Uint8Array;
    fixtures.set(ref.id, JSON.parse(new TextDecoder().decode(bytes)) as CorpusFixture);
  }
  return { manifest: m, fixtures };
}
