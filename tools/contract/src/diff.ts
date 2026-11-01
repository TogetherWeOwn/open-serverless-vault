// SPDX-License-Identifier: AGPL-3.0-or-later
import { join, type Normalized } from "./normalize.ts";
import type { Deviation } from "./types.ts";

export interface Difference {
  /** `status`, `header:<name>` or `body[.<json path>]`. */
  where: string;
  oracle: unknown;
  osv: unknown;
}

/** Lists every difference between two normalized responses. */
export function diffResponses(oracle: Normalized, osv: Normalized): Difference[] {
  const out: Difference[] = [];
  if (oracle.status !== osv.status)
    out.push({ where: "status", oracle: oracle.status, osv: osv.status });
  for (const name of Object.keys(oracle.headers)) {
    if (oracle.headers[name] !== osv.headers[name]) {
      out.push({ where: `header:${name}`, oracle: oracle.headers[name], osv: osv.headers[name] });
    }
  }
  diffValues(oracle.body, osv.body, "", out);
  return out;
}

function diffValues(a: unknown, b: unknown, path: string, out: Difference[]): void {
  const where = path === "" ? "body" : `body.${path}`;
  if (isObject(a) && isObject(b)) {
    for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      const child = join(path, key);
      if (!(key in b)) out.push({ where: `body.${child}`, oracle: a[key], osv: "<absent>" });
      else if (!(key in a)) out.push({ where: `body.${child}`, oracle: "<absent>", osv: b[key] });
      else diffValues(a[key], b[key], child, out);
    }
    return;
  }
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length) {
    for (const [i, v] of a.entries()) diffValues(v, b[i], join(path, String(i)), out);
    return;
  }
  if (JSON.stringify(a) !== JSON.stringify(b)) out.push({ where, oracle: a, osv: b });
}

function isObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** True when a deviation location covers a difference location (prefix match on paths). */
export function covers(dvWhere: string, where: string): boolean {
  return where === dvWhere || where.startsWith(`${dvWhere}.`);
}

/** Deviations that apply to a case: its own rows plus wildcard (`*`) rows. */
export function deviationsFor(caseId: string, all: readonly Deviation[]): Deviation[] {
  return all.filter((d) => d.case === caseId || d.case === "*");
}

/** Splits differences into those a `DV-n` row accepts and those nobody accepted. */
export function classify(
  diffs: readonly Difference[],
  dvs: readonly Deviation[],
): { accepted: { diff: Difference; dv: Deviation["id"] }[]; unlisted: Difference[] } {
  const accepted: { diff: Difference; dv: Deviation["id"] }[] = [];
  const unlisted: Difference[] = [];
  for (const diff of diffs) {
    const dv = dvs.find((d) => d.where.some((w) => covers(w, diff.where)));
    if (dv) accepted.push({ diff, dv: dv.id });
    else unlisted.push(diff);
  }
  return { accepted, unlisted };
}
