// SPDX-License-Identifier: AGPL-3.0-or-later
/** Loads and validates the case list, the pending list and the deviations file. */
import { readFileSync } from "node:fs";
import { CASES } from "./cases/index.ts";
import type { ContractCase, Deviation, Pending } from "./types.ts";

const here = new URL("..", import.meta.url);

export const PENDING_FILE = new URL("pending.json", here);
export const DEVIATIONS_FILE = new URL("deviations.json", here);

export interface Registry {
  cases: ContractCase[];
  pending: Pending[];
  deviations: Deviation[];
}

export function loadRegistry(): Registry {
  const pending = JSON.parse(readFileSync(PENDING_FILE, "utf8")).pending as Pending[];
  const deviations = JSON.parse(readFileSync(DEVIATIONS_FILE, "utf8")).deviations as Deviation[];
  const reg = { cases: CASES, pending, deviations };
  const problems = validate(reg);
  if (problems.length > 0)
    throw new Error(`contract registry is invalid:\n- ${problems.join("\n- ")}`);
  return reg;
}

const FEATURE_ID = /^(OSV-[A-Z]+-\d{3}|OOS-\d{2})$/;

/** Structural rules: unique ids, known references, well-formed rows. */
export function validate({ cases, pending, deviations }: Registry): string[] {
  const out: string[] = [];
  const ids = new Set<string>();
  for (const c of cases) {
    if (ids.has(c.id)) out.push(`duplicate case id ${c.id}`);
    ids.add(c.id);
    for (const f of c.features) if (!FEATURE_ID.test(f)) out.push(`${c.id}: bad feature id ${f}`);
    if (c.checks.length === 0) out.push(`${c.id}: no checks`);
    const names = c.checks.map((k) => k.name);
    if (new Set(names).size !== names.length) out.push(`${c.id}: duplicate check names`);
  }
  const seenPending = new Set<string>();
  for (const p of pending) {
    if (!ids.has(p.case)) out.push(`pending.json: unknown case ${p.case}`);
    if (seenPending.has(p.case)) out.push(`pending.json: ${p.case} listed twice`);
    seenPending.add(p.case);
    if (!p.reason?.trim()) out.push(`pending.json: ${p.case} has no reason`);
  }
  const dvIds = new Set<string>();
  deviations.forEach((d, i) => {
    if (d.id !== `DV-${i + 1}`)
      out.push(`deviations.json: row ${i + 1} must be DV-${i + 1}, got ${d.id}`);
    if (dvIds.has(d.id)) out.push(`deviations.json: duplicate ${d.id}`);
    dvIds.add(d.id);
    if (d.case !== "*" && !ids.has(d.case)) out.push(`${d.id}: unknown case ${d.case}`);
    if (!d.reason?.trim()) out.push(`${d.id}: no reason`);
    if (!d.decision?.trim()) out.push(`${d.id}: no decision`);
    if (!Array.isArray(d.where) || d.where.length === 0) out.push(`${d.id}: empty where`);
    for (const w of d.where ?? []) {
      if (!/^(status|body(\..+)?|header:[a-z0-9-]+|check:.+)$/.test(w))
        out.push(`${d.id}: bad where ${w}`);
    }
  });
  return out;
}
