// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The two run modes.
 *
 * - `check`: replays every case against one target and runs its checks (the R2
 *   expectations). Against OSV, a case on the pending list must fail; if it passes, the
 *   run fails so the list stays honest. Checks a `DV-n` row names as `check:<name>` are
 *   skipped on OSV.
 * - `diff`: replays every non-pending case against OSV and the oracle, normalizes both
 *   responses and fails on any difference no `DV-n` row accepts. Pending cases are sent
 *   to the oracle only; its normalized answer goes into the report for implementers.
 */
import { classify, type Difference, deviationsFor, diffResponses } from "./diff.ts";
import { send } from "./http.ts";
import { type Normalized, normalize } from "./normalize.ts";
import { baseUrl, type Target } from "./profiles.ts";
import type { Registry } from "./registry.ts";
import type { Captured, ContractCase } from "./types.ts";

export type CheckOutcome =
  | "pass"
  | "fail"
  /** On the pending list and failing, as expected. */
  | "pending"
  /** On the pending list but passing: remove it from the list. */
  | "pending-passed"
  /** No response at all (target down, timeout). Fails even for a pending case. */
  | "error";

export interface CheckResult {
  case: string;
  outcome: CheckOutcome;
  failures: string[];
  skipped: string[];
}

export interface DiffResult {
  case: string;
  outcome: "same" | "accepted" | "unlisted" | "pending" | "error";
  accepted: { diff: Difference; dv: string }[];
  unlisted: Difference[];
  /** The oracle's normalized answer, kept for pending cases as a reference for implementers. */
  oracle?: Normalized;
  error?: string;
}

async function fetchCase(target: Target, c: ContractCase): Promise<Captured> {
  return send(baseUrl(target, c.profile), c.request);
}

export function runChecks(c: ContractCase, res: Captured, skip: ReadonlySet<string>) {
  const failures: string[] = [];
  const skipped: string[] = [];
  for (const check of c.checks) {
    if (skip.has(check.name)) {
      skipped.push(check.name);
      continue;
    }
    const msg = check.test(res);
    if (msg !== undefined) failures.push(`${check.name}: ${msg}`);
  }
  return { failures, skipped };
}

export async function checkTarget(target: Target, reg: Registry): Promise<CheckResult[]> {
  const pending = new Set(target === "osv" ? reg.pending.map((p) => p.case) : []);
  const results: CheckResult[] = [];
  for (const c of reg.cases) {
    const skip = new Set<string>();
    if (target === "osv") {
      for (const dv of deviationsFor(c.id, reg.deviations)) {
        for (const w of dv.where) if (w.startsWith("check:")) skip.add(w.slice("check:".length));
      }
    }
    let res: Captured;
    try {
      res = await fetchCase(target, c);
    } catch (err) {
      // "Pending" means the server answered wrongly, never that nothing answered.
      results.push({
        case: c.id,
        outcome: "error",
        failures: [`request failed: ${String(err)}`],
        skipped: [],
      });
      continue;
    }
    const { failures, skipped } = runChecks(c, res, skip);
    const isPending = pending.has(c.id);
    const outcome: CheckOutcome = isPending
      ? failures.length > 0
        ? "pending"
        : "pending-passed"
      : failures.length > 0
        ? "fail"
        : "pass";
    results.push({ case: c.id, outcome, failures, skipped });
  }
  return results;
}

export async function differential(reg: Registry): Promise<DiffResult[]> {
  const pending = new Set(reg.pending.map((p) => p.case));
  const results: DiffResult[] = [];
  for (const c of reg.cases) {
    if (pending.has(c.id)) {
      const r: DiffResult = { case: c.id, outcome: "pending", accepted: [], unlisted: [] };
      try {
        r.oracle = normalize(await fetchCase("oracle", c), c.compare);
      } catch (err) {
        r.outcome = "error";
        r.error = `oracle: ${String(err)}`;
      }
      results.push(r);
      continue;
    }
    try {
      const [oracle, osv] = await Promise.all([fetchCase("oracle", c), fetchCase("osv", c)]);
      const diffs = diffNormalized(c, oracle, osv);
      const { accepted, unlisted } = classify(diffs, deviationsFor(c.id, reg.deviations));
      const outcome = unlisted.length > 0 ? "unlisted" : accepted.length > 0 ? "accepted" : "same";
      results.push({ case: c.id, outcome, accepted, unlisted });
    } catch (err) {
      results.push({
        case: c.id,
        outcome: "error",
        accepted: [],
        unlisted: [],
        error: String(err),
      });
    }
  }
  return results;
}

export function diffNormalized(c: ContractCase, oracle: Captured, osv: Captured): Difference[] {
  return diffResponses(normalize(oracle, c.compare), normalize(osv, c.compare));
}

/** Deviation rows no differential result used: candidates for removal. */
export function unusedDeviations(reg: Registry, results: readonly DiffResult[]): string[] {
  const used = new Set(results.flatMap((r) => r.accepted.map((a) => a.dv)));
  return reg.deviations
    .filter((d) => !d.where.every((w) => w.startsWith("check:")) && !used.has(d.id))
    .map((d) => d.id);
}
