// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Target } from "./profiles.ts";
import type { Registry } from "./registry.ts";
import type { CheckResult, DiffResult } from "./run.ts";

/** One value as an inline-code table cell, truncated. */
function cell(v: unknown): string {
  const text = typeof v === "string" ? v : (JSON.stringify(v) ?? "undefined");
  return `\`${text.replace(/`/g, "'").replace(/\|/g, "\\|").slice(0, 160)}\``;
}

export function checkReport(target: Target, results: CheckResult[]): string {
  const count = (o: CheckResult["outcome"]) => results.filter((r) => r.outcome === o).length;
  const lines = [
    `# Contract check against ${target}`,
    "",
    `- cases: ${results.length}`,
    `- pass: ${count("pass")}`,
    `- fail: ${count("fail")}`,
    `- pending (expected to fail until implemented): ${count("pending")}`,
    `- pending but passing (remove from pending.json): ${count("pending-passed")}`,
    `- no response (target down or timed out): ${count("error")}`,
    "",
  ];
  const bad = results.filter((r) => r.outcome !== "pass" && r.outcome !== "pending");
  if (bad.length > 0) {
    lines.push("## Failures", "");
    for (const r of bad) {
      lines.push(`### ${r.case} (${r.outcome})`, "");
      if (r.outcome === "pending-passed") lines.push("- passes now: remove it from `pending.json`");
      for (const f of r.failures) lines.push(`- ${f}`);
      lines.push("");
    }
  }
  const skipped = results.filter((r) => r.skipped.length > 0);
  if (skipped.length > 0) {
    lines.push("## Checks skipped by deviation rows", "");
    for (const r of skipped) lines.push(`- ${r.case}: ${r.skipped.join(", ")}`);
    lines.push("");
  }
  return lines.join("\n");
}

export function diffReport(reg: Registry, results: DiffResult[], unused: string[]): string {
  const count = (o: DiffResult["outcome"]) => results.filter((r) => r.outcome === o).length;
  const lines = [
    "# Differential run: OSV against the 1.37.4 oracle",
    "",
    `- cases: ${results.length}`,
    `- identical after normalization: ${count("same")}`,
    `- differ only where a DV row accepts it: ${count("accepted")}`,
    `- **unlisted differences: ${count("unlisted")}**`,
    `- errors: ${count("error")}`,
    `- pending on OSV (not compared): ${count("pending")}`,
    "",
    "## Deviations (DV-n)",
    "",
  ];
  if (reg.deviations.length === 0) lines.push("None. The list is empty.", "");
  else {
    lines.push("| ID | Case | Where | Reason | Decision |", "|---|---|---|---|---|");
    for (const d of reg.deviations) {
      lines.push(`| ${d.id} | ${d.case} | ${d.where.join(", ")} | ${d.reason} | ${d.decision} |`);
    }
    lines.push("");
  }
  if (unused.length > 0) {
    lines.push(`Deviation rows that matched nothing in this run: ${unused.join(", ")}.`, "");
  }
  const bad = results.filter((r) => r.outcome === "unlisted" || r.outcome === "error");
  if (bad.length > 0) {
    lines.push(
      "## Unlisted differences",
      "",
      "| Case | Where | Oracle | OSV |",
      "|---|---|---|---|",
    );
    for (const r of bad) {
      if (r.error) lines.push(`| ${r.case} | error | ${cell(r.error)} | |`);
      for (const d of r.unlisted)
        lines.push(`| ${r.case} | ${d.where} | ${cell(d.oracle)} | ${cell(d.osv)} |`);
    }
    lines.push("");
  }
  const pending = results.filter((r) => r.outcome === "pending").map((r) => r.case);
  if (pending.length > 0) lines.push("## Pending on OSV", "", pending.join(", "), "");
  return lines.join("\n");
}
