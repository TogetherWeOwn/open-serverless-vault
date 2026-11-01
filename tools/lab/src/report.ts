// SPDX-License-Identifier: AGPL-3.0-or-later
/** Markdown summary of a lab run (report.md next to report.json). */
import type { Cell } from "./evidence.ts";

export interface Report {
  scenario: string;
  set: string;
  startedAt: string;
  serverSha: string;
  host: { node: string; platform: string };
  artifacts: { id: string; version: string; asset: string; sha256: string }[];
  cells: Cell[];
}

export function renderReport(r: Report): string {
  const lines = [
    `# Client lab: ${r.scenario}`,
    "",
    `- Client set: ${r.set}; run ${r.startedAt}; server ${r.serverSha}; host ${r.host.platform}, Node ${r.host.node}`,
    `- Result: **${r.cells.filter((c) => c.pass).length}/${r.cells.length} cells pass**`,
    "",
    "| Target | Client | Version | Result | Saved URL | /api/config | Sign-in step | URLs resolve |",
    "|---|---|---|---|---|---|---|---|",
    ...r.cells.map((c) => {
      const mark = (id: string) => {
        const k = c.checks.find((x) => x.id === id);
        return k ? (k.pass ? "ok" : "FAIL") : "-";
      };
      return `| ${c.target} | ${c.family} | ${c.version} | ${c.pass ? "PASS" : "FAIL"} | ${mark("saved")} | ${mark("config")} | ${mark("signIn")} | ${mark("resolve")} |`;
    }),
    "",
    "## Artifacts",
    "",
    "| Client | Version | Asset | sha256 |",
    "|---|---|---|---|",
    ...r.artifacts.map((a) => `| ${a.id} | ${a.version} | \`${a.asset}\` | \`${a.sha256}\` |`),
    "",
    "## Cells",
  ];
  for (const c of r.cells) {
    lines.push("", `### ${c.target} / ${c.family} ${c.version}: ${c.pass ? "PASS" : "FAIL"}`, "");
    for (const k of c.checks)
      lines.push(`- ${k.pass ? "ok" : "**FAIL**"} \`${k.id}\`: ${k.detail}`);
    lines.push("", "Requests from this client (TLS front log):", "", "```");
    for (const e of c.requests) lines.push(`${e.at} ${e.method} ${e.path} -> ${e.status}`);
    lines.push("```");
  }
  return `${lines.join("\n")}\n`;
}
