// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Client lab entry point.
 *
 *   pnpm lab fetch                       download and verify every BCS-1 artifact
 *   pnpm lab run [--target osv,oracle] [--client CLI,CHR,LNX] [--out DIR]
 *
 * `run` needs Docker (oracle and desktop runtime) and an X display for the Chromium-based
 * clients; run it under `xvfb-run -a` on a headless host. Evidence goes to DIR (default
 * `lab-runs/<timestamp>`): screenshots, CLI transcript, client state, request logs,
 * report.json and report.md. Exit code 1 if any cell fails.
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { ensureArtifact, LAB_DIR, loadManifest } from "./artifacts.ts";
import {
  buildDesktopImage,
  type ClientRun,
  type Family,
  runChrome,
  runCli,
  runDesktop,
} from "./clients.ts";
import { type Cell, judge, readLog, resolveConfigUrls } from "./evidence.ts";
import { renderReport } from "./report.ts";
import { makeTls, startTarget, type TargetName } from "./targets.ts";

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    target: { type: "string", default: "osv,oracle" },
    client: { type: "string", default: "CLI,CHR,LNX" },
    out: { type: "string" },
    cache: { type: "string", default: join(LAB_DIR, ".cache") },
  },
});

const manifest = loadManifest();
const cache = resolve(values.cache);

async function fetchAll(): Promise<(id: string) => string> {
  const dirs: Record<string, string> = {};
  for (const a of [...manifest.clients, ...manifest.tools]) {
    dirs[a.family ?? a.name ?? a.asset] = await ensureArtifact(a, cache);
    console.log(`verified ${a.asset} sha256 ${a.sha256}`);
  }
  return (id) => {
    const dir = dirs[id];
    if (!dir) throw new Error(`no ${id} artifact in the manifest`);
    return dir;
  };
}

async function run(): Promise<number> {
  const targets = values.target.split(",").map((t) => t.trim()) as TargetName[];
  const families = values.client.split(",").map((c) => c.trim().toUpperCase()) as Family[];
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const runId = stamp.slice(0, 19).replace(/-/g, "").toLowerCase();
  const out = resolve(values.out ?? join(LAB_DIR, "lab-runs", stamp));
  mkdirSync(out, { recursive: true });

  const artifact = await fetchAll();
  const tls = makeTls(join(artifact("mkcert"), "bin"), join(out, "tls"));
  if (families.includes("LNX")) buildDesktopImage();

  const cells: Cell[] = [];
  for (const name of targets) {
    console.log(`\n== target ${name}`);
    const { target, stop } = await startTarget(name, tls, out);
    try {
      for (const family of families) {
        const dir = join(out, name, family);
        mkdirSync(dir, { recursive: true });
        const version = manifest.clients.find((c) => c.family === family)?.version ?? "?";
        let client: ClientRun;
        if (family === "CLI") client = await runCli(artifact("CLI"), target, tls, dir, runId);
        else if (family === "CHR")
          client = await runChrome(artifact("CHR"), target, tls, dir, runId);
        else client = await runDesktop(artifact("LNX"), target, tls, dir, runId);
        const resolved = await resolveConfigUrls(client, tls.caCert);
        const cell = judge(target, client, version, readLog(target.requestLog), resolved);
        cells.push(cell);
        console.log(`${cell.pass ? "PASS" : "FAIL"} ${name} ${family} ${version}`);
        for (const c of cell.checks)
          console.log(`  ${c.pass ? "ok  " : "FAIL"} ${c.id}: ${c.detail}`);
      }
    } finally {
      stop();
    }
  }

  const serverSha = (() => {
    try {
      const dir = process.env.LAB_SERVER_DIR ?? join(LAB_DIR, "..", "..");
      return execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    } catch {
      return "unknown";
    }
  })();
  const report = {
    scenario: "R3 scenario 1: initial connection",
    set: manifest.set,
    startedAt: stamp,
    serverSha,
    host: { node: process.version, platform: `${process.platform}-${process.arch}` },
    artifacts: [...manifest.clients, ...manifest.tools].map((a) => ({
      id: a.family ?? a.name ?? a.asset,
      version: a.version,
      asset: a.asset,
      sha256: a.sha256,
    })),
    cells,
  };
  writeFileSync(join(out, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
  writeFileSync(join(out, "report.md"), renderReport(report));
  console.log(`\nevidence: ${out}`);
  return cells.every((c) => c.pass) ? 0 : 1;
}

const command = positionals[0] ?? "run";
if (command === "fetch") {
  await fetchAll();
} else if (command === "run") {
  process.exitCode = await run();
} else {
  console.error(`unknown command ${command}; use fetch or run`);
  process.exitCode = 2;
}
