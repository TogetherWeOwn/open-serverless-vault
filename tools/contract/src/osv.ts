// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Starts one local OSV Worker per profile (`wrangler dev`, local mode, no Cloudflare
 * account) with that profile's vars, and stops them again. State lives in a temporary
 * directory per run.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, openSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { waitFor } from "./http.ts";
import { PROFILE_NAMES, PROFILES } from "./profiles.ts";

const SERVER_DIR = fileURLToPath(new URL("../../../apps/server/", import.meta.url));
const WRANGLER = join(SERVER_DIR, "node_modules", ".bin", "wrangler");

export async function startOsv(logDir?: string): Promise<() => void> {
  const state = mkdtempSync(join(tmpdir(), "osv-contract-"));
  if (logDir) mkdirSync(logDir, { recursive: true });
  const children: ChildProcess[] = [];
  const stop = () => {
    for (const child of children) if (child.exitCode === null) child.kill("SIGTERM");
    rmSync(state, { recursive: true, force: true });
  };
  try {
    for (const name of PROFILE_NAMES) {
      const p = PROFILES[name];
      const args = [
        "dev",
        "--ip",
        "127.0.0.1",
        "--port",
        String(p.osvPort),
        "--inspector-port",
        String(p.osvPort + 1000),
        "--persist-to",
        join(state, name),
        "--show-interactive-dev-session=false",
      ];
      for (const [k, v] of Object.entries(p.vars)) args.push("--var", `${k}:${v}`);
      const log = openSync(join(logDir ?? state, `osv-${name}.log`), "a");
      children.push(
        spawn(WRANGLER, args, {
          cwd: SERVER_DIR,
          stdio: ["ignore", log, log],
          env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "true" },
        }),
      );
    }
    for (const name of PROFILE_NAMES) {
      await waitFor(`http://127.0.0.1:${PROFILES[name].osvPort}/`, 90_000, true);
    }
    // A Worker that exited means the port answered for someone else (a stale process).
    const dead = PROFILE_NAMES.filter((_, i) => children[i]?.exitCode !== null);
    if (dead.length > 0) throw new Error(`OSV Worker exited early: ${dead.join(", ")} (see logs)`);
  } catch (err) {
    stop();
    throw err;
  }
  return stop;
}
