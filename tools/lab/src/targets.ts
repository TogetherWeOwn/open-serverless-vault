// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Lab targets: local OSV (`wrangler dev`, local mode, no Cloudflare account) and the oracle
 * (the digest-pinned reference image, `lab` profile in oracle/compose.yaml). Each target
 * serves plain HTTP on loopback and gets a TLS front (proxy.ts) on its own HTTPS port with
 * a mkcert certificate for `localhost`. DOMAIN on both is the HTTPS front, so the URLs a
 * target advertises in /api/config are the ones the clients really reach.
 */
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdirSync, openSync, readFileSync } from "node:fs";
import type { Server } from "node:https";
import { join } from "node:path";
import { LAB_DIR } from "./artifacts.ts";
import { startProxy } from "./proxy.ts";

export type TargetName = "osv" | "oracle";

export interface Target {
  name: TargetName;
  /** The HTTPS base URL the clients are pointed at (also the target's DOMAIN). */
  url: string;
  httpPort: number;
  httpsPort: number;
  requestLog: string;
}

const REPO = join(LAB_DIR, "..", "..");
// LAB_SERVER_DIR runs the lab against another checkout of apps/server (for example a PR head).
const SERVER_DIR = process.env.LAB_SERVER_DIR ?? join(REPO, "apps", "server");
const WRANGLER = join(SERVER_DIR, "node_modules", ".bin", "wrangler");
const ORACLE_COMPOSE = join(REPO, "oracle", "compose.yaml");

export const PORTS: Record<TargetName, { http: number; https: number }> = {
  osv: { http: 8798, https: 8443 },
  oracle: { http: 8188, https: 8444 },
};

export interface Tls {
  caRoot: string;
  caCert: string;
  cert: string;
  key: string;
  /** base64 sha256 of the leaf's SubjectPublicKeyInfo, for Chromium's SPKI allow-list. */
  spki: string;
}

/** A fresh mkcert CA and a `localhost` leaf, scoped to this run (never installed system-wide). */
export function makeTls(mkcert: string, dir: string): Tls {
  const caRoot = join(dir, "ca");
  mkdirSync(caRoot, { recursive: true });
  const cert = join(dir, "localhost.pem");
  const key = join(dir, "localhost-key.pem");
  execFileSync(mkcert, ["-cert-file", cert, "-key-file", key, "localhost", "127.0.0.1", "::1"], {
    env: { ...process.env, CAROOT: caRoot, TRUST_STORES: "none" },
    stdio: "ignore",
  });
  const der = new X509Certificate(readFileSync(cert)).publicKey.export({
    type: "spki",
    format: "der",
  });
  const spki = createHash("sha256").update(der).digest("base64");
  return { caRoot, caCert: join(caRoot, "rootCA.pem"), cert, key, spki };
}

async function waitFor(url: string, ms: number): Promise<void> {
  const until = Date.now() + ms;
  let last = "";
  while (Date.now() < until) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return;
      last = `HTTP ${res.status}`;
    } catch (err) {
      last = (err as Error).message;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${url} did not answer within ${ms} ms (${last})`);
}

export interface Running {
  target: Target;
  stop: () => void;
}

export async function startTarget(name: TargetName, tls: Tls, runDir: string): Promise<Running> {
  const { http, https } = PORTS[name];
  const url = `https://localhost:${https}`;
  const target: Target = {
    name,
    url,
    httpPort: http,
    httpsPort: https,
    requestLog: join(runDir, `requests-${name}.jsonl`),
  };
  const stops: (() => void)[] = [];
  const stop = () => {
    for (const s of stops.reverse()) s();
  };
  try {
    if (name === "osv") stops.push(await startOsv(url, http, runDir));
    else stops.push(await startOracle());
    const proxy: Server = await startProxy({
      listenPort: https,
      upstreamPort: http,
      cert: readFileSync(tls.cert, "utf8"),
      key: readFileSync(tls.key, "utf8"),
      logFile: target.requestLog,
    });
    stops.push(() => proxy.close());
  } catch (err) {
    stop();
    throw err;
  }
  return { target, stop };
}

async function startOsv(domain: string, port: number, runDir: string): Promise<() => void> {
  const state = join(runDir, "osv-state");
  const log = openSync(join(runDir, "osv.log"), "a");
  const env = { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "true" };
  // Same order as the evaluation profile: migrations first, then the Worker.
  execFileSync(WRANGLER, ["d1", "migrations", "apply", "DB", "--local", "--persist-to", state], {
    cwd: SERVER_DIR,
    stdio: ["ignore", log, log],
    env,
  });
  const child: ChildProcess = spawn(
    WRANGLER,
    [
      "dev",
      "--ip",
      "127.0.0.1",
      "--port",
      String(port),
      "--inspector-port",
      String(port + 1000),
      "--persist-to",
      state,
      "--show-interactive-dev-session=false",
      "--var",
      `DOMAIN:${domain}`,
    ],
    { cwd: SERVER_DIR, stdio: ["ignore", log, log], env },
  );
  const stop = () => {
    if (child.exitCode === null) child.kill("SIGTERM");
  };
  try {
    await waitFor(`http://127.0.0.1:${port}/alive`, 90_000);
    if (child.exitCode !== null) throw new Error("OSV Worker exited early (see osv.log)");
  } catch (err) {
    stop();
    throw err;
  }
  return stop;
}

async function startOracle(): Promise<() => void> {
  const compose = ["compose", "-f", ORACLE_COMPOSE, "--profile", "lab"];
  execFileSync("docker", [...compose, "up", "--detach", "--wait", "--quiet-pull", "oracle-lab"], {
    stdio: "ignore",
  });
  const stop = () => {
    execFileSync("docker", [...compose, "rm", "--stop", "--force", "--volumes", "oracle-lab"], {
      stdio: "ignore",
    });
  };
  try {
    await waitFor(`http://127.0.0.1:${PORTS.oracle.http}/alive`, 60_000);
  } catch (err) {
    stop();
    throw err;
  }
  return stop;
}
