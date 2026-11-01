// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Scenario 1 verdicts. A cell passes only on client behaviour plus server-side evidence,
 * never on an HTTP status alone (R3 §2):
 * - saved:     the client persisted the target as its self-hosted server URL;
 * - config:    the request log shows this client fetching /api/config, and the client
 *              cached that config under the target;
 * - signIn:    the client reached its sign-in step and sent its first identity request to
 *              the identity URL the target advertised;
 * - resolve:   every URL in the config the client cached is on the target and answers
 *              over TLS (any status below 500; a 404 still proves the route resolves to
 *              the target, a connection or TLS error does not).
 */
import { readFileSync } from "node:fs";
import { request } from "node:https";
import type { ClientRun } from "./clients.ts";
import type { LogEntry } from "./proxy.ts";
import type { Target } from "./targets.ts";

export interface Check {
  id: "run" | "saved" | "config" | "signIn" | "resolve";
  pass: boolean;
  detail: string;
}

export interface Cell {
  target: Target["name"];
  family: ClientRun["family"];
  version: string;
  pass: boolean;
  checks: Check[];
  requests: LogEntry[];
  resolved: { url: string; status: number | string }[];
}

export function readLog(path: string): LogEntry[] {
  let text = "";
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return [];
  }
  return text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .map((l) => JSON.parse(l) as LogEntry);
}

/** Status of a GET over TLS with the run's CA, or the error message. */
export function probe(url: string, ca: string): Promise<number | string> {
  return new Promise((resolve) => {
    const req = request(url, { method: "GET", ca, timeout: 10_000 }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", (err) => resolve(err.message));
    req.end();
  });
}

const ENV_KEYS = ["vault", "api", "identity", "notifications"] as const;

export function judge(
  target: Target,
  client: ClientRun,
  version: string,
  log: LogEntry[],
  resolved: { url: string; status: number | string }[],
): Cell {
  const mine = log.filter((e) => e.clientName === client.clientName);
  const checks: Check[] = [];
  const s = client.state;

  // The CLI is judged on its commands, every other family on its UI; a missing result fails.
  const isCli = client.family === "CLI";
  const clientSaved = isCli
    ? client.cli?.savedServer === true
    : client.ui?.savedToast === true && client.ui.regionLabel === "self-hosted";
  checks.push({
    id: "saved",
    pass: s.baseUrl === target.url && clientSaved,
    detail: `client state base URL ${JSON.stringify(s.baseUrl)}${client.ui ? `; UI toast ${client.ui.savedToast}, selector shows ${JSON.stringify(client.ui.regionLabel)}` : ""}${client.cli ? `; \`bw config server\` saved ${client.cli.savedServer}` : ""}`,
  });

  const configGets = mine.filter((e) => e.method === "GET" && e.path === "/api/config");
  const versionOk = configGets.every((e) => e.clientVersion === version);
  checks.push({
    id: "config",
    pass:
      configGets.length > 0 &&
      configGets.some((e) => e.status === 200) &&
      versionOk &&
      s.configEnvironment !== null &&
      s.configVersion !== null &&
      s.configServerName !== null,
    detail: `${configGets.length} GET /api/config from ${client.clientName} ${version} (statuses ${[...new Set(configGets.map((e) => e.status))].join(",") || "none"}); client cached config version ${JSON.stringify(s.configVersion)}, server.name ${JSON.stringify(s.configServerName)}`,
  });

  const identityBase = s.configEnvironment?.identity ?? null;
  const identityPath = identityBase ? new URL(identityBase).pathname.replace(/\/$/, "") : null;
  const identityHits = identityPath
    ? mine.filter((e) => e.path.startsWith(`${identityPath}/`))
    : [];
  const clientSignIn = isCli ? client.cli !== undefined : client.ui?.signInStep === true;
  checks.push({
    id: "signIn",
    pass:
      identityBase?.startsWith(`${target.url}/`) === true &&
      identityHits.length > 0 &&
      clientSignIn,
    detail: `identity URL ${JSON.stringify(identityBase)}; first identity request ${identityHits[0] ? `${identityHits[0].method} ${identityHits[0].path} -> ${identityHits[0].status}` : "none"}${isCli ? `; \`bw login\` exit ${client.cli?.loginExit}` : `; master-password step shown ${client.ui?.signInStep ?? false}`}`,
  });

  const allOnTarget = resolved.every(
    (r) => r.url === target.url || r.url.startsWith(`${target.url}/`),
  );
  const allAnswer = resolved.every((r) => typeof r.status === "number" && r.status < 500);
  checks.push({
    id: "resolve",
    pass: resolved.length === ENV_KEYS.length && allOnTarget && allAnswer,
    detail: resolved.map((r) => `${r.url} -> ${r.status}`).join("; ") || "no cached config URLs",
  });

  const error = client.error ?? client.ui?.error;
  if (error) checks.unshift({ id: "run", pass: false, detail: `client error: ${error}` });

  return {
    target: target.name,
    family: client.family,
    version,
    pass: checks.every((c) => c.pass),
    checks,
    requests: mine,
    resolved,
  };
}

export async function resolveConfigUrls(
  client: ClientRun,
  ca: string,
): Promise<{ url: string; status: number | string }[]> {
  const env = client.state.configEnvironment;
  if (!env) return [];
  const out: { url: string; status: number | string }[] = [];
  for (const k of ENV_KEYS) {
    const url = env[k];
    if (typeof url !== "string" || url === "") continue;
    out.push({ url, status: await probe(url, readFileSync(ca, "utf8")) });
  }
  return out;
}
