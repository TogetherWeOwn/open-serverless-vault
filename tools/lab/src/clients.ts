// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The three M1 lab clients, each driven unmodified:
 * - CLI: the standalone `bw` binary, scripted (`bw config server`, then `bw login`).
 * - CHR: the unpacked `dist-chrome` extension in Playwright's Chromium, popup in a tab.
 * - LNX: the extracted AppImage in a container under Xvfb, driven over the Chrome DevTools
 *   Protocol (R3 Q3: the official build honours `--remote-debugging-port`).
 *
 * Every client gets fresh state per run, trusts the run's mkcert certificate only for that
 * run (NODE_EXTRA_CA_CERTS, or Chromium's SPKI allow-list), and the Chromium-based clients
 * resolve nothing but `localhost`, so they cannot reach any Bitwarden cloud host.
 */
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { connectViaLoginUi, firstLine, type UiResult } from "./login-ui.ts";
import type { Target, Tls } from "./targets.ts";

export type Family = "CLI" | "CHR" | "LNX";

/** What the client itself persisted after the run (its own state files). */
export interface ClientState {
  /** The self-hosted base URL the client saved. */
  baseUrl: string | null;
  /** `environment` from the server config the client fetched and cached. */
  configEnvironment: Record<string, string | null> | null;
  configVersion: string | null;
  configServerName: string | null;
}

export interface ClientRun {
  family: Family;
  /** `Bitwarden-Client-Name` this client sends, used to pick its rows from the request log. */
  clientName: string;
  ui?: UiResult;
  cli?: { transcript: string; savedServer: boolean; loginExit: number | null };
  state: ClientState;
  error?: string;
}

/** Only localhost resolves, so nothing can leave the machine. */
const RESOLVER_RULES = "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost";

const SYNTHETIC_PASSWORD = "lab-synthetic-not-a-secret";

export function emailFor(run: string, family: Family): string {
  return `qa+${run}-${family.toLowerCase()}@example.test`;
}

/** Reads the shared state layout (`global_environment_environment`, `global_config_byServer`). */
export function readState(data: Record<string, unknown>, serverUrl: string): ClientState {
  // The extension wraps each chrome.storage value as {"__json__": true, "value": "<json>"}.
  const unwrap = (v: unknown): unknown =>
    v && typeof v === "object" && (v as { __json__?: boolean }).__json__ === true
      ? JSON.parse((v as { value: string }).value)
      : v;
  const env = unwrap(data.global_environment_environment) as
    | { urls?: { base?: string | null } }
    | undefined;
  const byServer = (unwrap(data.global_config_byServer) ?? {}) as Record<
    string,
    {
      version?: string;
      server?: { name?: string } | null;
      environment?: Record<string, string | null>;
    }
  >;
  const cfg = byServer[`${serverUrl}/api`];
  return {
    baseUrl: env?.urls?.base ?? null,
    configEnvironment: cfg?.environment ?? null,
    configVersion: cfg?.version ?? null,
    configServerName: cfg?.server?.name ?? null,
  };
}

const EMPTY_STATE: ClientState = {
  baseUrl: null,
  configEnvironment: null,
  configVersion: null,
  configServerName: null,
};

interface Exec {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** Async on purpose: the TLS front runs in this process, so a blocking spawn would starve it. */
function exec(cmd: string, args: string[], env: NodeJS.ProcessEnv): Promise<Exec> {
  return new Promise((resolve) => {
    // With an open stdin pipe the CLI waits for input and never exits.
    const child = spawn(cmd, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (b) => {
      stdout += b;
    });
    child.stderr.on("data", (b) => {
      stderr += b;
    });
    const timer = setTimeout(() => child.kill("SIGTERM"), 60_000);
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

export async function runCli(
  bwDir: string,
  target: Target,
  tls: Tls,
  dir: string,
  run: string,
): Promise<ClientRun> {
  const appData = join(dir, "bw-appdata");
  rmSync(appData, { recursive: true, force: true });
  mkdirSync(appData, { recursive: true });
  const env = {
    ...process.env,
    BITWARDENCLI_APPDATA_DIR: appData,
    NODE_EXTRA_CA_CERTS: tls.caCert,
    BW_NOINTERACTION: "true",
    BW_PASSWORD: SYNTHETIC_PASSWORD,
  };
  const bw = join(bwDir, "bw");
  const lines: string[] = [];
  const sh = async (args: string[], printable: string) => {
    const r = await exec(bw, args, env);
    lines.push(`$ ${printable}`, r.stdout.trim(), r.stderr.trim(), `[exit ${r.status}]`);
    return r;
  };
  await sh(["--version"], "bw --version");
  const cfg = await sh(["config", "server", target.url], `bw config server ${target.url}`);
  await sh(["status"], "bw status");
  const email = emailFor(run, "CLI");
  const login = await sh(
    ["login", email, "--passwordenv", "BW_PASSWORD"],
    `bw login ${email} --passwordenv BW_PASSWORD`,
  );
  const transcript = lines.filter((l) => l !== "").join("\n");
  writeFileSync(join(dir, "transcript.txt"), `${transcript}\n`);
  const dataFile = join(appData, "data.json");
  const state = existsSync(dataFile)
    ? readState(JSON.parse(readFileSync(dataFile, "utf8")), target.url)
    : EMPTY_STATE;
  writeFileSync(join(dir, "client-state.json"), `${JSON.stringify(state, null, 2)}\n`);
  return {
    family: "CLI",
    clientName: "cli",
    cli: {
      transcript,
      savedServer: cfg.status === 0 && /Saved setting `config`/.test(cfg.stdout),
      loginExit: login.status,
    },
    state,
  };
}

export async function runChrome(
  extDir: string,
  target: Target,
  tls: Tls,
  dir: string,
  run: string,
): Promise<ClientRun> {
  const profile = join(dir, "chrome-profile");
  rmSync(profile, { recursive: true, force: true });
  // Headed (under Xvfb in the lab): the popup does not render in headless mode.
  const ctx = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: false,
    viewport: { width: 420, height: 640 },
    args: [
      `--disable-extensions-except=${extDir}`,
      `--load-extension=${extDir}`,
      RESOLVER_RULES,
      `--ignore-certificate-errors-spki-list=${tls.spki}`,
    ],
  });
  const out: ClientRun = { family: "CHR", clientName: "browser", state: EMPTY_STATE };
  try {
    const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker"));
    const id = new URL(sw.url()).host;
    const page = await ctx.newPage();
    await page.goto(`chrome-extension://${id}/popup/index.html`, { waitUntil: "commit" });
    out.ui = await connectViaLoginUi(page, target.url, emailFor(run, "CHR"), (n) =>
      page.screenshot({ path: join(dir, `${n}.png`) }).then(() => {}),
    );
    const data = (await sw.evaluate(() =>
      // biome-ignore lint/suspicious/noExplicitAny: the extension's global `chrome` API.
      (globalThis as any).chrome.storage.local.get(null),
    )) as Record<string, unknown>;
    out.state = readState(data, target.url);
  } catch (err) {
    out.error = firstLine(err);
  } finally {
    await ctx.close();
  }
  writeFileSync(join(dir, "client-state.json"), `${JSON.stringify(out.state, null, 2)}\n`);
  return out;
}

export const DESKTOP_IMAGE = "osv-lab-desktop:local";
const CDP_PORT = 9333;

export function buildDesktopImage(): void {
  const uid = String(process.getuid?.() ?? 1000);
  execFileSync(
    "docker",
    [
      "build",
      "-q",
      "--build-arg",
      `LAB_UID=${uid}`,
      "-t",
      DESKTOP_IMAGE,
      join(import.meta.dirname, "..", "desktop"),
    ],
    { stdio: "ignore" },
  );
}

export async function runDesktop(
  appDir: string,
  target: Target,
  tls: Tls,
  dir: string,
  run: string,
): Promise<ClientRun> {
  const home = join(dir, "home");
  rmSync(home, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  const name = `osv-lab-lnx-${process.pid}`;
  const uid = String(process.getuid?.() ?? 1000);
  // Host network so the client reaches the TLS front on localhost; CDP stays on loopback.
  execFileSync(
    "docker",
    [
      "run",
      "--detach",
      "--init",
      "--name",
      name,
      "--network",
      "host",
      "--user",
      uid,
      "--shm-size",
      "1g",
      "-e",
      "HOME=/home/lab/h",
      "-v",
      `${join(appDir, "squashfs-root")}:/opt/bitwarden:ro`,
      "-v",
      `${home}:/home/lab/h`,
      DESKTOP_IMAGE,
      "/opt/bitwarden/bitwarden-app",
      "--no-sandbox",
      `--remote-debugging-port=${CDP_PORT}`,
      RESOLVER_RULES,
      `--ignore-certificate-errors-spki-list=${tls.spki}`,
    ],
    { stdio: "ignore" },
  );
  const out: ClientRun = { family: "LNX", clientName: "desktop", state: EMPTY_STATE };
  try {
    let browser: Awaited<ReturnType<typeof chromium.connectOverCDP>> | undefined;
    for (let i = 0; i < 60 && !browser; i++) {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${CDP_PORT}`).catch(async () => {
        await new Promise((r) => setTimeout(r, 1000));
        return undefined;
      });
    }
    if (!browser) throw new Error(`desktop CDP endpoint never answered on ${CDP_PORT}`);
    const version = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).json();
    writeFileSync(join(dir, "cdp-version.json"), `${JSON.stringify(version, null, 2)}\n`);
    const ctx = browser.contexts()[0];
    if (!ctx) throw new Error("desktop exposed no browser context over CDP");
    const page =
      ctx.pages().find((p) => p.url().includes("index.html")) ?? (await ctx.waitForEvent("page"));
    out.ui = await connectViaLoginUi(page, target.url, emailFor(run, "LNX"), (n) =>
      page.screenshot({ path: join(dir, `${n}.png`) }).then(() => {}),
    );
    // The desktop app writes its state to disk; give it a moment to flush.
    await page.waitForTimeout(1500);
    const dataFile = join(home, ".config", "Bitwarden", "data.json");
    if (existsSync(dataFile))
      out.state = readState(JSON.parse(readFileSync(dataFile, "utf8")), target.url);
  } catch (err) {
    out.error = firstLine(err);
  } finally {
    const logs = spawnSync("docker", ["logs", name], { encoding: "utf8" });
    const state = spawnSync(
      "docker",
      ["inspect", "--format", "container {{.State.Status}}, exit {{.State.ExitCode}}", name],
      { encoding: "utf8" },
    );
    writeFileSync(join(dir, "desktop.log"), `${logs.stdout}${logs.stderr}\n${state.stdout}`);
    spawnSync("docker", ["rm", "--force", name], { stdio: "ignore" });
  }
  writeFileSync(join(dir, "client-state.json"), `${JSON.stringify(out.state, null, 2)}\n`);
  return out;
}
