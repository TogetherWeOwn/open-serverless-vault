// SPDX-License-Identifier: AGPL-3.0-or-later
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { request } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkManifest, loadManifest } from "../src/artifacts.ts";
import { type ClientRun, readState } from "../src/clients.ts";
import { type Cell, type Check, judge, probe, readLog } from "../src/evidence.ts";
import { startProxy } from "../src/proxy.ts";
import type { Target } from "../src/targets.ts";

describe("BCS-1 manifest", () => {
  const m = loadManifest();

  it("is well formed", () => {
    expect(checkManifest(m)).toEqual([]);
  });

  it("pins the BCS-1 latest builds of the three M1 lab families", () => {
    const v = Object.fromEntries(m.clients.map((c) => [c.family, c.version]));
    expect(v).toEqual({ CHR: "2026.10.1", LNX: "2026.10.2", CLI: "2026.10.1" });
    expect(m.set).toBe("BCS-1");
    expect(m.floor).toBe("2026.5.0");
  });

  it("flags a bad hash and a URL that is not the named asset", () => {
    const bad = structuredClone(m);
    const [chr, lnx] = bad.clients;
    if (!chr || !lnx) throw new Error("manifest lost its clients");
    chr.sha256 = "abc";
    lnx.url = lnx.url.replace(/[^/]+$/, "other.AppImage");
    expect(checkManifest(bad)).toEqual([
      "CHR: sha256 is not 64 hex chars",
      "LNX: url does not end with the asset name",
    ]);
  });
});

const target: Target = {
  name: "osv",
  url: "https://localhost:8443",
  httpPort: 8798,
  httpsPort: 8443,
  requestLog: "/dev/null",
};

const environment = {
  vault: "https://localhost:8443",
  api: "https://localhost:8443/api",
  identity: "https://localhost:8443/identity",
  notifications: "https://localhost:8443/notifications",
};

const entry = (path: string, method = "GET", status = 200, clientName = "cli") => ({
  at: "2026-11-01T00:00:00.000Z",
  method,
  path,
  query: [],
  status,
  origin: null,
  userAgent: null,
  clientName,
  clientVersion: "2026.10.1",
  deviceType: "25",
});

function cliRun(over: Partial<ClientRun["state"]> = {}): ClientRun {
  return {
    family: "CLI",
    clientName: "cli",
    cli: { transcript: "", savedServer: true, loginExit: 1 },
    state: {
      baseUrl: target.url,
      configEnvironment: environment,
      configVersion: "2026.6.0",
      configServerName: "Vaultwarden",
      ...over,
    },
  };
}

const check = (cell: Cell, id: Check["id"]) => cell.checks.find((c) => c.id === id)?.pass;

const resolvedOk = Object.values(environment).map((url) => ({ url, status: 404 }));

describe("scenario 1 verdict", () => {
  it("passes on saved URL, config fetch, identity request and resolving URLs", () => {
    const log = [entry("/api/config"), entry("/identity/accounts/prelogin/password", "POST", 404)];
    const cell = judge(target, cliRun(), "2026.10.1", log, resolvedOk);
    expect(cell.checks.map((c) => [c.id, c.pass])).toEqual([
      ["saved", true],
      ["config", true],
      ["signIn", true],
      ["resolve", true],
    ]);
    expect(cell.pass).toBe(true);
  });

  it("is not satisfied by HTTP 200 alone: the client must have saved and cached the config", () => {
    const log = [entry("/api/config"), entry("/identity/accounts/prelogin/password", "POST")];
    const run = cliRun({ baseUrl: null, configEnvironment: null });
    const cell = judge(target, run, "2026.10.1", log, []);
    expect(cell.pass).toBe(false);
    expect(cell.checks.filter((c) => !c.pass).map((c) => c.id)).toEqual([
      "saved",
      "config",
      "signIn",
      "resolve",
    ]);
  });

  it("fails the config check when the cached config has no version or server name", () => {
    const log = [entry("/api/config"), entry("/identity/accounts/prelogin/password", "POST")];
    for (const over of [{ configVersion: null }, { configServerName: null }]) {
      const cell = judge(target, cliRun(over), "2026.10.1", log, resolvedOk);
      expect(check(cell, "config")).toBe(false);
    }
  });

  it("ignores requests from other clients", () => {
    const log = [entry("/api/config", "GET", 200, "browser")];
    const cell = judge(target, cliRun(), "2026.10.1", log, resolvedOk);
    expect(check(cell, "config")).toBe(false);
    expect(check(cell, "signIn")).toBe(false);
  });

  it("fails when an advertised URL points off the target or does not answer", () => {
    const log = [entry("/api/config"), entry("/identity/connect/token", "POST", 400)];
    const offTarget = cliRun({
      configEnvironment: { ...environment, identity: "https://vault.example.test/identity" },
    });
    expect(check(judge(target, offTarget, "2026.10.1", log, resolvedOk), "signIn")).toBe(false);
    const broken = resolvedOk.map((r, i) => (i === 1 ? { ...r, status: "ECONNREFUSED" } : r));
    expect(check(judge(target, cliRun(), "2026.10.1", log, broken), "resolve")).toBe(false);
  });

  it("fails a UI client that has no UI result, whatever the log shows", () => {
    const log = [
      entry("/api/config", "GET", 200, "desktop"),
      entry("/identity/accounts/prelogin/password", "POST", 200, "desktop"),
    ];
    const { cli: _cli, ...rest } = cliRun();
    const desktop: ClientRun = { ...rest, family: "LNX", clientName: "desktop" };
    const cell = judge(target, desktop, "2026.10.1", log, resolvedOk);
    expect(check(cell, "saved")).toBe(false);
    expect(check(cell, "signIn")).toBe(false);
  });

  it("reports a client error as a failed run check", () => {
    const run = { ...cliRun(), error: "boom" };
    const cell = judge(target, run, "2026.10.1", [], resolvedOk);
    expect(cell.checks[0]).toMatchObject({ id: "run", pass: false });
  });
});

describe("client state", () => {
  it("reads the CLI layout and the extension's wrapped values alike", () => {
    const env = { region: "Self-hosted", urls: { base: target.url } };
    const byServer = {
      [`${target.url}/api`]: { version: "2026.6.0", server: { name: "X" }, environment },
    };
    const plain = readState(
      { global_environment_environment: env, global_config_byServer: byServer },
      target.url,
    );
    const wrapped = readState(
      {
        global_environment_environment: { __json__: true, value: JSON.stringify(env) },
        global_config_byServer: { __json__: true, value: JSON.stringify(byServer) },
      },
      target.url,
    );
    expect(plain).toEqual(wrapped);
    expect(plain).toMatchObject({ baseUrl: target.url, configVersion: "2026.6.0" });
  });
});

describe("TLS front", () => {
  it("forwards, logs request metadata, and never logs credentials", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lab-proxy-"));
    const key = join(dir, "key.pem");
    const cert = join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        key,
        "-out",
        cert,
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost",
      ],
      { stdio: "ignore" },
    );
    const upstream = createServer((req, res) => {
      res.writeHead(req.url?.startsWith("/api/config?") ? 200 : 404, {
        "content-type": "application/json",
      });
      res.end("{}");
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
    const logFile = join(dir, "requests.jsonl");
    const proxy = await startProxy({
      listenPort: 0,
      upstreamPort: (upstream.address() as AddressInfo).port,
      cert: readFileSync(cert, "utf8"),
      key: readFileSync(key, "utf8"),
      logFile,
    });
    const port = (proxy.address() as AddressInfo).port;
    try {
      const status = await new Promise<number | string>((resolve) => {
        const r = request(
          `https://localhost:${port}/api/config?access_token=synthetic-query-secret&x=1`,
          {
            ca: readFileSync(cert, "utf8"),
            headers: {
              authorization: "Bearer synthetic-token",
              "bitwarden-client-name": "cli",
              "bitwarden-client-version": "2026.10.1",
            },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          },
        );
        r.on("error", (e) => resolve(e.message));
        r.end();
      });
      expect(status).toBe(200);
      expect(await probe(`https://localhost:${port}/nope`, readFileSync(cert, "utf8"))).toBe(404);
      const log = readLog(logFile);
      expect(log.map((e) => [e.method, e.path, e.query, e.status, e.clientName])).toEqual([
        ["GET", "/api/config", ["access_token", "x"], 200, "cli"],
        ["GET", "/nope", [], 404, null],
      ]);
      const raw = readFileSync(logFile, "utf8");
      expect(raw).not.toContain("synthetic-token");
      expect(raw).not.toContain("synthetic-query-secret");
    } finally {
      proxy.close();
      upstream.close();
    }
  });
});
