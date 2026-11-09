// SPDX-License-Identifier: AGPL-3.0-or-later
// Native pnpm enforcement regression (Actions only). Drives the real pnpm binary on PATH
// against a synthetic loopback npm registry serving inert packages we generate here, and
// proves with minimumReleaseAge 4320 that a young version is not resolved and with
// ignoreScripts true that lifecycle hooks do not run. Nothing leaves the machine.
//
// Limitations: it tests the pnpm that PATH provides (asserted to be 10.34.9), not the
// repo's own pnpm-workspace.yaml; a settings drift there is the supply-chain guard's job.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";

const PNPM = "10.34.9";
const HOUR = 3600_000;
let root; // temp dir holding home, store, projects and tarballs
let server;
let registry; // http://127.0.0.1:<port>/
let projects = 0;

/** Async child (a sync one would block the registry in this same process); bounded. */
const run = (cmd, args, opts = {}) =>
  new Promise((resolve) =>
    execFile(
      cmd,
      args,
      { timeout: 120_000, maxBuffer: 8 << 20, ...opts },
      (error, stdout, stderr) =>
        resolve({ code: error ? (error.code ?? 1) : 0, out: `${stdout}${stderr}` }),
    ),
  );

/** Minimal environment: no parent credentials, no npm_config or pnpm env overrides. */
const cleanEnv = () => ({
  PATH: process.env.PATH,
  HOME: join(root, "home"),
  XDG_CONFIG_HOME: join(root, "home", "config"),
  XDG_CACHE_HOME: join(root, "home", "cache"),
  XDG_DATA_HOME: join(root, "home", "data"),
  XDG_STATE_HOME: join(root, "home", "state"),
  npm_config_userconfig: join(root, "home", "npmrc"),
  CI: "true",
});

const hookFor = (marker) =>
  `node -e "require('fs').writeFileSync(${JSON.stringify(marker).replaceAll('"', "'")}, 'ran')"`;

/** Builds package-<version>.tgz with a postinstall hook that would write `marker`. */
async function makeTarball(version, marker) {
  const dir = join(root, `pkg-${version}`);
  await mkdir(join(dir, "package"), { recursive: true });
  const manifest = { name: "inert-dep", version, scripts: { postinstall: hookFor(marker) } };
  await writeFile(join(dir, "package", "package.json"), JSON.stringify(manifest));
  const file = join(root, `inert-dep-${version}.tgz`);
  const r = await run("tar", ["-czf", file, "-C", dir, "package"]);
  assert.equal(r.code, 0, r.out);
  return readFile(file);
}

before(async () => {
  root = await mkdtemp(join(tmpdir(), "osv-native-policy-"));
  await mkdir(join(root, "home"), { recursive: true });
  const now = Date.now();
  const marker = join(root, "dep-marker");
  const tarballs = {
    "1.0.0": await makeTarball("1.0.0", marker),
    "1.1.0": await makeTarball("1.1.0", marker),
  };
  const published = { "1.0.0": new Date(now - 10 * 24 * HOUR), "1.1.0": new Date(now - HOUR) };
  server = createServer((req, res) => {
    const m = /^\/inert-dep\/-\/inert-dep-(\d\.\d\.\d)\.tgz$/.exec(req.url);
    if (m && tarballs[m[1]]) return res.end(tarballs[m[1]]);
    if (req.url !== "/inert-dep") return res.writeHead(404).end("{}");
    const versions = Object.fromEntries(
      Object.entries(tarballs).map(([v, tgz]) => [
        v,
        {
          name: "inert-dep",
          version: v,
          dist: {
            tarball: `${registry}inert-dep/-/inert-dep-${v}.tgz`,
            integrity: `sha512-${createHash("sha512").update(tgz).digest("base64")}`,
            shasum: createHash("sha1").update(tgz).digest("hex"),
          },
        },
      ]),
    );
    const time = Object.fromEntries(
      Object.entries(published).map(([v, d]) => [v, d.toISOString()]),
    );
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({ name: "inert-dep", "dist-tags": { latest: "1.1.0" }, versions, time }),
    );
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  registry = `http://127.0.0.1:${server.address().port}/`;
});

after(async () => {
  await new Promise((r) => (server ? server.close(r) : r()));
  if (root) await rm(root, { recursive: true, force: true });
});

/** A fresh project with the policy under test; returns helpers bound to it. */
async function project({ deps = {}, rootHook = false, ignoreScripts = true }) {
  const dir = join(root, `project-${projects++}`);
  await mkdir(dir, { recursive: true });
  const marker = join(dir, "root-marker");
  const pkg = { name: "fixture", version: "1.0.0", dependencies: deps };
  if (rootHook) pkg.scripts = { postinstall: hookFor(marker) };
  await writeFile(join(dir, "package.json"), JSON.stringify(pkg));
  await writeFile(
    join(dir, "pnpm-workspace.yaml"),
    `minimumReleaseAge: 4320\nignoreScripts: ${ignoreScripts}\nstrictDepBuilds: true\nonlyBuiltDependencies: []\n`,
  );
  const install = (...extra) =>
    run("pnpm", ["install", "--registry", registry, "--store-dir", join(root, "store"), ...extra], {
      cwd: dir,
      env: cleanEnv(),
    });
  return { dir, marker, install };
}

describe("native pnpm policy", () => {
  it("runs the pinned pnpm", async () => {
    const r = await run("pnpm", ["--version"], { env: cleanEnv() });
    assert.equal(r.out.trim(), PNPM, r.out);
  });

  it("resolves the old version and excludes the young one from the lock", async () => {
    const p = await project({ deps: { "inert-dep": "^1.0.0" } });
    const r = await p.install("--no-frozen-lockfile");
    assert.equal(r.code, 0, r.out);
    const lock = readFileSync(join(p.dir, "pnpm-lock.yaml"), "utf8");
    assert.match(lock, /inert-dep@1\.0\.0/);
    assert.doesNotMatch(lock, /1\.1\.0/);
  });

  it("refuses to resolve a version younger than the minimum age", async () => {
    const p = await project({ deps: { "inert-dep": "1.1.0" } });
    const r = await p.install("--no-frozen-lockfile");
    assert.notEqual(r.code, 0, r.out);
    assert.ok(!existsSync(join(p.dir, "node_modules", "inert-dep")), r.out);
  });

  it("does not run the dependency hook, on a fresh or a frozen clean install", async () => {
    const p = await project({ deps: { "inert-dep": "^1.0.0" } });
    const depMarker = join(root, "dep-marker");
    const fresh = await p.install("--no-frozen-lockfile");
    assert.equal(fresh.code, 0, fresh.out);
    assert.ok(
      existsSync(join(p.dir, "node_modules", "inert-dep", "package.json")),
      "dep installed",
    );
    assert.ok(!existsSync(depMarker), "dependency postinstall ran");
    await rm(join(p.dir, "node_modules"), { recursive: true, force: true });
    const frozen = await p.install("--frozen-lockfile");
    assert.equal(frozen.code, 0, frozen.out);
    assert.ok(
      existsSync(join(p.dir, "node_modules", "inert-dep", "package.json")),
      "dep reinstalled",
    );
    assert.ok(!existsSync(depMarker), "dependency postinstall ran on frozen install");
  });

  it("does not run the root hook, while the same hook runs when ignoreScripts is off", async () => {
    const off = await project({ rootHook: true, ignoreScripts: true });
    const r = await off.install("--no-frozen-lockfile");
    assert.equal(r.code, 0, r.out);
    assert.ok(!existsSync(off.marker), "root postinstall ran despite ignoreScripts");
    const control = await project({ rootHook: true, ignoreScripts: false });
    const c = await control.install("--no-frozen-lockfile");
    assert.equal(c.code, 0, c.out);
    assert.ok(existsSync(control.marker), "control: the hook should run when scripts are enabled");
  });
});
