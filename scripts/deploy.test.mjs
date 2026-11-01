// SPDX-License-Identifier: AGPL-3.0-or-later
// Tests for scripts/deploy.mjs: pure validators, the rollback gate, and a
// full local rehearsal against a stub wrangler — including an adversarial
// stub that echoes secret material back, proving the output scrubber (and
// the stdin-only transport) keep every value out of stdout/stderr (SI-02).
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  canonicalToken,
  DCODES,
  decideRollback,
  ensureD1,
  extractBookmark,
  generateRoot,
  generateSetupToken,
  groupToken,
  loadExpectedVersion,
  loadPrefix,
  loadPublishedSamples,
  parseArgs,
  stepHealth,
  stripJsonc,
  validateDomain,
  validateRootFormat,
  validateSetupToken,
} from "./deploy.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = dirname(HERE);
const DEPLOY = join(HERE, "deploy.mjs");
const REAL_APP = join(REPO_ROOT, "apps", "server");

const CANARY_TOKEN = "0123456789ABCDEFGHJK"; // 20 Crockford chars, synthetic
const CANARY_ROOT = "abcd1234.abcdefghijklmnopqrstuvwxyz0123456789abcdefg"; // kid + 43-char key

describe("diagnostic codes", () => {
  it("prefix matches the single source of truth in product.ts", () => {
    const product = readFileSync(join(REAL_APP, "src", "product.ts"), "utf8");
    const match = /codePrefix:\s*"([A-Za-z0-9-]+)"/.exec(product);
    assert.ok(match);
    assert.equal(loadPrefix(REAL_APP), match[1]);
  });

  it("every code is documented in docs/troubleshooting.md", () => {
    const doc = readFileSync(join(REPO_ROOT, "docs", "troubleshooting.md"), "utf8");
    const prefix = loadPrefix(REAL_APP);
    for (const code of Object.keys(DCODES)) {
      assert.ok(doc.includes(`${prefix}-${code}`), `${code} missing from troubleshooting.md`);
    }
  });

  it("every expected step has at least one code", () => {
    const steps = new Set(Object.values(DCODES).map((d) => d.step));
    for (const step of [1, 2, 3, 4, 5, 6, 7])
      assert.ok(steps.has(step), `no code for step ${step}`);
  });
});

describe("parseArgs", () => {
  it("defaults to a local full deploy", () => {
    const args = parseArgs([]);
    assert.equal(args.command, "deploy");
    assert.equal(args.target, "local");
  });
  it("parses validate, rollback --to, rotate and ratelimit flags", () => {
    assert.equal(parseArgs(["validate"]).command, "validate");
    const rollback = parseArgs(["--rollback", "--to", "v1", "--target", "remote"]);
    assert.equal(rollback.command, "rollback");
    assert.equal(rollback.rollbackTo, "v1");
    const rotate = parseArgs(["--rotate-secret", "AUTH_KEK"]);
    assert.equal(rotate.command, "rotate");
    assert.equal(rotate.rotateSecret, "AUTH_KEK");
    const rl = parseArgs(["--set-ratelimit", "RL_GLOBAL=abc", "--set-ratelimit", "RL_CLIENT=def"]);
    assert.deepEqual(rl.setRatelimit, { RL_GLOBAL: "abc", RL_CLIENT: "def" });
  });
  it("rejects unknown flags, bad targets and malformed pairs", () => {
    assert.throws(() => parseArgs(["--nope"]), /D106/);
    assert.throws(() => parseArgs(["--target", "prod"]), /D106/);
    assert.throws(() => parseArgs(["--set-ratelimit", "RL_GLOBAL"]), /D202/);
  });
});

describe("validators", () => {
  it("strips JSONC comments but keeps URLs inside strings", () => {
    const parsed = JSON.parse(
      stripJsonc('{\n// comment\n"a": "https://x.test/y", /* block */\n"n": 1\n}'),
    );
    assert.deepEqual(parsed, { a: "https://x.test/y", n: 1 });
  });
  it("validates DOMAIN per target", () => {
    assert.equal(validateDomain("https://vault.test", "remote").origin, "https://vault.test");
    assert.throws(() => validateDomain("http://vault.test", "remote"), /D106/);
    assert.throws(() => validateDomain("https://localhost:8787", "remote"), /D106/);
    assert.throws(() => validateDomain("not a url", "remote"), /D106/);
    assert.equal(validateDomain("http://localhost:8787", "local").domain, "http://localhost:8787");
  });
  it("mirrors the Worker domain rules (no credentials, query, fragment, or deep paths)", () => {
    // Single path segment is the most the Worker accepts (R2 §F).
    assert.equal(
      validateDomain("https://vault.test/vault", "remote").domain,
      "https://vault.test/vault",
    );
    assert.throws(() => validateDomain("https://user:pw@vault.test", "remote"), /D106/);
    assert.throws(() => validateDomain("https://vault.test/?next=1", "remote"), /D106/);
    assert.throws(() => validateDomain("https://vault.test/#frag", "remote"), /D106/);
    assert.throws(() => validateDomain("https://vault.test/a/b", "remote"), /D106/);
    assert.throws(() => validateDomain("https://vault.test/vault/", "remote"), /D106/);
  });
  it("validates root and token formats", () => {
    assert.ok(validateRootFormat(generateRoot()));
    assert.ok(!validateRootFormat("generate-with-command-above"));
    assert.ok(!validateRootFormat("short.key"));
    assert.ok(validateSetupToken(groupToken(generateSetupToken())));
    assert.ok(validateSetupToken("abcd-efgh-ijkl-mnop-qrst".toUpperCase()));
    assert.ok(!validateSetupToken("too-short"));
  });
  it("canonicalizes tokens (case, separators, Crockford O/I/L)", () => {
    assert.equal(canonicalToken("abcd-efgh-ojkl-mnip-qrst"), "ABCDEFGH0JK1MN1PQRST");
    assert.equal(canonicalToken(CANARY_TOKEN).length, 20);
  });
  it("refuses the shipped example values", () => {
    const samples = loadPublishedSamples(REAL_APP);
    assert.ok(samples.has("generate-with-command-above"));
    assert.ok(!validateRootFormat("generate-with-command-above"));
  });
  it("generates unique values in the documented formats", () => {
    const roots = new Set(Array.from({ length: 10 }, generateRoot));
    assert.equal(roots.size, 10);
    for (const root of roots) assert.ok(validateRootFormat(root));
    const tokens = new Set(Array.from({ length: 10 }, generateSetupToken));
    assert.equal(tokens.size, 10);
    for (const token of tokens) assert.ok(validateSetupToken(token));
  });
});

describe("rollback gate", () => {
  const classes = ["AuthRequestHub", "ConnLease", "UserHub"];
  it("allows when the deployed and previous class sets match", () => {
    assert.deepEqual(decideRollback({ deployed: [...classes], target: [...classes] }), {
      ok: true,
    });
  });
  it("refuses across a class migration between the last two deploys", () => {
    // Release N+1 added NewHub and deployed; rolling back now crosses it,
    // even though the config and the latest receipt agree with each other.
    assert.deepEqual(decideRollback({ deployed: [...classes, "NewHub"], target: classes }), {
      ok: false,
      code: "D801",
    });
    assert.deepEqual(decideRollback({ deployed: [], target: classes }), {
      ok: false,
      code: "D801",
    });
  });
  it("refuses with no deploy baseline", () => {
    assert.deepEqual(decideRollback({ deployed: null, target: classes }), {
      ok: false,
      code: "D803",
    });
  });
  it("refuses with no earlier release to return to", () => {
    assert.deepEqual(decideRollback({ deployed: [...classes], target: null }), {
      ok: false,
      code: "D803",
    });
  });
  it("extracts bookmarks from tolerant shapes", () => {
    assert.equal(extractBookmark('{"bookmark":"b1"}'), "b1");
    assert.equal(extractBookmark('{"bookmark_id":"b2"}'), "b2");
    assert.equal(extractBookmark("not json"), null);
  });
});

// --- rehearsal harness -------------------------------------------------------

/** Minimal app-dir fixture: the files deploy.mjs reads, and nothing else. */
function makeFixture() {
  const dir = mkdtempSync(join(tmpdir(), "deploy-fixture-"));
  const copy = (rel) => writeFileSync(join(dir, rel), readFileSync(join(REAL_APP, rel)));
  copy("wrangler.jsonc");
  copy("package.json");
  copy(".dev.vars.example");
  mkdirSync(join(dir, "migrations"), { recursive: true });
  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(join(dir, "src", "services"), { recursive: true });
  for (const name of readdirSync(join(REAL_APP, "migrations"))) {
    copy(`migrations/${name}`);
  }
  copy("src/product.ts");
  copy("src/services/config.ts");
  return dir;
}

/**
 * Stub wrangler: answers every subcommand the script uses. `echoSecrets`
 * makes `secret put` echo the piped value back — the adversarial case that
 * proves output scrubbing (SI-02 canary).
 */
function makeStub(dir, { echoSecrets = false, failSecretPut = false } = {}) {
  const path = join(dir, "wrangler-stub.mjs");
  const putLine = failSecretPut
    ? 'code = 1; out = "auth error";'
    : echoSecrets
      ? 'out = "created " + name + " with: " + stdin;'
      : 'out = "created secret " + name;';
  writeFileSync(
    path,
    [
      "#!/usr/bin/env node",
      'import { readFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      "const has = (...words) => words.every((w) => args.includes(w));",
      'let out = "", code = 0;',
      'if (args.includes("--version")) out = "4.156.0";',
      'else if (has("secret", "list")) out = \'[{"name":"OTHER_SECRET"}]\';',
      'else if (has("secret", "put")) {',
      '  const name = args[args.indexOf("put") + 1];',
      '  const stdin = readFileSync(0, "utf8").trim();',
      `  ${putLine}`,
      "}",
      'else if (has("d1", "list")) out = \'[{"uuid":"stub-uuid-9","name":"other-db"}]\';',
      'else if (has("d1", "create")) out = \'{"uuid":"stub-uuid-1","name":"created-db"}\';',
      'else if (has("d1", "execute")) out = \'[{"results":[{"schema_version":1}]}]\';',
      'else if (has("time-travel", "info")) out = \'{"bookmark":"stub-bookmark-1"}\';',
      'else if (has("d1", "migrations", "apply")) out = "applied";',
      'else if (args.includes("deploy") && args.includes("--dry-run")) out = "dry-run ok";',
      'else if (args.includes("deploy")) out = "Deployed to https://osv-test.invalid";',
      'else if (args.includes("whoami")) out = \'{"account_id":"stub"}\';',
      'else if (has("workflows", "trigger")) out = \'{"id":"stub-instance"}\';',
      'else if (args.includes("rollback")) out = "rolled back";',
      'else { code = 1; out = "unknown: " + args.join(" "); }',
      'process.stdout.write(out + "\\n");',
      "process.exit(code);",
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  return path;
}

function runDeploy(fixture, stub, cliArgs, env = {}, stdin = null) {
  return spawnSync("node", [DEPLOY, ...cliArgs, "--app-dir", fixture], {
    encoding: "utf8",
    input: stdin,
    env: {
      ...process.env,
      CI: "",
      ENV: "",
      ADMIN_SETUP_TOKEN: "",
      GITHUB_STEP_SUMMARY: "",
      WRANGLER_BIN: stub,
      ...env,
    },
  });
}

describe("local rehearsal", () => {
  it("validate is read-only and green", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, ["validate"]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      assert.match(result.stdout, /Validation clean/);
      assert.ok(!existsSync(join(fixture, ".dev.vars")), "validate must not write secrets");
      assert.ok(!existsSync(join(fixture, ".deploy")), "validate must not write receipts");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("ENV=dev is refused for remote before anything runs", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, ["validate", "--target", "remote"], { ENV: "dev" });
      assert.notEqual(result.status, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /D104/);
      assert.ok(!existsSync(join(fixture, ".deploy")), "failed validate must not write receipts");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("full local flow generates secrets, writes a receipt, and leaks nothing", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture, { echoSecrets: true });
      const result = runDeploy(fixture, stub, [], { ADMIN_SETUP_TOKEN: CANARY_TOKEN });
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      const output = `${result.stdout}\n${result.stderr}`;
      assert.match(output, /Deploy complete/);
      // The canary token never appears, even though the stub echoed
      // secret material back at us.
      assert.ok(!output.includes(CANARY_TOKEN), "canary token leaked");
      const devVars = readFileSync(join(fixture, ".dev.vars"), "utf8");
      const generated = devVars.split("\n").filter((l) => l.includes("="));
      assert.ok(generated.length >= 4, "expected generated secrets in .dev.vars");
      for (const line of generated) {
        const value = line.split("=").slice(1).join("=");
        if (value)
          assert.ok(!output.includes(value), `generated value leaked: ${line.split("=")[0]}`);
      }
      // Secret names are fine to print; values are not.
      assert.match(output, /JWT_KEY_WRAP: generated/);
      const receipt = JSON.parse(
        readFileSync(join(fixture, ".deploy", "receipts", "latest.json"), "utf8"),
      );
      assert.equal(receipt.outcome, "success");
      assert.equal(receipt.target, "local");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("CI refuses setup-token generation (D304)", () => {
    const fixture = makeFixture();
    try {
      // Seed only .dev.vars roots so the run reaches the token step with no TTY.
      writeFileSync(
        join(fixture, ".dev.vars"),
        `JWT_KEY_WRAP=${CANARY_ROOT}\nAUTH_KEK=${CANARY_ROOT}\nPRELOGIN_KEY=${CANARY_ROOT}\n`,
      );
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, [], { CI: "true" });
      assert.notEqual(result.status, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /D304/);
      assert.ok(!`${result.stdout}\n${result.stderr}`.includes(CANARY_ROOT));
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("rollback refuses when the last deploy crossed a class migration", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      mkdirSync(join(fixture, ".deploy", "receipts"), { recursive: true });
      // previous release {A,B}, latest release added NewHub: any rollback
      // now would cross that migration, even though the config matches latest.
      writeFileSync(
        join(fixture, ".deploy", "receipts", "previous.json"),
        JSON.stringify({ at: "t0", target: "local", doClasses: ["UserHub"] }),
      );
      writeFileSync(
        join(fixture, ".deploy", "receipts", "latest.json"),
        JSON.stringify({ at: "t1", target: "local", doClasses: ["NewHub", "UserHub"] }),
      );
      const refused = runDeploy(fixture, stub, ["--rollback"]);
      assert.notEqual(refused.status, 0);
      assert.match(`${refused.stdout}\n${refused.stderr}`, /D801/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("rollback proceeds when the last deploy added no classes", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      mkdirSync(join(fixture, ".deploy", "receipts"), { recursive: true });
      const receipt = {
        at: "t",
        target: "local",
        doClasses: ["AuthRequestHub", "ConnLease", "UserHub"],
        bookmark: "b1",
      };
      writeFileSync(join(fixture, ".deploy", "receipts", "previous.json"), JSON.stringify(receipt));
      writeFileSync(join(fixture, ".deploy", "receipts", "latest.json"), JSON.stringify(receipt));
      const allowed = runDeploy(fixture, stub, ["--rollback"]);
      assert.equal(allowed.status, 0, `${allowed.stdout}\n${allowed.stderr}`);
      assert.match(allowed.stdout, /would run `wrangler rollback`/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("rollback with no receipt fails closed (D803)", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, ["--rollback"]);
      assert.notEqual(result.status, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /D803/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("rollback --to with no receipt proceeds with an unverified-gate warning", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, ["--rollback", "--to", "v1"]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      assert.match(`${result.stdout}\n${result.stderr}`, /could not be verified/i);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("a failed deploy keeps the last successful receipt as the rollback baseline", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      mkdirSync(join(fixture, ".deploy", "receipts"), { recursive: true });
      const good = {
        at: "t0",
        target: "local",
        outcome: "success",
        doClasses: ["AuthRequestHub", "ConnLease", "UserHub"],
      };
      writeFileSync(join(fixture, ".deploy", "receipts", "latest.json"), JSON.stringify(good));
      // Break validation (bad DOMAIN) so the full run fails at step 1.
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace("localhost", "not a url %%"),
      );
      const failed = runDeploy(fixture, stub, []);
      assert.notEqual(failed.status, 0);
      assert.equal(
        JSON.parse(readFileSync(join(fixture, ".deploy", "receipts", "latest.json"), "utf8"))
          .outcome,
        "success",
        "failed run must not overwrite the rollback baseline",
      );
      const names = readdirSync(join(fixture, ".deploy", "receipts"));
      assert.ok(
        names.some((n) => n.endsWith("-failed.json")),
        "failed run leaves a diagnostic file",
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("remote validate honours --set-ratelimit overlays without touching the repo file", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      const before = readFileSync(join(fixture, "wrangler.jsonc"), "utf8");
      const result = runDeploy(fixture, stub, [
        "validate",
        "--target",
        "remote",
        "--set-ratelimit",
        "RL_GLOBAL=rl-1",
        "--set-ratelimit",
        "RL_CLIENT=rl-2",
      ]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      assert.equal(readFileSync(join(fixture, "wrangler.jsonc"), "utf8"), before);
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      const ids = Object.fromEntries(overlay.ratelimits.map((r) => [r.name, r.namespace_id]));
      assert.deepEqual(ids, { RL_GLOBAL: "rl-1", RL_CLIENT: "rl-2" });
      // wrangler resolves main/migrations_dir relative to the --config file,
      // so the overlay must pin them absolute (else every remote run fails).
      assert.ok(overlay.main.startsWith("/"), `overlay main not absolute: ${overlay.main}`);
      assert.ok(overlay.main.endsWith("src/index.ts"), `overlay main drifted: ${overlay.main}`);
      for (const db of overlay.d1_databases ?? []) {
        assert.ok(
          (db.migrations_dir ?? "").startsWith("/"),
          `overlay migrations_dir not absolute: ${db.migrations_dir}`,
        );
      }
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("remote rehearsal", () => {
  it("runs steps 1-6 against the stub, scrubs echoed secrets, then maps health failure to D701", () => {
    const fixture = makeFixture();
    try {
      // Remote runs need an https DOMAIN and provisioned RL namespaces.
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      const stub = makeStub(fixture, { echoSecrets: true });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=rl-1",
          "--set-ratelimit",
          "RL_CLIENT=rl-2",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.notEqual(result.status, 0, output);
      assert.match(output, /D701/, output);
      // The stub echoed every piped secret back; none may reach output.
      assert.ok(!output.includes(CANARY_TOKEN), "canary token leaked");
      assert.match(output, /Time Travel bookmark: stub-bookmark-1/);
      assert.match(output, /Deploy complete|D701/);
      // A failed run leaves a diagnostic file but must not invent a
      // rollback baseline: latest.json is only ever a successful deploy.
      assert.ok(
        !existsSync(join(fixture, ".deploy", "receipts", "latest.json")),
        "failed run must not write latest.json",
      );
      const names = readdirSync(join(fixture, ".deploy", "receipts"));
      const failed = names.find((n) => n.endsWith("-failed.json"));
      assert.ok(failed, "failed run leaves a diagnostic receipt file");
      const receipt = JSON.parse(
        readFileSync(join(fixture, ".deploy", "receipts", failed), "utf8"),
      );
      assert.equal(receipt.outcome, "failed");
      assert.equal(receipt.bookmark, "stub-bookmark-1");
      // Step 2 pinned the stub-created D1 id into the overlay for the later steps.
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      assert.equal(overlay.d1_databases[0].database_id, "stub-uuid-1");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("D1 provisioning (step 2, remote only)", () => {
  it("creates the database when absent and pins its id in the overlay", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const ctx = {
        wrangler: stub,
        appDir: fixture,
        target: "remote",
        configPath: join(fixture, "wrangler.jsonc"),
      };
      const id = ensureD1(ctx);
      assert.equal(id, "stub-uuid-1");
      const overlay = JSON.parse(readFileSync(ctx.configPath, "utf8"));
      assert.equal(overlay.d1_databases[0].database_id, "stub-uuid-1");
      assert.ok(overlay.main.startsWith("/"), "overlay keeps absolute main");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("loads the expected release version from the server source", () => {
    assert.match(loadExpectedVersion(REAL_APP), /^\d+\.\d+\.\d+$/);
    assert.equal(loadExpectedVersion("/nonexistent-dir"), null);
  });
});

describe("secret rotation", () => {
  it("local rotation writes .dev.vars and never calls secret put", () => {
    const fixture = makeFixture();
    try {
      // The stub fails every `secret put`: a local rotation must succeed
      // without touching the remote secret.
      const stub = makeStub(fixture, { failSecretPut: true });
      const result = runDeploy(fixture, stub, ["--rotate-secret", "JWT_KEY_WRAP"]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      const devVars = readFileSync(join(fixture, ".dev.vars"), "utf8");
      const value = /^JWT_KEY_WRAP=(.+)$/m.exec(devVars)?.[1];
      assert.ok(value && validateRootFormat(value), "rotated root in .dev.vars");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("canonical-token scrubbing", () => {
  it("a non-canonical piped token never leaks in canonical form", () => {
    const fixture = makeFixture();
    try {
      // Lowercase with spaces: the script canonicalizes before piping, so the
      // adversarial echo returns the canonical form — it must still be scrubbed.
      const raw = "0123 4567 89ab cdef ghjk";
      const stub = makeStub(fixture, { echoSecrets: true });
      const result = runDeploy(fixture, stub, [], { ADMIN_SETUP_TOKEN: raw });
      const output = `${result.stdout}\n${result.stderr}`;
      assert.equal(result.status, 0, output);
      assert.ok(!output.includes("0123456789ABCDEFGHJK"), "canonical token leaked");
      assert.ok(!output.includes(raw), "raw token leaked");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("health check", () => {
  it("passes against a serving worker and reports the config version", async () => {
    const server = createServer((req, res) => {
      if (req.url === "/alive") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      } else if (req.url === "/api/config") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"version":"2026.6.0"}');
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const port = server.address().port;
      const ctx = {
        deployedUrl: `http://127.0.0.1:${port}`,
        domain: { domain: `http://127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}` },
        healthRetries: 2,
        health: null,
      };
      await stepHealth(ctx);
      assert.equal(ctx.health, "ok");
    } finally {
      server.close();
    }
  });

  it("rejects a stale worker reporting an older version (D702)", async () => {
    const server = createServer((req, res) => {
      if (req.url === "/alive") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      } else if (req.url === "/api/config") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"version":"2000.1.0"}');
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const port = server.address().port;
      const ctx = {
        deployedUrl: `http://127.0.0.1:${port}`,
        domain: { domain: `http://127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}` },
        healthRetries: 1,
        health: null,
        expectedVersion: "2026.6.0",
      };
      await assert.rejects(() => stepHealth(ctx), /D702/);
    } finally {
      server.close();
    }
  });

  it("maps an unreachable worker to D701", async () => {
    const ctx = {
      deployedUrl: "https://osv-test.invalid",
      domain: { domain: "https://osv-test.invalid", origin: "https://osv-test.invalid" },
      healthRetries: 1,
      health: null,
    };
    await assert.rejects(() => stepHealth(ctx), /D701/);
  });
});

describe("external generators stay aligned", () => {
  it("docker/gen-secrets.mjs output passes this script's validators", () => {
    const dir = mkdtempSync(join(tmpdir(), "gen-secrets-"));
    try {
      const target = join(dir, "dev-secrets.env");
      execFileSync("node", [join(REPO_ROOT, "docker", "gen-secrets.mjs"), target], {
        encoding: "utf8",
      });
      const values = Object.fromEntries(
        readFileSync(target, "utf8")
          .split("\n")
          .filter((l) => l.includes("="))
          .map((l) => {
            const [name, value] = l.split("=");
            return [name, value];
          }),
      );
      for (const name of ["JWT_KEY_WRAP", "AUTH_KEK", "PRELOGIN_KEY"]) {
        assert.ok(validateRootFormat(values[name]), `${name} format drifted`);
      }
      assert.ok(validateSetupToken(values.ADMIN_SETUP_TOKEN), "token format drifted");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
