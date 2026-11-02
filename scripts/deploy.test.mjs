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
  collectMigratedClasses,
  DCODES,
  decideRollback,
  effectiveDomain,
  effectiveRatelimits,
  ensureD1,
  excerpt,
  extractBookmark,
  extractD1Id,
  extractDeployedUrl,
  generateRoot,
  generateSetupToken,
  groupToken,
  isWorkerNotFound,
  loadExpectedVersion,
  loadPrefix,
  loadPublishedSamples,
  migrationTags,
  parseArgs,
  protect,
  readLatestReceipt,
  readPreviousReceipt,
  stepHealth,
  stripJsonc,
  tailExcerpt,
  validateDomain,
  validateRatelimitId,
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
    const rl = parseArgs([
      "--set-ratelimit",
      "RL_GLOBAL=731001",
      "--set-ratelimit",
      "RL_CLIENT=731002",
    ]);
    assert.deepEqual(rl.setRatelimit, { RL_GLOBAL: "731001", RL_CLIENT: "731002" });
    const withDomain = parseArgs([
      "--target",
      "remote",
      "--set-domain",
      "https://osv-test.invalid",
    ]);
    assert.equal(withDomain.setDomain, "https://osv-test.invalid");
  });
  it("rejects unknown flags, bad targets and malformed pairs", () => {
    assert.throws(() => parseArgs(["--nope"]), /D106/);
    assert.throws(() => parseArgs(["--target", "prod"]), /D106/);
    assert.throws(() => parseArgs(["--set-ratelimit", "RL_GLOBAL"]), /D202/);
  });
  it("rejects non-integer rate-limit namespace ids", () => {
    // Namespace ids are chosen positive integers (^[1-9][0-9]{0,9}$): there
    // is no provisioning step, so anything else fails closed with D202.
    assert.ok(validateRatelimitId("731001"));
    assert.ok(validateRatelimitId("1"));
    assert.ok(!validateRatelimitId("unprovisioned"));
    assert.ok(!validateRatelimitId("rl-1"));
    assert.ok(!validateRatelimitId("0"));
    assert.ok(!validateRatelimitId("007"));
    assert.ok(!validateRatelimitId(""));
    assert.throws(() => parseArgs(["--set-ratelimit", "RL_GLOBAL=rl-1"]), /D202/);
    assert.throws(() => parseArgs(["--set-ratelimit", "RL_GLOBAL=unprovisioned"]), /D202/);
    assert.throws(() => effectiveRatelimits({ RL_GLOBAL: "abc" }), /D202/);
    assert.deepEqual(effectiveRatelimits({}), {});
  });
  it("overrides DOMAIN from the flag or env, flag wins", () => {
    const saved = process.env.DOMAIN;
    try {
      delete process.env.DOMAIN;
      assert.equal(effectiveDomain(null, "remote"), null);
      process.env.DOMAIN = "https://env.invalid";
      assert.equal(effectiveDomain(null, "remote"), "https://env.invalid");
      assert.equal(effectiveDomain("https://flag.invalid", "remote"), "https://flag.invalid");
      assert.throws(() => effectiveDomain("http://localhost:8787", "remote"), /D106/);
      assert.throws(() => effectiveDomain("not a url", "remote"), /D106/);
      assert.equal(effectiveDomain("http://localhost:8787", "local"), "http://localhost:8787");
    } finally {
      if (saved === undefined) delete process.env.DOMAIN;
      else process.env.DOMAIN = saved;
    }
  });
  it("rejects bad --set-domain origins at parse time", () => {
    assert.throws(
      () => parseArgs(["--target", "remote", "--set-domain", "http://localhost:8787"]),
      /D106/,
    );
    assert.throws(() => parseArgs(["--target", "remote", "--set-domain", "not a url"]), /D106/);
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
  it("allows when the deployed and previous tag histories match", () => {
    assert.deepEqual(
      decideRollback({
        deployedTags: ["v1", "v2"],
        targetTags: ["v1", "v2"],
        deployedClasses: [...classes],
        targetClasses: [...classes],
      }),
      { ok: true },
    );
  });
  it("refuses when a migration tag was added between the last two deploys", () => {
    // Release N+1 added NewHub and deployed; rolling back now crosses it,
    // even though the config and the latest receipt agree with each other.
    assert.deepEqual(
      decideRollback({
        deployedTags: ["v1", "v2"],
        targetTags: ["v1"],
        deployedClasses: [...classes, "NewHub"],
        targetClasses: classes,
      }),
      { ok: false, code: "D801" },
    );
  });
  it("refuses on tag drift even when the class sets are identical", () => {
    // A delete-plus-add (or rename) can leave the same class names while the
    // migration history differs: tags — not names — decide.
    assert.deepEqual(
      decideRollback({
        deployedTags: ["v1", "v2"],
        targetTags: ["v1"],
        deployedClasses: [...classes],
        targetClasses: [...classes],
      }),
      { ok: false, code: "D801" },
    );
  });
  it("refuses via the class backstop when tags match but classes differ", () => {
    assert.deepEqual(
      decideRollback({
        deployedTags: ["v1"],
        targetTags: ["v1"],
        deployedClasses: [...classes, "NewHub"],
        targetClasses: classes,
      }),
      { ok: false, code: "D801" },
    );
  });
  it("fails closed when either migration history is unavailable", () => {
    assert.deepEqual(decideRollback({ deployedTags: null, targetTags: ["v1"] }), {
      ok: false,
      code: "D803",
    });
    assert.deepEqual(decideRollback({ deployedTags: ["v1"], targetTags: null }), {
      ok: false,
      code: "D803",
    });
    assert.deepEqual(decideRollback({ deployedTags: ["v1"] }), {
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

describe("migration tags and classes", () => {
  it("records the ordered tag list, skipping malformed entries", () => {
    assert.deepEqual(migrationTags({ migrations: [{ tag: "v1" }, { tag: "v2" }] }), ["v1", "v2"]);
    assert.deepEqual(migrationTags({ migrations: [{ tag: "v1" }, {}, { tag: 7 }] }), ["v1"]);
    assert.deepEqual(migrationTags({}), []);
    assert.deepEqual(migrationTags(null), []);
  });
  it("collects classes from every migration kind", () => {
    const collected = collectMigratedClasses({
      migrations: [
        {
          tag: "v2",
          new_classes: ["PlainHub"],
          new_sqlite_classes: ["UserHub"],
          renamed_classes: [{ from: "OldHub", to: "NewHub" }],
          deleted_classes: ["GoneHub"],
        },
      ],
    });
    assert.ok(collected.has("PlainHub"), "new_classes covered");
    assert.ok(collected.has("UserHub"), "new_sqlite_classes covered");
    assert.ok(collected.has("NewHub"), "rename target covered");
    assert.ok(!collected.has("OldHub"), "rename source is not a live class");
    assert.ok(!collected.has("GoneHub"), "deleted classes are not live classes");
  });
  it("drops classes deleted or renamed away in a later migration", () => {
    const collected = collectMigratedClasses({
      migrations: [
        { tag: "v1", new_sqlite_classes: ["DoomedHub", "RenamedHub"] },
        {
          tag: "v2",
          renamed_classes: [{ from: "RenamedHub", to: "FreshHub" }],
          deleted_classes: ["DoomedHub"],
        },
      ],
    });
    assert.ok(!collected.has("DoomedHub"), "deleted class removed");
    assert.ok(!collected.has("RenamedHub"), "rename source removed");
    assert.ok(collected.has("FreshHub"), "rename target kept");
  });
});

describe("scrub-then-truncate", () => {
  it("never leaks a secret split by truncation", () => {
    const secret = "s3cret-VALUE-0123456789abcdef";
    protect(secret);
    // Cutting the raw text first would leave "s3cret-VA" unredacted.
    const cut = excerpt(`prefix ${secret} suffix`, 30);
    assert.ok(!cut.includes(secret.slice(0, 10)), `leaked prefix in: ${cut}`);
    assert.match(cut, /\[redacted\]/);
    // Even when truncation cuts into the marker itself, no secret remains.
    const tiny = excerpt(`prefix ${secret} suffix`, 14);
    assert.ok(!tiny.includes(secret.slice(0, 10)), `leaked prefix in: ${tiny}`);
    const tail = tailExcerpt(`line1\nline2 ${secret} end`, 1, 20);
    assert.ok(!tail.includes(secret.slice(0, 10)), `leaked prefix in: ${tail}`);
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
function makeStub(
  dir,
  {
    echoSecrets = false,
    failSecretPut = false,
    d1CreateNoId = false,
    d1RelistFindsDb = false,
    d1RelistIdField = false,
    secretListMissingWorker = false,
    secretListAuthError = false,
    remoteSchemaVersion = 1,
    failMigrate = false,
    failTimeTravel = false,
  } = {},
) {
  const path = join(dir, "wrangler-stub.mjs");
  const putLine = failSecretPut
    ? 'code = 1; out = "auth error";'
    : echoSecrets
      ? 'out = "created " + name + " with: " + stdin;'
      : 'out = "created secret " + name;';
  // Marker the create handler drops so a later `d1 list` can observe the new
  // database — models the real account state for the relist-fallback test.
  const d1Marker = JSON.stringify(join(dir, ".d1created"));
  // Pinned wrangler 4.156.0 `d1 create` has no `--json` flag: it prints
  // human-readable text plus a config snippet embedding `database_id`.
  const d1CreateLine = d1CreateNoId
    ? `else if (has("d1", "create")) { out = "Created your new D1 database."; writeFileSync(${d1Marker}, "1"); }`
    : `else if (has("d1", "create")) { out = "Created your new D1 database.\\n\\"database_id\\": \\"stub-uuid-1\\""; writeFileSync(${d1Marker}, "1"); }`;
  const d1RelistHit = d1RelistIdField
    ? '[{"id":"stub-id-3","name":"osv-server-db"}]'
    : '[{"uuid":"stub-uuid-2","name":"osv-server-db"}]';
  const d1ListLine = d1RelistFindsDb
    ? `else if (has("d1", "list")) out = existsSync(${d1Marker}) ? '${d1RelistHit}' : '[{"uuid":"stub-uuid-9","name":"other-db"}]';`
    : 'else if (has("d1", "list")) out = \'[{"uuid":"stub-uuid-9","name":"other-db"}]\';';
  // First-deploy ordering: the first `secret list` on a fresh account fails
  // because the Worker does not exist yet; later lists succeed. Marker-gated
  // like the D1 create marker so a retry observes the created Worker.
  const secretListMarker = JSON.stringify(join(dir, ".secretlisted"));
  const secretListLine = secretListAuthError
    ? 'else if (has("secret", "list")) { code = 1; out = "Authentication error"; }'
    : secretListMissingWorker
      ? `else if (has("secret", "list")) { if (!existsSync(${secretListMarker})) { writeFileSync(${secretListMarker}, "1"); code = 1; out = "Worker \\"osv-server\\" not found. If this is a new Worker, run \`wrangler deploy\` first to create it."; } else { out = '[{"name":"OTHER_SECRET"}]'; } }`
      : 'else if (has("secret", "list")) out = \'[{"name":"OTHER_SECRET"}]\';';
  // Marker a real (non-dry-run) deploy ran — proves the step-3 create deploy
  // fires on Worker-not-found and never fires on auth failures.
  const deployMarker = JSON.stringify(join(dir, ".deploycreated"));
  writeFileSync(
    path,
    [
      "#!/usr/bin/env node",
      'import { existsSync, readFileSync, writeFileSync } from "node:fs";',
      "const args = process.argv.slice(2);",
      "const has = (...words) => words.every((w) => args.includes(w));",
      'let out = "", code = 0;',
      'if (args.includes("--version")) out = "4.156.0";',
      secretListLine,
      'else if (has("secret", "put")) {',
      '  const name = args[args.indexOf("put") + 1];',
      '  const stdin = readFileSync(0, "utf8").trim();',
      `  ${putLine}`,
      "}",
      d1ListLine,
      d1CreateLine,
      `else if (has("d1", "execute")) out = '[{"results":[{"schema_version":${remoteSchemaVersion}}]}]';`,
      failTimeTravel
        ? 'else if (has("time-travel", "info")) { code = 1; out = "time travel unavailable"; }'
        : 'else if (has("time-travel", "info")) out = \'{"bookmark":"stub-bookmark-1"}\';',
      failMigrate
        ? 'else if (has("d1", "migrations", "apply")) { code = 1; out = "migration failed"; }'
        : 'else if (has("d1", "migrations", "apply")) out = "applied";',
      'else if (args.includes("deploy") && args.includes("--dry-run")) out = "dry-run ok";',
      `else if (args.includes("deploy")) { writeFileSync(${deployMarker}, "1"); out = "Deployed to https://osv-test.invalid"; }`,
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
  // The Actions summary is part of CI output (R6 N4): point it at a temp
  // file so the canary tests can prove no secret reaches it either.
  const summaryFile = join(fixture, "step-summary.md");
  if (!existsSync(summaryFile)) writeFileSync(summaryFile, "");
  return spawnSync("node", [DEPLOY, ...cliArgs, "--app-dir", fixture], {
    encoding: "utf8",
    input: stdin,
    env: {
      ...process.env,
      CI: "",
      ENV: "",
      ADMIN_SETUP_TOKEN: "",
      DOMAIN: "",
      GITHUB_STEP_SUMMARY: summaryFile,
      WRANGLER_BIN: stub,
      ...env,
    },
  });
}

/** Piped and generated values must reach neither the console nor the summary. */
function assertNoLeak(fixture, output, secrets) {
  const summary = readFileSync(join(fixture, "step-summary.md"), "utf8");
  for (const secret of secrets.filter(Boolean)) {
    assert.ok(!output.includes(secret), "secret value leaked to console output");
    assert.ok(!summary.includes(secret), "secret value leaked to the Actions summary");
  }
  return summary;
}

function writeReceiptFile(fixture, target, name, receipt) {
  mkdirSync(join(fixture, ".deploy", "receipts"), { recursive: true });
  writeFileSync(
    join(fixture, ".deploy", "receipts", `${name}-${target}.json`),
    JSON.stringify({ target, ...receipt }),
  );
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
      const devVars = readFileSync(join(fixture, ".dev.vars"), "utf8");
      const generated = devVars.split("\n").filter((l) => l.includes("="));
      assert.ok(generated.length >= 4, "expected generated secrets in .dev.vars");
      // The canary token and every generated value stay out of the console
      // and the Actions summary, even though the stub echoed secret
      // material back at us.
      const values = generated.map((l) => l.split("=").slice(1).join("="));
      const summary = assertNoLeak(fixture, output, [CANARY_TOKEN, ...values]);
      // Secret names are fine to print; values are not.
      assert.match(output, /JWT_KEY_WRAP: generated/);
      assert.match(summary, /secret names only/);
      const receipt = JSON.parse(
        readFileSync(join(fixture, ".deploy", "receipts", "latest-local.json"), "utf8"),
      );
      assert.equal(receipt.outcome, "success");
      assert.equal(receipt.target, "local");
      assert.deepEqual(receipt.migrationTags, ["v1"]);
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

  it("rollback refuses when the last deploy crossed a migration", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      // previous release [v1], latest release added the v2 migration: any
      // rollback now would cross it, even though the config matches latest.
      writeReceiptFile(fixture, "local", "previous", {
        at: "t0",
        migrationTags: ["v1"],
        doClasses: ["UserHub"],
      });
      writeReceiptFile(fixture, "local", "latest", {
        at: "t1",
        migrationTags: ["v1", "v2"],
        doClasses: ["NewHub", "UserHub"],
      });
      const refused = runDeploy(fixture, stub, ["--rollback"]);
      assert.notEqual(refused.status, 0);
      assert.match(`${refused.stdout}\n${refused.stderr}`, /D801/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("rollback proceeds when the last deploy added no migration", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const receipt = {
        at: "t",
        migrationTags: ["v1"],
        doClasses: ["AuthRequestHub", "ConnLease", "UserHub"],
        bookmark: "b1",
      };
      writeReceiptFile(fixture, "local", "previous", receipt);
      writeReceiptFile(fixture, "local", "latest", receipt);
      const allowed = runDeploy(fixture, stub, ["--rollback"]);
      assert.equal(allowed.status, 0, `${allowed.stdout}\n${allowed.stderr}`);
      assert.match(allowed.stdout, /would run `wrangler rollback`/);
      // A local rehearsal rolls back nothing, so the baseline is untouched.
      assert.deepEqual(readLatestReceipt(fixture, "local").migrationTags, ["v1"]);
      assert.ok(readPreviousReceipt(fixture, "local"));
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("a local rehearsal never moves the remote rollback baseline", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      // Remote baseline refuses: latest crossed v2, previous predates it.
      writeReceiptFile(fixture, "remote", "previous", {
        at: "t0",
        migrationTags: ["v1"],
        doClasses: ["UserHub"],
      });
      writeReceiptFile(fixture, "remote", "latest", {
        at: "t1",
        migrationTags: ["v1", "v2"],
        doClasses: ["NewHub", "UserHub"],
      });
      const beforeLatest = readFileSync(
        join(fixture, ".deploy", "receipts", "latest-remote.json"),
        "utf8",
      );
      const beforePrevious = readFileSync(
        join(fixture, ".deploy", "receipts", "previous-remote.json"),
        "utf8",
      );
      // A full local rehearsal of the same code succeeds on its own baseline…
      const rehearsed = runDeploy(fixture, stub, [], { ADMIN_SETUP_TOKEN: CANARY_TOKEN });
      assert.equal(rehearsed.status, 0, `${rehearsed.stdout}\n${rehearsed.stderr}`);
      assert.ok(existsSync(join(fixture, ".deploy", "receipts", "latest-local.json")));
      assert.ok(
        !existsSync(join(fixture, ".deploy", "receipts", "latest.json")),
        "targets must not share one baseline file",
      );
      // …while the remote baseline is byte-identical and still refuses.
      assert.equal(
        readFileSync(join(fixture, ".deploy", "receipts", "latest-remote.json"), "utf8"),
        beforeLatest,
      );
      assert.equal(
        readFileSync(join(fixture, ".deploy", "receipts", "previous-remote.json"), "utf8"),
        beforePrevious,
      );
      const refused = runDeploy(fixture, stub, ["--rollback", "--target", "remote"]);
      assert.notEqual(refused.status, 0);
      assert.match(`${refused.stdout}\n${refused.stderr}`, /D801/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("a repeated rollback fails closed once older history is gone", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const receipt = {
        at: "t",
        migrationTags: ["v1"],
        doClasses: ["AuthRequestHub", "ConnLease", "UserHub"],
        bookmark: "b1",
      };
      writeReceiptFile(fixture, "remote", "previous", receipt);
      writeReceiptFile(fixture, "remote", "latest", receipt);
      // First rollback: same tags, allowed; the live baseline becomes the
      // target and the older history is dropped.
      const first = runDeploy(fixture, stub, ["--rollback", "--target", "remote"]);
      assert.equal(first.status, 0, `${first.stdout}\n${first.stderr}`);
      assert.match(`${first.stdout}\n${first.stderr}`, /Rollback complete/);
      assert.equal(readLatestReceipt(fixture, "remote").outcome, "rollback");
      assert.deepEqual(readLatestReceipt(fixture, "remote").migrationTags, ["v1"]);
      assert.equal(readPreviousReceipt(fixture, "remote"), null);
      // Second rollback: one version further back is unverifiable — refuse.
      const second = runDeploy(fixture, stub, ["--rollback", "--target", "remote"]);
      assert.notEqual(second.status, 0);
      assert.match(`${second.stdout}\n${second.stderr}`, /D803/);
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
      const good = {
        at: "t0",
        outcome: "success",
        migrationTags: ["v1"],
        doClasses: ["AuthRequestHub", "ConnLease", "UserHub"],
      };
      writeReceiptFile(fixture, "local", "latest", good);
      // Break validation (bad DOMAIN) so the full run fails at step 1.
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace("localhost", "not a url %%"),
      );
      const failed = runDeploy(fixture, stub, []);
      assert.notEqual(failed.status, 0);
      assert.equal(
        JSON.parse(readFileSync(join(fixture, ".deploy", "receipts", "latest-local.json"), "utf8"))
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
        "RL_GLOBAL=731001",
        "--set-ratelimit",
        "RL_CLIENT=731002",
      ]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      assert.equal(readFileSync(join(fixture, "wrangler.jsonc"), "utf8"), before);
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      const ids = Object.fromEntries(overlay.ratelimits.map((r) => [r.name, r.namespace_id]));
      assert.deepEqual(ids, { RL_GLOBAL: "731001", RL_CLIENT: "731002" });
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

  it("remote validate honours RL_GLOBAL_ID / RL_CLIENT_ID env (the Actions path)", () => {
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
      const result = runDeploy(fixture, stub, ["validate", "--target", "remote"], {
        RL_GLOBAL_ID: "731001",
        RL_CLIENT_ID: "731002",
      });
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      const ids = Object.fromEntries(overlay.ratelimits.map((r) => [r.name, r.namespace_id]));
      assert.deepEqual(ids, { RL_GLOBAL: "731001", RL_CLIENT: "731002" });
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("remote validate rejects an invalid RL id from env with D202", () => {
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
      const result = runDeploy(fixture, stub, ["validate", "--target", "remote"], {
        RL_GLOBAL_ID: "not-an-int",
        RL_CLIENT_ID: "731002",
      });
      assert.notEqual(result.status, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /D202/);
      // A bad env id must print the single scrubbed OSV-D202 line, not an
      // unhandled-rejection stack trace (effectiveRatelimits throws before
      // the step-1 try block unless main wraps it).
      assert.ok(
        !`${result.stdout}\n${result.stderr}`.includes("at effectiveRatelimits"),
        "invalid RL env id leaked a stack trace instead of the scrubbed D202 line",
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("remote validate honours --set-domain overlay without touching the repo file", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const before = readFileSync(join(fixture, "wrangler.jsonc"), "utf8");
      const result = runDeploy(fixture, stub, [
        "validate",
        "--target",
        "remote",
        "--set-ratelimit",
        "RL_GLOBAL=731001",
        "--set-ratelimit",
        "RL_CLIENT=731002",
        "--set-domain",
        "https://osv-test.invalid",
      ]);
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      assert.equal(readFileSync(join(fixture, "wrangler.jsonc"), "utf8"), before);
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      assert.equal(overlay.vars.DOMAIN, "https://osv-test.invalid");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("remote validate honours DOMAIN env, --set-domain wins (the Actions path)", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(
        fixture,
        stub,
        ["validate", "--target", "remote", "--set-domain", "https://flag.invalid"],
        {
          DOMAIN: "https://env.invalid",
          RL_GLOBAL_ID: "731001",
          RL_CLIENT_ID: "731002",
        },
      );
      assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
      const overlay = JSON.parse(
        readFileSync(join(fixture, ".deploy", "wrangler.overlay.json"), "utf8"),
      );
      assert.equal(overlay.vars.DOMAIN, "https://flag.invalid");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("remote validate rejects an invalid DOMAIN from env with D106", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture);
      const result = runDeploy(fixture, stub, ["validate", "--target", "remote"], {
        DOMAIN: "http://localhost:8787",
        RL_GLOBAL_ID: "731001",
        RL_CLIENT_ID: "731002",
      });
      assert.notEqual(result.status, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /D106/);
      // A bad env DOMAIN must print the single scrubbed OSV-D106 line, not
      // an unhandled-rejection stack trace (effectiveDomain throws before
      // the step-1 try block unless main wraps it).
      assert.ok(
        !`${result.stdout}\n${result.stderr}`.includes("at effectiveDomain"),
        "invalid DOMAIN env leaked a stack trace instead of the scrubbed D106 line",
      );
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("remote rehearsal", () => {
  it("marks a health-failed deploy live-unhealthy and gates rollback on it", () => {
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
      // An older remote release predating the v1 migration.
      writeReceiptFile(fixture, "remote", "previous", {
        at: "t0",
        migrationTags: ["v0"],
        doClasses: ["UserHub"],
      });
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
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.notEqual(result.status, 0, output);
      assert.match(output, /D701/, output);
      // The stub echoed every piped secret back; none may reach the
      // console or the Actions summary.
      assertNoLeak(fixture, output, [CANARY_TOKEN]);
      assert.match(output, /Time Travel bookmark: stub-bookmark-1/);
      assert.match(output, /Deploy complete|D701/);
      // Step 6 succeeded, so this code is live despite the failed health
      // check: the baseline moves to deployed-unhealthy, and a diagnostic
      // file records the failure.
      const live = readLatestReceipt(fixture, "remote");
      assert.equal(live.outcome, "deployed-unhealthy");
      assert.deepEqual(live.migrationTags, ["v1"]);
      assert.equal(live.bookmark, "stub-bookmark-1");
      const names = readdirSync(join(fixture, ".deploy", "receipts"));
      const failed = names.find((n) => n.endsWith("-failed.json"));
      assert.ok(failed, "failed run leaves a diagnostic receipt file");
      const receipt = JSON.parse(
        readFileSync(join(fixture, ".deploy", "receipts", failed), "utf8"),
      );
      assert.equal(receipt.outcome, "failed");
      assert.equal(receipt.bookmark, "stub-bookmark-1");
      // Rollback is gated on the unhealthy live baseline (v1 vs v0): refuse.
      const refused = runDeploy(fixture, stub, ["--rollback", "--target", "remote"]);
      assert.notEqual(refused.status, 0);
      assert.match(`${refused.stdout}\n${refused.stderr}`, /D801/);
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
  it("extracts the database id from every known create output shape", () => {
    // Pinned wrangler 4.156.0: human-readable text plus a config snippet.
    assert.equal(
      extractD1Id(
        "✅ Successfully created DB 'osv-server-db'\nCreated your new D1 database.\n" +
          '{\n  "d1_databases": [\n    {\n      "binding": "DB",\n' +
          '      "database_name": "osv-server-db",\n      "database_id": "abc12345-uuid"\n    }\n  ]\n}',
      ),
      "abc12345-uuid",
    );
    // Whole-output JSON (other wrangler versions and older stubs).
    assert.equal(extractD1Id('{"uuid":"stub-uuid-1","name":"created-db"}'), "stub-uuid-1");
    assert.equal(extractD1Id('{"database_id":"abc12345-uuid"}'), "abc12345-uuid");
    // No id anywhere: null, so the caller falls back to the relist.
    assert.equal(extractD1Id("Created your new D1 database."), null);
    assert.equal(extractD1Id(""), null);
  });
  it("extracts the serving URL without trailing quoting from deploy output", () => {
    // Run 41491973721: the parsed URL carried a trailing `"` into step 7, so
    // the health check probed `...dev"/alive` and failed every attempt (D701).
    assert.equal(
      extractDeployedUrl('✨ Deploy complete! Available at: "https://osv-server.5150.workers.dev"'),
      "https://osv-server.5150.workers.dev",
    );
    // Bare URL lines keep working exactly as before.
    assert.equal(
      extractDeployedUrl("Deployed osv-server triggers\n  https://osv-server.5150.workers.dev\n"),
      "https://osv-server.5150.workers.dev",
    );
    // Other closers never reach the health check either.
    assert.equal(
      extractDeployedUrl("(see https://osv-server.5150.workers.dev)."),
      "https://osv-server.5150.workers.dev",
    );
    // No URL anywhere: null, so the caller leaves deployedUrl unset.
    assert.equal(extractDeployedUrl("Deployment complete, no URL printed."), null);
    assert.equal(extractDeployedUrl(""), null);
  });
  it("falls back to d1 list when create output carries no id", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture, { d1CreateNoId: true, d1RelistFindsDb: true });
      const ctx = {
        wrangler: stub,
        appDir: fixture,
        target: "remote",
        configPath: join(fixture, "wrangler.jsonc"),
      };
      const id = ensureD1(ctx);
      assert.equal(id, "stub-uuid-2");
      const overlay = JSON.parse(readFileSync(ctx.configPath, "utf8"));
      assert.equal(overlay.d1_databases[0].database_id, "stub-uuid-2");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("relist fallback accepts databases with an id field instead of uuid", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture, {
        d1CreateNoId: true,
        d1RelistFindsDb: true,
        d1RelistIdField: true,
      });
      const ctx = {
        wrangler: stub,
        appDir: fixture,
        target: "remote",
        configPath: join(fixture, "wrangler.jsonc"),
      };
      const id = ensureD1(ctx);
      assert.equal(id, "stub-id-3");
      const overlay = JSON.parse(readFileSync(ctx.configPath, "utf8"));
      assert.equal(overlay.d1_databases[0].database_id, "stub-id-3");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("fails D201 when neither create output nor the relist carries an id", () => {
    const fixture = makeFixture();
    try {
      const stub = makeStub(fixture, { d1CreateNoId: true });
      const ctx = {
        wrangler: stub,
        appDir: fixture,
        target: "remote",
        configPath: join(fixture, "wrangler.jsonc"),
      };
      assert.throws(() => ensureD1(ctx), /D201/);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
});

describe("first-deploy Worker creation (step 3, remote only)", () => {
  it("matches wrangler's Worker-not-found phrasing and nothing else", () => {
    // The exact failure from a fresh-account run: secret operations require
    // the Worker to exist.
    assert.equal(
      isWorkerNotFound({
        stdout: "",
        stderr:
          'Worker "osv-server" not found. If this is a new Worker, run `wrangler deploy` first to create it.',
      }),
      true,
    );
    assert.equal(isWorkerNotFound({ stdout: 'Worker "x" not found', stderr: "" }), true);
    assert.equal(isWorkerNotFound({ stdout: "", stderr: "Authentication error" }), false);
    assert.equal(
      isWorkerNotFound({ stdout: "", stderr: "A request to the Cloudflare API failed" }),
      false,
    );
    assert.equal(isWorkerNotFound({ stdout: "", stderr: "" }), false);
  });
  it("deploys once to create the Worker, then completes secrets", () => {
    const fixture = makeFixture();
    try {
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      const stub = makeStub(fixture, { secretListMissingWorker: true });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      // The retry path ran (no D301), the create deploy fired, and the run
      // continued all the way to the health check (no server behind the
      // stub, so D701 — same terminal state as the existing rehearsal).
      assert.match(output, /deploying once to create it/, output);
      assert.doesNotMatch(output, /D301/, output);
      assert.ok(existsSync(join(fixture, ".deploycreated")), "step 3 ran a create deploy");
      assert.match(output, /D701/, output);
      assertNoLeak(fixture, output, [CANARY_TOKEN]);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("still fails D301 without deploying on auth failures", () => {
    const fixture = makeFixture();
    try {
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      const stub = makeStub(fixture, { secretListAuthError: true });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.notEqual(result.status, 0, output);
      assert.match(output, /D301/, output);
      assert.ok(!existsSync(join(fixture, ".deploycreated")), "no create deploy on auth failures");
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("refuses D402 before any create deploy when the surviving D1 is newer", () => {
    const fixture = makeFixture();
    try {
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      // Worker deleted but the database survived at a newer schema: the
      // step-3 gate must refuse before publishing this older release.
      const stub = makeStub(fixture, {
        secretListMissingWorker: true,
        remoteSchemaVersion: 9999,
      });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.notEqual(result.status, 0, output);
      assert.match(output, /D402/, output);
      assert.ok(
        !existsSync(join(fixture, ".deploycreated")),
        "no create deploy on a newer surviving schema",
      );
      assertNoLeak(fixture, output, [CANARY_TOKEN]);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("create deploys on a surviving older schema and says migrations follow", () => {
    const fixture = makeFixture();
    try {
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      // Worker deleted but the database survived at an older schema: the
      // gate passes (no D402), the create deploy fires so secrets can be
      // listed, and the log says step 5 migrates before step 6 redeploys
      // instead of claiming only a fresh database gets this far.
      const stub = makeStub(fixture, { secretListMissingWorker: true });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.doesNotMatch(output, /D402/, output);
      assert.match(output, /surviving schema \d+ -> \d+/, output);
      assert.ok(existsSync(join(fixture, ".deploycreated")), "create deploy fired");
      assertNoLeak(fixture, output, [CANARY_TOKEN]);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });
  it("records deployed-unhealthy when a later step fails after the create deploy", () => {
    const fixture = makeFixture();
    try {
      const configPath = join(fixture, "wrangler.jsonc");
      writeFileSync(
        configPath,
        readFileSync(configPath, "utf8").replace(
          "http://localhost:8787",
          "https://osv-test.invalid",
        ),
      );
      // Schema gate passes (fresh-compatible version), the create deploy
      // goes live, then migrations fail: the rollback baseline must move
      // to what is serving even though step 6 never ran.
      const stub = makeStub(fixture, {
        secretListMissingWorker: true,
        failMigrate: true,
      });
      const result = runDeploy(
        fixture,
        stub,
        [
          "--target",
          "remote",
          "--health-retries",
          "1",
          "--set-ratelimit",
          "RL_GLOBAL=731001",
          "--set-ratelimit",
          "RL_CLIENT=731002",
        ],
        { ADMIN_SETUP_TOKEN: CANARY_TOKEN },
      );
      const output = `${result.stdout}\n${result.stderr}`;
      assert.notEqual(result.status, 0, output);
      assert.match(output, /D501/, output);
      assert.ok(existsSync(join(fixture, ".deploycreated")), "create deploy went live first");
      const live = readLatestReceipt(fixture, "remote");
      assert.equal(live.outcome, "deployed-unhealthy");
      const names = readdirSync(join(fixture, ".deploy", "receipts"));
      assert.ok(
        names.some((n) => n.endsWith("-failed.json")),
        "failed run leaves a diagnostic file",
      );
      assertNoLeak(fixture, output, [CANARY_TOKEN]);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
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
      assertNoLeak(fixture, output, [raw, "0123456789ABCDEFGHJK"]);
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
