// SPDX-License-Identifier: AGPL-3.0-or-later
// Offline migration maintenance. No deploys, no network, no secrets.
// Usage: node scripts/migrations.mjs <manifest|snapshot|fixture|all|check>
//
// - manifest: recompute SHA-256 over migrations/*.sql and rewrite manifest.json
// - snapshot: apply migrations to an empty SQLite db and rewrite
//   ../schema/schema.snapshot.sql (must match what MT-1 sees on D1, or MT-1
//   goes red). Lives outside migrations/ so `wrangler d1 migrations apply`
//   never queues it as a second migration.
// - fixture:  regenerate the committed per-version fixture SQL from the
//   deterministic generator (test/migrations/fixtures.ts)
// - check:    read-only gate for CI (A1 section 2.5 rule 3). Fails when the
//   migrations/ directory, the committed manifest, the harness imports, or
//   the merge-base pins disagree; also replays the real production apply
//   path (`wrangler d1 migrations apply --local`) against a scratch dir.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const migDir = join(root, "migrations");
const schemaDir = join(root, "schema");
const snapshotPath = join(schemaDir, "schema.snapshot.sql");
const manifestPath = join(migDir, "manifest.json");
const harnessPath = join(root, "test", "migrations", "harness.ts");
const repoRoot = join(root, "..", "..");

/** Only applied-migration files live in migrations/: every *.sql must match. */
const MIGRATION_FILENAME = /^\d{4}_[a-z0-9_]+\.sql$/;

/**
 * Fixture versions generateFixtureSql(version) emits. v0002 adds only the
 * empty admin_audit table (no seed rows), so the generator emits the same
 * bytes for it as for v0001; v0003 adds M2 columns and the ciphers/folders
 * tables. check (c) below compares every committed fixture file against its
 * own version's bytes — a version missing here, or a hand-written fixture
 * with no generator mapping, fails closed.
 */
const FIXTURE_GENERATOR_VERSIONS = ["0001", "0002", "0003", "0004", "0005", "0006"];

/** Must match normalizeSql() in test/migrations/harness.ts. */
function normalizeSql(text) {
  return `${text.replace(/\r\n?/g, "\n").trimEnd()}\n`;
}

function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function migrationFiles() {
  return readdirSync(migDir)
    .filter((f) => MIGRATION_FILENAME.test(f))
    .sort();
}

/** Must match SCHEMA_DUMP_QUERY in test/migrations/harness.ts. */
const SCHEMA_DUMP_QUERY =
  "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL" +
  " AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name <> 'd1_migrations'" +
  " ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name";

/** Must match canonStoredSql() in test/migrations/harness.ts. */
function canonStoredSql(sql) {
  return sql.replace(/\s+/g, " ").trim();
}

/** Must match the header in dumpSchema() in test/migrations/harness.ts. */
function snapshotHeader() {
  return (
    "-- SPDX-License-Identifier: AGPL-3.0-or-later\n" +
    "-- schema.snapshot.sql: pinned schema after applying every migration in order.\n" +
    "-- Do not hand-edit. Regenerate: pnpm migrations:regen\n"
  );
}

function buildManifest() {
  const files = {};
  for (const f of migrationFiles()) {
    files[f] = sha256Hex(normalizeSql(readFileSync(join(migDir, f), "utf8")));
  }
  return `${JSON.stringify({ version: 1, algorithm: "sha256", files }, null, 2)}\n`;
}

function buildSnapshot() {
  const db = new DatabaseSync(":memory:");
  for (const f of migrationFiles()) {
    db.exec(normalizeSql(readFileSync(join(migDir, f), "utf8")));
  }
  const rows = db.prepare(SCHEMA_DUMP_QUERY).all();
  const body = rows.map((r) => `${canonStoredSql(r.sql)};`).join("\n\n");
  return `${snapshotHeader()}${body}\n`;
}

async function buildFixture(version) {
  const { generateFixtureSql } = await import("../test/migrations/fixtures.ts");
  return generateFixtureSql(version);
}

function doManifest() {
  const out = buildManifest();
  writeFileSync(manifestPath, out);
  console.log(`manifest.json: ${Object.keys(JSON.parse(out).files).length} file(s)`);
}

function doSnapshot() {
  const out = buildSnapshot();
  writeFileSync(snapshotPath, out);
  console.log(`schema.snapshot.sql: ${out.split(";\n").length - 1} statement(s)`);
}

async function doFixture() {
  for (const version of FIXTURE_GENERATOR_VERSIONS) {
    const sql = await buildFixture(version);
    const dest = join(root, "test", "migrations", "fixtures", `v${version}.sql`);
    writeFileSync(dest, sql);
    console.log(`fixtures/v${version}.sql: ${sql.length} bytes`);
  }
}

/** Files harness.ts statically imports from ../../migrations/ (the MT path). */
function harnessMigrationNames() {
  const text = readFileSync(harnessPath, "utf8");
  const names = new Set();
  for (const m of text.matchAll(/from\s+["']\.\.\/\.\.\/migrations\/([^"'?]+)[^"']*["']/g)) {
    names.add(m[1]);
  }
  return [...names].filter((n) => MIGRATION_FILENAME.test(n)).sort();
}

/**
 * Entries of the MIGRATION_FILES array in harness.ts (the chain the MT tests
 * actually apply, in order). The import scan above is only a proxy: an import
 * that never enters this array is applied by wrangler but exercised by no MT
 * test, so check (a) compares the directory against the array itself.
 * Returns null when the array cannot be parsed (fail-closed in doCheck).
 */
function harnessArrayEntries() {
  const text = readFileSync(harnessPath, "utf8");
  const m = /export const MIGRATION_FILES[^=]*=\s*\[(.*?)\];/s.exec(text);
  if (!m) return null;
  const entries = [];
  for (const e of m[1].matchAll(/\{\s*name:\s*"([^"]+)"\s*,\s*sql:\s*([A-Za-z_$][\w$]*)\s*\}/g)) {
    entries.push({ name: e[1], ident: e[2] });
  }
  return entries.length > 0 ? entries : null;
}

/** Default-import identifier -> migration file for harness.ts static imports. */
function harnessStaticImports() {
  const text = readFileSync(harnessPath, "utf8");
  const map = new Map();
  for (const m of text.matchAll(
    /import\s+([A-Za-z_$][\w$]*)\s+from\s+["']\.\.\/\.\.\/migrations\/([^"'?]+)[^"']*["']/g,
  )) {
    map.set(m[1], m[2]);
  }
  return map;
}

function baseManifestFiles() {
  let raw;
  try {
    raw = execFileSync(
      "git",
      [
        "-C",
        repoRoot,
        "show",
        `origin/main:${["apps", "server", "migrations", "manifest.json"].join("/")}`,
      ],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
  } catch (e) {
    const stderr = String(e?.stderr ?? e?.message ?? e);
    if (stderr.includes("does not exist") || stderr.includes("but not in")) {
      return {}; // Manifest is new on this branch: every key is a new key.
    }
    console.error(
      "check: cannot read the merge-base manifest " +
        "(need origin/main fetched: `git fetch origin main`).",
    );
    console.error(String(stderr).trim());
    process.exit(1);
  }
  return JSON.parse(raw).files ?? {};
}

/**
 * Read-only gate (A1 section 2.5 rule 3: an applied migration is never
 * edited). Exits non-zero on the first failure class so CI goes red.
 */
async function doCheck() {
  const failures = [];
  const fail = (msg) => failures.push(msg);

  // (a) The directory holds only migration files, and the manifest, the
  // harness MIGRATION_FILES array, and the directory agree exactly. A new
  // file the author forgot in the harness's static MIGRATION_FILES array is
  // applied by wrangler in production but covered by no MT test, so that is
  // red too — including a file that is statically imported but never enters
  // the array (the import scan alone cannot see that).
  const stray = readdirSync(migDir).filter(
    (f) => f.endsWith(".sql") && !MIGRATION_FILENAME.test(f),
  );
  if (stray.length > 0) {
    fail(`migrations/ holds non-migration SQL (wrangler would apply it): ${stray.join(", ")}`);
  }
  const onDisk = migrationFiles();
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const inManifest = Object.keys(manifest.files ?? {}).sort();
  const inHarness = harnessMigrationNames();
  const arrayEntries = harnessArrayEntries();
  for (const missing of onDisk.filter((f) => !inManifest.includes(f))) {
    fail(`manifest: no entry for ${missing} (run pnpm migrations:regen)`);
  }
  for (const stale of inManifest.filter((f) => !onDisk.includes(f))) {
    fail(`manifest: stale entry for ${stale} (run pnpm migrations:regen)`);
  }
  if (arrayEntries === null) {
    fail("harness: cannot parse the MIGRATION_FILES array in harness.ts");
  } else {
    const inArray = arrayEntries.map((e) => e.name);
    for (const missing of onDisk.filter((f) => !inArray.includes(f))) {
      fail(`harness: ${missing} is on disk but not in MIGRATION_FILES (no MT test covers it)`);
    }
    for (const extra of inArray.filter((f) => !onDisk.includes(f))) {
      fail(`harness: MIGRATION_FILES lists ${extra}, which is not on disk`);
    }
    // The array is the apply chain: it must follow filename order, and each
    // entry must use the static import of its own file (not another file's).
    if (inArray.join() !== [...inArray].sort().join()) {
      fail("harness: MIGRATION_FILES is not in filename order");
    }
    const imports = harnessStaticImports();
    for (const e of arrayEntries) {
      if (imports.get(e.ident) !== e.name) {
        fail(`harness: MIGRATION_FILES entry ${e.name} does not use its own static import`);
      }
    }
  }
  for (const extra of inHarness.filter((f) => !onDisk.includes(f))) {
    fail(`harness: static import of ${extra}, which is not on disk`);
  }
  // Checksums still pin the bytes (the MT-1 twin of this check).
  for (const f of onDisk) {
    if (manifest.files?.[f] !== sha256Hex(normalizeSql(readFileSync(join(migDir, f), "utf8")))) {
      fail(`manifest: checksum mismatch for ${f}`);
    }
  }

  // (b) Nothing pinned on origin/main changed or disappeared. Only new keys
  // may be added: editing an applied migration breaks every database that
  // already applied it, and regen alone cannot catch that (it rewrites the
  // manifest from the same edited tree).
  const base = baseManifestFiles();
  for (const [name, hash] of Object.entries(base)) {
    if (manifest.files?.[name] === undefined)
      fail(`rule 3: ${name} was pinned on origin/main and is gone`);
    else if (manifest.files[name] !== hash)
      fail(`rule 3: ${name} was edited after being pinned on origin/main`);
  }

  // (c) Regen is a no-op: manifest, snapshot, and fixture match committed bytes.
  if (readFileSync(manifestPath, "utf8") !== buildManifest()) {
    fail("drift: manifest.json differs from regen output (run pnpm migrations:regen)");
  }
  if (readFileSync(snapshotPath, "utf8") !== buildSnapshot()) {
    fail("drift: schema.snapshot.sql differs from regen output (run pnpm migrations:regen)");
  }
  // Every committed versioned fixture must match its own version's
  // generator bytes. Versions the generator does not support fail closed: a
  // hand-written fixture with no generator mapping is red until
  // generateFixtureSql(version) covers it.
  const fixtureDir = join(root, "test", "migrations", "fixtures");
  const fixtureFiles = readdirSync(fixtureDir)
    .filter((f) => /^v\d+\.sql$/.test(f))
    .sort();
  for (const f of fixtureFiles) {
    const version = f.slice(1, -".sql".length);
    if (!FIXTURE_GENERATOR_VERSIONS.includes(version)) {
      fail(
        `drift: fixtures/${f} has no fixture generator ` +
          `(extend generateFixtureSql and FIXTURE_GENERATOR_VERSIONS)`,
      );
      continue;
    }
    const expectedFixture = await buildFixture(version);
    if (readFileSync(join(fixtureDir, f), "utf8") !== expectedFixture) {
      fail(`drift: fixtures/${f} differs from regen output (run pnpm migrations:regen)`);
    }
  }

  // (d) The real production path applies cleanly: wrangler against local
  // Miniflare only, scratch persistence, no account, no spend.
  const persistTo = mkdtempSync(join(tmpdir(), "osv-mig-check-"));
  try {
    execFileSync(
      "npx",
      ["wrangler", "d1", "migrations", "apply", "DB", "--local", "--persist-to", persistTo],
      {
        cwd: root,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 240_000,
        env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "true" },
      },
    );
  } catch (e) {
    fail(
      "wrangler d1 migrations apply DB --local failed " +
        `(persist dir kept at ${persistTo} for inspection):\n${String(e?.stdout ?? e?.message ?? e).trim()}`.slice(
          0,
          2000,
        ),
    );
  } finally {
    if (failures.length === 0) rmSync(persistTo, { recursive: true, force: true });
  }

  if (failures.length > 0) {
    console.error(`check: ${failures.length} failure(s):`);
    for (const f of failures) console.error(`- ${f}`);
    process.exit(1);
  }
  console.log(
    "check: migrations/ pins, merge-base, regen drift, and wrangler --local apply all green",
  );
}

const cmd = process.argv[2];
if (cmd === "manifest") doManifest();
else if (cmd === "snapshot") doSnapshot();
else if (cmd === "fixture") await doFixture();
else if (cmd === "all") {
  doManifest();
  doSnapshot();
  await doFixture();
} else if (cmd === "check") {
  await doCheck();
} else {
  console.error("usage: node scripts/migrations.mjs <manifest|snapshot|fixture|all|check>");
  process.exit(1);
}
