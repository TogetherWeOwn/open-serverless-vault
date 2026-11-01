// SPDX-License-Identifier: AGPL-3.0-or-later
// Offline migration maintenance. No deploys, no network, no secrets.
// Usage: node scripts/migrations.mjs <manifest|snapshot|fixture|all>
//
// - manifest: recompute SHA-256 over migrations/*.sql and rewrite manifest.json
// - snapshot: apply migrations to an empty SQLite db and rewrite
//   schema.snapshot.sql (must match what MT-1 sees on D1, or MT-1 goes red)
// - fixture:  regenerate the committed per-version fixture SQL from the
//   deterministic generator (test/migrations/fixtures.ts)

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const migDir = join(root, "migrations");

/** Must match normalizeSql() in test/migrations/harness.ts. */
function normalizeSql(text) {
  return `${text.replace(/\r\n?/g, "\n").trimEnd()}\n`;
}

function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function migrationFiles() {
  return readdirSync(migDir)
    .filter((f) => f.endsWith(".sql") && f !== "schema.snapshot.sql")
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

function doManifest() {
  const files = {};
  for (const f of migrationFiles()) {
    files[f] = sha256Hex(normalizeSql(readFileSync(join(migDir, f), "utf8")));
  }
  const manifest = { version: 1, algorithm: "sha256", files };
  writeFileSync(join(migDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`manifest.json: ${Object.keys(files).length} file(s)`);
}

function doSnapshot() {
  const db = new DatabaseSync(":memory:");
  for (const f of migrationFiles()) {
    db.exec(normalizeSql(readFileSync(join(migDir, f), "utf8")));
  }
  const rows = db.prepare(SCHEMA_DUMP_QUERY).all();
  const body = rows.map((r) => `${canonStoredSql(r.sql)};`).join("\n\n");
  const out =
    "// SPDX-License-Identifier: AGPL-3.0-or-later\n" +
    "// schema.snapshot.sql: pinned schema after applying every migration in order.\n" +
    "// Do not hand-edit. Regenerate: pnpm migrations:regen\n" +
    `${body}\n`;
  writeFileSync(join(migDir, "schema.snapshot.sql"), out);
  console.log(`schema.snapshot.sql: ${rows.length} object(s)`);
}

async function doFixture() {
  const { generateFixtureSql } = await import("../test/migrations/fixtures.ts");
  const sql = generateFixtureSql();
  writeFileSync(join(root, "test", "migrations", "fixtures", "v0001.sql"), sql);
  console.log(`fixtures/v0001.sql: ${sql.length} bytes`);
}

const cmd = process.argv[2];
if (cmd === "manifest") doManifest();
else if (cmd === "snapshot") doSnapshot();
else if (cmd === "fixture") await doFixture();
else if (cmd === "all") {
  doManifest();
  doSnapshot();
  await doFixture();
} else {
  console.error("usage: node scripts/migrations.mjs <manifest|snapshot|fixture|all>");
  process.exit(1);
}
