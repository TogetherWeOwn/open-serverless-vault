// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared harness for the migration tests (MT-1..MT-6, A1 section 2.6).
 *
 * Every helper runs against the Miniflare D1 binding (`cloudflare:test`
 * `env.DB`), so the gate exercises the real D1 dialect, not a mock.
 */
import { env } from "cloudflare:test";
import migration0001 from "../../migrations/0001_initial.sql?raw";
import migration0002 from "../../migrations/0002_admin_audit.sql?raw";
import migration0003 from "../../migrations/0003_m2_personal_vault.sql?raw";
import migration0004 from "../../migrations/0004_m3_advanced_personal.sql?raw";
import migration0005 from "../../migrations/0005_m4_org_schema.sql?raw";
import migration0006 from "../../migrations/0006_admin_foundation.sql?raw";
import manifestJson from "../../migrations/manifest.json";
import releasesJson from "../../migrations/releases.json";
import snapshotSql from "../../schema/schema.snapshot.sql?raw";
import type { Env } from "../../src/env";
import { CRYPTO_MIGRATION_ALLOWLIST, ENCRYPTED_COLUMNS } from "./fixtures";
import fixtureV0001 from "./fixtures/v0001.sql?raw";
import fixtureV0002 from "./fixtures/v0002.sql?raw";
import fixtureV0003 from "./fixtures/v0003.sql?raw";
import fixtureV0004 from "./fixtures/v0004.sql?raw";
import fixtureV0005 from "./fixtures/v0005.sql?raw";
import fixtureV0006 from "./fixtures/v0006.sql?raw";

export interface Manifest {
  version: number;
  algorithm: string;
  files: Record<string, string>;
}

export interface MigrationFile {
  name: string;
  sql: string;
}

/** Ordered migration chain. Add a static import per new migration file. */
export const MIGRATION_FILES: MigrationFile[] = [
  { name: "0001_initial.sql", sql: migration0001 },
  { name: "0002_admin_audit.sql", sql: migration0002 },
  { name: "0003_m2_personal_vault.sql", sql: migration0003 },
  { name: "0004_m3_advanced_personal.sql", sql: migration0004 },
  { name: "0005_m4_org_schema.sql", sql: migration0005 },
  { name: "0006_admin_foundation.sql", sql: migration0006 },
];

export const SCHEMA_SNAPSHOT_SQL: string = snapshotSql;
export const FIXTURE_SQL_BY_VERSION: Record<string, string> = {
  "0001": fixtureV0001,
  // 0002 adds only the empty admin_audit table, so its fixture is byte-identical.
  "0002": fixtureV0002,
  "0003": fixtureV0003,
  "0004": fixtureV0004,
  "0005": fixtureV0005,
  "0006": fixtureV0006,
};
export const RELEASES: { released: string[] } = releasesJson;

export interface N1CompatResult {
  status: "no-released-version" | "pass" | "fail";
  detail: string;
}

/**
 * Hook for the M1 contract suite (owned by the contract card). Pre-release
 * it reports there is nothing to compare; the MT-5 test refuses to accept
 * that answer once a release exists.
 */
export function checkN1Compat(): N1CompatResult {
  if (RELEASES.released.length === 0) {
    return { status: "no-released-version", detail: "no released schema version yet" };
  }
  return { status: "fail", detail: "contract suite has not reported N-1 compatibility" };
}

export function getTestDb(): D1Database {
  return (env as Env).DB;
}

/** Must match normalizeSql() in scripts/migrations.mjs. */
export function normalizeSql(text: string): string {
  return `${text.replace(/\r\n?/g, "\n").trimEnd()}\n`;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function readManifest(): Manifest {
  return manifestJson as Manifest;
}

/** Every manifest entry matches the normalized file bytes; no extras. */
export async function verifyManifest(files: MigrationFile[]): Promise<string[]> {
  const problems: string[] = [];
  const manifest = readManifest();
  for (const f of files) {
    const expected = manifest.files[f.name];
    if (expected === undefined) {
      problems.push(`manifest: no entry for ${f.name}`);
      continue;
    }
    const actual = await sha256Hex(normalizeSql(f.sql));
    if (actual !== expected) problems.push(`manifest: checksum mismatch for ${f.name}`);
  }
  for (const name of Object.keys(manifest.files)) {
    if (!files.some((f) => f.name === name)) problems.push(`manifest: stale entry for ${name}`);
  }
  return problems;
}

/** Internal objects the harness never touches (shim metadata, wrangler state). */
export const INTERNAL_OBJECTS_GLOB = "name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*'";

/** Drop every user object so each MT file starts from a clean database. */
export async function emptyDatabase(db: D1Database): Promise<void> {
  const objs = await db
    .prepare(
      `SELECT type, name FROM sqlite_master WHERE ${INTERNAL_OBJECTS_GLOB} AND name <> 'd1_migrations'`,
    )
    .all<{ type: string; name: string }>();
  // Teardown must not run resource guards against a partially dropped schema.
  for (const o of objs.results) {
    if (o.type === "trigger" || o.type === "view") {
      await db.exec(`DROP ${o.type.toUpperCase()} "${o.name}";`);
    }
  }
  // Drop children before parents, keeping foreign-key enforcement enabled.
  // Indexes disappear with their tables; never swallow a failed table drop.
  const parents = new Map<string, Set<string>>();
  for (const o of objs.results) {
    if (o.type !== "table") continue;
    const keys = await db.prepare(`PRAGMA foreign_key_list("${o.name}");`).all<{ table: string }>();
    parents.set(o.name, new Set(keys.results.map((key) => key.table)));
  }
  while (parents.size > 0) {
    const child = [...parents.keys()].find(
      (name) => ![...parents].some(([other, refs]) => other !== name && refs.has(name)),
    );
    if (child === undefined) throw new Error("test database teardown: cyclic foreign keys");
    await db.exec(`DROP TABLE "${child}";`);
    parents.delete(child);
  }
}

/**
 * D1 `exec()` rejects a script whose first statement is a comment, while
 * `wrangler d1 migrations apply` (the production path) accepts comments.
 * Strip full-line `--` comments here so the harness applies the same
 * statements production does; the manifest still pins the full file bytes.
 */
export function stripCommentLines(sql: string): string {
  return sql
    .split("\n")
    .filter((line) => !/^\s*--/.test(line))
    .join("\n");
}

/**
 * Split a SQL script into single statements. D1 `exec()` does not accept the
 * multi-line scripts that `wrangler d1 migrations apply` handles, so the
 * harness splits on `;` at parenthesis depth 0, outside string literals.
 * Trigger bodies keep their internal semicolons until the final END. This
 * covers the simple BEGIN / SELECT RAISE / END triggers used by migrations.
 */
export function splitStatements(sql: string): string[] {
  const stmts: string[] = [];
  let depth = 0;
  let current = "";
  let quote: string | null = null;
  const s = stripCommentLines(sql);
  let i = 0;
  while (i < s.length) {
    const c = s[i] ?? "";
    if (quote !== null) {
      current += c;
      if (c === quote) {
        if (s[i + 1] === quote) {
          current += s[i + 1];
          i += 2;
          continue;
        }
        quote = null;
      }
      i += 1;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") {
      quote = c;
      current += c;
      i += 1;
      continue;
    }
    if (c === "(") depth += 1;
    if (c === ")") depth -= 1;
    const insideTrigger = /^\s*CREATE\s+TRIGGER\b/i.test(current) && !/\bEND\s*$/i.test(current);
    if (c === ";" && depth === 0 && !insideTrigger) {
      if (current.trim() !== "") stmts.push(current.trim());
      current = "";
      i += 1;
      continue;
    }
    current += c;
    i += 1;
  }
  if (current.trim() !== "") stmts.push(current.trim());
  return stmts;
}

/**
 * The test-run D1 shim executes one line per statement, so multi-line
 * statements must be collapsed first. (Production `wrangler d1 migrations
 * apply` parses full scripts; this is harness-only.) No string literal in
 * v0 migrations or fixtures contains a newline, so the collapse is safe.
 */
export function singleLine(stmt: string): string {
  return stmt.replace(/\n/g, " ").trim();
}

export async function applyMigrations(db: D1Database, files: MigrationFile[]): Promise<void> {
  for (const f of files) {
    await applySqlScript(db, f.sql);
  }
}

export async function applySqlScript(db: D1Database, sql: string): Promise<void> {
  for (const stmt of splitStatements(sql)) {
    await db.exec(singleLine(stmt));
  }
}

/**
 * Canonical stored-SQL form. The test-run D1 shim stores the single-line text
 * the harness executed, while offline SQLite stores the multi-line migration
 * text; collapsing whitespace keeps both views identical. Safe while no v0
 * string literal contains a newline or a significant whitespace run.
 */
export function canonStoredSql(sql: string): string {
  return sql.replace(/\s+/g, " ").trim();
}

/** Must match SCHEMA_DUMP_QUERY in scripts/migrations.mjs. */
export const SCHEMA_DUMP_QUERY =
  "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL" +
  " AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name <> 'd1_migrations'" +
  " ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name";

export async function dumpSchema(db: D1Database): Promise<string> {
  const rows = await db.prepare(SCHEMA_DUMP_QUERY).all<{ sql: string }>();
  const body = rows.results.map((r) => `${canonStoredSql(r.sql)};`).join("\n\n");
  const header =
    "-- SPDX-License-Identifier: AGPL-3.0-or-later\n" +
    "-- schema.snapshot.sql: pinned schema after applying every migration in order.\n" +
    "-- Do not hand-edit. Regenerate: pnpm migrations:regen\n";
  return `${header}${body}\n`;
}

export async function foreignKeyCheck(db: D1Database): Promise<Record<string, unknown>[]> {
  const res = await db.prepare("PRAGMA foreign_key_check;").all<Record<string, unknown>>();
  return res.results;
}

export async function tableNames(db: D1Database): Promise<string[]> {
  const res = await db
    .prepare(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND ${INTERNAL_OBJECTS_GLOB} ORDER BY name;`,
    )
    .all<{ name: string }>();
  return res.results.map((r) => r.name);
}

export async function tableInfo(
  db: D1Database,
  table: string,
): Promise<
  Array<{ name: string; type: string; notnull: number; dflt: string | null; pk: number }>
> {
  const res = await db.prepare(`PRAGMA table_info("${table}");`).all<{
    name: string;
    type: string;
    notnull: number;
    dflt: string | null;
    pk: number;
  }>();
  return res.results;
}

export async function foreignKeyList(
  db: D1Database,
  table: string,
): Promise<Array<{ from: string; table: string; to: string }>> {
  const res = await db.prepare(`PRAGMA foreign_key_list("${table}");`).all<{
    from: string;
    table: string;
    to: string;
  }>();
  return res.results;
}

export async function countRows(db: D1Database): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const t of await tableNames(db)) {
    const res = await db.prepare(`SELECT COUNT(*) AS n FROM "${t}";`).all<{ n: number }>();
    counts[t] = res.results[0]?.n ?? 0;
  }
  return counts;
}

export function cellKey(v: unknown): string {
  if (v === null || v === undefined) return "NULL";
  if (typeof v === "number") return `n:${v}`;
  if (typeof v === "string") return `t:${v}`;
  if (v instanceof ArrayBuffer) {
    return `b:${[...new Uint8Array(v)].map((x) => x.toString(16).padStart(2, "0")).join("")}`;
  }
  if (ArrayBuffer.isView(v)) {
    const u8 = new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return `b:${[...u8].map((x) => x.toString(16).padStart(2, "0")).join("")}`;
  }
  return `j:${JSON.stringify(v)}`;
}

/** Primary-key string for a fixture row (BLOB keys hex-encoded). */
export function rowKey(table: string, row: Record<string, unknown>): string {
  if (table === "devices") return `${cellKey(row.user_id)}|${cellKey(row.identifier)}`;
  if (table === "refresh_records") {
    return `${cellKey(row.user_id)}|${cellKey(row.device_identifier)}|${cellKey(row.family)}|${cellKey(row.generation)}`;
  }
  if (table === "twofactor") return `${cellKey(row.user_id)}|${cellKey(row.type)}`;
  if (table === "org_api_keys") {
    return `${cellKey(row.organization_id)}|${cellKey(row.type)}`;
  }
  if (table === "admin_state") return "singleton";
  const id =
    row.id ??
    row.challenge_id ??
    row.token_hash ??
    row.state_hash ??
    row.kid ??
    row.key ??
    row.user_id;
  return cellKey(id);
}

/**
 * Compare every ENCRYPTED_COLUMNS cell between two snapshots of the same
 * logical database. Returns human-readable diffs; empty means byte-identical.
 */
export function compareEncryptedColumns(
  before: Map<string, Array<Record<string, unknown>>>,
  after: Map<string, Array<Record<string, unknown>>>,
): string[] {
  return compareColumns(
    before,
    after,
    ENCRYPTED_COLUMNS.filter((col) => !CRYPTO_MIGRATION_ALLOWLIST.includes(col)),
  );
}

/** Public provider metadata is not secret, but legacy values must survive upgrades. */
export function compareLegacyProviderMetadata(
  before: Map<string, Array<Record<string, unknown>>>,
  after: Map<string, Array<Record<string, unknown>>>,
): string[] {
  return compareColumns(before, after, ["twofactor.data"]);
}

function compareColumns(
  before: Map<string, Array<Record<string, unknown>>>,
  after: Map<string, Array<Record<string, unknown>>>,
  columns: string[],
): string[] {
  const diffs: string[] = [];
  for (const col of columns) {
    const dot = col.indexOf(".");
    const table = col.slice(0, dot);
    const column = col.slice(dot + 1);
    const bRows = before.get(table) ?? [];
    const aRows = after.get(table) ?? [];
    const bByKey = new Map(bRows.map((r) => [rowKey(table, r), r]));
    const aByKey = new Map(aRows.map((r) => [rowKey(table, r), r]));
    if (bByKey.size !== aByKey.size) {
      diffs.push(`${col}: row count changed ${bByKey.size} -> ${aByKey.size}`);
      continue;
    }
    for (const [key, bRow] of bByKey) {
      const aRow = aByKey.get(key);
      if (!aRow) {
        diffs.push(`${col}: row ${key} vanished`);
        continue;
      }
      if (cellKey(bRow[column]) !== cellKey(aRow[column])) {
        diffs.push(`${col}: row ${key} differs`);
      }
    }
  }
  return diffs;
}

export async function snapshotEncryptedTables(
  db: D1Database,
): Promise<Map<string, Array<Record<string, unknown>>>> {
  const tables = [...new Set(ENCRYPTED_COLUMNS.map((c) => c.slice(0, c.indexOf("."))))];
  const out = new Map<string, Array<Record<string, unknown>>>();
  for (const t of tables) {
    try {
      const res = await db.prepare(`SELECT * FROM "${t}";`).all<Record<string, unknown>>();
      out.set(t, res.results);
    } catch (e) {
      // A fixture loaded on its own version's schema cannot see tables from
      // later migrations (e.g. v0001 cannot see ciphers). Treat the missing
      // table as empty: the MT-3 loop upgrades it forward, and the compare
      // then proves the later migration added the table without rewriting
      // the rows the fixture did carry.
      if (!String((e as Error)?.message ?? e).includes("no such table")) throw e;
      out.set(t, []);
    }
  }
  return out;
}

/**
 * The guard predicate every authenticated write carries (R6 pattern 7):
 * enabled, and (current stamp, or an unexpired exception row for this exact
 * route and old stamp). Binds: ?1 user id, ?2 presented stamp, ?3 now (µs),
 * ?4 route name. The `json_each` route match also exercises OQ-D5 in the
 * shape the product guards will use.
 */
export function stampGuardWhere(): string {
  return (
    "id = ?1 AND enabled = 1 AND (security_stamp = ?2 OR EXISTS " +
    "(SELECT 1 FROM user_stamp_exceptions e " +
    "WHERE e.user_id = users.id AND e.old_stamp = ?2 AND e.expires_at > ?3 " +
    "AND EXISTS (SELECT 1 FROM json_each(e.routes) WHERE value = ?4)))"
  );
}
