// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Secret-inventory lint (AN-OTP-HASH-01 + AN-ZK re-run + R-1 boundary).
 *
 * Reads apps/server/schema/schema.snapshot.sql (schema truth), the
 * ENCRYPTED_COLUMNS registry in apps/server/test/migrations/fixtures.ts
 * (preservation truth), and apps/server/schema/secret-inventory.json (this
 * card's storage-class declarations). Fails CI on:
 * - E1 (AN-OTP-HASH-01 completeness): a secret-looking or ENCRYPTED_COLUMNS
 *   column with no inventory entry and no exclusion.
 * - E2: an inventory entry naming a table/column that does not exist.
 * - E3 (AN-OTP-HASH-01 entropy): plain-sha256:long-secret with secretBits < 128
 *   (or missing); plain-sha256:medium-secret without bits + justification.
 * - E4: hmac-sha256:short-code:v1 without a sibling kid column in its table.
 * - E5 (AN-ZK): a plaintext:* entry outside the allowlist, without a
 *   justification, or a password-named column stored as non-hint plaintext
 *   (proves no plaintext-password/master-key/user-key/refresh-secret column).
 * - R-1: anything under apps/server/src referencing the harness-only 2FA
 *   seeder or the test/migrations tree (provider rows are seedable ONLY via
 *   seedTwoFactorForTest in the harness).
 *
 * Usage: `node scripts/check-secret-inventory.mjs` (exit 0 = clean).
 * `CHECK_SECRET_ROOT` overrides the repo root (used by the self-test
 * `scripts/check-secret-inventory.test.mjs` to lint fixture trees).
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = process.env.CHECK_SECRET_ROOT
  ? resolve(process.env.CHECK_SECRET_ROOT)
  : resolve(HERE, "..");
const SNAPSHOT_PATH = join(ROOT, "apps", "server", "schema", "schema.snapshot.sql");
const INVENTORY_PATH = join(ROOT, "apps", "server", "schema", "secret-inventory.json");
const FIXTURES_PATH = join(ROOT, "apps", "server", "test", "migrations", "fixtures.ts");
const SRC_DIR = join(ROOT, "apps", "server", "src");

const ALLOWED_STORAGE = new Set([
  "plain-sha256:long-secret",
  "plain-sha256:medium-secret",
  "hmac-sha256:short-code:v1",
  "hmac-sha256:throttle:v1",
  "pbkdf2-sha256:verifier:v1",
  "pbkdf2-sha256:salt:v1",
  "aead-auth-kek:mfa:v1",
  "aead-server:wrap:v1",
  "opaque-encstring:client:v1",
  "opaque:push-token:v1",
  "plaintext:public-key:v1",
  "plaintext:family-id:v1",
  "plaintext:integrity-hash:v1",
  "plaintext:config:v1",
  "plaintext:hint:v1",
  "plaintext:id:v1",
  "plaintext:protocol-state:v1",
]);

const ALLOWED_PLAINTEXT = new Set([
  "plaintext:public-key:v1",
  "plaintext:family-id:v1",
  "plaintext:integrity-hash:v1",
  "plaintext:config:v1",
  "plaintext:hint:v1",
  "plaintext:id:v1",
  "plaintext:protocol-state:v1",
]);

function isSecretLike(column) {
  if (column.endsWith("_wrapped")) return true;
  if (column.endsWith("_aead")) return true;
  if (column.endsWith("_hmac")) return true;
  if (column.endsWith("_hash")) return true;
  if (column.endsWith("_salt")) return true;
  if (column.endsWith("_jwk")) return true;
  if (column.endsWith("_gen")) return true;
  if (column.endsWith("_sha256")) return true;
  if (column.endsWith("_key")) return true;
  if (column === "akey") return true;
  if (column === "push_token") return true;
  if (column === "key") return true;
  if (column === "data") return true;
  if (/password/i.test(column)) return true;
  return false;
}

function parseSchemaTables(sql) {
  const tables = new Map();
  for (const m of sql.matchAll(/CREATE TABLE (\w+) \(([\s\S]+?)\) STRICT/g)) {
    const table = m[1];
    const body = m[2] ?? "";
    let depth = 0;
    let cur = "";
    const parts = [];
    for (let i = 0; i < body.length; i += 1) {
      const c = body[i];
      if (c === "(") depth += 1;
      if (c === ")") depth -= 1;
      if (c === "," && depth === 0) {
        parts.push(cur);
        cur = "";
      } else {
        cur += c;
      }
    }
    parts.push(cur);
    const cols = [];
    for (const p of parts) {
      const name = p.trim().split(/\s+/)[0] ?? "";
      if (!name) continue;
      if (["CHECK", "FOREIGN", "PRIMARY", "UNIQUE"].includes(name)) continue;
      cols.push(name.replace(/^"|"$/g, ""));
    }
    tables.set(table, cols);
  }
  return tables;
}

function parseEncryptedColumns(fixturesText) {
  const m = /ENCRYPTED_COLUMNS:\s*string\[\]\s*=\s*\[(.*?)\]/s.exec(fixturesText);
  if (!m) return null;
  const out = [];
  for (const q of m[1].matchAll(/"([^"]+)"/g)) out.push(q[1]);
  return out;
}

function listSrcFiles(dir) {
  let out = [];
  let entries = [];
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }
  for (const e of entries) {
    const abs = join(dir, e);
    const st = statSync(abs);
    if (st.isDirectory()) out = out.concat(listSrcFiles(abs));
    else if (/\.(ts|mts|cts|tsx|jsx|js|mjs|cjs)$/.test(e)) out.push(abs);
  }
  return out;
}

function main() {
  const failures = [];
  const fail = (msg) => failures.push(msg);

  let snapshot;
  let inventory;
  let fixturesText;
  try {
    snapshot = readFileSync(SNAPSHOT_PATH, "utf8");
  } catch {
    console.error(`secret-inventory FAILED: cannot read ${SNAPSHOT_PATH}`);
    process.exit(1);
  }
  try {
    inventory = JSON.parse(readFileSync(INVENTORY_PATH, "utf8"));
  } catch (e) {
    console.error(`secret-inventory FAILED: cannot parse ${INVENTORY_PATH}: ${e.message}`);
    process.exit(1);
  }
  try {
    fixturesText = readFileSync(FIXTURES_PATH, "utf8");
  } catch {
    console.error(`secret-inventory FAILED: cannot read ${FIXTURES_PATH}`);
    process.exit(1);
  }

  const tables = parseSchemaTables(snapshot);
  const encrypted = parseEncryptedColumns(fixturesText);
  if (encrypted === null) {
    fail("E1: cannot parse ENCRYPTED_COLUMNS from fixtures.ts");
  }
  const encryptedSet = new Set(encrypted ?? []);
  const declared = new Map();
  for (const col of inventory.columns ?? []) {
    if (typeof col?.table !== "string" || typeof col?.column !== "string") {
      fail("E2: inventory entry without {table, column}");
      continue;
    }
    declared.set(`${col.table}.${col.column}`, col);
  }
  const excluded = new Map();
  for (const col of inventory.exclusions ?? []) {
    if (typeof col?.table !== "string" || typeof col?.column !== "string") {
      fail("E1: exclusion without {table, column}");
      continue;
    }
    if (typeof col?.reason !== "string" || col.reason.trim() === "") {
      fail(`E1: exclusion ${col.table}.${col.column} has no reason`);
    }
    excluded.set(`${col.table}.${col.column}`, col);
  }

  // E1: completeness (AN-OTP-HASH-01). Every secret-looking or
  // ENCRYPTED_COLUMNS column must be declared or excluded.
  for (const [table, cols] of tables) {
    for (const column of cols) {
      const key = `${table}.${column}`;
      const secretLike = isSecretLike(column);
      const inRegistry = encryptedSet.has(key);
      if (!secretLike && !inRegistry) continue;
      if (declared.has(key) || excluded.has(key)) continue;
      fail(
        `E1: ${key} is secret-looking or in ENCRYPTED_COLUMNS but has no inventory entry (AN-OTP-HASH-01)`,
      );
    }
  }

  // E2: existence. Every entry must name a real table/column.
  for (const col of inventory.columns ?? []) {
    if (typeof col?.table !== "string" || typeof col?.column !== "string") continue;
    const cols = tables.get(col.table);
    if (!cols) {
      fail(`E2: inventory entry ${col.table}.${col.column} names a table that does not exist`);
      continue;
    }
    if (!cols.includes(col.column)) {
      fail(`E2: inventory entry ${col.table}.${col.column} names a column that does not exist`);
    }
    if (!ALLOWED_STORAGE.has(col.storage)) {
      fail(
        `E2: inventory entry ${col.table}.${col.column} uses unknown storage class ${col.storage}`,
      );
    }
  }

  // E3: entropy (AN-OTP-HASH-01 sub-128-bit rule).
  for (const col of inventory.columns ?? []) {
    if (col.storage === "plain-sha256:long-secret") {
      if (typeof col.secretBits !== "number" || col.secretBits < 128) {
        fail(
          `E3: ${col.table}.${col.column} is plain-sha256:long-secret but secretBits is ${String(col.secretBits)} (need >= 128)`,
        );
      }
    } else if (col.storage === "plain-sha256:medium-secret") {
      if (typeof col.secretBits !== "number") {
        fail(
          `E3: ${col.table}.${col.column} is plain-sha256:medium-secret but secretBits is missing`,
        );
      }
      if (typeof col.justification !== "string" || col.justification.trim() === "") {
        fail(
          `E3: ${col.table}.${col.column} is plain-sha256:medium-secret but has no justification`,
        );
      }
    } else if (typeof col.storage === "string" && col.storage.startsWith("plain-sha256:")) {
      fail(`E3: ${col.table}.${col.column} uses unknown plain-sha256 class ${col.storage}`);
    }
  }

  // E4: short-code HMAC rows carry the recording kid.
  for (const col of inventory.columns ?? []) {
    if (col.storage !== "hmac-sha256:short-code:v1") continue;
    const cols = tables.get(col.table) ?? [];
    const kidColumn = typeof col.kidColumn === "string" ? col.kidColumn : "kid";
    if (!cols.includes(kidColumn)) {
      fail(
        `E4: ${col.table}.${col.column} is hmac-sha256:short-code:v1 but ${col.table}.${kidColumn} does not exist (kid column required)`,
      );
    }
  }

  // E5: AN-ZK re-run. Plaintext entries need an allowlisted class plus a
  // justification; password-named plaintext must be the hint class only.
  for (const col of inventory.columns ?? []) {
    if (typeof col.storage !== "string" || !col.storage.startsWith("plaintext:")) continue;
    if (!ALLOWED_PLAINTEXT.has(col.storage)) {
      fail(
        `E5: ${col.table}.${col.column} uses plaintext class ${col.storage} outside the allowlist (AN-ZK)`,
      );
    }
    if (typeof col.justification !== "string" || col.justification.trim() === "") {
      fail(`E5: ${col.table}.${col.column} is ${col.storage} but has no justification (AN-ZK)`);
    }
    if (/password/i.test(col.column) && col.storage !== "plaintext:hint:v1") {
      fail(
        `E5: ${col.table}.${col.column} names a password but is stored as ${col.storage} (AN-ZK: no plaintext passwords)`,
      );
    }
    if (/refresh[_-]?secret|master[_-]?key|user[_-]?key/i.test(col.column)) {
      fail(`E5: ${col.table}.${col.column} names a key/secret but is stored plaintext (AN-ZK)`);
    }
  }

  // R-1: harness-only 2FA seeding. No deployed build (apps/server/src) may
  // reference the seeder or the migration test tree.
  for (const f of listSrcFiles(SRC_DIR)) {
    const text = readFileSync(f, "utf8");
    if (text.includes("seedTwoFactorForTest")) {
      fail(`R-1: ${f} references seedTwoFactorForTest (provider rows are harness-only)`);
    }
    if (text.includes("test/migrations")) {
      fail(`R-1: ${f} references test/migrations (no deployed build may import the harness)`);
    }
  }

  if (failures.length > 0) {
    console.log(`secret-inventory FAILED: ${failures.length} violation(s)\n`);
    for (const f of failures) console.log(`  ${f}`);
    process.exit(1);
  }
  console.log(
    `secret-inventory OK: ${(inventory.columns ?? []).length} column(s), ${(inventory.exclusions ?? []).length} exclusion(s), AN-OTP-HASH-01 + AN-ZK + R-1 clean`,
  );
}

main();
