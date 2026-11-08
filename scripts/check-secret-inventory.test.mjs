// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Self-test for scripts/check-secret-inventory.mjs. Each rule (E1-E5, R-1)
 * is planted in a temp fixture tree and must fail with its token; the valid
 * tree must pass. Fixture trees mirror the repo layout
 * (`apps/server/schema/...` + `test/migrations/fixtures.ts` + `src/...`) and
 * are linted via the CHECK_SECRET_ROOT override.
 *
 * Run: `node --test scripts/check-secret-inventory.test.mjs` (also wired in CI).
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHECKER = join(HERE, "check-secret-inventory.mjs");

function snapshotSql(tables) {
  return `${tables.join("\n\n")}\n`;
}

const BASE_TABLES = [
  "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL ) STRICT",
  "CREATE TABLE shorties ( challenge_id TEXT PRIMARY KEY, code_hash BLOB NOT NULL, kid TEXT NOT NULL ) STRICT",
];

function baseInventory() {
  return {
    version: 1,
    exclusions: [],
    columns: [
      { table: "users", column: "verifier_hash", storage: "pbkdf2-sha256:verifier:v1" },
      {
        table: "shorties",
        column: "code_hash",
        storage: "hmac-sha256:short-code:v1",
        kidColumn: "kid",
      },
    ],
  };
}

function baseFixtures(encrypted = ["users.verifier_hash", "shorties.code_hash"]) {
  return `export const ENCRYPTED_COLUMNS: string[] = [${encrypted.map((c) => `"${c}"`).join(", ")}];\n`;
}

function runFixture({
  tables = BASE_TABLES,
  inventory = baseInventory(),
  fixtures = baseFixtures(),
  srcFiles = {},
}) {
  const root = mkdtempSync(join(tmpdir(), "check-secret-"));
  try {
    mkdirSync(join(root, "apps", "server", "schema"), { recursive: true });
    mkdirSync(join(root, "apps", "server", "test", "migrations"), { recursive: true });
    mkdirSync(join(root, "apps", "server", "src"), { recursive: true });
    writeFileSync(
      join(root, "apps", "server", "schema", "schema.snapshot.sql"),
      snapshotSql(tables),
    );
    writeFileSync(
      join(root, "apps", "server", "schema", "secret-inventory.json"),
      JSON.stringify(inventory),
    );
    writeFileSync(join(root, "apps", "server", "test", "migrations", "fixtures.ts"), fixtures);
    for (const [rel, content] of Object.entries(srcFiles)) {
      const abs = join(root, "apps", "server", "src", rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, content);
    }
    try {
      const out = execFileSync("node", [CHECKER], {
        encoding: "utf8",
        env: { ...process.env, CHECK_SECRET_ROOT: root },
      });
      return { code: 0, out };
    } catch (err) {
      return { code: err.status ?? 1, out: `${err.stdout ?? ""}${err.stderr ?? ""}` };
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function expectFail(name, fixture, token) {
  const r = runFixture(fixture);
  assert.equal(r.code, 1, `${name}: expected exit 1, got ${r.code}\n${r.out}`);
  assert.match(r.out, token, `${name}: expected ${token} in output\n${r.out}`);
}

function expectPass(name, fixture = {}) {
  const r = runFixture(fixture);
  assert.equal(r.code, 0, `${name}: expected exit 0, got ${r.code}\n${r.out}`);
  assert.match(r.out, /secret-inventory OK/, `${name}: expected OK banner\n${r.out}`);
}

test("valid tree passes", () => {
  expectPass("valid");
});

test("E1: undeclared secret-looking column fails", () => {
  expectFail(
    "e1-secret",
    {
      tables: [
        "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL, mystery_hash BLOB NULL ) STRICT",
        BASE_TABLES[1],
      ],
    },
    /E1/,
  );
});

for (const column of ["secret_aead", "code_hmac"]) {
  test(`E1: undeclared ${column} fails independently of the preservation registry`, () => {
    expectFail(
      `e1-${column}`,
      {
        tables: [
          ...BASE_TABLES,
          `CREATE TABLE mfa ( id TEXT PRIMARY KEY, ${column} BLOB NULL ) STRICT`,
        ],
      },
      /E1/,
    );
  });
}

test("E1: ENCRYPTED_COLUMNS entry without inventory fails even for a plain name", () => {
  expectFail(
    "e1-registry",
    {
      tables: [
        "CREATE TABLE blobs ( id TEXT PRIMARY KEY, label TEXT NULL ) STRICT",
        ...BASE_TABLES,
      ],
      fixtures: baseFixtures(["users.verifier_hash", "shorties.code_hash", "blobs.label"]),
    },
    /E1/,
  );
});

test("E2: stale inventory entry fails", () => {
  const inv = baseInventory();
  inv.columns.push({
    table: "users",
    column: "ghost_hash",
    storage: "plain-sha256:long-secret",
    secretBits: 128,
  });
  expectFail("e2-stale", { inventory: inv }, /E2/);
});

test("E3: sub-128-bit long-secret fails", () => {
  const inv = baseInventory();
  inv.columns.push({
    table: "users",
    column: "verifier_hash",
    storage: "plain-sha256:long-secret",
    secretBits: 64,
  });
  // Replace the verifier entry with a bad long-secret on a fresh column.
  expectFail(
    "e3-bits",
    {
      tables: [
        "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL, link_hash BLOB NULL ) STRICT",
        BASE_TABLES[1],
      ],
      inventory: {
        version: 1,
        exclusions: [],
        columns: [
          { table: "users", column: "verifier_hash", storage: "pbkdf2-sha256:verifier:v1" },
          {
            table: "users",
            column: "link_hash",
            storage: "plain-sha256:long-secret",
            secretBits: 64,
          },
          {
            table: "shorties",
            column: "code_hash",
            storage: "hmac-sha256:short-code:v1",
            kidColumn: "kid",
          },
        ],
      },
      fixtures: baseFixtures(["users.verifier_hash", "users.link_hash", "shorties.code_hash"]),
    },
    /E3/,
  );
});

test("E3: medium-secret without justification fails", () => {
  expectFail(
    "e3-medium",
    {
      tables: [
        "CREATE TABLE admin_state ( id INTEGER PRIMARY KEY, setup_token_gen TEXT NULL ) STRICT",
        ...BASE_TABLES,
      ],
      inventory: {
        version: 1,
        exclusions: [],
        columns: [
          ...baseInventory().columns,
          {
            table: "admin_state",
            column: "setup_token_gen",
            storage: "plain-sha256:medium-secret",
            secretBits: 100,
          },
        ],
      },
      fixtures: baseFixtures([
        "users.verifier_hash",
        "shorties.code_hash",
        "admin_state.setup_token_gen",
      ]),
    },
    /E3/,
  );
});

test("E4: short-code HMAC without a kid column fails", () => {
  expectFail(
    "e4-kid",
    {
      tables: [
        "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL ) STRICT",
        "CREATE TABLE shorties ( challenge_id TEXT PRIMARY KEY, code_hash BLOB NOT NULL ) STRICT",
      ],
    },
    /E4/,
  );
});

test("E5: plaintext password outside the hint class fails", () => {
  expectFail(
    "e5-password",
    {
      tables: [
        "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL, password_hint TEXT NULL ) STRICT",
        BASE_TABLES[1],
      ],
      inventory: {
        version: 1,
        exclusions: [],
        columns: [
          { table: "users", column: "verifier_hash", storage: "pbkdf2-sha256:verifier:v1" },
          {
            table: "users",
            column: "password_hint",
            storage: "plaintext:config:v1",
            justification: "wrong class",
          },
          {
            table: "shorties",
            column: "code_hash",
            storage: "hmac-sha256:short-code:v1",
            kidColumn: "kid",
          },
        ],
      },
      fixtures: baseFixtures(["users.verifier_hash", "shorties.code_hash", "users.password_hint"]),
    },
    /E5/,
  );
});

test("E5: plaintext without justification fails", () => {
  expectFail(
    "e5-justification",
    {
      tables: [
        "CREATE TABLE users ( id TEXT PRIMARY KEY, verifier_hash BLOB NULL, nickname TEXT NULL ) STRICT",
        BASE_TABLES[1],
      ],
      inventory: {
        version: 1,
        exclusions: [],
        columns: [
          { table: "users", column: "verifier_hash", storage: "pbkdf2-sha256:verifier:v1" },
          { table: "users", column: "nickname", storage: "plaintext:config:v1" },
          {
            table: "shorties",
            column: "code_hash",
            storage: "hmac-sha256:short-code:v1",
            kidColumn: "kid",
          },
        ],
      },
      fixtures: baseFixtures(["users.verifier_hash", "shorties.code_hash"]),
    },
    /E5/,
  );
});

test("R-1: src referencing the harness seeder fails", () => {
  expectFail(
    "r1-seeder",
    {
      srcFiles: {
        "db/evil.ts": "import { seedTwoFactorForTest } from '../../test/migrations/fixtures';\n",
      },
    },
    /R-1/,
  );
});
