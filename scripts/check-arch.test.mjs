// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Self-test for scripts/check-arch.mjs. Each bypass the Security review
 * caught (S3 on TWO-601) is planted in a temp fixture tree and must fail
 * with the expected token; the valid patterns the old lint wrongly
 * rejected must pass. Fixture trees mirror the repo layout
 * (`apps/server/src/...` + `scripts/arch-allowlist.json`) and are linted
 * via the CHECK_ARCH_ROOT override.
 *
 * Run: `node --test scripts/check-arch.test.mjs` (also wired in CI).
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const CHECKER = join(HERE, "check-arch.mjs");
const SRC_PREFIX = "apps/server/src/";

function runFixture(files, allowlist = { exceptions: [] }, symlinks = []) {
  const root = mkdtempSync(join(tmpdir(), "check-arch-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(root, rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, content);
    }
    // symlinks: [[linkRel, targetStr]] — targetStr is stored verbatim, so
    // "../db/write.ts" resolves relative to the link's directory, like a
    // real checked-in symlink.
    for (const [linkRel, targetStr] of symlinks) {
      const abs = join(root, linkRel);
      mkdirSync(dirname(abs), { recursive: true });
      symlinkSync(targetStr, abs);
    }
    mkdirSync(join(root, "scripts"), { recursive: true });
    writeFileSync(join(root, "scripts", "arch-allowlist.json"), JSON.stringify(allowlist));
    try {
      const out = execFileSync("node", [CHECKER], {
        encoding: "utf8",
        env: { ...process.env, CHECK_ARCH_ROOT: root },
      });
      return { code: 0, out };
    } catch (err) {
      return { code: err.status ?? 1, out: `${err.stdout ?? ""}${err.stderr ?? ""}` };
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function expectFail(name, files, token, allowlist, symlinks) {
  const r = runFixture(files, allowlist, symlinks);
  assert.equal(r.code, 1, `${name}: expected exit 1, got ${r.code}\n${r.out}`);
  assert.match(r.out, token, `${name}: expected ${token} in output\n${r.out}`);
}

function expectPass(name, files, allowlist, symlinks) {
  const r = runFixture(files, allowlist, symlinks);
  assert.equal(r.code, 0, `${name}: expected exit 0, got ${r.code}\n${r.out}`);
  assert.match(r.out, /arch-lint OK/, `${name}: expected OK banner\n${r.out}`);
}

// Finding 1: services/* and db/* match a db/services entry; only policy is
// denied db/write.
test("valid cross-module imports pass", () => {
  expectPass("valid-imports", {
    [`${SRC_PREFIX}http/a.ts`]: `import { x } from "../services/vault";\nconsole.log(x);\n`,
    [`${SRC_PREFIX}services/vault.ts`]: `import { b } from "../db/write";\nexport const x = b;\n`,
    [`${SRC_PREFIX}db/write.ts`]: `export const b = 1;\n`,
    [`${SRC_PREFIX}db/read.ts`]: `import { b } from "./write";\nexport const r = b;\n`,
  });
});

test("policy importing db/write still fails", () => {
  expectFail(
    "policy-db-write",
    {
      [`${SRC_PREFIX}policy/index.ts`]: `import { b } from "../db/write";\nexport const p = b;\n`,
    },
    /policy\/ must not import db\/write/,
  );
});

// Finding 2: boundaries cannot be bypassed through a third module.
test("re-export through a top-level file fails", () => {
  expectFail(
    "top-level-reexport",
    {
      [`${SRC_PREFIX}helpers.ts`]: `export { b } from "./db/write";\n`,
      [`${SRC_PREFIX}db/write.ts`]: `export const b = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { b } from "../helpers";\nconsole.log(b);\n`,
    },
    /http\/ must not import <top>\/helpers/,
  );
});

test("importing an unknown directory fails", () => {
  expectFail(
    "unknown-dir",
    {
      [`${SRC_PREFIX}util/u.ts`]: `export const u = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { u } from "../util/u";\nconsole.log(u);\n`,
    },
    /http\/ must not import <unknown>\/util/,
  );
});

test("an unknown module's own imports fail closed", () => {
  expectFail(
    "unknown-importer",
    {
      [`${SRC_PREFIX}util/u.ts`]: `import { x } from "../services/vault";\nexport const u = x;\n`,
      [`${SRC_PREFIX}services/vault.ts`]: `export const x = 1;\n`,
    },
    /util\/ must not import services\/vault/,
  );
});

test("jobs may import workflows, http may not", () => {
  expectPass("jobs-workflows", {
    [`${SRC_PREFIX}workflows/backup.ts`]: `export const w = 1;\n`,
    [`${SRC_PREFIX}jobs/cron.ts`]: `import { w } from "../workflows/backup";\nexport const c = w;\n`,
  });
  expectFail(
    "http-workflows",
    {
      [`${SRC_PREFIX}workflows/backup.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { w } from "../workflows/backup";\nconsole.log(w);\n`,
    },
    /http\/ must not import workflows/,
  );
});

// Platform bindings: workflows validate the "objectKey" step-output field
// kind against the managed storage-key shapes, so jobs/ may import
// storage/keys — but not storage/store (R2 streaming stays behind
// services/).
test("jobs may import storage keys but not the store", () => {
  expectPass("jobs-storage-keys", {
    [`${SRC_PREFIX}storage/keys.ts`]: `export function isManagedKey(k) {\n return k.startsWith("att/");\n}\n`,
    [`${SRC_PREFIX}workflows/step-output.ts`]: `import { isManagedKey } from "../storage/keys";\nexport const ok = isManagedKey("att/x");\n`,
  });
  expectPass("storage-internal", {
    [`${SRC_PREFIX}storage/keys.ts`]: `export function isManagedKey(k) {\n return k.startsWith("att/");\n}\n`,
    [`${SRC_PREFIX}storage/store.ts`]: `import { isManagedKey } from "./keys";\nexport const ok = isManagedKey("att/x");\n`,
  });
  expectPass("services-storage-store", {
    [`${SRC_PREFIX}storage/store.ts`]: `export function getBlob(k) {\n return k;\n}\n`,
    [`${SRC_PREFIX}services/vault.ts`]: `import { getBlob } from "../storage/store";\nexport const g = getBlob;\n`,
  });
  expectFail(
    "jobs-storage-store",
    {
      [`${SRC_PREFIX}storage/store.ts`]: `export function getBlob(k) {\n return k;\n}\n`,
      [`${SRC_PREFIX}jobs/backup.ts`]: `import { getBlob } from "../storage/store";\nexport const g = getBlob;\n`,
    },
    /jobs\/ must not import storage\/store/,
  );
  expectFail(
    "http-storage",
    {
      [`${SRC_PREFIX}storage/keys.ts`]: `export function isManagedKey(k) {\n return k.startsWith("att/");\n}\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { isManagedKey } from "../storage/keys";\nconsole.log(isManagedKey("att/x"));\n`,
    },
    /http\/ must not import storage\/keys/,
  );
});

test("import type of a top-level file stays exempt", () => {
  expectPass("import-type-top-level", {
    [`${SRC_PREFIX}helpers.ts`]: `export interface H { x: number }\n`,
    [`${SRC_PREFIX}http/a.ts`]: `import type { H } from "../helpers";\nconst a: H | null = null;\nconsole.log(a);\n`,
  });
});

// Finding 3: the no-decrypt-path rule has no spelling bypass.
for (const [variant, body] of Object.entries({
  destructured: `const { decrypt } = crypto.subtle;\ndecrypt.call(null);\n`,
  bracket: `subtle["decrypt"](x);\n`,
  library: `import { compactDecrypt } from "jose";\ncompactDecrypt(x);\n`,
  sodium: `export function f(x) {\n return crypto_secretbox_open(x);\n}\n`,
  keyUsages: `const k = { keyUsages: ["decrypt"] };\nconsole.log(k);\n`,
  unwrap: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\n`,
})) {
  test(`no-decrypt-path catches ${variant}`, () => {
    expectFail(`decrypt-${variant}`, { [`${SRC_PREFIX}crypto/x.ts`]: body }, /\[no-decrypt-path\]/);
  });
}

// Finding 4: destructuring / bracket access cannot smuggle the bindings in.
test("destructured DB fails outside db/", () => {
  expectFail(
    "destructure-db",
    {
      [`${SRC_PREFIX}http/a.ts`]: `const { DB } = c.env;\nDB.prepare("x");\n`,
    },
    /\[no-direct-db\]/,
  );
  expectFail(
    "bracket-db",
    {
      [`${SRC_PREFIX}http/a.ts`]: `env["DB"].prepare("x");\n`,
    },
    /\[no-direct-db\]/,
  );
  expectPass("db-own-binding", {
    [`${SRC_PREFIX}db/read.ts`]: `const { DB } = c.env;\nexport const r = DB.prepare("x");\n`,
  });
});

// Finding 5: non-.ts sources are scanned, not skipped.
test(".js sources are scanned", () => {
  expectFail(
    "js-scanned",
    {
      [`${SRC_PREFIX}http/x.js`]: `env.DB.prepare("SELECT 1");\nsubtle.decrypt(x);\n`,
    },
    /\[no-direct-db\]/,
  );
});

test("non-source files under src/ fail", () => {
  expectFail(
    "non-source",
    {
      [`${SRC_PREFIX}http/a.ts`]: `export const a = 1;\n`,
      [`${SRC_PREFIX}http/notes.md`]: `# notes\n`,
    },
    /non-source file/,
  );
});

// Finding 6: dynamic imports are checked.
test("dynamic import of db/write from http fails", () => {
  expectFail(
    "dynamic-import",
    {
      [`${SRC_PREFIX}http/a.ts`]: `const m = await import("../db/write");\nconsole.log(m);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// Finding 7: allowlist entries need a justification and a line pin.
const DECRYPT_SOURCE = "decrypt|decipher|unwrapkey|_open\\b";

test("allowlist entry without justification fails", () => {
  expectFail(
    "allowlist-no-justification",
    {
      [`${SRC_PREFIX}crypto/wrap.ts`]: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\n`,
    },
    /has no justification/,
    { exceptions: [{ file: `${SRC_PREFIX}crypto/wrap.ts`, pattern: DECRYPT_SOURCE, line: 2 }] },
  );
});

test("allowlist entry with justification passes", () => {
  expectPass(
    "allowlist-justified",
    {
      [`${SRC_PREFIX}crypto/wrap.ts`]: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\n`,
    },
    {
      exceptions: [
        {
          file: `${SRC_PREFIX}crypto/wrap.ts`,
          pattern: DECRYPT_SOURCE,
          line: 2,
          justification: "Test fixture: unwraps a wrapped API key under its Worker secret.",
          reviewedBy: "security-review",
        },
      ],
    },
  );
});

// S3 round 5 (Devin, PR #4): the exception covers its pinned line only. A
// later decrypt call in the same file still fails, and an entry without a
// line pin fails closed instead of silently covering nothing.
test("allowlist entry pinned to another line fails", () => {
  expectFail(
    "allowlist-wrong-line",
    {
      [`${SRC_PREFIX}crypto/wrap.ts`]: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\n`,
    },
    /\[no-decrypt-path\]/,
    {
      exceptions: [
        {
          file: `${SRC_PREFIX}crypto/wrap.ts`,
          pattern: DECRYPT_SOURCE,
          line: 3,
          justification: "Test fixture: pinned to the wrong line.",
        },
      ],
    },
  );
});

test("second decrypt call in an excepted file fails", () => {
  expectFail(
    "allowlist-second-call",
    {
      [`${SRC_PREFIX}crypto/wrap.ts`]: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\nexport function g(x) {\n return x.decrypt();\n}\n`,
    },
    /crypto\/wrap\.ts:5: \[no-decrypt-path\]/,
    {
      exceptions: [
        {
          file: `${SRC_PREFIX}crypto/wrap.ts`,
          pattern: DECRYPT_SOURCE,
          line: 2,
          justification: "Test fixture: only the line-2 unwrap is reviewed.",
        },
      ],
    },
  );
});

test("allowlist entry without a line pin fails closed", () => {
  expectFail(
    "allowlist-no-line",
    {
      [`${SRC_PREFIX}crypto/wrap.ts`]: `export function f(k) {\n return k.unwrapKey("AES-GCM");\n}\n`,
    },
    /must pin \{file, pattern, line\}/,
    {
      exceptions: [
        {
          file: `${SRC_PREFIX}crypto/wrap.ts`,
          pattern: DECRYPT_SOURCE,
          justification: "Test fixture: no line pin.",
        },
      ],
    },
  );
});

// S3 round 2, item 1: shared top-level files cannot launder imports. A
// runtime re-export in product.ts fails even though http/ may import
// product.ts itself; type-only imports in shared files stay green.
test("shared top-level file with runtime re-export fails", () => {
  expectFail(
    "shared-launder",
    {
      [`${SRC_PREFIX}product.ts`]: `export * from "./db/write";\n`,
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { w } from "../product";\nconsole.log(w);\n`,
    },
    /src\/product is shared shell/,
  );
});

test("shared top-level file with only type imports passes", () => {
  expectPass("shared-type-only", {
    [`${SRC_PREFIX}product.ts`]: `import type { W } from "./db/write";\nexport type P = W;\n`,
    [`${SRC_PREFIX}db/write.ts`]: `export type W = number;\n`,
    [`${SRC_PREFIX}http/a.ts`]: `import type { P } from "../product";\nconst a: P | null = null;\nconsole.log(a);\n`,
  });
});

test("typeof import in global.d.ts stays exempt", () => {
  expectPass("typeof-import", {
    [`${SRC_PREFIX}global.d.ts`]: `declare namespace Cloudflare {\n  interface GlobalProps {\n    mainModule: typeof import("./index");\n  }\n}\n`,
    [`${SRC_PREFIX}index.ts`]: `export const x = 1;\n`,
  });
});

// S3 round 2, item 2: env.ts exemption is narrowed to the declaration
// lines. A helper smuggling e.DB through the shared module still fails.
test("env.ts helper smuggling DB fails", () => {
  expectFail(
    "env-getdb",
    {
      [`${SRC_PREFIX}env.ts`]: `export interface Env {\n  DB: D1Database;\n}\nexport const getDb = (e) => e.DB;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { getDb } from "../env";\nconsole.log(getDb);\n`,
    },
    /\[no-direct-db\]/,
  );
});

test("env.ts declaration lines stay green", () => {
  expectPass("env-decl", {
    [`${SRC_PREFIX}env.ts`]: `export interface Env {\n  DB: D1Database;\n  BLOBS: R2Bucket;\n}\n`,
  });
});

// S3 round 2, item 3: require() is scanned like import.
test("require of db/write from http fails", () => {
  expectFail(
    "require-boundary",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.cjs`]: `const m = require("../db/write");\nconsole.log(m);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 2, item 4: dynamic import with a backtick literal is checked,
// and computed arguments fail closed.
test("dynamic import with backtick literal fails", () => {
  expectFail(
    "dynamic-backtick",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: "const m = await import(`../db/write`);\nconsole.log(m);\n",
    },
    /http\/ must not import db\/write/,
  );
});

test("dynamic import with computed argument fails closed", () => {
  expectFail(
    "dynamic-computed",
    {
      [`${SRC_PREFIX}http/a.ts`]: `const p = "../db/";\nconst m = await import(p + "write");\nconsole.log(m);\n`,
    },
    /non-literal/,
  );
});

test("dynamic import with template substitution fails closed", () => {
  // Split so the fixture source contains a ${...} substitution without
  // tripping noTemplateCurlyInString on this file.
  const subst = "const m = await import(`../db/$" + '{"write"}`);\nconsole.log(m);\n';
  expectFail(
    "dynamic-template-subst",
    {
      [`${SRC_PREFIX}http/a.ts`]: subst,
    },
    /non-literal/,
  );
});

test("require with non-literal argument fails closed", () => {
  expectFail(
    "require-computed",
    {
      [`${SRC_PREFIX}http/a.ts`]: `const m = require(name);\nconsole.log(m);\n`,
    },
    /non-literal/,
  );
});

// S3 round 2, item 5: symlinks under src/ fail.
test("symlink under src fails", () => {
  expectFail(
    "symlink",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { w } from "./link";\nconsole.log(w);\n`,
    },
    /symlink/,
    undefined,
    [[`${SRC_PREFIX}http/link.ts`, "../db/write.ts"]],
  );
});

// S3 round 3, item 1: a static import after other code on the same line is
// still an import (ESM hoists it) — the AST walk sees it.
test("import after code on the same line fails", () => {
  expectFail(
    "import-trailing-code",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `const a = 1; import { w } from "../db/write";\nconsole.log(a, w);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 3, item 2: the same goes for re-exports.
test("re-export after code on the same line fails", () => {
  expectFail(
    "export-trailing-code",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `const z = 1; export * from "../db/write";\nconsole.log(z);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 3, item 3: import() with a second argument is still checked —
// only the first argument matters.
test("dynamic import with extra arguments still fails", () => {
  expectFail(
    "dynamic-extra-arg",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `const m = await import("../db/write", { with: {} });\nconsole.log(m);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 3, item 4: require() with a trailing comma is still checked.
test("require with trailing comma still fails", () => {
  expectFail(
    "require-trailing-comma",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/c.cjs`]: `const m = require("../db/write",);\nconsole.log(m);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 3, item 5: env.ts still cannot launder the bindings. An
// object-literal property (`DB: e.DB,`) is not a type-annotation line, so
// the narrowed exemption does not cover it.
test("env.ts object-literal property smuggling DB fails", () => {
  expectFail(
    "env-object-literal",
    {
      [`${SRC_PREFIX}env.ts`]: `export interface Env {\n  DB: D1Database;\n}\nexport const pick = (e: any) =>\n  Object.values({\n    DB: e.DB,\n  })[0];\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { pick } from "../env";\nconsole.log(pick);\n`,
    },
    /\[no-direct-db\]/,
  );
});

// S3 round 3, item 5 (belt and braces): env.ts may hold no runtime exports
// at all, closing even the comma-less single-property variant
// (`{ DB: e.DB }` on lines that a bare annotation regex could misread).
test("env.ts runtime export fails even without a binding use", () => {
  expectFail(
    "env-runtime-export",
    {
      [`${SRC_PREFIX}env.ts`]: `export interface Env {\n  DB: D1Database;\n}\nexport const tag = "env";\n`,
    },
    /\[env-runtime-export\]/,
  );
});

// Parser switch lock-ins: import type after code stays exempt, and
// import x = require("...") is checked like any other runtime import.
test("import type after code on the same line stays exempt", () => {
  expectPass("import-type-trailing-code", {
    [`${SRC_PREFIX}db/write.ts`]: `export type W = number;\n`,
    [`${SRC_PREFIX}http/a.ts`]: `const a = 1; import type { W } from "../db/write";\nconst b: W | null = null;\nconsole.log(a, b);\n`,
  });
});

test("import equals require of db/write from http fails", () => {
  expectFail(
    "import-equals",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import w = require("../db/write");\nconsole.log(w);\n`,
    },
    /http\/ must not import db\/write/,
  );
});

// S3 round 4, item A: a directory import of src/ itself (`..` from http/)
// resolves to src/index.ts at runtime — never the always-allowed <root>.
test("directory import of src/ fails", () => {
  expectFail(
    "dir-import-src",
    {
      [`${SRC_PREFIX}index.ts`]: `export { w } from "./db/write";\n`,
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/a.ts`]: `import { w } from "..";\nconsole.log(w);\n`,
    },
    /http\/ must not import <top>\/index/,
  );
});

// S3 round 4, item B: the package self-reference resolves back into src/
// through the exports map, so it must not count as an external package.
// The fixture ships its own apps/server/package.json, which is where the
// lint reads the package name from.
test("own-package self-reference fails", () => {
  expectFail(
    "self-ref",
    {
      "apps/server/package.json": JSON.stringify({
        name: "@osv/server",
        exports: { "./app": "./src/app.ts" },
      }),
      [`${SRC_PREFIX}app.ts`]: `export { w } from "./db/write";\n`,
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/b.ts`]: `import { w } from "@osv/server/app";\nconsole.log(w);\n`,
    },
    /must not import "@osv\/server\/app"/,
  );
});

// S3 round 4, item C: an absolute-path import reaches src/ without a
// relative specifier, so it must not count as an external package.
test("absolute-path import fails", () => {
  expectFail(
    "absolute-import",
    {
      [`${SRC_PREFIX}db/write.ts`]: `export const w = 1;\n`,
      [`${SRC_PREFIX}http/c.ts`]: `import { w } from "/tmp/apps/server/src/db/write";\nconsole.log(w);\n`,
    },
    /must not import "\/tmp\/apps\/server\/src\/db\/write"/,
  );
});

// Lock-in: bare package names are still external (the B/C rule must not
// over-block real dependencies).
test("bare package imports stay external", () => {
  expectPass("bare-external", {
    [`${SRC_PREFIX}http/a.ts`]: `import { Hono } from "hono";\nconst app = new Hono();\nconsole.log(app);\n`,
  });
});

// Org-access boundary: grant relations are named only in policy/ and db/.
const ORG_ACCESS_TABLES = [
  "memberships",
  "offline_memberships",
  "offline_groups",
  "offline_group_members",
  "offline_collection_users",
  "offline_collection_groups",
  "organization_users",
  "groups_users",
  "collections_users",
  "collections_groups",
];

// ADR-002 defines memberships as the repository's organization-membership relation.
test("canonical memberships SQL respects the org-access module boundary", () => {
  const sql = `export const q = "SELECT type, status FROM memberships WHERE user_id = ?";\n`;
  for (const module of ["services", "http"]) {
    expectFail(
      `canonical-memberships-${module}`,
      { [`${SRC_PREFIX}${module}/x.ts`]: sql },
      /\[no-direct-org-access-sql\]/,
    );
  }
  expectPass("canonical-memberships-allowed", {
    [`${SRC_PREFIX}policy/org.ts`]: sql,
    [`${SRC_PREFIX}db/read.ts`]: sql,
  });
});

test("org-access tables are allowed in policy/ and db/", () => {
  const sql = ORG_ACCESS_TABLES.map((t) => `"SELECT 1 FROM ${t}"`).join(",\n  ");
  expectPass("org-access-allowed", {
    [`${SRC_PREFIX}policy/org.ts`]: `export const q = [\n  ${sql},\n];\n`,
    [`${SRC_PREFIX}db/read.ts`]: `export const q = [\n  ${sql},\n];\n`,
  });
});

for (const table of ORG_ACCESS_TABLES) {
  test(`org-access table ${table} is denied outside policy/ and db/`, () => {
    expectFail(
      `org-access-services-${table}`,
      {
        [`${SRC_PREFIX}services/x.ts`]: `export const q = "select 1 from ${table} where a = ?";\n`,
      },
      /\[no-direct-org-access-sql\]/,
    );
    expectFail(
      `org-access-http-${table}`,
      { [`${SRC_PREFIX}http/x.ts`]: `export const q = \`SELECT 1 FROM ${table}\`;\n` },
      /\[no-direct-org-access-sql\]/,
    );
  });
}

test("org-access tables are denied in mixed-case SQL", () => {
  expectFail(
    "org-access-mixed-case",
    { [`${SRC_PREFIX}services/x.ts`]: `export const q = "SeLeCt * FrOm Organization_Users";\n` },
    /services\/x\.ts:1: \[no-direct-org-access-sql\]/,
  );
  expectFail(
    "org-access-mixed-case-offline",
    { [`${SRC_PREFIX}http/x.ts`]: `export const q = "JOIN OFFLINE_Collection_Groups g";\n` },
    /\[no-direct-org-access-sql\]/,
  );
});

test("org-access table names in comments and longer identifiers stay green", () => {
  expectPass("org-access-comments", {
    [`${SRC_PREFIX}services/x.ts`]: `// reads organization_users via policy\n/* offline_groups too */\nexport const offline_groups_cache = 1;\n`,
  });
});

test("org-access comments inside nested template expressions stay green", () => {
  expectPass("org-access-template-comments", {
    [`${SRC_PREFIX}services/x.ts`]: [
      "export const n = `${/* offline_memberships */ 1}`;",
      "export const nested = `${{ value: `${1 /* organization_users */}` }.value}`;",
      "export const line = `${1 // offline_collection_groups",
      "}`;",
    ].join("\n"),
  });
});

test("org-access strings and SQL around template expressions still fail", () => {
  for (const [name, code] of [
    ["head", "export const q = `SELECT * FROM offline_memberships WHERE id = ${1}`;"],
    ["middle", "export const q = `${1} JOIN organization_users ON id = ${2}`;"],
    ["tail", "export const q = `${1} FROM offline_collection_groups`;"],
    ["expression", 'export const q = `${/* harmless */ "offline_memberships"}`;'],
    ["nested", "export const q = `${`SELECT * FROM offline_memberships`}`;"],
    ["escaped", "export const q = `\\${offline_memberships}`;"],
    ["raw-comment", "export const q = `/* offline_memberships */ ${1}`;"],
  ]) {
    expectFail(
      `org-access-template-${name}`,
      { [`${SRC_PREFIX}services/x.ts`]: code },
      /services\/x\.ts:1: \[no-direct-org-access-sql\]/,
    );
  }
});

test("template expression comments preserve violation line numbers", () => {
  expectFail(
    "org-access-template-lines",
    {
      [`${SRC_PREFIX}services/x.ts`]: [
        "export const q = `${/* organization_users",
        "offline_groups */ 1} JOIN offline_memberships`;",
      ].join("\n"),
    },
    /services\/x\.ts:2: \[no-direct-org-access-sql\]/,
  );
});
