// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Architecture boundary lints (A1 §1.3 "must not" column, enforced in CI).
 *
 * Checks, all scoped to `apps/server/src` (test/ never ships in the Worker
 * bundle, so it is out of scope):
 *
 *  1. Import boundaries per module (the "must not" column of A1 §1.3).
 *     `import type` lines are exempt everywhere: they carry no runtime
 *     dependency. `src/workflows/*` follows the `jobs/` row (A1 puts
 *     Workflows under `jobs/`).
 *  2. No `env.DB` outside `src/db/` and no `env.BLOBS` outside `src/storage/`.
 *     This subsumes "no `env.DB.prepare`/`env.DB.batch` outside `db/`" and
 *     keeps `http/` from touching the database/storage bindings directly and
 *     `do/` away from D1 entirely.
 *  3. No `withSession(` anywhere (no read replicas in v1).
 *  4. No `BEGIN` in `src/` (`batch()` is the only atomic unit).
 *  5. No presigned-URL issuance in `src/storage/`.
 *  6. `src/policy/` purity: no `env`, KV, cache or JWT-claim reads.
 *  7. AN-ZK-02 no-decrypt-path: no decryption primitive for user data in
 *     `src/`. Explicitly reviewed server-secret exceptions (e.g. unwrapping
 *     a wrapped API key) must be recorded in `scripts/arch-allowlist.json`
 *     with a justification; anything unlisted fails.
 *
 * Usage: `node scripts/check-arch.mjs` (exit 0 = clean, 1 = violations).
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");
const SRC = join(ROOT, "apps", "server", "src");
const ALLOWLIST_PATH = join(HERE, "arch-allowlist.json");

// Module of a file = first path segment under src/; top-level files are the
// Worker shell ("<root>") and may wire anything.
function moduleOf(absPath) {
  const rel = relative(SRC, absPath).split(sep).join("/");
  const [first, ...rest] = rel.split("/");
  if (rest.length === 0) return "<root>";
  // A1 lists Workflows under the jobs/ row.
  if (first === "workflows") return "jobs";
  return first;
}

// Allowlist of internal target modules per importing module. Anything not
// listed here (plus `import type`, external packages and same-module
// imports) is a violation. Derived from the A1 §1.3 "may import" column;
// the "must not" column is what each deny entry enforces.
const IMPORT_ALLOW = {
  // http/: may import auth, policy, services/*, notify. Must not touch
  // env.DB / env.BLOBS directly (rule 2 covers the direct case; this covers
  // the indirect case via db/storage modules).
  http: new Set(["auth", "policy", "services", "notify"]),
  // auth/: may import db/read, db/write, crypto. Must not make authorization
  // decisions about resources -> must not import policy/.
  auth: new Set(["db", "crypto"]),
  // policy/: stub (contents land with M2+ authorization). May import db/read
  // only; must not write anything or read KV, caches, JWT role claims.
  // Target is checked at the db/read vs db/write granularity below.
  policy: new Set(["db/read"]),
  // services/<domain>/: may import policy, db/*, storage, notify, mail.
  services: new Set(["policy", "db", "storage", "notify", "mail"]),
  // db/read, db/write: expose guarded batch builders; embed policy
  // predicates only. Must not run BEGIN (rule 4) or use read replicas
  // (rule 3). No upward imports.
  db: new Set(["policy", "db"]),
  // storage/: R2 streaming only. Must not issue presigned URLs (rule 5).
  storage: new Set([]),
  // notify/: ids only, must not carry vault data (reviewed, not greppable).
  notify: new Set([]),
  // mail/: typed templates, must not receive secrets (reviewed, not greppable).
  mail: new Set([]),
  // do/: hibernation hubs only; may import notify/protocol. Must not read or
  // write D1 (rule 2 covers it).
  do: new Set(["notify"]),
  // jobs/: Cron handlers, queue consumer, Workflows; may import services/*,
  // db/*. Must not return row data from Workflow steps (reviewed at review
  // time; the R6 step allow-list test lands with the backup card).
  jobs: new Set(["services", "db"]),
  // crypto/: WebCrypto wrappers only. Must not contain any decryption path
  // for user data (rule 7 covers it). No internal imports at all.
  crypto: new Set([]),
};

const KNOWN_MODULES = new Set([
  "http",
  "auth",
  "policy",
  "services",
  "db",
  "storage",
  "notify",
  "mail",
  "crypto",
  "do",
  "jobs",
  "<root>",
]);

function listTsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const abs = join(dir, entry);
    if (statSync(abs).isDirectory()) out.push(...listTsFiles(abs));
    else if (entry.endsWith(".ts")) out.push(abs);
  }
  return out;
}

const IMPORT_RE = /^\s*import\s+(?!type\b)(?:[^'"]*?\sfrom\s+)?['"]([^'"]+)['"]/gm;
const EXPORT_FROM_RE = /^\s*export\s+[^'"]*?\sfrom\s+['"]([^'"]+)['"]/gm;

function resolveInternalTarget(fromFile, spec) {
  if (!spec.startsWith(".")) return null; // external package
  const abs = resolve(dirname(fromFile), spec);
  const rel = relative(SRC, abs).split(sep).join("/");
  if (rel.startsWith("..") || rel === "..") return "<outside>";
  if (rel === "" || !rel.includes("/")) {
    // Sibling file at src/ top level, or the directory itself.
    const top = rel === "" ? null : rel.replace(/\.ts$/, "");
    if (top === null) return "<root>";
    return KNOWN_MODULES.has(top) ? top : "<root>";
  }
  const [first, second] = rel.split("/");
  if (!KNOWN_MODULES.has(first)) return "<root>";
  // Keep one level of granularity so policy/ can allow db/read but not db/write.
  if (first === "db" || first === "services") return `${first}/${second}`;
  return first;
}

function targetAllowed(importerModule, target) {
  if (target === "<root>" || target === importerModule) return true;
  const allow = IMPORT_ALLOW[importerModule];
  if (!allow) return true; // Unknown future module: constrained by grep rules.
  if (allow.has(target)) return true;
  // db/read is importable wherever db/ is (finer-grained rule: policy).
  if (target === "db/read" && allow.has("db")) return true;
  return false;
}

// Grep rules: { id, where(files), pattern, message, allowlistedBy? }
const GREP_RULES = [
  {
    id: "no-direct-db",
    where: (f) => moduleOf(f) !== "db",
    pattern: /\benv\s*\.\s*DB\b/,
    message:
      "env.DB is only reachable from src/db/ (A1 §1.3: http/ must not touch env.DB; do/ must not read or write D1)",
  },
  {
    id: "no-direct-blobs",
    where: (f) => moduleOf(f) !== "storage",
    pattern: /\benv\s*\.\s*BLOBS\b/,
    message:
      "env.BLOBS is only reachable from src/storage/ (A1 §1.3: http/ must not touch env.BLOBS directly)",
  },
  {
    id: "no-with-session",
    where: () => true,
    pattern: /\bwithSession\s*\(/,
    message: "withSession() is banned: no read replicas in v1 (A1 §1.3 db/ row)",
  },
  {
    id: "no-begin",
    where: () => true,
    pattern: /\bBEGIN\b/,
    message: "BEGIN is banned: batch() is the only atomic unit (A1 §1.3 db/ row)",
  },
  {
    id: "no-presigned-url",
    where: (f) => moduleOf(f) === "storage",
    pattern: /presigned|Presigned|PRESIGNED/,
    message: "storage/ must not issue presigned URLs (A1 §1.3 storage/ row)",
  },
  {
    id: "policy-purity",
    where: (f) => moduleOf(f) === "policy",
    pattern: /\benv\s*\.|KVNamespace|\bcaches\b|\bjwt\b|\.\s*claims\b|getClaim/i,
    message:
      "policy/ must stay pure: no env access, no KV/caches, no JWT-claim reads (A1 §1.3 policy/ row)",
  },
];

// AN-ZK-02: no server code path can decrypt user data. Any match below must
// be recorded in scripts/arch-allowlist.json with a justification, otherwise
// the lint fails. The allowlist is for explicitly reviewed server-secret
// operations only (e.g. unwrapping a wrapped API key under its Worker
// secret) — never for user, org, cipher, attachment or Send keys.
const DECRYPT_PATTERNS = [
  /\.decrypt\b/,
  /createDecipheriv/,
  /createDecipher\s*\(/,
  /\bunwrapKey\b/,
  /Decipheriv/,
  /decryptUserData/,
];

const violations = [];

function stripComments(src) {
  // Scanner that skips string literals and strips // and /* */ comments, so
  // prose mentions of banned tokens are never violations. (A banned token
  // inside a string literal is missed; string contents are not code paths.)
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "'" || c === '"' || c === "`") {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        out += src[i];
        if (src[i] === "\\") {
          out += src[i + 1] ?? "";
          i += 2;
          continue;
        }
        i++;
        if (src[i - 1] === quote) break;
      }
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function main() {
  const files = listTsFiles(SRC);
  const allowlist = JSON.parse(readFileSync(ALLOWLIST_PATH, "utf8"));
  const allowed = new Set((allowlist.exceptions ?? []).map((e) => `${e.file}::${e.pattern}`));

  for (const file of files) {
    const rel = relative(ROOT, file).split(sep).join("/");
    const mod = moduleOf(file);
    const src = stripComments(readFileSync(file, "utf8"));

    // 1. Import boundaries (runtime imports only; `import type` exempt).
    const specs = new Set();
    for (const re of [IMPORT_RE, EXPORT_FROM_RE]) {
      for (const m of src.matchAll(re)) specs.add(m[1]);
    }
    for (const spec of specs) {
      const target = resolveInternalTarget(file, spec);
      if (target === null || target === "<outside>") {
        if (target === "<outside>") {
          violations.push(
            `${rel}: imports outside apps/server/src (${spec}): the server app is self-contained`,
          );
        }
        continue;
      }
      if (!targetAllowed(mod, target)) {
        violations.push(`${rel}: ${mod}/ must not import ${target} (A1 §1.3 "must not" column)`);
      }
    }

    // 2-6. Grep rules (comments already stripped above).
    const lines = src.split("\n");
    lines.forEach((line, i) => {
      for (const rule of GREP_RULES) {
        if (rule.where(file) && rule.pattern.test(line)) {
          violations.push(`${rel}:${i + 1}: [${rule.id}] ${rule.message}`);
        }
      }
      // 7. AN-ZK-02 no-decrypt-path.
      for (const dp of DECRYPT_PATTERNS) {
        if (dp.test(line)) {
          const key = `${rel}::${dp.source}`;
          const entry = (allowlist.exceptions ?? []).find(
            (e) => e.file === rel && e.pattern === dp.source,
          );
          if (!entry) {
            violations.push(
              `${rel}:${i + 1}: [no-decrypt-path] matches ${dp.source}: no server code path may decrypt user data (AN-ZK-02). Record an explicitly reviewed server-secret exception in scripts/arch-allowlist.json or remove it.`,
            );
          } else if (!allowed.has(key)) {
            violations.push(
              `${rel}:${i + 1}: [no-decrypt-path] allowlist entry missing justification`,
            );
          }
        }
      }
    });
  }

  if (violations.length > 0) {
    console.log(`arch-lint FAILED: ${violations.length} violation(s)\n`);
    for (const v of violations) console.log(`  ${v}`);
    process.exit(1);
  }
  console.log(`arch-lint OK: ${files.length} src file(s), boundaries + no-decrypt-path clean`);
}

main();
