// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Architecture boundary lints (A1 §1.3 "must not" column, enforced in CI).
 *
 * Checks, all scoped to `apps/server/src` (test/ never ships in the Worker
 * bundle, so it is out of scope):
 *
 *  1. Import boundaries per module (the "must not" column of A1 §1.3).
 *     Each file is parsed with the TypeScript compiler API (`typescript` is
 *     already a root devDependency, and CI installs before running this
 *     lint) and the AST is walked for runtime imports: `ImportDeclaration`
 *     (except `import type`), `export ... from` / `export * from` (except
 *     `export type`), `import x = require("...")`, and `import()` /
 *     `require()` calls whose first argument is a string literal. A parser
 *     sees what regexes miss: hoisted imports after other code on the same
 *     line, and extra call arguments (`import("...", { with: {} })`,
 *     `require("...",)`). `typeof import("...")` is an ImportTypeNode, so
 *     ambient declarations like global.d.ts stay green with no special
 *     stripping. Any `import()`/`require()` whose argument is not a single
 *     string literal fails closed (esbuild may glob it).
 *     `src/workflows/*` follows the `jobs/` row (A1 puts Workflows under
 *     `jobs/`). Unknown directories under `src/` fail closed (no boundary
 *     row yet); top-level `src/*.ts` wiring files are importable at
 *     runtime only by the `<root>` shell or, for the shared shell modules
 *     (`env`, `product`, `global.d`), by anyone — and those shared
 *     modules may have no internal runtime imports or re-exports at all,
 *     so they cannot launder a banned import. The `src/` directory itself
 *     is never the always-allowed `<root>`: a directory import of it
 *     (`..` from `http/`) resolves to `<top>/index`, the runtime
 *     `src/index.ts`. A non-relative specifier counts as an external
 *     package only if it is a bare package name: absolute paths, `file:`
 *     URLs, package-imports (`#...`) specifiers, and the server's own
 *     package name (read from `apps/server/package.json`, resolved back
 *     into `src/` through the exports map) all fail closed, for every
 *     importing module including the `<root>` shell. Any symlink under
 *     `src/` is itself a violation (links bypass module resolution).
 *  2. No `DB` outside `src/db/` and no `BLOBS` outside `src/storage/`.
 *     The bare binding names are matched (not just `env.DB`), so
 *     destructuring (`const { DB } = c.env`) and bracket access
 *     (`env["DB"]`) cannot smuggle the binding in. This subsumes "no
 *     `env.DB.prepare`/`env.DB.batch` outside `db/`" and keeps `http/`
 *     from touching the database/storage bindings directly and `do/`
 *     away from D1 entirely. Only full type-annotation lines (`DB:
 *     D1Database;`) in `src/env.ts` are exempt — object-literal properties
 *     (`DB: e.DB,`) do not match — and `src/env.ts` may hold no runtime
 *     exports at all (rule env-runtime-export), so a helper smuggling
 *     `e.DB` through the shared module still fails.
 *  3. No `withSession(` anywhere (no read replicas in v1).
 *  4. No `BEGIN` in `src/` (`batch()` is the only atomic unit).
 *  5. No presigned-URL issuance in `src/storage/`.
 *  6. `src/policy/` purity: no `env`, KV, cache or JWT-claim reads.
 *  7. AN-ZK-02 no-decrypt-path: no decryption primitive for user data in
 *     `src/`, matched case-insensitively without requiring a leading dot
 *     so destructured (`const { decrypt } = ...`), bracket
 *     (`subtle["decrypt"]`), library (`compactDecrypt`, `*_open`) and
 *     key-usage (`keyUsages: ["decrypt"]`) forms all fail. Explicitly
 *     reviewed server-secret exceptions (e.g. unwrapping a wrapped API
 *     key) must be recorded in `scripts/arch-allowlist.json` pinned to the
 *     exact 1-based source line with a non-empty justification; anything
 *     unlisted, unjustified, unpinned, or on a different line fails, so a
 *     later decrypt call in an excepted file is still caught.
 *  8. Org-access boundary: org membership, group membership and collection
 *     user/group grant relations (`organization_users`, `groups_users`,
 *     `collections_users`, `collections_groups` and the `offline_*` fact
 *     tables) are named only in `src/policy/` and `src/db/`, matched
 *     case-insensitively in code and string/template text (comments are
 *     ignored). Other modules go through `policy/` (rule no-direct-org-access-sql).
 *
 * Usage: `node scripts/check-arch.mjs` (exit 0 = clean, 1 = violations).
 * `CHECK_ARCH_ROOT` overrides the repo root (used by the self-test
 * `scripts/check-arch.test.mjs` to lint fixture trees).
 */

import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = process.env.CHECK_ARCH_ROOT
  ? resolve(process.env.CHECK_ARCH_ROOT)
  : resolve(HERE, "..");
const SRC = join(ROOT, "apps", "server", "src");
// Fixture trees (CHECK_ARCH_ROOT) mirror the repo layout, so they bring
// their own scripts/arch-allowlist.json.
const ALLOWLIST_PATH = process.env.CHECK_ARCH_ROOT
  ? join(ROOT, "scripts", "arch-allowlist.json")
  : join(HERE, "arch-allowlist.json");

// The server's own package name, read from apps/server/package.json (never
// hardcoded): a self-reference specifier (`@osv/server/...`) resolves back
// into src/ through the exports map, so it must not count as external.
// Fixture trees (CHECK_ARCH_ROOT) need not include a package.json; without
// it the self-reference check is skipped.
let SERVER_SELF_NAME = null;
try {
  const pkg = JSON.parse(readFileSync(join(ROOT, "apps", "server", "package.json"), "utf8"));
  if (typeof pkg?.name === "string" && pkg.name.length > 0) SERVER_SELF_NAME = pkg.name;
} catch {
  // No package.json in this tree — self-reference check stays off.
}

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
  // Targets resolve at one level of granularity (like db/services), so the
  // self-grant keeps intra-module imports (store -> keys) working.
  storage: new Set(["storage"]),
  // notify/: ids only, must not carry vault data (reviewed, not greppable).
  notify: new Set([]),
  // mail/: typed templates, must not receive secrets (reviewed, not greppable).
  mail: new Set([]),
  // do/: hibernation hubs only; may import notify/protocol. Must not read or
  // write D1 (rule 2 covers it).
  do: new Set(["notify"]),
  // jobs/: Cron handlers, queue consumer, Workflows; may import services/*,
  // db/*, workflows/*, and storage/keys only. The storage/keys grant is for
  // the pure key-shape predicates (used by the Workflow step-output
  // "objectKey" field kind); storage/store (R2 streaming) stays behind
  // services/. Must not return row data from Workflow steps (reviewed at
  // review time; the R6 step allow-list test lands with the backup card).
  jobs: new Set(["services", "db", "workflows", "storage/keys"]),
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
  "workflows",
  "<root>",
]);

// Top-level src/*.ts files (the Worker shell) that feature modules may
// import at runtime. Anything else at the top level (e.g. a helper dropped
// there to dodge the module rows) is importable only by <root> or by
// `import type`. `global.d.ts` is ambient declarations; a runtime import of
// it is listed here so the rule is explicit, not because one is expected.
const TOP_LEVEL_SHARED = new Set(["env", "product", "global.d"]);

// Key of a top-level file for the shared-shell check: "env.ts" -> "env",
// "global.d.ts" -> "global.d" (a naive extension strip would give "global").
function topLevelKey(topRel) {
  if (topRel.endsWith(".d.ts")) return `${topRel.slice(0, -".d.ts".length)}.d`;
  const dot = topRel.lastIndexOf(".");
  return dot === -1 ? topRel : topRel.slice(0, dot);
}

function isTopLevelSharedFile(absPath) {
  const rel = relative(SRC, absPath).split(sep).join("/");
  if (rel.includes("/")) return false;
  return TOP_LEVEL_SHARED.has(topLevelKey(rel));
}

// Source extensions the Worker bundler (wrangler) will compile. Every one
// of these is linted; an unlisted source file under src/ is itself a
// violation (fail closed on extension tricks).
const SOURCE_EXTS = [".ts", ".mts", ".cts", ".tsx", ".jsx", ".js", ".mjs", ".cjs"];
const SOURCE_EXT_RE = /\.(?:d\.ts|ts|mts|cts|tsx|jsx|js|mjs|cjs)$/;

function listSourceFiles(dir) {
  const sources = [];
  const nonSources = [];
  const symlinks = [];
  for (const entry of readdirSync(dir)) {
    const abs = join(dir, entry);
    // lstat (not stat): a symlink to a banned module resolves through stat
    // and reads straight through it, laundering the import. Any symlink
    // under src/ is itself a violation — never followed.
    if (lstatSync(abs).isSymbolicLink()) {
      symlinks.push(abs);
      continue;
    }
    if (lstatSync(abs).isDirectory()) {
      const sub = listSourceFiles(abs);
      sources.push(...sub.sources);
      nonSources.push(...sub.nonSources);
      symlinks.push(...sub.symlinks);
    } else if (SOURCE_EXTS.some((ext) => entry.endsWith(ext))) {
      sources.push(abs);
    } else if (entry.includes(".")) {
      // A non-source file (not extensionless like LICENSE) sitting in
      // src/ is almost certainly a mistake; fail rather than ignore it.
      nonSources.push(abs);
    }
  }
  return { sources, nonSources, symlinks };
}

// The import scan parses each file with the TypeScript compiler API and
// walks the AST. Line-anchored regexes miss hoisted imports after other code
// on the same line (`const a = 1; import ...`), and call-shape regexes miss
// extra arguments (`import("...", { with: {} })`, `require("...",)`), so the
// scan is syntactic, not textual.
const require = createRequire(import.meta.url);
let ts;
try {
  ts = require("typescript");
} catch {
  console.error(
    "arch-lint ERROR: the `typescript` package is required for the import-boundary scan but was not found. Run `pnpm install` first (typescript is a root devDependency).",
  );
  process.exit(1);
}

function scriptKindFor(file) {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (file.endsWith(".ts") || file.endsWith(".mts") || file.endsWith(".cts")) {
    return ts.ScriptKind.TS;
  }
  return ts.ScriptKind.JS;
}

// Runtime module specifiers imported by `file` (`specs`), plus one entry per
// dynamic import()/require() whose argument is not a single string literal
// (`nonLiterals`: a variable, concatenation, or template with substitutions
// — esbuild may glob those, so they fail closed; extra arguments such as
// import assertions or trailing commas are ignored).
function collectImports(file, text) {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKindFor(file));
  const specs = new Set();
  const nonLiterals = [];
  function visit(node) {
    if (ts.isImportDeclaration(node)) {
      // `import type ...` carries no runtime dependency. `import { type X }`
      // still counts: fail closed, as before.
      if (!node.importClause?.isTypeOnly && ts.isStringLiteral(node.moduleSpecifier)) {
        specs.add(node.moduleSpecifier.text);
      }
    } else if (ts.isExportDeclaration(node)) {
      // Covers `export ... from` and `export * from`; `export type` is exempt.
      if (node.moduleSpecifier && !node.isTypeOnly && ts.isStringLiteral(node.moduleSpecifier)) {
        specs.add(node.moduleSpecifier.text);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      // import x = require("...");
      if (!node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference)) {
        const expr = node.moduleReference.expression;
        if (expr && ts.isStringLiteral(expr)) specs.add(expr.text);
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const isDynamicImport = callee.kind === ts.SyntaxKind.ImportKeyword;
      const isRequireCall = ts.isIdentifier(callee) && callee.text === "require";
      if (isDynamicImport || isRequireCall) {
        const first = node.arguments[0];
        if (first && (ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first))) {
          specs.add(first.text);
        } else {
          nonLiterals.push(isDynamicImport ? "import()" : "require()");
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return { specs, nonLiterals };
}

function resolveInternalTarget(fromFile, spec) {
  if (!spec.startsWith(".")) {
    // A non-relative specifier counts as an external package only if it is
    // a bare package name. Absolute paths, file: URLs and package-imports
    // (#...) specifiers can resolve back into src/ (verified with esbuild),
    // as can the server's own package name through the exports map — all
    // fail closed here instead of passing as "external".
    if (spec.startsWith("/") || spec.startsWith("file:") || spec.startsWith("#")) {
      return "<absolute>";
    }
    if (
      SERVER_SELF_NAME &&
      (spec === SERVER_SELF_NAME || spec.startsWith(`${SERVER_SELF_NAME}/`))
    ) {
      return "<self-ref>";
    }
    return null; // external package
  }
  const abs = resolve(dirname(fromFile), spec);
  const rel = relative(SRC, abs).split(sep).join("/");
  if (rel === ".." || rel.startsWith("../")) return "<outside>";
  // The src/ directory itself resolves to src/index.ts at runtime — never
  // the always-allowed <root> shell.
  if (rel === "") return "<top>/index";
  if (!rel.includes("/")) {
    // Sibling file at src/ top level.
    const top = topLevelKey(rel);
    if (KNOWN_MODULES.has(top)) return top;
    // A top-level file: distinguishable so only <root> (and, for the
    // shared shell modules, everyone) may import it at runtime.
    return `<top>/${top}`;
  }
  const [first, second] = rel.split("/");
  // Unknown directory: no boundary row yet — fail closed, never <root>.
  if (!KNOWN_MODULES.has(first)) return `<unknown>/${first}`;
  // Keep one level of granularity so policy/ can allow db/read but not
  // db/write, and jobs/ can allow storage/keys but not storage/store.
  if (first === "db" || first === "services" || first === "storage")
    return `${first}/${second.replace(SOURCE_EXT_RE, "")}`;
  return first;
}

function targetAllowed(importerModule, target) {
  // The Worker shell wires anything.
  if (importerModule === "<root>") return true;
  if (target === importerModule) return true;
  if (target.startsWith("<unknown>/")) return false;
  if (target.startsWith("<top>/")) {
    return TOP_LEVEL_SHARED.has(target.slice("<top>/".length));
  }
  const allow = IMPORT_ALLOW[importerModule];
  // Unknown importing module: no boundary row yet — fail closed.
  if (!allow) return false;
  if (allow.has(target)) return true;
  // policy/ may read but must never write, even if a "db" entry appears.
  if (target === "db/write" && importerModule === "policy") return false;
  // Submodule granularity: db/* is importable wherever db/ is, and
  // services/* wherever services/ is.
  const slash = target.indexOf("/");
  if (slash !== -1 && allow.has(target.slice(0, slash))) return true;
  return false;
}

// The Env binding declaration lines (`DB: D1Database;`) are the only
// legitimate bare uses of the binding names in src/env.ts; every other line
// of that file (e.g. an appended `export const getDb = (e) => e.DB` helper)
// is checked like any other non-owning module, so the exemption cannot
// launder the bindings. Only a full type-annotation line is exempt: an
// object-literal property (`DB: e.DB,`) has a trailing comma and does not
// match, and the env-runtime-export rule bans runtime exports in env.ts
// outright, closing even the comma-less single-property variant.
function isEnvDecl(f) {
  return relative(ROOT, f).split(sep).join("/") === "apps/server/src/env.ts";
}
const ENV_DECL_LINE_RE = /^\s*(DB|BLOBS)\s*:\s*[A-Za-z_$][\w$]*(<[^>]*>)?\s*;?\s*$/;

// Relations that grant organization access: org membership, group
// membership and collection user/group grants (conventional names plus the
// offline fact tables). Whole-identifier, case-insensitive match, so mixed
// case SQL (`FrOm Organization_Users`) and quoted names are caught.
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
const ORG_ACCESS_TABLE_RE = new RegExp(`\\b(?:${ORG_ACCESS_TABLES.join("|")})\\b`, "i");

// Grep rules: { id, where(files), pattern, message, allowlistedBy? }
const GREP_RULES = [
  {
    id: "no-direct-db",
    where: (f) => moduleOf(f) !== "db",
    pattern: /\bDB\b/,
    message:
      'DB is only reachable from src/db/ (A1 §1.3: http/ must not touch env.DB; do/ must not read or write D1). Bare match is deliberate: destructuring (const { DB } = c.env) and env["DB"] cannot smuggle it in. Only the `DB: ...` declaration lines in src/env.ts are exempt',
  },
  {
    id: "no-direct-blobs",
    where: (f) => moduleOf(f) !== "storage",
    pattern: /\bBLOBS\b/,
    message:
      'BLOBS is only reachable from src/storage/ (A1 §1.3: http/ must not touch env.BLOBS directly). Bare match is deliberate: destructuring and env["BLOBS"] cannot smuggle it in. Only the `BLOBS: ...` declaration lines in src/env.ts are exempt',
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
  {
    id: "no-direct-org-access-sql",
    where: (f) => {
      const m = moduleOf(f);
      return m !== "policy" && m !== "db";
    },
    pattern: ORG_ACCESS_TABLE_RE,
    message:
      "org membership, group membership and collection user/group grant relations may only be read from src/policy/ and src/db/: other modules must ask policy/ for the decision. The table name is matched case-insensitively anywhere in code or string text (SQL in string or template literals included); comments are ignored",
  },
  {
    id: "env-runtime-export",
    where: (f) => isEnvDecl(f),
    pattern: /^\s*export\b(?!\s+(interface|type)\b)/,
    message:
      "src/env.ts must hold only the Env type declaration (A1 §1.3): no runtime exports — a helper here could launder the DB/BLOBS bindings to any module, since every module may import the shared env shell",
  },
];

// AN-ZK-02: no server code path can decrypt user data. Any match below must
// be recorded in scripts/arch-allowlist.json pinned to its exact 1-based
// source line with a justification, otherwise the lint fails. Line-pinning
// keeps an exception from covering later decrypt calls in the same file.
// The allowlist is for explicitly reviewed server-secret
// operations only (e.g. unwrapping a wrapped API key under its Worker
// secret) — never for user, org, cipher, attachment or Send keys.
// One case-insensitive alternation, no leading-dot requirement: catches
// `.decrypt(...)`, destructured `decrypt`, `subtle["decrypt"]`,
// `keyUsages: ["decrypt"]`, `compactDecrypt` (including its import line),
// `createDecipheriv`, `unwrapKey`, and libsodium-style `*_open`.
// String contents are intentionally NOT stripped (see stripComments), so
// quoted member names and key-usage lists are still matched.
const DECRYPT_PATTERNS = [/decrypt|decipher|unwrapkey|_open\b/i];

const violations = [];

function stripComments(file, src) {
  // Preserve literal tokens, not whole template expressions: ${...} contains
  // code whose comments must be stripped, including in nested templates.
  // The existing TypeScript parser distinguishes literal text from expressions
  // and regexes, so comment-like text inside those literals stays scanned.
  const source = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, scriptKindFor(file));
  const literals = new Map();
  function visit(node) {
    if (
      ts.isStringLiteralLike(node) ||
      node.kind === ts.SyntaxKind.TemplateHead ||
      node.kind === ts.SyntaxKind.TemplateMiddle ||
      node.kind === ts.SyntaxKind.TemplateTail ||
      node.kind === ts.SyntaxKind.RegularExpressionLiteral
    ) {
      literals.set(node.getStart(source), node.end);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);

  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const end = literals.get(i);
    if (end !== undefined) {
      out += src.slice(i, end);
      i = end;
      continue;
    }
    const c = src[i];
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
  const { sources: files, nonSources, symlinks } = listSourceFiles(SRC);
  const allowlist = JSON.parse(readFileSync(ALLOWLIST_PATH, "utf8"));

  // Fail closed on malformed exceptions: an entry without an exact
  // 1-based `line` would otherwise match nothing (per-line lookup below)
  // while looking reviewed, so reject it here with a pointer at the file.
  for (const [n, e] of (allowlist.exceptions ?? []).entries()) {
    if (
      typeof e?.file !== "string" ||
      typeof e?.pattern !== "string" ||
      !Number.isInteger(e?.line) ||
      e.line < 1
    ) {
      violations.push(
        `scripts/arch-allowlist.json: exception #${n} must pin {file, pattern, line} (line is the 1-based source line of the reviewed call): a file+pattern entry would also cover later decrypt calls in the same file`,
      );
    }
  }

  for (const abs of nonSources) {
    const rel = relative(ROOT, abs).split(sep).join("/");
    violations.push(
      `${rel}: non-source file under apps/server/src: only ${SOURCE_EXTS.join(" ")} are linted and bundled — rename or remove it`,
    );
  }

  for (const abs of symlinks) {
    const rel = relative(ROOT, abs).split(sep).join("/");
    violations.push(
      `${rel}: symlink under apps/server/src is banned: links bypass module resolution and can launder a banned import — inline the file instead`,
    );
  }

  for (const file of files) {
    const rel = relative(ROOT, file).split(sep).join("/");
    const mod = moduleOf(file);
    // The import scan parses the raw text: the AST walk ignores comments
    // and string contents on its own. (The grep rules below use the
    // comment-stripped form instead.)
    const text = readFileSync(file, "utf8");

    // 1. Import boundaries (runtime imports only; `import type` exempt).
    // require() counts the same as import: wrangler bundles .cjs/.js too.
    const { specs, nonLiterals } = collectImports(file, text);
    for (const kind of nonLiterals) {
      violations.push(
        `${rel}: dynamic ${kind} with non-literal argument: the bundler may include any module — use a static string literal so the boundary lint can check it`,
      );
    }
    const sharedKey = isTopLevelSharedFile(file)
      ? topLevelKey(relative(SRC, file).split(sep).join("/"))
      : null;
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
      // Fail-closed resolution bypasses: denied for every importing module,
      // including the <root> shell (checked before targetAllowed on purpose).
      if (target === "<absolute>" || target === "<self-ref>") {
        const reason =
          target === "<absolute>"
            ? "absolute-path, file: and package-imports (#) specifiers can resolve back into apps/server/src — use a relative import so the boundary lint can check it"
            : "the server's own package name resolves back into apps/server/src through the package exports map — use a relative import so the boundary lint can check it";
        violations.push(`${rel}: ${mod}/ must not import "${spec}" (${reason})`);
        continue;
      }
      // Shared shell modules (env/product/global.d) are importable by
      // anyone but may not themselves launder imports: no internal
      // runtime imports or re-exports at all.
      if (sharedKey !== null) {
        violations.push(
          `${rel}: src/${sharedKey} is shared shell: must not have internal runtime imports or re-exports (got ${target} via "${spec}"): keep wiring in the <root> shell instead (A1 §1.3)`,
        );
        continue;
      }
      if (!targetAllowed(mod, target)) {
        violations.push(`${rel}: ${mod}/ must not import ${target} (A1 §1.3 "must not" column)`);
      }
    }

    // 2-6. Grep rules (comments stripped; string contents kept, so quoted
    // member access like env["DB"] and key-usage lists like ["decrypt"]
    // are still matched).
    const lines = stripComments(file, text).split("\n");
    lines.forEach((line, i) => {
      for (const rule of GREP_RULES) {
        if (rule.where(file) && rule.pattern.test(line)) {
          // Narrow env.ts exemption: only the `DB:`/`BLOBS:` declaration
          // lines are exempt, the rest of the file is checked.
          if (
            (rule.id === "no-direct-db" || rule.id === "no-direct-blobs") &&
            isEnvDecl(file) &&
            ENV_DECL_LINE_RE.test(line)
          ) {
            continue;
          }
          violations.push(`${rel}:${i + 1}: [${rule.id}] ${rule.message}`);
        }
      }
      // 7. AN-ZK-02 no-decrypt-path. Exceptions are pinned to the exact
      // 1-based source line, so a later decrypt call in an excepted file
      // still fails.
      for (const dp of DECRYPT_PATTERNS) {
        if (dp.test(line)) {
          const entry = (allowlist.exceptions ?? []).find(
            (e) => e.file === rel && e.pattern === dp.source && e.line === i + 1,
          );
          if (!entry) {
            violations.push(
              `${rel}:${i + 1}: [no-decrypt-path] matches ${dp.source}: no server code path may decrypt user data (AN-ZK-02). Record an explicitly reviewed server-secret exception in scripts/arch-allowlist.json or remove it.`,
            );
          } else if (typeof entry.justification !== "string" || entry.justification.trim() === "") {
            violations.push(
              `${rel}:${i + 1}: [no-decrypt-path] allowlist entry for ${dp.source} has no justification: every exception needs a non-empty justification (and ideally reviewedBy)`,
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
