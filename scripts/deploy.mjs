// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deploy tooling: the only deploy logic. Three entry points (Deploy button,
 * `pnpm deploy:cloudflare`, `deploy.yml`) all run this script.
 *
 * Steps (A1 §5.2): 1 validate, 2 provisioning plan, 3 secrets, 4 pre-migration
 * safety, 5 migrate, 6 deploy, 7 health check, 8 hand-off. Plus `--rollback`
 * (refuses to roll back across a Durable Object class migration) and
 * `--rotate-secret <name>` (explicit rotation; never implicit).
 *
 * Safety rules (ADR-008 §8.5/§8.6, R6 N4):
 * - Secrets are generated only if absent, piped to `wrangler secret put`
 *   through stdin, and never printed. Every value the script handles is
 *   registered in the output scrubber, so even a hostile tool echo cannot
 *   leak it into stdout, stderr or the Actions summary.
 * - The setup token is generated and shown only on an interactive local
 *   terminal with `CI` unset. The Actions path reads it from the masked
 *   `ADMIN_SETUP_TOKEN` environment secret and never generates it.
 * - `ENV=dev` (and dev-shaped example values) are refused on any remote run.
 * - Every failure prints one `<PREFIX>-Dnnn` code with the failed check and
 *   the exact fix; the catalog lives in `docs/troubleshooting.md`.
 * - Step 1 is read-only and fails before anything is provisioned.
 *
 * Node standard library only: no new supply-chain surface.
 */
import { spawnSync } from "node:child_process";
import { randomBytes, randomInt } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = dirname(HERE);
const DEFAULT_APP_DIR = join(REPO_ROOT, "apps", "server");

/** M1 Worker secrets the tooling manages (ADR-008 §8.2 rows 1, 3–5). */
export const MANAGED_ROOTS = ["JWT_KEY_WRAP", "AUTH_KEK", "PRELOGIN_KEY"];
export const SETUP_TOKEN_NAME = "ADMIN_SETUP_TOKEN";
const MANAGED_SECRETS = [...MANAGED_ROOTS, SETUP_TOKEN_NAME];

/** Rotatable through this command (explicit only; setup token uses admin:recover). */
const ROTATABLE = new Set(MANAGED_ROOTS);

/** Placeholder namespace the config ships with until real ids are supplied. */
const UNPROVISIONED = "unprovisioned";

/**
 * Rate-limit namespace ids are not provisioned anywhere: Cloudflare takes a
 * string holding a positive integer you choose, unique within the account
 * (workers/runtime-apis/bindings/rate-limit). Bindings that share an id on
 * the same account share counters, even across Workers — so each binding
 * needs an id no other Worker on the account uses. Ids are not secrets.
 */
export const RL_NAMESPACE_RE = /^[1-9][0-9]{0,9}$/;
export function validateRatelimitId(value) {
  return typeof value === "string" && RL_NAMESPACE_RE.test(value);
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ROOT_RE = /^([a-z0-9]{8})\.([A-Za-z0-9_-]{43})$/;
const TOKEN_RE = /^[0-9A-HJKMNP-TV-Z]{20}$/;

/** Reads `<PREFIX>` from the single source of truth (`apps/server/src/product.ts`). */
export function loadPrefix(appDir = DEFAULT_APP_DIR) {
  try {
    const text = readFileSync(join(appDir, "src", "product.ts"), "utf8");
    const match = /codePrefix:\s*"([A-Za-z0-9-]+)"/.exec(text);
    if (match) return match[1];
  } catch {
    // Fall through to the documented default.
  }
  return "OSV";
}

const PREFIX = loadPrefix();

/** Failure catalog: every code the script prints, with its fix. Mirrored in docs/troubleshooting.md. */
export const DCODES = {
  D101: {
    step: 1,
    title: "wrangler executable not found",
    fix: "Install the repo-pinned wrangler (`pnpm install` in apps/server) or pass --wrangler <path>.",
  },
  D102: {
    step: 1,
    title: "wrangler version below the pinned floor",
    fix: "Run `pnpm install` in apps/server to get the pinned wrangler, then re-run.",
  },
  D103: {
    step: 1,
    title: "not authenticated with Cloudflare",
    fix: "Run `wrangler login` (local path) or set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID (Actions path).",
  },
  D104: {
    step: 1,
    title: "ENV=dev against a remote account is refused",
    fix: "Unset ENV (or set ENV=prod) for remote runs; ENV=dev is local-only.",
  },
  D105: {
    step: 1,
    title: "account plan and zone body limit unverifiable with this token",
    fix: "Informational: the deployer token cannot read billing/zone plan (OQ-P3). Confirm Workers Paid is active on the account and note the attachment cap in docs/deploy.md before uploading large files.",
  },
  D106: {
    step: 1,
    title: "DOMAIN unset or invalid",
    fix: "Set DOMAIN to the public origin with --set-domain ORIGIN (DOMAIN env equivalent; the flag wins): remote needs https, no localhost; local: http://localhost:8787 is fine.",
  },
  D107: {
    step: 1,
    title: "wrangler.jsonc missing required bindings or settings",
    fix: "Restore the binding (d1 DB, r2 BLOBS, queues JOBS, DO classes, workflows, ratelimits) or compatibility_date from main.",
  },
  D108: {
    step: 1,
    title: "published example secret value refused",
    fix: "Generate a real value (docs/deploy.md); example values from .dev.vars.example can never work.",
  },
  D109: {
    step: 1,
    title: "required secret missing with no terminal to read it from",
    fix: "Pipe the value on stdin, run on an interactive terminal, or set ADMIN_SETUP_TOKEN (Actions masked secret).",
  },
  D110: {
    step: 1,
    title: "migrations directory or manifest unreadable",
    fix: "Restore apps/server/migrations/ and manifest.json from main.",
  },
  D111: {
    step: 1,
    title: "release version unreadable",
    fix: "Restore apps/server/src/services/config.ts (CONFIG_VERSION) from main.",
  },
  D201: {
    step: 2,
    title: "provisioning failed",
    fix: "Fix the error above and re-run: a dry-run failure means nothing was created; a D1 failure leaves existing resources untouched.",
  },
  D202: {
    step: 2,
    title: "rate-limit namespace ids missing or invalid",
    fix: "Choose positive-integer ids unique on the account and re-run with --set-ratelimit RL_GLOBAL=<id> --set-ratelimit RL_CLIENT=<id> (or RL_GLOBAL_ID / RL_CLIENT_ID env); no provisioning step exists (docs/deploy.md).",
  },
  D301: {
    step: 3,
    title: "wrangler secret list failed",
    fix: "Check authentication and token scopes (secret read), then re-run. On a first deploy the script creates the Worker and retries the list; if that create deploy failed, fix the deploy error above and re-run.",
  },
  D302: {
    step: 3,
    title: "wrangler secret put failed",
    fix: "Check token scopes (secret write) and re-run; present secrets were kept, absent ones retried.",
  },
  D304: {
    step: 3,
    title: "setup-token generation refused: CI is set",
    fix: "The Actions path never generates a token. Enter it as the masked ADMIN_SETUP_TOKEN environment secret.",
  },
  D305: {
    step: 3,
    title: "setup-token display refused: stdout is not a terminal",
    fix: "Run on an interactive terminal, pipe a token on stdin, or use admin:recover.",
  },
  D306: {
    step: 3,
    title: "setup token absent and cannot be generated here",
    fix: "Provide it (interactive terminal, piped stdin, or the masked ADMIN_SETUP_TOKEN secret).",
  },
  D401: {
    step: 4,
    title: "remote schema version unreadable",
    fix: "Check D1/token scopes and re-run; nothing was migrated.",
  },
  D402: {
    step: 4,
    title: "remote schema is newer than this release: refusing downgrade",
    fix: "Deploy a release at or above the remote schema version; never downgrade.",
  },
  D403: {
    step: 4,
    title: "Time Travel bookmark failed",
    fix: "Check D1/Time Travel availability and re-run; migrations are blocked until a bookmark is recorded.",
  },
  D404: {
    step: 4,
    title: "on-demand backup could not be confirmed",
    fix: "Warning in M1 (no backup workflow yet): the bookmark above is the restore point. Pass --skip-backup to silence, or confirm the backup completed.",
  },
  D501: {
    step: 5,
    title: "migration apply failed",
    fix: "Restore with the printed time-travel command, fix the migration, then re-run.",
  },
  D601: {
    step: 6,
    title: "wrangler deploy failed",
    fix: "Fix the error above and re-run; D1 still holds the pre-deploy schema (expand-only migrations keep the old version working).",
  },
  D701: {
    step: 7,
    title: "/alive unreachable after deploy",
    fix: "Check routes/DNS for the printed URL, then re-run the health check.",
  },
  D702: {
    step: 7,
    title: "/api/config version mismatch",
    fix: "Confirm the deployed version matches this release; roll forward with a fix.",
  },
  D703: {
    step: 7,
    title: "diagnostics report a schema or binding problem",
    fix: "Compare the reported schema_version and bindings with the release notes; restore or roll forward.",
  },
  D801: {
    step: 0,
    title: "rollback refused across a Durable Object class migration",
    fix: "Roll forward with a fix instead; wrangler rollback cannot cross a DO class migration and D1 is never rolled back.",
  },
  D802: {
    step: 0,
    title: "wrangler rollback failed",
    fix: "Fix the error above and re-run with --to <version-id>; D1 still holds its data.",
  },
  D803: {
    step: 0,
    title: "no deploy receipt to roll back from",
    fix: "Deploy first, or re-run with --to <version-id> from `wrangler deployments list` (without a receipt baseline the DO-class gate cannot be verified: confirm the target predates any class migration).",
  },
  D901: {
    step: 0,
    title: "secret name cannot be rotated by this command",
    fix: "Rotate one of JWT_KEY_WRAP, AUTH_KEK, PRELOGIN_KEY; the setup token uses admin:recover.",
  },
  D902: {
    step: 0,
    title: "rotation write failed",
    fix: "Check token scopes and re-run; the previous value is still active.",
  },
};

export class DeployError extends Error {
  constructor(code, detail) {
    const entry = DCODES[code] ?? { title: "unknown error", fix: "Re-run with --help." };
    super(`${PREFIX}-${code}: ${entry.title}${detail ? ` — ${detail}` : ""}. Fix: ${entry.fix}`);
    this.name = "DeployError";
    this.code = `${PREFIX}-${code}`;
  }
}

/** Values that must never reach output. Everything printed passes through here. */
const sensitive = new Set();
export function protect(value) {
  if (typeof value === "string" && value !== "") sensitive.add(value);
}
export function scrub(text) {
  let out = String(text);
  for (const value of sensitive) {
    if (value.length >= 8 && out.includes(value)) out = out.split(value).join("[redacted]");
  }
  return out;
}
/**
 * Scrub-then-truncate: cutting first can split a secret so the remnant no
 * longer matches the scrubber and leaks. Always scrub the raw text, then cut.
 */
export function excerpt(text, n = 200) {
  return scrub(String(text ?? ""))
    .trim()
    .slice(0, n);
}
export function tailExcerpt(text, lines = 5, n = 300) {
  return scrub(String(text ?? ""))
    .trim()
    .split("\n")
    .slice(-lines)
    .join(" ")
    .slice(0, n);
}
function out(line = "") {
  process.stdout.write(`${scrub(line)}\n`);
}
function err(line = "") {
  process.stderr.write(`${scrub(line)}\n`);
}
function summary(line = "") {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (file) {
    try {
      appendFileSync(file, `${scrub(line)}\n`);
    } catch {
      // Summary is best-effort; the console output is authoritative.
    }
  }
}

export function parseArgs(argv) {
  const args = {
    command: "deploy",
    target: "local",
    appDir: DEFAULT_APP_DIR,
    wrangler: null,
    skipBackup: false,
    rotateSecret: null,
    rollbackTo: null,
    setRatelimit: {},
    setDomain: null,
    healthRetries: 30,
    help: false,
  };
  const rest = [...argv];
  while (rest.length > 0) {
    const flag = rest.shift();
    if (flag === "validate") args.command = "validate";
    else if (flag === "--rollback") args.command = "rollback";
    else if (flag === "--help" || flag === "-h") args.help = true;
    else if (flag === "--target") args.target = rest.shift() ?? "";
    else if (flag === "--app-dir") args.appDir = resolve(rest.shift() ?? "");
    else if (flag === "--wrangler") args.wrangler = rest.shift() ?? "";
    else if (flag === "--skip-backup") args.skipBackup = true;
    else if (flag === "--rotate-secret") {
      args.command = "rotate";
      args.rotateSecret = rest.shift() ?? "";
    } else if (flag === "--to") args.rollbackTo = rest.shift() ?? "";
    else if (flag === "--set-ratelimit") {
      const pair = rest.shift() ?? "";
      const eq = pair.indexOf("=");
      if (eq === -1) throw new DeployError("D202", `malformed --set-ratelimit ${pair}`);
      const id = pair.slice(eq + 1);
      if (!validateRatelimitId(id)) {
        throw new DeployError(
          "D202",
          `invalid namespace id for ${pair.slice(0, eq)}: must match ^[1-9][0-9]{0,9}$`,
        );
      }
      args.setRatelimit[pair.slice(0, eq)] = id;
    } else if (flag === "--set-domain") {
      args.setDomain = rest.shift() ?? "";
    } else if (flag === "--health-retries") {
      args.healthRetries = Number.parseInt(rest.shift() ?? "", 10);
    } else if (flag.startsWith("--")) {
      throw new DeployError("D106", `unknown flag ${flag}`);
    } else {
      throw new DeployError("D106", `unexpected argument ${flag}`);
    }
  }
  if (!["local", "remote"].includes(args.target)) {
    throw new DeployError("D106", `target must be local or remote, got ${args.target}`);
  }
  if (args.setDomain != null) {
    // Fail closed at parse time so a typo'd origin never reaches the overlay.
    validateDomain(args.setDomain, args.target);
  }
  return args;
}

/** Strip `//` and `/*` comments from JSONC without touching string contents. */
export function stripJsonc(text) {
  let outText = "";
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1] ?? "";
    if (inString) {
      outText += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      i += 1;
    } else if (ch === '"') {
      inString = true;
      outText += ch;
      i += 1;
    } else if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
    } else {
      outText += ch;
      i += 1;
    }
  }
  return outText;
}

export function loadWranglerConfig(appDir, configPath = join(appDir, "wrangler.jsonc")) {
  const path = configPath;
  if (!existsSync(path)) throw new DeployError("D107", "wrangler.jsonc not found");
  try {
    return { path, config: JSON.parse(stripJsonc(readFileSync(path, "utf8"))) };
  } catch (error) {
    throw new DeployError("D107", `wrangler.jsonc does not parse: ${error.message}`);
  }
}

/**
 * Ordered DO migration tags from `config.migrations`. The rollback gate
 * compares these — not class names — so every migration kind (new, sqlite,
 * renamed, deleted classes) trips it when the tag history changes.
 */
export function migrationTags(config) {
  const list = Array.isArray(config?.migrations) ? config.migrations : [];
  return list.map((m) => m?.tag).filter((t) => typeof t === "string");
}

/**
 * Every class a migration introduces, across all migration kinds. Step 1
 * accepts a binding class listed under any of them; the gate itself keys on
 * tags (see `migrationTags`), with the class set kept as a backstop.
 */
export function collectMigratedClasses(config) {
  const names = new Set();
  for (const m of config?.migrations ?? []) {
    for (const c of [...(m?.new_classes ?? []), ...(m?.new_sqlite_classes ?? [])]) {
      if (typeof c === "string") names.add(c);
    }
    for (const r of m?.renamed_classes ?? []) {
      const from = typeof r === "string" ? null : r?.from;
      const target = typeof r === "string" ? r : r?.to;
      if (typeof from === "string") names.delete(from);
      if (typeof target === "string") names.add(target);
    }
    for (const d of m?.deleted_classes ?? []) {
      if (typeof d === "string") names.delete(d);
    }
  }
  return names;
}

/** Values from the shipped example file can never be real secrets (F3). */
export function loadPublishedSamples(appDir) {
  const samples = new Set();
  const path = join(appDir, ".dev.vars.example");
  if (!existsSync(path)) return samples;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const match = /^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (match && !line.trim().startsWith("#")) samples.add(match[2]);
  }
  return samples;
}

export function validateRootFormat(value) {
  if (typeof value !== "string") return false;
  const match = ROOT_RE.exec(value);
  if (!match) return false;
  try {
    return Buffer.from(match[2], "base64url").length === 32;
  } catch {
    return false;
  }
}

/** Canonical setup-token form: uppercase, no separators, Crockford O→0 and I/L→1. */
export function canonicalToken(raw) {
  return String(raw ?? "")
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

export function validateSetupToken(raw) {
  return TOKEN_RE.test(canonicalToken(raw));
}

/** Mirrors the Worker domain rules (services/config.ts parseDomainVar, R2 §F). */
export function validateDomain(raw, target) {
  let url;
  try {
    url = new URL(String(raw ?? "").trim());
  } catch {
    throw new DeployError("D106", "DOMAIN is not a parseable absolute URL");
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new DeployError("D106", "DOMAIN scheme must be http or https");
  }
  if (url.username !== "" || url.password !== "") {
    throw new DeployError("D106", "DOMAIN must not carry credentials");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new DeployError("D106", "DOMAIN must not carry a query or fragment");
  }
  if (url.pathname !== "/" && !/^\/[^/]+$/.test(url.pathname)) {
    throw new DeployError("D106", "DOMAIN path prefix must be one segment, no trailing slash");
  }
  const isLocalhost = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (target === "remote" && (url.protocol !== "https:" || isLocalhost)) {
    throw new DeployError("D106", "remote DOMAIN must be an https origin, not localhost");
  }
  return { domain: url.origin + (url.pathname === "/" ? "" : url.pathname), origin: url.origin };
}

/** Release version the deploy must serve: read from the server source. */
export function loadExpectedVersion(appDir = DEFAULT_APP_DIR) {
  try {
    const text = readFileSync(join(appDir, "src", "services", "config.ts"), "utf8");
    const match = /export const CONFIG_VERSION = "([^"]+)"/.exec(text);
    if (match) return match[1];
  } catch {
    // Fall through to null; the caller fails closed.
  }
  return null;
}

export function generateRoot() {
  return `${randomBytes(4).toString("hex")}.${randomBytes(32).toString("base64url")}`;
}

export function generateSetupToken() {
  let token = "";
  for (let i = 0; i < 20; i++) token += CROCKFORD[randomInt(CROCKFORD.length)];
  return token;
}

export function groupToken(token) {
  return token.match(/.{1,4}/g).join("-");
}

function compareVersions(have, floor) {
  const parse = (v) =>
    String(v)
      .split(".")
      .map((n) => Number.parseInt(n, 10) || 0);
  const a = parse(have);
  const b = parse(floor);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0) ? 1 : -1;
  }
  return 0;
}

/** Runs wrangler with secrets never in argv; callers pass values only via `input`. */
export function runWrangler(wranglerBin, args, { cwd, input = null, timeoutMs = 120000 } = {}) {
  const childEnv = { ...process.env, WRANGLER_SEND_METRICS: "false" };
  // wrangler never needs the setup token: keep it out of the child's
  // environment so a chatty subprocess cannot exfiltrate it.
  delete childEnv.ADMIN_SETUP_TOKEN;
  const result = spawnSync(wranglerBin, args, {
    cwd,
    input,
    encoding: "utf8",
    timeout: timeoutMs,
    env: childEnv,
  });
  return {
    status: result.status ?? 1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    error: result.error ? String(result.error) : null,
  };
}

function findWrangler(args) {
  if (args.wrangler) {
    if (!existsSync(args.wrangler)) throw new DeployError("D101", `no binary at ${args.wrangler}`);
    return args.wrangler;
  }
  if (process.env.WRANGLER_BIN) return process.env.WRANGLER_BIN;
  const local = join(args.appDir, "node_modules", ".bin", "wrangler");
  if (existsSync(local)) return local;
  return "wrangler";
}

/**
 * Local overlay config so --set-ratelimit and D1 provisioning never mutate
 * the repo file. wrangler resolves `main` and `migrations_dir` relative to
 * the --config file, so the overlay pins them absolute (else every run
 * through the overlay fails to find the entrypoint or the migrations).
 */
export function writeOverlay(appDir, config) {
  const pinned = JSON.parse(JSON.stringify(config));
  if (pinned.main && !pinned.main.startsWith("/")) {
    pinned.main = resolve(appDir, pinned.main);
  }
  for (const db of pinned.d1_databases ?? []) {
    if (db.migrations_dir && !String(db.migrations_dir).startsWith("/")) {
      db.migrations_dir = resolve(appDir, db.migrations_dir);
    }
  }
  mkdirSync(join(appDir, ".deploy"), { recursive: true });
  const overlayPath = join(appDir, ".deploy", "wrangler.overlay.json");
  writeFileSync(overlayPath, `${JSON.stringify(pinned, null, 2)}\n`);
  return overlayPath;
}

/**
 * Effective RL namespace ids: `RL_GLOBAL_ID` / `RL_CLIENT_ID` env first (the
 * Actions path maps workflow inputs there so `${{ inputs.* }}` never reaches
 * the shell line), `--set-ratelimit` flags win on conflict. Every id must be
 * a positive integer string before it reaches the overlay.
 */
export function effectiveRatelimits(flagMap = {}) {
  const merged = {};
  if (process.env.RL_GLOBAL_ID) merged.RL_GLOBAL = process.env.RL_GLOBAL_ID;
  if (process.env.RL_CLIENT_ID) merged.RL_CLIENT = process.env.RL_CLIENT_ID;
  for (const [name, id] of Object.entries(flagMap)) merged[name] = id;
  for (const [name, id] of Object.entries(merged)) {
    if (!validateRatelimitId(id)) {
      throw new DeployError(
        "D202",
        `invalid namespace id for ${name}: must match ^[1-9][0-9]{0,9}$`,
      );
    }
  }
  return merged;
}

/**
 * Effective DOMAIN origin: the `DOMAIN` env first (the Actions path maps the
 * `domain` workflow input there so `${{ inputs.* }}` never reaches the shell
 * line), `--set-domain` wins on conflict. Returns the normalized origin (plus
 * optional single path segment) or null when neither is set — in which case
 * step 1 validates the repo config value as before. DOMAIN is not a secret.
 */
export function effectiveDomain(setDomain = null, target = "local") {
  const fromEnv = (process.env.DOMAIN ?? "").trim();
  const raw = setDomain != null && setDomain !== "" ? setDomain : fromEnv || null;
  if (raw == null) return null;
  return validateDomain(raw, target).domain;
}

function overlayConfig(appDir, setRatelimit, domainOverride = null) {
  const { config } = loadWranglerConfig(appDir);
  const names = new Set((config.ratelimits ?? []).map((r) => r.name));
  for (const [name, id] of Object.entries(setRatelimit)) {
    if (!names.has(name)) throw new DeployError("D202", `unknown ratelimit binding ${name}`);
    if (!validateRatelimitId(id)) {
      throw new DeployError(
        "D202",
        `invalid namespace id for ${name}: must match ^[1-9][0-9]{0,9}$`,
      );
    }
    for (const entry of config.ratelimits) {
      if (entry.name === name) entry.namespace_id = id;
    }
  }
  if (domainOverride != null) {
    config.vars = config.vars ?? {};
    config.vars.DOMAIN = domainOverride;
  }
  return writeOverlay(appDir, config);
}

/**
 * Step-2 D1 provisioning (remote only): the dry-run validates the config,
 * but on a fresh account no database exists yet for steps 4-5 to query, and
 * the real deploy (step 6) runs too late to create it. So step 2 ensures
 * exactly one resource by name (`<worker>-db`), reuses it when present, and
 * pins its id into the overlay — never into the repo file. Local targets
 * skip this entirely (Miniflare owns its state).
 */
/**
 * Pull the new database id out of `wrangler d1 create` stdout. The pinned
 * wrangler (4.156.0) has no `--json` flag on `create`: it prints
 * human-readable text plus a config snippet embedding `database_id` (JSON for
 * jsonc configs). So: whole-output JSON first, then a `database_id`/`uuid`
 * key match against the text. Returns null when nothing parses.
 */
export function extractD1Id(stdout) {
  const text = String(stdout ?? "");
  try {
    const parsed = JSON.parse(text);
    const id = parsed?.database_id ?? parsed?.uuid ?? parsed?.d1_id ?? parsed?.id;
    if (typeof id === "string" && id) return id;
  } catch {
    // Not whole-output JSON: fall through to text parsing.
  }
  const keyed = /["']?(?:database_id|uuid|d1_id)["']?\s*[:=]\s*["']?([^"'\s,;}]{8,})/.exec(text);
  if (keyed) return keyed[1].replace(/["'\s.,;]+$/g, "");
  return null;
}

export function ensureD1(ctx) {
  if (ctx.target !== "remote") return null;
  const { config } = loadWranglerConfig(ctx.appDir, ctx.configPath);
  const entry = (config.d1_databases ?? []).find((d) => d.binding === "DB");
  if (!entry) throw new DeployError("D107", "d1 binding DB missing");
  if (entry.database_id) return entry.database_id;
  const name = `${config.name ?? "osv-server"}-db`;
  const listed = runWrangler(ctx.wrangler, ["--config", ctx.configPath, "d1", "list", "--json"], {
    cwd: ctx.appDir,
  });
  if (listed.status !== 0) {
    throw new DeployError("D201", `d1 list failed: ${excerpt(listed.stderr)}`);
  }
  let existing = null;
  try {
    const dbs = JSON.parse(listed.stdout);
    existing = (Array.isArray(dbs) ? dbs : []).find((d) => d?.name === name) ?? null;
  } catch {
    throw new DeployError("D201", "d1 list returned unparseable output");
  }
  const id = existing?.uuid ?? existing?.id ?? null;
  if (id) {
    entry.database_id = id;
    ctx.configPath = writeOverlay(ctx.appDir, config);
    out(`  D1 ${name} exists: reusing ${id}`);
    return id;
  }
  // `d1 create` has no `--json` flag (pinned wrangler 4.156.0: only `d1 list`
  // supports it), so it prints human-readable text plus a config snippet that
  // embeds the new `database_id`. Parse the id out of the text.
  const created = runWrangler(ctx.wrangler, ["--config", ctx.configPath, "d1", "create", name], {
    cwd: ctx.appDir,
    timeoutMs: 120000,
  });
  if (created.status !== 0) {
    throw new DeployError("D201", `d1 create ${name} failed: ${excerpt(created.stderr)}`);
  }
  let uuid = extractD1Id(created.stdout);
  if (!uuid) {
    // The create output shape is wrangler-version-dependent: fall back to
    // listing by name rather than failing the run on unparseable text.
    const relisted = runWrangler(
      ctx.wrangler,
      ["--config", ctx.configPath, "d1", "list", "--json"],
      {
        cwd: ctx.appDir,
      },
    );
    if (relisted.status === 0) {
      try {
        const dbs = JSON.parse(relisted.stdout);
        uuid =
          (Array.isArray(dbs) ? dbs : []).find((d) => d?.name === name)?.uuid ??
          (Array.isArray(dbs) ? dbs : []).find((d) => d?.name === name)?.id ??
          null;
      } catch {
        uuid = null;
      }
    }
  }
  if (!uuid) throw new DeployError("D201", `d1 create ${name} returned no database id`);
  entry.database_id = uuid;
  ctx.configPath = writeOverlay(ctx.appDir, config);
  out(`  D1 ${name} created: ${uuid}`);
  return uuid;
}

function wranglerArgs(ctx, ...rest) {
  return ["--config", ctx.configPath, ...rest];
}

function localFlag(ctx) {
  return ctx.target === "local" ? ["--local"] : ["--remote"];
}

/** Step 1: read-only validation. Fails before anything is provisioned. */
export function stepValidate(ctx) {
  out("Step 1/8: validating environment…");
  const wranglerVersion = runWrangler(ctx.wrangler, ["--version"], { cwd: ctx.appDir });
  const versionLine = `${wranglerVersion.stdout}\n${wranglerVersion.stderr}`.trim();
  const versionMatch = /(\d+\.\d+\.\d+)/.exec(versionLine);
  if (wranglerVersion.status !== 0 || !versionMatch) {
    throw new DeployError("D101", `wrangler did not run: ${excerpt(versionLine) || "no output"}`);
  }
  let floor = "0.0.0";
  try {
    floor =
      JSON.parse(
        readFileSync(join(ctx.appDir, "package.json"), "utf8"),
      ).devDependencies?.wrangler?.replace(/^[^\d]*/, "") ?? floor;
  } catch {
    throw new DeployError("D110", "apps/server/package.json unreadable");
  }
  if (compareVersions(versionMatch[1], floor) < 0) {
    throw new DeployError("D102", `have ${versionMatch[1]}, need >= ${floor}`);
  }
  out(`  wrangler ${versionMatch[1]} (floor ${floor})`);

  if (process.env.ENV === "dev" && ctx.target === "remote") {
    throw new DeployError("D104", "ENV=dev with --target remote");
  }

  const { config } = loadWranglerConfig(ctx.appDir, ctx.configPath);
  const missing = [];
  if (!config.compatibility_date) missing.push("compatibility_date");
  if (!config.d1_databases?.some((d) => d.binding === "DB")) missing.push("d1 binding DB");
  if (!config.r2_buckets?.some((b) => b.binding === "BLOBS")) missing.push("r2 binding BLOBS");
  if (!config.queues?.producers?.some((p) => p.binding === "JOBS")) missing.push("queue JOBS");
  const classes = collectMigratedClasses(config);
  for (const name of (config.durable_objects?.bindings ?? []).map((b) => b.class_name)) {
    if (!classes.has(name)) missing.push(`DO class migration for ${name}`);
  }
  if (!Array.isArray(config.workflows) || config.workflows.length === 0) {
    missing.push("workflows declaration");
  }
  if (missing.length > 0) throw new DeployError("D107", `missing: ${missing.join(", ")}`);
  out("  wrangler.jsonc bindings present (D1, R2, Queue, DO classes, Workflows)");

  const placeholders = (config.ratelimits ?? [])
    .filter((r) => r.namespace_id === UNPROVISIONED)
    .map((r) => r.name);
  if (placeholders.length > 0) {
    if (ctx.target === "remote") throw new DeployError("D202", placeholders.join(", "));
    err(`  warning: ${placeholders.join(", ")} unprovisioned (local target continues)`);
  }

  const domain = validateDomain(config.vars?.DOMAIN, ctx.target);
  out(`  DOMAIN ${domain.domain}`);

  const migDir = join(ctx.appDir, "migrations");
  const manifestPath = join(migDir, "manifest.json");
  if (!existsSync(migDir) || !existsSync(manifestPath)) {
    throw new DeployError("D110", "migrations/ or manifest.json missing");
  }
  ctx.migrationFiles = listMigrations(migDir);
  if (ctx.migrationFiles.length === 0) throw new DeployError("D110", "no migration files");
  out(`  migrations: ${ctx.migrationFiles.length} file(s), manifest present`);

  if (ctx.target === "remote") {
    const who = runWrangler(ctx.wrangler, wranglerArgs(ctx, "whoami"), { cwd: ctx.appDir });
    if (who.status !== 0) throw new DeployError("D103", excerpt(who.stderr));
    out("  authenticated with Cloudflare");
    err(
      `  note: ${PREFIX}-D105 plan/zone limits are unverifiable with a least-privilege token; ` +
        "confirm Workers Paid before uploading large files.",
    );
  }

  ctx.domain = domain;
  ctx.config = config;
  ctx.doClasses = [...classes].sort();
  ctx.migrationTags = migrationTags(config);
  const expectedVersion = loadExpectedVersion(ctx.appDir);
  if (!expectedVersion) throw new DeployError("D111", "CONFIG_VERSION unreadable");
  ctx.expectedVersion = expectedVersion;
  out(`  release version ${expectedVersion}`);
  return ctx;
}

function listMigrations(migDir) {
  return readdirSync(migDir)
    .filter((f) => /^\d{4}_[a-z0-9_]+\.sql$/.test(f))
    .sort();
}

function secretNames(output) {
  try {
    const parsed = JSON.parse(output);
    if (Array.isArray(parsed)) return parsed.map((s) => s.name ?? s.key ?? "").filter(Boolean);
  } catch {
    // Fall through to line parsing.
  }
  return output
    .split("\n")
    .map((l) =>
      l
        .trim()
        .replace(/^[\s│┃|‐-]+/, "")
        .trim(),
    )
    .filter((l) => l !== "" && !/name|secret|─|═|│|\+|^\[/i.test(l));
}

/**
 * First-deploy signal: `wrangler secret list` fails because the Worker does
 * not exist yet. Matched narrowly on wrangler's Worker-not-found phrasing so
 * auth and scope failures still surface as D301 without side effects.
 */
export function isWorkerNotFound(result) {
  const text = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  return /worker\s+"[^"]*"\s+not found/i.test(text) || /new worker.*deploy first/i.test(text);
}

/** Step 3: generate-if-absent roots and the setup token; stdin only, never printed. */
export function stepSecrets(ctx) {
  out("Step 3/8: secrets (generate if absent, stdin only, never printed)…");
  let present;
  if (ctx.target === "local") {
    present = readDevVars(ctx);
  } else {
    // Remote only: a local rehearsal must not touch the remote account.
    let list = runWrangler(ctx.wrangler, wranglerArgs(ctx, "secret", "list"), {
      cwd: ctx.appDir,
    });
    if (list.status !== 0 && isWorkerNotFound(list)) {
      // First deploy: secret operations require the Worker to exist, so a
      // fresh account has nothing to list yet. Worker-not-found does not
      // imply a fresh database — ensureD1 reuses a surviving database by
      // name — so run the read-only schema gate first: a newer remote
      // schema throws D402 here with nothing published and no secret
      // touched. A surviving database at or below this release's schema
      // also reaches the create deploy below: step 5 migrates it and step
      // 6 redeploys, and a later failure is recorded as deployed-unhealthy
      // so the rollback baseline matches what is serving. The Worker serves
      // without secrets until step 6 redeploys it with secrets in place;
      // the admin and auth routes answer fail-closed while the secrets
      // they need are absent.
      const gate = checkRemoteSchemaGate(ctx);
      if (!gate.fresh) {
        out(
          `  surviving schema ${gate.remoteVersion ?? 0} -> ${gate.expected}: create deploy runs before step 5 migrates; step 6 redeploys…`,
        );
      }
      out("  Worker absent: deploying once to create it, then retrying the list…");
      const created = runWrangler(ctx.wrangler, wranglerArgs(ctx, "deploy"), {
        cwd: ctx.appDir,
        timeoutMs: 600000,
      });
      if (created.status !== 0) {
        err(scrub(created.stdout));
        err(scrub(created.stderr));
        throw new DeployError("D301", `create deploy failed: ${tailExcerpt(created.stderr)}`);
      }
      ctx.createDeployed = true;
      list = runWrangler(ctx.wrangler, wranglerArgs(ctx, "secret", "list"), {
        cwd: ctx.appDir,
      });
    }
    if (list.status !== 0) throw new DeployError("D301", excerpt(list.stderr));
    present = new Map(secretNames(list.stdout).map((name) => [name, true]));
  }
  const samples = loadPublishedSamples(ctx.appDir);

  const putRemote = (name, value) => {
    protect(value);
    const put = runWrangler(ctx.wrangler, wranglerArgs(ctx, "secret", "put", name), {
      cwd: ctx.appDir,
      input: value.endsWith("\n") ? value : `${value}\n`,
    });
    if (put.status !== 0) throw new DeployError("D302", `${name}: ${excerpt(put.stderr)}`);
  };

  for (const name of MANAGED_ROOTS) {
    if (present.has(name)) {
      const kept = present.get(name);
      if (typeof kept === "string") {
        protect(kept);
        if (samples.has(kept) || !validateRootFormat(kept)) {
          throw new DeployError("D108", `${name} in .dev.vars is malformed or a published example`);
        }
      }
      out(`  ${name}: present, kept (never regenerated)`);
      continue;
    }
    const value = generateRoot();
    if (ctx.target === "local") {
      writeDevVars(ctx, name, value);
    } else {
      putRemote(name, value);
    }
    protect(value);
    out(`  ${name}: generated`);
  }

  handleSetupToken(ctx, present, putRemote, samples);
  return ctx;
}

function readDevVars(ctx) {
  const path = join(ctx.appDir, ".dev.vars");
  const present = new Map();
  if (!existsSync(path)) return present;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const match = /^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (match && !line.trim().startsWith("#")) present.set(match[1], match[2]);
  }
  return present;
}

function writeDevVars(ctx, name, value) {
  protect(value);
  const path = join(ctx.appDir, ".dev.vars");
  const lines = existsSync(path) ? readFileSync(path, "utf8").split("\n") : [];
  const kept = lines.filter((l) => !new RegExp(`^\\s*${name}\\s*=`).test(l) && l !== "");
  kept.push(`${name}=${value}`);
  writeFileSync(path, `${kept.join("\n")}\n`, { mode: 0o600 });
}

function readPipedStdin() {
  if (process.stdin.isTTY) return null;
  try {
    const data = readFileSync(0, "utf8").trim();
    return data === "" ? null : data;
  } catch {
    return null;
  }
}

function handleSetupToken(ctx, present, putRemote, samples) {
  const existing = present.get(SETUP_TOKEN_NAME);
  if (existing !== undefined && existing !== true) {
    if (samples.has(existing))
      throw new DeployError("D108", `${SETUP_TOKEN_NAME} is the published example`);
    if (!validateSetupToken(existing)) {
      throw new DeployError("D108", `${SETUP_TOKEN_NAME} in .dev.vars is malformed`);
    }
    out(`  ${SETUP_TOKEN_NAME}: present, kept`);
    return;
  }
  if (existing === true) {
    out(`  ${SETUP_TOKEN_NAME}: present, kept (never regenerated)`);
    return;
  }
  const piped = readPipedStdin();
  if (piped !== null) {
    // The canonical form is what actually crosses into wrangler (and any
    // echo of it), so both forms are scrubbed — never the raw form alone.
    protect(piped);
    protect(canonicalToken(piped));
    if (samples.has(piped))
      throw new DeployError("D108", "piped setup token is the published example");
    if (!validateSetupToken(piped)) throw new DeployError("D108", "piped setup token is malformed");
    if (ctx.target === "local") writeDevVars(ctx, SETUP_TOKEN_NAME, canonicalToken(piped));
    else putRemote(SETUP_TOKEN_NAME, canonicalToken(piped));
    out(`  ${SETUP_TOKEN_NAME}: taken from stdin`);
    return;
  }
  const fromEnv = process.env[SETUP_TOKEN_NAME];
  if (fromEnv) {
    protect(fromEnv);
    protect(canonicalToken(fromEnv));
    if (samples.has(fromEnv))
      throw new DeployError("D108", "provided setup token is the published example");
    if (!validateSetupToken(fromEnv))
      throw new DeployError("D108", "provided setup token is malformed");
    if (ctx.target === "local") writeDevVars(ctx, SETUP_TOKEN_NAME, canonicalToken(fromEnv));
    else putRemote(SETUP_TOKEN_NAME, canonicalToken(fromEnv));
    out(`  ${SETUP_TOKEN_NAME}: read from the masked environment value`);
    return;
  }
  const interactive = Boolean(process.stdout.isTTY) && !process.env.CI;
  if (ctx.target === "local" && interactive) {
    const token = generateSetupToken();
    writeDevVars(ctx, SETUP_TOKEN_NAME, token);
    protect(token);
    out(`  ${SETUP_TOKEN_NAME}: generated (shown once below, never logged)`);
    out(`  setup token: ${groupToken(token)}`);
    return;
  }
  if (ctx.target === "remote" && interactive) {
    const token = generateSetupToken();
    putRemote(SETUP_TOKEN_NAME, token);
    protect(token);
    out(`  ${SETUP_TOKEN_NAME}: generated (shown once below, never logged)`);
    out(`  setup token: ${groupToken(token)}`);
    return;
  }
  if (process.env.CI) throw new DeployError("D304", "setup token generation with CI set");
  if (!process.stdout.isTTY) throw new DeployError("D305", "stdout is piped");
  throw new DeployError("D306", "no terminal, stdin, or masked value available");
}

/**
 * Read-only schema gate: refuses to publish this release against a newer
 * remote schema (D402). Safe to run before any deploy — it only reads D1.
 * Returns `{ fresh, remoteVersion, expected }`; `fresh` means the database
 * holds no tables yet so a create deploy is safe. Throws D401 when the
 * version is unreadable and D402 on a newer remote schema, without writing
 * any secret or publishing anything.
 */
export function checkRemoteSchemaGate(ctx) {
  const expected = Number.parseInt(
    ctx.migrationFiles[ctx.migrationFiles.length - 1].slice(0, 4),
    10,
  );
  const query = runWrangler(
    ctx.wrangler,
    wranglerArgs(
      ctx,
      "d1",
      "execute",
      "DB",
      ...localFlag(ctx),
      "--json",
      "--command",
      "SELECT schema_version FROM system_state WHERE id = 1",
    ),
    { cwd: ctx.appDir },
  );
  let remoteVersion = null;
  let fresh = false;
  if (query.status === 0) {
    try {
      const rows = JSON.parse(query.stdout)?.[0]?.results ?? [];
      remoteVersion = rows[0]?.schema_version ?? null;
    } catch {
      throw new DeployError("D401", "schema query returned unparseable output");
    }
  } else if (
    /no such table|not found|does not exist|No such/i.test(`${query.stdout}\n${query.stderr}`)
  ) {
    fresh = true;
  } else if (ctx.target === "local") {
    fresh = true;
  } else {
    throw new DeployError("D401", excerpt(query.stderr));
  }

  if (!fresh && remoteVersion !== null && remoteVersion > expected) {
    throw new DeployError(
      "D402",
      `remote schema ${remoteVersion} > release schema ${expected} (see docs/troubleshooting.md)`,
    );
  }
  return { fresh, remoteVersion, expected };
}

/** Step 4: pre-migration safety — version gate, Time Travel bookmark, backup. */
export function stepSafety(ctx) {
  out("Step 4/8: pre-migration safety…");
  const { fresh, remoteVersion, expected } = checkRemoteSchemaGate(ctx);
  ctx.schemaVersion = fresh ? 0 : (remoteVersion ?? 0);
  out(fresh ? "  fresh install: no prior schema" : `  schema ${ctx.schemaVersion} -> ${expected}`);

  if (ctx.target === "local") {
    ctx.bookmark = null;
    ctx.bookmarkNote = "local target has no Time Travel; the persisted volume is the restore point";
    out("  bookmark: n/a locally (persisted volume is the restore point)");
  } else if (fresh) {
    ctx.bookmark = null;
    out("  bookmark: n/a on a fresh install (nothing to restore)");
  } else {
    const stamp = new Date().toISOString();
    const info = runWrangler(
      ctx.wrangler,
      wranglerArgs(ctx, "d1", "time-travel", "info", "DB", "--timestamp", stamp, "--json"),
      { cwd: ctx.appDir },
    );
    if (info.status !== 0) throw new DeployError("D403", excerpt(info.stderr));
    ctx.bookmark = extractBookmark(info.stdout, stamp);
    if (!ctx.bookmark) throw new DeployError("D403", "no bookmark in time-travel output");
    out(`  Time Travel bookmark: ${ctx.bookmark}`);
  }

  ctx.backup = "skipped";
  if (!ctx.skipBackup && !fresh && ctx.target === "remote") {
    const trigger = runWrangler(
      ctx.wrangler,
      wranglerArgs(ctx, "workflows", "trigger", "osv-backup", "{}"),
      {
        cwd: ctx.appDir,
        timeoutMs: 60000,
      },
    );
    if (trigger.status !== 0) {
      err(`  warning: ${PREFIX}-D404 on-demand backup trigger failed; continuing (see fix).`);
      ctx.backup = "trigger-failed (D404)";
    } else {
      ctx.backup = "triggered";
      out("  on-demand backup triggered");
    }
  } else if (ctx.skipBackup) {
    out("  backup skipped (--skip-backup; operator accepts the risk)");
    ctx.backup = "skipped (--skip-backup)";
  }
  return ctx;
}

export function extractBookmark(output) {
  try {
    const parsed = JSON.parse(output);
    const candidates = [
      parsed?.bookmark,
      parsed?.bookmark_id,
      parsed?.id,
      parsed?.result?.bookmark,
    ];
    for (const candidate of candidates.flatMap((c) => (Array.isArray(c) ? c : [c]))) {
      if (typeof candidate === "string" && candidate.length > 0) return candidate;
    }
  } catch {
    // Fall through to the timestamp reference.
  }
  return null;
}

/** Step 5: apply expand-only migrations. */
export function stepMigrate(ctx) {
  out("Step 5/8: applying migrations…");
  const apply = runWrangler(
    ctx.wrangler,
    wranglerArgs(ctx, "d1", "migrations", "apply", "DB", ...localFlag(ctx)),
    { cwd: ctx.appDir, timeoutMs: 300000 },
  );
  if (apply.status !== 0) {
    err(scrub(apply.stdout));
    err(scrub(apply.stderr));
    const restore = ctx.bookmark
      ? `wrangler d1 time-travel restore DB --bookmark ${ctx.bookmark}`
      : "no bookmark on this run: restore from the last deploy receipt in .deploy/receipts/";
    throw new DeployError("D501", `migrations failed. Restore first: ${restore}`);
  }
  out("  migrations applied");
  return ctx;
}

/** Step 2 (runs after validation, before secrets): dry-run, then D1 ensure. */
export function stepProvision(ctx) {
  out("Step 2/8: provisioning (dry-run, then D1 ensure on remote)…");
  const dry = runWrangler(ctx.wrangler, wranglerArgs(ctx, "deploy", "--dry-run"), {
    cwd: ctx.appDir,
    timeoutMs: 300000,
  });
  if (dry.status !== 0) {
    err(scrub(dry.stdout));
    err(scrub(dry.stderr));
    throw new DeployError("D201", tailExcerpt(dry.stderr));
  }
  out("  dry-run clean: R2, Queue auto-provision on deploy; DO classes and Workflows from config");
  // D1 is queried in steps 4-5, before the step-6 deploy that would otherwise
  // create it — so on remote targets it is ensured here, explicitly.
  ensureD1(ctx);
  return ctx;
}

/** Step 6: deploy. */
export function extractDeployedUrl(output) {
  // Wrangler prints the serving URL inside human-readable text; the quoting
  // around it is version-dependent (run 41491973721 carried a trailing `"`
  // into the health check, which then probed `...dev"/alive` and failed every
  // attempt with D701). Exclude closers from the match and strip any that a
  // future format still leaves at the tail. Workers.dev URLs never contain
  // these characters, so this cannot trim a real URL short.
  const match = /https:\/\/[^\s"'`)>\]]+/.exec(String(output ?? ""));
  if (!match) return null;
  return match[0].replace(/[.,;:'"`)>\]]+$/, "");
}

export function stepDeploy(ctx) {
  out("Step 6/8: deploying…");
  if (ctx.target === "local") {
    out("  local target: dry-run is the deploy rehearsal (serve with `pnpm dev`)");
    return ctx;
  }
  const deployed = runWrangler(ctx.wrangler, wranglerArgs(ctx, "deploy"), {
    cwd: ctx.appDir,
    timeoutMs: 600000,
  });
  if (deployed.status !== 0) {
    err(scrub(deployed.stdout));
    err(scrub(deployed.stderr));
    throw new DeployError("D601", tailExcerpt(deployed.stderr));
  }
  const parsed = extractDeployedUrl(`${deployed.stdout}\n${deployed.stderr}`);
  if (parsed) ctx.deployedUrl = parsed;
  out(`  deployed${ctx.deployedUrl ? ` at ${ctx.deployedUrl}` : ""}`);
  return ctx;
}

/** Step 7: health check. */
export async function stepHealth(ctx) {
  out("Step 7/8: health check…");
  const base = (ctx.deployedUrl ?? ctx.domain.domain).replace(/\/+$/, "");
  if (ctx.target === "local" && !ctx.deployedUrl) {
    out("  local target: skipped (no serving worker; check `pnpm dev` + /alive manually)");
    ctx.health = "skipped-local";
    return ctx;
  }
  const get = async (path) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${base}${path}`, { signal: controller.signal });
      const text = await response.text();
      return { status: response.status, text };
    } catch (error) {
      return { status: 0, text: String(error) };
    } finally {
      clearTimeout(timer);
    }
  };
  let alive = null;
  for (let attempt = 1; attempt <= ctx.healthRetries; attempt++) {
    alive = await get("/alive");
    if (alive.status === 200) break;
    await new Promise((r) => setTimeout(r, 5000));
  }
  if (alive?.status !== 200) {
    throw new DeployError("D701", `${base}/alive returned ${alive?.status ?? "no response"}`);
  }
  out("  /alive ok");
  const configRes = await get("/api/config");
  if (configRes.status !== 200)
    throw new DeployError("D702", `/api/config returned ${configRes.status}`);
  let version = null;
  try {
    version = JSON.parse(configRes.text)?.version ?? null;
  } catch {
    throw new DeployError("D702", "/api/config is not JSON");
  }
  // The endpoint reports the serving Worker's baked-in release. A stale
  // route can still return 200 with an old build, so the version must match
  // this release (D702), not merely parse.
  const expected = ctx.expectedVersion ?? (ctx.appDir ? loadExpectedVersion(ctx.appDir) : null);
  if (expected !== null && version !== expected) {
    throw new DeployError(
      "D702",
      `serving version ${version ?? "unreported"} != release ${expected}`,
    );
  }
  if (expected === null) {
    err("  warning: release version unreadable; serving build unverified");
  }
  out(`  /api/config ok (version ${version ?? "unreported"})`);
  ctx.health = "ok";
  return ctx;
}

/** Step 8: hand-off output. Terminal-only token delivery happens in step 3. */
export function stepHandoff(ctx) {
  out("Step 8/8: hand-off…");
  const base = (ctx.deployedUrl ?? ctx.domain.domain).replace(/\/+$/, "");
  const lines = [
    "Deploy complete.",
    `  server: ${base}`,
    `  first run: ${base}/admin/setup`,
    '  clients: enter the server URL under "Self-hosted" in the official app.',
    "  cost: Workers Paid ($5/month minimum) covers the included pools; overages per docs/deploy.md.",
  ];
  for (const line of lines) {
    out(line);
    summary(line);
  }
  summary(`secret names only: ${MANAGED_SECRETS.join(", ")} (values never printed)`);
  return ctx;
}

/** Baselines are per target: a local rehearsal must never move the remote baseline. */
export function receiptPaths(appDir, target) {
  const dir = join(appDir, ".deploy", "receipts");
  return {
    dir,
    latest: join(dir, `latest-${target}.json`),
    previous: join(dir, `previous-${target}.json`),
  };
}

export function writeReceipt(ctx, outcome, opts = {}) {
  const { dir, latest, previous } = receiptPaths(ctx.appDir, ctx.target);
  mkdirSync(dir, { recursive: true });
  const receipt = {
    tool: "scripts/deploy.mjs",
    at: new Date().toISOString(),
    target: ctx.target,
    outcome,
    domain: ctx.domain?.domain ?? null,
    schemaVersion: ctx.schemaVersion ?? null,
    bookmark: ctx.bookmark ?? null,
    backup: ctx.backup ?? null,
    health: ctx.health ?? null,
    migrationTags: ctx.migrationTags ?? [],
    doClasses: ctx.doClasses ?? [],
    wranglerConfig: ctx.configPath,
  };
  const name = `${receipt.at.replace(/[:.]/g, "-")}-${ctx.target}-${outcome}.json`;
  writeFileSync(join(dir, name), `${JSON.stringify(receipt, null, 2)}\n`);
  // The baseline moves only when a release goes live: the moment step 6
  // succeeds (recorded as `deployed-unhealthy` until step 7 passes) and the
  // final success receipt. A failed run leaves a diagnostic file and keeps
  // the live baseline, so the rollback gate always sees what is serving.
  // A remote success overwrites the same-run unhealthy receipt in place, so
  // `previous` still points at the release before the live one; local
  // rehearsals shift instead (their baseline is rehearsal-only).
  if (outcome === "deployed-unhealthy" || outcome === "success") {
    if (!(outcome === "success" && opts.overwriteLive) && existsSync(latest)) {
      writeFileSync(previous, readFileSync(latest, "utf8"));
    }
    writeFileSync(latest, `${JSON.stringify({ ...receipt, file: name }, null, 2)}\n`);
  }
  out(`  receipt: .deploy/receipts/${name}`);
  return receipt;
}

function readReceiptFile(path) {
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

export function readLatestReceipt(appDir, target = "local") {
  return readReceiptFile(receiptPaths(appDir, target).latest);
}

export function readPreviousReceipt(appDir, target = "local") {
  return readReceiptFile(receiptPaths(appDir, target).previous);
}

/**
 * Pure rollback gate: the rollback target is the previous successful deploy,
 * so the gate compares the live release's migration tags (latest receipt)
 * against it — never the live config against itself, which can only agree.
 * Any tag difference (new, sqlite, renamed or deleted classes) refuses with
 * D801; unknown history fails closed with D803. The class set is a backstop
 * when both receipts carry it.
 */
export function decideRollback({
  deployedTags,
  targetTags,
  deployedClasses = null,
  targetClasses = null,
}) {
  if (!Array.isArray(deployedTags) || !Array.isArray(targetTags)) {
    return { ok: false, code: "D803" };
  }
  const sameTags =
    deployedTags.length === targetTags.length &&
    deployedTags.every((tag, i) => tag === targetTags[i]);
  if (!sameTags) return { ok: false, code: "D801" };
  if (Array.isArray(deployedClasses) && Array.isArray(targetClasses)) {
    const before = new Set(targetClasses);
    const now = new Set(deployedClasses);
    if (before.size !== now.size || [...before].some((c) => !now.has(c))) {
      return { ok: false, code: "D801" };
    }
  }
  return { ok: true };
}

export function commandRollback(ctx, args) {
  const { latest, previous } = receiptPaths(ctx.appDir, ctx.target);
  const live = readReceiptFile(latest);
  if (!live) {
    if (!args.rollbackTo) throw new DeployError("D803", "no deploy receipt on this machine");
    // Recovery path: the operator named an explicit version, so there is no
    // baseline to verify the class gate against. Proceed loudly.
    err(
      "  warning: no deploy receipt — the DO-class gate could not be verified; " +
        "confirm the target predates any class migration before relying on it.",
    );
    if (runRollback(ctx, args) === "executed") {
      recordLiveAfterRollback(ctx, {
        migrationTags: null,
        doClasses: [],
        note: "explicit --to with no receipt baseline: target history unknown",
      });
    }
    return;
  }
  out(`Last deploy: ${live.at} (${live.target}); D1 is never rolled back.`);
  if (live.bookmark) {
    out(
      `Data restore (operator decision only): wrangler d1 time-travel restore DB --bookmark ${live.bookmark}`,
    );
  }
  const before = readReceiptFile(previous);
  if (!args.rollbackTo && !before) {
    throw new DeployError("D803", "no earlier successful deploy to roll back to");
  }
  // The default target is the previous successful deploy; an explicit --to
  // is still bounded by the last-deploy boundary: when the live release
  // crossed a migration, no rollback is safe.
  const decision = decideRollback({
    deployedTags: live.migrationTags ?? null,
    targetTags: (before ?? live).migrationTags ?? null,
    deployedClasses: live.doClasses ?? null,
    targetClasses: (before ?? live).doClasses ?? null,
  });
  if (!decision.ok) {
    if (decision.code === "D803") {
      throw new DeployError(
        "D803",
        "migration history of the rollback boundary is unavailable: confirm the target predates any class migration",
      );
    }
    throw new DeployError("D801", "DO migration tags changed between the last two deploys");
  }
  if (args.rollbackTo && before) {
    out("  note: only the last-deploy boundary was verified for --to; older history is unknown");
  }
  if (runRollback(ctx, args) !== "executed") return;
  if (args.rollbackTo) {
    // An explicit version's migration history is unknown, so future
    // rollbacks must fail closed until a fresh deploy records the tags.
    recordLiveAfterRollback(ctx, { ...live, migrationTags: null });
  } else {
    recordLiveAfterRollback(ctx, before);
  }
}

/**
 * After a rollback the live Worker is the target, not the old receipt pair:
 * move the target into `latest` and drop `previous`. Anything older is
 * unverified history — the next rollback must fail closed (D803) rather than
 * re-check a boundary it already crossed.
 */
function recordLiveAfterRollback(ctx, liveReceipt) {
  const { dir, latest, previous } = receiptPaths(ctx.appDir, ctx.target);
  mkdirSync(dir, { recursive: true });
  const receipt = {
    tool: "scripts/deploy.mjs",
    at: new Date().toISOString(),
    target: ctx.target,
    outcome: "rollback",
    domain: liveReceipt?.domain ?? null,
    schemaVersion: liveReceipt?.schemaVersion ?? null,
    bookmark: liveReceipt?.bookmark ?? null,
    backup: liveReceipt?.backup ?? null,
    health: liveReceipt?.health ?? null,
    migrationTags: liveReceipt?.migrationTags ?? null,
    doClasses: liveReceipt?.doClasses ?? [],
    wranglerConfig: ctx.configPath,
  };
  const name = `${receipt.at.replace(/[:.]/g, "-")}-${ctx.target}-rollback.json`;
  writeFileSync(join(dir, name), `${JSON.stringify(receipt, null, 2)}\n`);
  writeFileSync(latest, `${JSON.stringify({ ...receipt, file: name }, null, 2)}\n`);
  if (existsSync(previous)) rmSync(previous);
  out(`  receipt: .deploy/receipts/${name} (live baseline updated)`);
}

function runRollback(ctx, args) {
  if (ctx.target === "local") {
    out(
      `local rehearsal: would run \`wrangler rollback${args.rollbackTo ? ` ${args.rollbackTo}` : ""}\``,
    );
    return "rehearsed";
  }
  const rolled = runWrangler(
    ctx.wrangler,
    wranglerArgs(ctx, "rollback", ...(args.rollbackTo ? [args.rollbackTo] : []), "-y"),
    { cwd: ctx.appDir, timeoutMs: 600000 },
  );
  if (rolled.status !== 0) {
    err(scrub(rolled.stdout));
    err(scrub(rolled.stderr));
    throw new DeployError("D802", tailExcerpt(rolled.stderr));
  }
  out("Rollback complete (code only; D1 untouched).");
  return "executed";
}

export function commandRotate(ctx, args) {
  const name = args.rotateSecret;
  if (!ROTATABLE.has(name)) {
    const hint =
      name === SETUP_TOKEN_NAME
        ? "the setup token rotates through admin:recover, never here"
        : `expected one of ${[...ROTATABLE].join(", ")}`;
    throw new DeployError("D901", `${name}: ${hint}`);
  }
  out(`Rotating ${name}…`);
  out(
    "  effect: JWT_KEY_WRAP rotation rolls the signing key automatically (no logout); AUTH_KEK rotation re-encrypts on use; PRELOGIN_KEY rotation changes every decoy at once. A suspected disclosure of JWT_KEY_WRAP needs rotation plus revocation (docs/troubleshooting.md).",
  );
  const value = generateRoot();
  protect(value);
  // `wrangler secret put` without --local writes the deployed Worker secret:
  // a local rotation must only touch .dev.vars, never production.
  if (ctx.target === "local") {
    writeDevVars(ctx, name, value);
    out(`  ${name}: rotated locally in .dev.vars (new value never printed)`);
    return;
  }
  const put = runWrangler(ctx.wrangler, wranglerArgs(ctx, "secret", "put", name), {
    cwd: ctx.appDir,
    input: `${value}\n`,
  });
  if (put.status !== 0) throw new DeployError("D902", excerpt(put.stderr));
  out(`  ${name}: rotated (new value never printed)`);
}

function usage() {
  return [
    `usage: node scripts/deploy.mjs [validate|--rollback|--rotate-secret NAME] [flags]`,
    "",
    "commands (default: full 8-step deploy):",
    "  validate               step 1 only; read-only, safe in CI",
    "  --rollback [--to ID]   code rollback; refuses across DO class migrations",
    "  --rotate-secret NAME   explicit rotation of JWT_KEY_WRAP, AUTH_KEK or PRELOGIN_KEY",
    "",
    "flags:",
    "  --target local|remote  local rehearses with Miniflare state (default local)",
    "  --app-dir PATH         deployable app dir (default apps/server)",
    "  --wrangler PATH        wrangler binary (default: app node_modules, then PATH)",
    "  --skip-backup          skip the on-demand backup trigger (operator accepts the risk)",
    "  --set-ratelimit N=ID   fill a placeholder RL namespace id (repeatable; ID must match ^[1-9][0-9]{0,9}$)",
    "                         RL_GLOBAL_ID / RL_CLIENT_ID env are equivalent; flags win",
    "  --set-domain ORIGIN    override vars.DOMAIN (remote must be https, no localhost)",
    "                         DOMAIN env is equivalent; the flag wins",
    "  --health-retries N     health-check polls, 5s apart (default 30)",
    "  -h, --help             this text",
    "",
    "Every failure prints one OSV-Dnnn code; see docs/troubleshooting.md.",
  ].join("\n");
}

export function isMain(url) {
  return process.argv[1] !== undefined && url === pathToFileURL(process.argv[1]).href;
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    if (error instanceof DeployError) {
      err(error.message);
      process.exitCode = 1;
      return;
    }
    throw error;
  }
  if (args.help) {
    out(usage().replace(/OSV-Dnnn/, `${PREFIX}-Dnnn`));
    return;
  }
  const ctx = {
    target: args.target,
    appDir: resolve(args.appDir),
    wrangler: null,
    configPath: join(resolve(args.appDir), "wrangler.jsonc"),
    healthRetries: Number.isFinite(args.healthRetries) ? args.healthRetries : 30,
    skipBackup: args.skipBackup,
    domain: null,
    config: null,
    doClasses: [],
    migrationTags: [],
    migrationFiles: [],
    schemaVersion: null,
    bookmark: null,
    backup: null,
    health: null,
    deployedUrl: null,
    createDeployed: false,
    deployedUnhealthyWritten: false,
  };
  const outcome = "success";
  try {
    // findWrangler (D101), effectiveRatelimits (D202) and effectiveDomain
    // (D106) throw DeployError, so they run inside the try: otherwise an
    // invalid RL_GLOBAL_ID / RL_CLIENT_ID or DOMAIN escapes as an unhandled
    // rejection instead of the single scrubbed OSV-Dnnn line.
    ctx.wrangler = findWrangler({ ...args, appDir: ctx.appDir });
    const ratelimits = effectiveRatelimits(args.setRatelimit);
    const domainOverride = effectiveDomain(args.setDomain, args.target);
    if (Object.keys(ratelimits).length > 0 || domainOverride != null) {
      ctx.configPath = overlayConfig(ctx.appDir, ratelimits, domainOverride);
    }
    if (args.command === "rollback") {
      commandRollback(ctx, args);
      return;
    }
    if (args.command === "rotate") {
      stepValidate(ctx);
      commandRotate(ctx, args);
      return;
    }
    stepValidate(ctx);
    if (args.command === "validate") {
      out("Validation clean: nothing provisioned, nothing changed.");
      return;
    }
    stepProvision(ctx);
    stepSecrets(ctx);
    stepSafety(ctx);
    stepMigrate(ctx);
    stepDeploy(ctx);
    if (ctx.target === "remote") {
      // Step 6 succeeded: this code is live even if step 7 fails, so move
      // the rollback baseline now (marked deployed-unhealthy).
      writeReceipt(ctx, "deployed-unhealthy");
      ctx.deployedUnhealthyWritten = true;
    }
    await stepHealth(ctx);
    stepHandoff(ctx);
    writeReceipt(ctx, outcome, ctx.target === "remote" ? { overwriteLive: true } : {});
  } catch (error) {
    if (error instanceof DeployError) {
      err(error.message);
      // Only the full deploy provisions state, so only it leaves a receipt;
      // validate/rollback/rotate stay side-effect free even on failure.
      if (args.command === "deploy") {
        try {
          // A step-3 create deploy already went live: a later pre-step-7
          // failure must still move the rollback baseline to what is
          // serving, mirroring the step-6 path above. The diagnostic
          // `failed` receipt below is still written afterwards.
          if (ctx.target === "remote" && ctx.createDeployed && !ctx.deployedUnhealthyWritten) {
            writeReceipt(ctx, "deployed-unhealthy");
            ctx.deployedUnhealthyWritten = true;
          }
          writeReceipt(ctx, "failed");
        } catch {
          // Receipts are best-effort on failure paths.
        }
      }
      process.exitCode = 1;
      return;
    }
    throw error;
  }
}

if (isMain(import.meta.url)) {
  await main();
}
