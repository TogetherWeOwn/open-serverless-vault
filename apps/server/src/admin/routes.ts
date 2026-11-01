// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin routes: first-run bootstrap and the admin session (ADR-008 §8.6–§8.7,
 * UX `admin-bootstrap-ux` §3–§6, A-1–A-6).
 *
 * Every `/admin/setup*` and `/admin/login` POST runs, in order: the A-5
 * pre-checks (Origin, Sec-Fetch-Site, Content-Type — before any reservation
 * or counter), Tier 1 class limits, syntax plus the A-1 passphrase rules,
 * then the §8.6 lifecycle. Setup wrong codes reserve-then-compare (at most 5
 * comparisons per token, parallel-safe via the reservation's RETURNING
 * count); the seal is one guarded batch. Login checks the Tier 2
 * `rate_counters` rows before PBKDF2 and never reaches the KDF when the
 * state is unsealed or recovering (A-4).
 *
 * All admin responses carry `Cache-Control: no-store` and
 * `frame-ancestors 'none'`. GET and HEAD never change state. The S7 404 is
 * byte-identical for every cause (secret absent, sealed, burned, stale
 * generation) and writes nothing to the DB.
 *
 * Route-auth inventory for the auth framework card: `ADMIN_ROUTE_ENTRIES`
 * mirrors its `RouteAuthEntry` shape (`public` vs `admin`), so that card's
 * rebase can move these paths under `registerRoute` + `ROUTE_INVENTORY`
 * mechanically.
 */

import { Hono } from "hono";
import manifestJson from "../../migrations/manifest.json";
import {
  adoptGeneration,
  createSession,
  deleteCounter,
  deleteSession,
  readAdminState,
  readCounter,
  readSession,
  recordSetupFailure,
  reserveSetupAttempt,
  sealAdmin,
  slideSessionIdle,
  writeAudit,
  writeCounter,
} from "../db/admin";
import type { AdminStateRow } from "../db/admin";
import type { Env } from "../env";
import { buildDiagnostics } from "./diagnostics";
import {
  ADMIN_LOGIN_PURPOSE,
  ADMIN_LOGIN_SUBJECT,
  deriveSubKey,
  evaluateThrottle,
  nextCeilingRow,
  nextPrefixRow,
  parseRoot,
  THROTTLE_HMAC_LABEL,
  throttleRowKey,
} from "./throttle";
import { SETUP_LIMITS, LOGIN_LIMITS, checkClassLimits } from "./rate-limit";
import {
  CSRF_HEADER,
  base64urlDecode,
  clientPrefix,
  deriveCsrfToken,
  issueSession,
  parseSessionCookie,
  serializeSessionCookie,
  SESSION_ABSOLUTE_MS,
  SESSION_IDLE_MS,
} from "./session";
import {
  canonicalize,
  codeDigest,
  generationHash,
  isCanonicalCode,
  timingSafeEqual,
} from "./token";
import { APP_JS } from "./ui/app-js";
import { diagnosticsPage, loginPage, notSetUpPage, recoveringPage, setupPage } from "./ui/pages";
import { STYLES_CSS } from "./ui/styles";
import { checkPassphraseRules, deriveVerifier, passphraseRuleCopy, verifyPassphrase } from "./verifier";

export interface AdminRouteEntry {
  method: string;
  path: string;
  auth: "public" | "admin";
}

/** Mirrors the auth framework's inventory shape (see module doc). */
export const ADMIN_ROUTE_ENTRIES: AdminRouteEntry[] = [
  { method: "GET", path: "/admin/setup", auth: "public" },
  { method: "POST", path: "/admin/setup", auth: "public" },
  { method: "GET", path: "/admin/login", auth: "public" },
  { method: "POST", path: "/admin/api/login", auth: "public" },
  { method: "GET", path: "/admin", auth: "admin" },
  { method: "GET", path: "/admin/api/session", auth: "admin" },
  { method: "POST", path: "/admin/api/session/keepalive", auth: "admin" },
  { method: "POST", path: "/admin/api/signout", auth: "admin" },
  { method: "GET", path: "/admin/api/diagnostics", auth: "admin" },
  { method: "GET", path: "/admin/app.js", auth: "public" },
  { method: "GET", path: "/admin/styles.css", auth: "public" },
];

const FULL_CSP =
  "default-src 'none'; style-src 'self'; script-src 'self'; " +
  "img-src 'self'; connect-src 'self'; frame-ancestors 'none'; " +
  "base-uri 'none'; form-action 'self'";

function adminHeaders(): Record<string, string> {
  return { "Cache-Control": "no-store", "Content-Security-Policy": FULL_CSP };
}

// biome-ignore lint/suspicious/noExplicitAny: Hono context type varies by call site.
type Ctx = any;

function deny(c: Ctx, status: number, body: unknown, extra?: Record<string, string>): Response {
  return c.json(body, status, { ...adminHeaders(), ...extra });
}

/**
 * The S7 bare 404. Identical status, body and headers for every cause, and
 * no DB write on any path that answers it. (E5, the site's normal "Not
 * found" page, is card 9's; this stays byte-identical until then.)
 */
function bare404(c: Ctx): Response {
  return deny(c, 404, { error: "not_found" });
}

function forbidden(c: Ctx, reason: "origin" | "csrf"): Response {
  return deny(c, 403, { error: "forbidden", reason });
}

function unauthorized(c: Ctx): Response {
  return deny(c, 401, { error: "unauthorized" });
}

function configuredHost(env: Env): string | null {
  const domain = (env.DOMAIN ?? "").trim().toLowerCase();
  if (!domain || /[\s/]/.test(domain)) return null;
  return domain;
}

/**
 * A-5: Origin, Sec-Fetch-Site and Content-Type run before step 1, before
 * any reservation and before any rate-counter increment. Setup has no
 * session and so never gets a CSRF refusal here; S11 failures (missing
 * Origin, cross-site fetch metadata, wrong Content-Type) answer the S10
 * copy with reason `csrf`, and only a present-but-wrong Origin answers S9
 * with reason `origin` (A-6).
 */
function admissionPrechecks(c: Ctx, env: Env): Response | null {
  const host = configuredHost(env);
  if (!host) return forbidden(c, "origin");
  const origin = c.req.header("Origin");
  if (!origin) return forbidden(c, "csrf");
  if (origin !== `https://${host}`) return forbidden(c, "origin");
  const sfs = c.req.header("Sec-Fetch-Site");
  if (sfs && sfs !== "same-origin") return forbidden(c, "csrf");
  const ct = c.req.header("Content-Type") ?? "";
  if (!ct.toLowerCase().startsWith("application/json")) return forbidden(c, "csrf");
  return null;
}

/** Client prefix from `CF-Connecting-IP` only, never `X-Forwarded-For`. */
function requestPrefix(c: Ctx): string {
  return clientPrefix(c.req.header("CF-Connecting-IP") ?? null);
}

function nowUs(): number {
  return Date.now() * 1000;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return new Uint8Array(digest);
}

interface LiveSession {
  secret: Uint8Array;
  csrfToken: string;
}

/** Valid cookie, known row, both lifetimes unexpired — else null. */
async function liveSession(c: Ctx, env: Env): Promise<LiveSession | null> {
  const secret = parseSessionCookie(c.req.header("Cookie"));
  if (!secret) return null;
  const idHash = await sha256Bytes(secret);
  const row = await readSession(env.DB, idHash);
  if (!row) return null;
  const now = nowUs();
  if (row.idleExpiresAt <= now || row.absoluteExpiresAt <= now) return null;
  return { secret, csrfToken: await deriveCsrfToken(secret) };
}

/** Verify the synchronizer token for a state-changing request. */
function checkCsrf(c: Ctx, session: LiveSession): boolean {
  const presented = c.req.header(CSRF_HEADER);
  if (!presented) return false;
  // Compare on the decoded token bytes (constant-time); base64url shapes
  // that fail to decode never match.
  const a = base64urlDecode(presented);
  const b = base64urlDecode(session.csrfToken);
  if (!a || !b) return false;
  return timingSafeEqual(a, b);
}

async function setupSecretDigest(env: Env): Promise<Uint8Array | null> {
  if (env.ADMIN_SETUP_TOKEN === undefined) return null;
  return codeDigest(canonicalize(env.ADMIN_SETUP_TOKEN));
}

interface SetupPost {
  code: unknown;
  passphrase: unknown;
  confirm?: unknown;
}

async function handleSetupPost(c: Ctx, env: Env): Promise<Response> {
  const precheck = admissionPrechecks(c, env);
  if (precheck) return precheck;

  const prefix = requestPrefix(c);
  const rl = await checkClassLimits(
    { global: env.RL_GLOBAL, client: env.RL_CLIENT },
    "admin-setup",
    prefix,
    SETUP_LIMITS,
    Date.now(),
  );
  if (!rl.allowed) {
    return deny(
      c,
      429,
      {
        error: "rate_limited",
        message:
          "Too many tries from your network. Wait a moment, then try again. This didn't use up a try.",
      },
      { "Retry-After": String(rl.retryAfterS) },
    );
  }

  let body: SetupPost;
  try {
    body = (await c.req.json()) as SetupPost;
  } catch {
    return deny(c, 400, { error: "bad_request" });
  }
  if (typeof body !== "object" || body === null) {
    return deny(c, 400, { error: "bad_request" });
  }

  // Syntax (admission step 3) and the A-1 passphrase rules run before §8.6
  // step 1: a rule failure gets the same 400 in every state, never reserves
  // a try and never runs a code comparison.
  const canon = typeof body.code === "string" ? canonicalize(body.code) : "";
  if (typeof body.code !== "string" || !isCanonicalCode(canon)) {
    const message =
      canon.length !== 20
        ? `Setup codes have 20 letters and numbers. This one has ${canon.length}.`
        : "Setup codes don't use the letter U or symbols. Check the code from your deploy.";
    return deny(c, 400, { error: "bad_code", message });
  }
  if (typeof body.passphrase !== "string") {
    return deny(c, 400, { error: "bad_request" });
  }
  const rule = checkPassphraseRules(
    body.passphrase,
    typeof body.confirm === "string" ? body.confirm : undefined,
  );
  if (rule) {
    const error =
      rule === "too_short"
        ? "passphrase_too_short"
        : rule === "too_long"
          ? "passphrase_too_long"
          : "passphrase_mismatch";
    return deny(c, 400, { error, message: passphraseRuleCopy(rule, body.passphrase) });
  }

  // §8.6 step 1: no secret, no oracle.
  const secretDigest = await setupSecretDigest(env);
  if (!secretDigest || env.ADMIN_SETUP_TOKEN === undefined) return bare404(c);
  const gen = await generationHash(canonicalize(env.ADMIN_SETUP_TOKEN));

  // Step 2: primary read. Sealed answers 404 (S7).
  let admin: AdminStateRow | null = await readAdminState(env.DB);
  if (!admin) return deny(c, 500, { error: "unavailable" });
  if (admin.state === "sealed") return bare404(c);

  // Step 3: generation. Unsealed adopts a fresh generation (CAS, counters
  // reset); recovering only accepts the CLI-written generation.
  if (admin.setupTokenGen !== gen) {
    if (admin.state === "recovering") return bare404(c);
    await adoptGeneration(env.DB, gen, nowUs());
    admin = await readAdminState(env.DB);
    if (!admin || admin.state === "sealed") return bare404(c);
  }

  // Step 4: burned answers 404 (S7).
  if (admin.setupBurned) return bare404(c);

  // Step 5: reserve, then compare. No row changed (a racer took the last
  // try, or the state moved) answers 404 and writes nothing (S20).
  const at = nowUs();
  const reserved = await reserveSetupAttempt(env.DB, gen, at);
  if (reserved === null) return bare404(c);
  const attemptsLeft = 5 - reserved;

  const candidate = await codeDigest(canon);
  if (!timingSafeEqual(candidate, secretDigest)) {
    const burned = reserved >= 5;
    await recordSetupFailure(
      env.DB,
      {
        id: crypto.randomUUID(),
        at,
        event: burned ? "setup_disabled" : "setup_failed",
        ipPrefix: prefix,
        detail: JSON.stringify({ attempt: reserved }),
      },
      burned,
    );
    if (burned) {
      return deny(c, 401, {
        error: "setup_disabled",
        message:
          "Five wrong setup codes were entered, so this code no longer works. " +
          "Run pnpm admin:recover where you deploy this server to get a new one.",
      });
    }
    return deny(c, 401, {
      error: "wrong_code",
      attemptsLeft,
      message:
        attemptsLeft === 1
          ? "That setup code didn't work. You have 1 try left. After one more wrong code, setup is disabled until you run pnpm admin:recover."
          : `That setup code didn't work. You have ${attemptsLeft} tries left. Check the code in your deploy window, letter by letter.`,
    });
  }

  // Step 7: right. Defence-in-depth rule re-check, PBKDF2 (CPU, before the
  // batch), then one guarded batch: seal, verifier, audit, session wipe.
  const ruleAgain = checkPassphraseRules(body.passphrase);
  if (ruleAgain) {
    return deny(c, 400, {
      error: "passphrase_too_short",
      message: passphraseRuleCopy(ruleAgain, body.passphrase),
    });
  }
  const priorState = admin.state;
  const verifier = await deriveVerifier(body.passphrase);
  try {
    await sealAdmin(env.DB, {
      gen,
      alg: verifier.alg,
      iterations: verifier.iterations,
      salt: verifier.salt,
      hash: verifier.hash,
      sealedAt: nowUs(),
      auditId: crypto.randomUUID(),
      auditIpPrefix: prefix,
      auditDetail: JSON.stringify({ from: priorState }),
    });
  } catch {
    // Guard failure (a parallel seal or re-arm won): re-read, answer 404.
    return bare404(c);
  }
  // The seal batch already wrote the `sealed` audit row (carrying the
  // pre-seal state in its detail): writing another here would double-log
  // every setup.
  return c.json({ ok: true }, 200, adminHeaders());
}

async function handleLoginPost(c: Ctx, env: Env): Promise<Response> {
  const precheck = admissionPrechecks(c, env);
  if (precheck) return precheck;

  const prefix = requestPrefix(c);
  const rl = await checkClassLimits(
    { global: env.RL_GLOBAL, client: env.RL_CLIENT },
    "admin-login",
    prefix,
    LOGIN_LIMITS,
    Date.now(),
  );
  if (!rl.allowed) {
    return deny(
      c,
      429,
      { error: "rate_limited", message: "Too many tries. Wait, then try again." },
      { "Retry-After": String(rl.retryAfterS) },
    );
  }

  let body: { passphrase?: unknown };
  try {
    body = (await c.req.json()) as { passphrase?: unknown };
  } catch {
    return deny(c, 400, { error: "bad_request" });
  }
  if (typeof body !== "object" || body === null || typeof body.passphrase !== "string") {
    return deny(c, 400, { error: "bad_request" });
  }

  // A-4: unsealed/recovering refuse with one state, before the rate-counter
  // KDF path and without touching the setup reservation.
  const admin = await readAdminState(env.DB);
  if (!admin) return deny(c, 500, { error: "unavailable" });
  if (admin.state !== "sealed") {
    return deny(c, 403, {
      error: "forbidden",
      state: admin.state === "recovering" ? "recovering" : "not_set_up",
    });
  }
  if (
    admin.verifierAlg === null ||
    admin.verifierIterations === null ||
    admin.verifierSalt === null ||
    admin.verifierHash === null
  ) {
    return deny(c, 500, { error: "unavailable" });
  }

  // N2 order: rate_counters check and delay, then PBKDF2. A request refused
  // by the counter never reaches the KDF. Missing AUTH_KEK fails closed.
  const root = parseRoot(env.AUTH_KEK);
  if (!root) return deny(c, 503, { error: "unavailable" });
  const hmacKey = await deriveSubKey(root, THROTTLE_HMAC_LABEL);
  const prefixKey = await throttleRowKey(hmacKey, ADMIN_LOGIN_PURPOSE, ADMIN_LOGIN_SUBJECT, prefix);
  const ceilingKey = await throttleRowKey(hmacKey, ADMIN_LOGIN_PURPOSE, ADMIN_LOGIN_SUBJECT, "global");
  const now = nowUs();
  const prefixRow = await readCounter(env.DB, prefixKey);
  const ceilingRow = await readCounter(env.DB, ceilingKey);
  const decision = evaluateThrottle(prefixRow, ceilingRow, now);
  if (decision.retryAfterS !== null) {
    await writeAudit(env.DB, {
      id: crypto.randomUUID(),
      at: now,
      event: "login_throttled",
      ipPrefix: prefix,
      detail: JSON.stringify({ retry_after_s: decision.retryAfterS }),
    });
    return deny(
      c,
      429,
      {
        error: "rate_limited",
        message: `Too many tries. Wait ${decision.retryAfterS} seconds, then try again.`,
      },
      { "Retry-After": String(decision.retryAfterS) },
    );
  }

  const ok = await verifyPassphrase(body.passphrase, {
    alg: admin.verifierAlg,
    iterations: admin.verifierIterations,
    salt: admin.verifierSalt,
    hash: admin.verifierHash,
  });
  if (!ok) {
    const nextPrefix = nextPrefixRow(prefixRow, now);
    const nextCeiling = nextCeilingRow(ceilingRow, now);
    await writeCounter(env.DB, prefixKey, nextPrefix.windowStart, nextPrefix.count, nextPrefix.delayUntil);
    await writeCounter(env.DB, ceilingKey, nextCeiling.windowStart, nextCeiling.count, nextCeiling.delayUntil);
    await writeAudit(env.DB, {
      id: crypto.randomUUID(),
      at: now,
      event: "login_failed",
      ipPrefix: prefix,
      detail: null,
    });
    return deny(c, 401, {
      error: "wrong_passphrase",
      message: "That passphrase didn't work. Check it and try again.",
    });
  }

  // Success clears the per-prefix row (never the ceiling), then issues a
  // fresh session: new secret every login, no pre-auth cookie.
  const issued = await issueSession(Date.now());
  await deleteCounter(env.DB, prefixKey);
  await createSession(
    env.DB,
    issued.idHash,
    now,
    now + SESSION_IDLE_MS * 1000,
    now + SESSION_ABSOLUTE_MS * 1000,
    prefix,
  );
  await writeAudit(env.DB, {
    id: crypto.randomUUID(),
    at: now,
    event: "login_ok",
    ipPrefix: prefix,
    detail: null,
  });
  const headers = { ...adminHeaders(), "Set-Cookie": serializeSessionCookie(issued.secret) };
  return c.json(
    {
      ok: true,
      csrfToken: issued.csrfToken,
      idleExpiresAt: issued.idleExpiresAtMs,
      absoluteExpiresAt: issued.absoluteExpiresAtMs,
    },
    200,
    headers,
  );
}

function manifestFiles(): string[] {
  const files = (manifestJson as { files?: Record<string, string> }).files ?? {};
  return Object.keys(files).sort();
}

export function registerAdminRoutes(app: Hono<{ Bindings: Env }>): void {
  app.get("/admin/app.js", (c) => {
    return c.body(APP_JS, 200, {
      ...adminHeaders(),
      "Content-Type": "text/javascript; charset=utf-8",
    });
  });

  app.get("/admin/styles.css", (c) => {
    return c.body(STYLES_CSS, 200, {
      ...adminHeaders(),
      "Content-Type": "text/css; charset=utf-8",
    });
  });

  app.get("/admin/setup", async (c) => {
    const env = c.env;
    const rl = await checkClassLimits(
      { global: env.RL_GLOBAL, client: env.RL_CLIENT },
      "admin-setup",
      requestPrefix(c),
      SETUP_LIMITS,
      Date.now(),
    );
    if (!rl.allowed) {
      return deny(c, 429, { error: "rate_limited" }, { "Retry-After": String(rl.retryAfterS) });
    }
    // No secret, burned, or sealed: the same bare 404 (S7). The bundle never
    // loads, and nothing is written.
    if (env.ADMIN_SETUP_TOKEN === undefined) return bare404(c);
    const admin = await readAdminState(env.DB);
    if (!admin || admin.state === "sealed" || admin.setupBurned) return bare404(c);
    return c.html(setupPage(configuredHost(env) ?? "unknown"), 200, adminHeaders());
  });

  app.post("/admin/setup", (c) => handleSetupPost(c, c.env as Env));

  app.get("/admin/login", async (c) => {
    const env = c.env as Env;
    const rl = await checkClassLimits(
      { global: env.RL_GLOBAL, client: env.RL_CLIENT },
      "admin-login",
      requestPrefix(c),
      LOGIN_LIMITS,
      Date.now(),
    );
    if (!rl.allowed) {
      return deny(c, 429, { error: "rate_limited" }, { "Retry-After": String(rl.retryAfterS) });
    }
    const admin = await readAdminState(env.DB);
    const host = configuredHost(env) ?? "unknown";
    if (!admin || admin.state === "unsealed") {
      return c.html(notSetUpPage(host), 200, adminHeaders());
    }
    if (admin.state === "recovering") {
      return c.html(recoveringPage(host), 200, adminHeaders());
    }
    return c.html(loginPage(host), 200, adminHeaders());
  });

  app.post("/admin/api/login", (c) => handleLoginPost(c, c.env as Env));

  // Without a live session, /admin is the first stop: send the caller to
  // sign-in rather than revealing the shell.
  app.get("/admin", async (c) => {
    const env = c.env as Env;
    const session = await liveSession(c, env);
    if (!session) {
      c.header("Cache-Control", "no-store");
      return c.redirect("/admin/login", 302);
    }
    return c.html(diagnosticsPage(configuredHost(env) ?? "unknown"), 200, adminHeaders());
  });

  app.get("/admin/api/session", async (c) => {
    const env = c.env as Env;
    const session = await liveSession(c, env);
    if (!session) return unauthorized(c);
    const secret = parseSessionCookie(c.req.header("Cookie"));
    const row = await readSession(env.DB, await sha256Bytes(secret ?? new Uint8Array()));
    if (!row) return unauthorized(c);
    // Reading the times never extends the session (A-3 c): no write here.
    return c.json(
      {
        csrfToken: session.csrfToken,
        idleExpiresAt: Math.floor(row.idleExpiresAt / 1000),
        absoluteExpiresAt: Math.floor(row.absoluteExpiresAt / 1000),
      },
      200,
      adminHeaders(),
    );
  });

  app.post("/admin/api/session/keepalive", async (c) => {
    const env = c.env as Env;
    const session = await liveSession(c, env);
    if (!session) return unauthorized(c);
    const precheck = admissionPrechecks(c, env);
    if (precheck) return precheck;
    if (!checkCsrf(c, session)) return forbidden(c, "csrf");
    const secret = parseSessionCookie(c.req.header("Cookie"));
    if (!secret) return unauthorized(c);
    const idHash = await sha256Bytes(secret);
    const row = await readSession(env.DB, idHash);
    if (!row) return unauthorized(c);
    const now = nowUs();
    // Slides only the idle timer, capped at the absolute limit (A-3 b).
    const idleExpiresAt = Math.min(now + SESSION_IDLE_MS * 1000, row.absoluteExpiresAt);
    const moved = await slideSessionIdle(env.DB, idHash, now, idleExpiresAt, now);
    if (!moved) return unauthorized(c);
    return c.json(
      {
        csrfToken: session.csrfToken,
        idleExpiresAt: Math.floor(idleExpiresAt / 1000),
        absoluteExpiresAt: Math.floor(row.absoluteExpiresAt / 1000),
      },
      200,
      adminHeaders(),
    );
  });

  app.post("/admin/api/signout", async (c) => {
    const env = c.env as Env;
    const session = await liveSession(c, env);
    if (!session) return unauthorized(c);
    const precheck = admissionPrechecks(c, env);
    if (precheck) return precheck;
    if (!checkCsrf(c, session)) return forbidden(c, "csrf");
    const secret = parseSessionCookie(c.req.header("Cookie"));
    if (secret) await deleteSession(env.DB, await sha256Bytes(secret));
    await writeAudit(env.DB, {
      id: crypto.randomUUID(),
      at: nowUs(),
      event: "signout",
      ipPrefix: requestPrefix(c),
      detail: null,
    });
    const headers = {
      ...adminHeaders(),
      "Set-Cookie": serializeSessionCookie(new Uint8Array(), { clear: true }),
    };
    return c.json({ ok: true }, 200, headers);
  });

  app.get("/admin/api/diagnostics", async (c) => {
    const env = c.env as Env;
    const session = await liveSession(c, env);
    if (!session) return unauthorized(c);
    const admin = await readAdminState(env.DB);
    if (!admin) return deny(c, 500, { error: "unavailable" });
    let applied: string[] | null = null;
    try {
      const rows = await env.DB.prepare("SELECT name FROM d1_migrations;").all<{ name: string }>();
      applied = rows.results.map((r) => r.name);
    } catch {
      applied = null;
    }
    const report = buildDiagnostics({
      env,
      admin,
      manifestFiles: manifestFiles(),
      appliedMigrations: applied,
      nowMs: Date.now(),
    });
    return c.json(report, 200, adminHeaders());
  });
}
