// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Admin flows: first-run bootstrap and the admin session (ADR-008 §8.6–§8.7,
 * UX `admin-bootstrap-ux` §3–§6, A-1–A-6).
 *
 * This module is the auth-layer domain logic behind the admin routes. Every
 * handler takes the whole `Env` and touches D1 only through `db/admin.ts`;
 * the Hono wiring is the `ADMIN_HANDLERS` map in `http/admin-routes.ts`
 * (which must not import `db/` or read the `DB` binding), served through
 * `registerRoute` by the shell (`app.ts`), and the served paths are declared
 * in the route-auth inventory (`http/route-inventory.ts`). The `admin` auth
 * class is verified by the admission guard (`http/admission.ts`) via
 * `auth/admin-guard.ts`, which reuses the refusal shapes below.
 *
 * Every `/admin/setup*` and `/admin/login` POST runs, in order: the A-5
 * pre-checks (Origin, Sec-Fetch-Site, Content-Type — before any reservation
 * or counter), Tier 1 class limits, syntax plus the A-1 passphrase rules,
 * then the §8.6 lifecycle. Setup wrong codes reserve-then-compare (at most 5
 * comparisons per token, parallel-safe via the reservation's RETURNING
 * count); the seal is one guarded batch. Login counts the attempt in one
 * atomic batch before PBKDF2 and never reaches the KDF when a delay is
 * already live, nor when the state is unsealed or recovering (A-4).
 *
 * All admin responses carry `Cache-Control: no-store` and
 * `frame-ancestors 'none'`. GET and HEAD never change state. The S7 404 is
 * byte-identical for every cause (secret absent or malformed, sealed,
 * burned, stale generation) and writes nothing to the DB.
 */

import type { AdminStateRow } from "../db/admin";
import {
  ADMIN_MANIFEST_FILES,
  adoptGeneration,
  createSession,
  decrementCounter,
  deleteCounter,
  deleteSession,
  readAdminState,
  readAppliedMigrations,
  readSession,
  recordLoginAttempt,
  recordSetupFailure,
  reserveSetupAttempt,
  sealAdmin,
  slideSessionIdle,
  writeAudit,
} from "../db/admin";
import type { Env } from "../env";
import { buildDiagnostics } from "./admin-diagnostics";
import { adminHeaders } from "./admin-guard";
import { checkClassLimits, LOGIN_LIMITS, SETUP_LIMITS } from "./admin-rate-limit";
import {
  base64urlDecode,
  CSRF_HEADER,
  clientPrefix,
  deriveCsrfToken,
  issueSession,
  parseSessionCookie,
  SESSION_ABSOLUTE_MS,
  SESSION_IDLE_MS,
  serializeSessionCookie,
} from "./admin-session";
import {
  ADMIN_LOGIN_PURPOSE,
  ADMIN_LOGIN_SUBJECT,
  deriveSubKey,
  evaluateThrottle,
  parseRoot,
  THROTTLE_HMAC_LABEL,
  throttleRowKey,
} from "./admin-throttle";
import {
  canonicalize,
  codeDigest,
  generationHash,
  isCanonicalCode,
  timingSafeEqual,
} from "./admin-token";
import {
  diagnosticsPage,
  loginPage,
  notSetUpPage,
  type PageSite,
  recoveringPage,
  setupPage,
} from "./admin-ui/pages";
import {
  checkPassphraseRules,
  deriveVerifier,
  passphraseRuleCopy,
  verifyPassphrase,
} from "./admin-verifier";

// adminHeaders is defined in `./admin-guard` (shared with the admission
// guard's `admin` refusal) and used by `deny` below.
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

/** Any `/admin/setup*` path that is not the setup route itself (SI-06). */
export function adminSetupWildcard(c: Ctx): Response {
  return bare404(c);
}

function forbidden(c: Ctx, reason: "origin" | "csrf"): Response {
  return deny(c, 403, { error: "forbidden", reason });
}

function unauthorized(c: Ctx): Response {
  return deny(c, 401, { error: "unauthorized" });
}

/**
 * The serving site, parsed from `DOMAIN` by the `http/` layer: `origin` is
 * the scheme, host and port (what a same-origin browser sends as `Origin`)
 * and `basePath` the path prefix, `""` for none. Handlers get null when
 * `DOMAIN` is invalid, so every check below fails closed.
 */
export interface AdminSite {
  origin: string;
  basePath: string;
}

/** What the admin pages name and link to, from the configured site only. */
function pageSite(site: AdminSite | null): PageSite {
  if (site === null) return { host: "unknown", basePath: "", setupUrl: "/admin/setup" };
  return {
    host: new URL(site.origin).host,
    basePath: site.basePath,
    setupUrl: `${site.origin}${site.basePath}/admin/setup`,
  };
}

/**
 * A-5: Origin, Sec-Fetch-Site and Content-Type run before step 1, before
 * any reservation and before any rate-counter increment. Setup has no
 * session and so never gets a CSRF refusal here; S11 failures (missing
 * Origin, cross-site fetch metadata, wrong Content-Type) answer the S10
 * copy with reason `csrf`, and only a present-but-wrong Origin answers S9
 * with reason `origin` (A-6).
 */
function admissionPrechecks(c: Ctx, site: AdminSite | null): Response | null {
  if (!site) return forbidden(c, "origin");
  const origin = c.req.header("Origin");
  if (!origin) return forbidden(c, "csrf");
  if (origin !== site.origin) return forbidden(c, "origin");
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
  idHash: Uint8Array;
  csrfToken: string;
}

/** Valid cookie, known row, both lifetimes unexpired — else null. */
async function liveSession(c: Ctx, env: Env): Promise<LiveSession | null> {
  const secret = parseSessionCookie(c.req.header("Cookie"));
  if (!secret) return null;
  const idHash = await sha256Bytes(secret);
  const row = await readSession(env, idHash);
  if (!row) return null;
  const now = nowUs();
  if (row.idleExpiresAt <= now || row.absoluteExpiresAt <= now) return null;
  return { secret, idHash, csrfToken: await deriveCsrfToken(secret) };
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

/** Reuse the existing session/Origin/CSRF admission for typed admin producers.
 * The auth adapter supplies fresh commit time after asynchronous preparation. */
export async function admitAdminConfigRequest(
  c: Ctx,
  env: Env,
  site: AdminSite | null,
  write: boolean,
): Promise<
  | { ok: true; sessionIdHash: Uint8Array; ipPrefix: string | null }
  | { ok: false; response: Response }
> {
  const session = await liveSession(c, env);
  if (!session) return { ok: false, response: unauthorized(c) };
  if (write) {
    const precheck = admissionPrechecks(c, site);
    if (precheck) return { ok: false, response: precheck };
    if (!checkCsrf(c, session)) return { ok: false, response: forbidden(c, "csrf") };
  }
  const prefix = requestPrefix(c);
  return {
    ok: true,
    sessionIdHash: session.idHash,
    ipPrefix: prefix === "unknown" ? null : prefix,
  };
}

interface SetupPost {
  code: unknown;
  passphrase: unknown;
  confirm?: unknown;
}

export async function handleSetupPost(c: Ctx, env: Env, site: AdminSite | null): Promise<Response> {
  const precheck = admissionPrechecks(c, site);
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

  // §8.6 step 1: no secret, no comparison target. A missing or malformed
  // configured secret fails closed as S7 — it can never match a
  // well-formed code, and no code bytes are compared.
  const secretCanon =
    env.ADMIN_SETUP_TOKEN === undefined ? null : canonicalize(env.ADMIN_SETUP_TOKEN);
  if (secretCanon === null || !isCanonicalCode(secretCanon)) return bare404(c);
  const secretDigest = await codeDigest(secretCanon);
  const gen = await generationHash(secretCanon);

  // Step 2: primary read. Sealed answers 404 (S7).
  let admin: AdminStateRow | null = await readAdminState(env);
  if (!admin) return deny(c, 500, { error: "unavailable" });
  if (admin.state === "sealed") return bare404(c);

  // Step 3: generation. Unsealed adopts a fresh generation (CAS, counters
  // reset); recovering only accepts the CLI-written generation.
  if (admin.setupTokenGen !== gen) {
    if (admin.state === "recovering") return bare404(c);
    await adoptGeneration(env, gen, nowUs());
    admin = await readAdminState(env);
    if (!admin || admin.state === "sealed") return bare404(c);
  }

  // Step 4: burned answers 404 (S7).
  if (admin.setupBurned) return bare404(c);

  // Step 5: reserve, then compare. No row changed (a racer took the last
  // try, or the state moved) answers 404 and writes nothing (S20).
  const at = nowUs();
  const reserved = await reserveSetupAttempt(env, gen, at);
  if (reserved === null) return bare404(c);
  const attemptsLeft = 5 - reserved;

  const candidate = await codeDigest(canon);
  if (!timingSafeEqual(candidate, secretDigest)) {
    const burned = reserved >= 5;
    await recordSetupFailure(
      env,
      {
        id: crypto.randomUUID(),
        at,
        event: burned ? "setup_disabled" : "setup_failed",
        ipPrefix: prefix,
        detail: JSON.stringify({ attempt: reserved }),
      },
      gen,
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
    await sealAdmin(env, {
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

export async function handleLoginPost(c: Ctx, env: Env, site: AdminSite | null): Promise<Response> {
  const precheck = admissionPrechecks(c, site);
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
  const admin = await readAdminState(env);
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

  // The attempt is counted before the KDF: one batch holds the pre-state
  // SELECTs and the unconditional increments, so parallel attempts
  // serialize with exact counts (no lost updates, no absolute-value
  // overwrite). A delay that is already live in the pre-state refuses here,
  // before any KDF work — the threshold-crossing attempt itself still runs,
  // and its own increment already set its delay. Missing AUTH_KEK fails
  // closed.
  const root = parseRoot(env.AUTH_KEK);
  if (!root) return deny(c, 503, { error: "unavailable" });
  const hmacKey = await deriveSubKey(root, THROTTLE_HMAC_LABEL);
  const prefixKey = await throttleRowKey(hmacKey, ADMIN_LOGIN_PURPOSE, ADMIN_LOGIN_SUBJECT, prefix);
  const ceilingKey = await throttleRowKey(
    hmacKey,
    ADMIN_LOGIN_PURPOSE,
    ADMIN_LOGIN_SUBJECT,
    "global",
  );
  const now = nowUs();
  const pre = await recordLoginAttempt(env, prefixKey, ceilingKey, now);
  const decision = evaluateThrottle(pre.prefix, pre.ceiling, now);
  if (decision.retryAfterS !== null) {
    await writeAudit(env, {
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
    // Already counted by the batch above: only the audit row lands here.
    await writeAudit(env, {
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

  // Success clears the per-prefix row and gives back this attempt's ceiling
  // increment (failures count toward the ceiling, successes do not), then
  // issues a fresh session: new secret every login, no pre-auth cookie.
  const issued = await issueSession(Date.now());
  await deleteCounter(env, prefixKey);
  await decrementCounter(env, ceilingKey);
  await createSession(
    env,
    issued.idHash,
    now,
    now + SESSION_IDLE_MS * 1000,
    now + SESSION_ABSOLUTE_MS * 1000,
    prefix,
  );
  await writeAudit(env, {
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

export async function handleSetupGet(c: Ctx, env: Env, site: AdminSite | null): Promise<Response> {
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
  // No secret, malformed secret, burned, or sealed: the same bare 404 (S7).
  // The bundle never loads, and nothing is written. Burned only counts when
  // the stored generation equals the configured one: with a fresh generation
  // the unsealed page loads (POST adopts it) even though the old counters
  // are still burned. Recovering only trusts the CLI-written generation, so
  // anything else is a 404 here too.
  if (env.ADMIN_SETUP_TOKEN === undefined) return bare404(c);
  const secretCanon = canonicalize(env.ADMIN_SETUP_TOKEN);
  if (!isCanonicalCode(secretCanon)) return bare404(c);
  const gen = await generationHash(secretCanon);
  const admin = await readAdminState(env);
  if (!admin || admin.state === "sealed") return bare404(c);
  if (admin.setupTokenGen !== gen) {
    if (admin.state === "recovering") return bare404(c);
  } else if (admin.setupBurned) {
    return bare404(c);
  }
  return c.html(setupPage(pageSite(site)), 200, adminHeaders());
}

export async function handleLoginGet(c: Ctx, env: Env, site: AdminSite | null): Promise<Response> {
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
  const admin = await readAdminState(env);
  const page = pageSite(site);
  if (!admin || admin.state === "unsealed") {
    return c.html(notSetUpPage(page), 200, adminHeaders());
  }
  if (admin.state === "recovering") {
    return c.html(recoveringPage(page), 200, adminHeaders());
  }
  return c.html(loginPage(page), 200, adminHeaders());
}

export async function handleAdminGet(c: Ctx, env: Env, site: AdminSite | null): Promise<Response> {
  // The admission guard already refused anonymous callers with the same 401;
  // this re-check keeps the handler safe on its own and never reveals the
  // shell without a live session.
  const session = await liveSession(c, env);
  if (!session) return unauthorized(c);
  return c.html(diagnosticsPage(pageSite(site)), 200, adminHeaders());
}

export async function handleSessionGet(c: Ctx, env: Env): Promise<Response> {
  const session = await liveSession(c, env);
  if (!session) return unauthorized(c);
  const secret = parseSessionCookie(c.req.header("Cookie"));
  const row = await readSession(env, await sha256Bytes(secret ?? new Uint8Array()));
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
}

export async function handleKeepalivePost(
  c: Ctx,
  env: Env,
  site: AdminSite | null,
): Promise<Response> {
  const session = await liveSession(c, env);
  if (!session) return unauthorized(c);
  const precheck = admissionPrechecks(c, site);
  if (precheck) return precheck;
  if (!checkCsrf(c, session)) return forbidden(c, "csrf");
  const secret = parseSessionCookie(c.req.header("Cookie"));
  if (!secret) return unauthorized(c);
  const idHash = await sha256Bytes(secret);
  const row = await readSession(env, idHash);
  if (!row) return unauthorized(c);
  const now = nowUs();
  // Slides only the idle timer, capped at the absolute limit (A-3 b).
  const idleExpiresAt = Math.min(now + SESSION_IDLE_MS * 1000, row.absoluteExpiresAt);
  const moved = await slideSessionIdle(env, idHash, idleExpiresAt, now);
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
}

export async function handleSignoutPost(
  c: Ctx,
  env: Env,
  site: AdminSite | null,
): Promise<Response> {
  const session = await liveSession(c, env);
  if (!session) return unauthorized(c);
  const precheck = admissionPrechecks(c, site);
  if (precheck) return precheck;
  if (!checkCsrf(c, session)) return forbidden(c, "csrf");
  const secret = parseSessionCookie(c.req.header("Cookie"));
  if (secret) await deleteSession(env, await sha256Bytes(secret));
  await writeAudit(env, {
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
}

export async function handleDiagnosticsGet(c: Ctx, env: Env): Promise<Response> {
  const session = await liveSession(c, env);
  if (!session) return unauthorized(c);
  const admin = await readAdminState(env);
  if (!admin) return deny(c, 500, { error: "unavailable" });
  const report = buildDiagnostics({
    env,
    admin,
    manifestFiles: [...ADMIN_MANIFEST_FILES],
    appliedMigrations: await readAppliedMigrations(env),
    nowMs: Date.now(),
  });
  return c.json(report, 200, adminHeaders());
}
