// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Client first-contact routes (R2 §F, §A.5): `/api/config`, liveness, time
 * and version, the placeholder vault shell, static client files, the E4/E5
 * unknown-route shapes and the CORS preflight.
 *
 * Every response carries the baseline header set (R9 WV-C7, with the
 * deliberate `Referrer-Policy: no-referrer` deviation recorded as `DV-1`)
 * plus `Cache-Control` per content kind. Handlers build raw `Response`
 * objects with an explicit header set: nothing depends on framework header
 * defaults, so the differential stays byte-stable. Unknown routes split by
 * prefix — `/api` and `/api/*` answer E4 (JSON), everything else E5 (HTML) —
 * exactly like the removed 1.37.4 routes (R2 §H.1).
 */
import type { Context } from "hono";
import { resolveDatabase } from "../auth/keys";
import type { Env } from "../env";
import { PRODUCT } from "../product";
import {
  CONFIG_VERSION,
  loadServerConfig,
  parseDomainVar,
  type ServerConfig,
} from "../services/config";
import type { GuardedEnv } from "./router";

/** Dynamic responses: match the baseline (`no-cache, no-store, max-age=0`). */
const DYNAMIC_CACHE = "no-cache, no-store, max-age=0";
/** Versioned client files (`app-id.json`, the Apple association file). */
const IMMUTABLE_CACHE = "public, immutable, max-age=604800";
/** Placeholder vault shell. */
const SHELL_CACHE = "public, max-age=600";

/**
 * Strict CSP for our own pages (R9 WV-C1). The placeholder shell and the
 * error pages carry no scripts, styles or external references, so the
 * policy denies everything by default. The same value rides every response
 * (the baseline sends its CSP on all content kinds too); `content-security-policy`
 * is never part of the differential, only of our own header tests.
 */
const SHELL_CSP =
  "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; upgrade-insecure-requests";

const HSTS = "max-age=31536000; includeSubDomains";
const PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=()";

/** E4: the exact body for an unmatched `/api` route (R2 §0.4). */
export const E4_BODY = {
  error: {
    code: 404,
    reason: "Not Found",
    description: "The requested resource could not be found.",
  },
} as const;

const E5_TITLE = "Not found";

function shellPage(): string {
  return (
    "<!DOCTYPE html>\n" +
    '<html lang="en">\n' +
    "<head>\n" +
    '<meta charset="utf-8">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    '<meta name="robots" content="noindex, nofollow">\n' +
    `<title>${PRODUCT.name}</title>\n` +
    "</head>\n" +
    "<body>\n" +
    "<main>\n" +
    `<h1>${PRODUCT.name}</h1>\n` +
    "<p>The web vault is not included in this build.</p>\n" +
    "</main>\n" +
    "</body>\n" +
    "</html>\n"
  );
}

function notFoundPage(): string {
  return (
    "<!DOCTYPE html>\n" +
    '<html lang="en">\n' +
    "<head>\n" +
    '<meta charset="utf-8">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    '<meta name="robots" content="noindex, nofollow">\n' +
    `<title>${E5_TITLE}</title>\n` +
    "</head>\n" +
    "<body>\n" +
    "<main>\n" +
    `<h1>${E5_TITLE}</h1>\n` +
    "<p>The requested resource could not be found.</p>\n" +
    "</main>\n" +
    "</body>\n" +
    "</html>\n"
  );
}

interface RespondOptions {
  /** Absent for HEAD and redirect responses (the baseline sends none). */
  contentType?: string | undefined;
  cacheControl: string;
  /** Echoed as `Access-Control-Allow-Origin` (plus `Vary: Origin`) when set. */
  corsOrigin?: string | undefined;
}

/** One explicit header set for every response: no framework defaults. */
function respond(status: number, body: string | null, opts: RespondOptions): Response {
  const headers = new Headers();
  if (opts.contentType !== undefined) headers.set("content-type", opts.contentType);
  headers.set("cache-control", opts.cacheControl);
  headers.set("strict-transport-security", HSTS);
  headers.set("x-content-type-options", "nosniff");
  // DV-1: `no-referrer` is stricter than the baseline's `same-origin` (R9 WV-C7).
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-frame-options", "SAMEORIGIN");
  headers.set("x-robots-tag", "noindex, nofollow");
  headers.set("cross-origin-resource-policy", "same-origin");
  headers.set("cross-origin-opener-policy", "same-origin");
  headers.set("permissions-policy", PERMISSIONS_POLICY);
  headers.set("content-security-policy", SHELL_CSP);
  if (opts.corsOrigin !== undefined) {
    headers.set("access-control-allow-origin", opts.corsOrigin);
    headers.set("vary", "Origin");
  }
  return new Response(body, { status, headers });
}

/** Generic 500: fail closed without leaking the cause (config, D1). */
export function internalError(): Response {
  return respond(500, JSON.stringify({ error: "internal" }), {
    contentType: "application/json",
    cacheControl: DYNAMIC_CACHE,
  });
}

/** Hono error handler: any throw becomes a 500 with no detail to the client.
 * The cause is logged server-side (Workers Logs) as a secret-free summary —
 * error name, message and the first stack frames only, never the request
 * (no URL, headers or body) — so a fail-closed 500 on a POST-only path
 * (first-admin setup) is diagnosable without leaking the code or passphrase.
 * Thrown errors here come from bindings, D1 and WebCrypto, which carry no
 * request secrets in their messages. The logging block is guarded so it can
 * never throw: the 500 shape below holds even for exotic error objects
 * (throwing `name`/`message` getters) or a failing `console.error`. */
export function onErrorHandler(err: unknown, _c: Context<GuardedEnv>): Response {
  try {
    if (err instanceof Error) {
      console.error(`request failed: ${err.name}: ${err.message}`.slice(0, 500));
      if (err.stack) {
        console.error(err.stack.split("\n").slice(0, 4).join("\n").slice(0, 1000));
      }
    } else {
      console.error("request failed with non-error throw");
    }
  } catch {
    // Logging must never break the fail-closed shape; fall through to it.
  }
  return internalError();
}

/** Load the full startup config (defaults < vars < D1 overrides). */
async function loadForRequest(env: Env): Promise<ServerConfig> {
  return loadServerConfig(env, resolveDatabase(env));
}

/**
 * CORS echo for simple requests: the exact `Origin` when it equals the
 * configured bare origin (R2 §F DOMAIN allow-list), else nothing. Compared
 * against the bare origin, never the full `DOMAIN`: a browser `Origin`
 * never carries the path prefix.
 */
function corsEcho(config: ServerConfig, c: Context<GuardedEnv>): string | undefined {
  const origin = c.req.header("origin");
  return origin === config.origin ? origin : undefined;
}

/** RFC 3339 UTC with exactly six fractional digits and `Z` (R2 §A.8 F-A-16). */
export function microTimestamp(nowMs: number): string {
  return new Date(nowMs).toISOString().replace(/\.(\d{3})Z$/, (_, ms: string) => `.${ms}000Z`);
}

/** Liveness ping: `SELECT 1` proves the D1 primary answers. */
async function pingDatabase(database: D1Database): Promise<void> {
  await database.prepare("SELECT 1 AS ok;").first();
}

/**
 * Shared liveness body for `/alive` and `/api/alive`: missing binding is a
 * 500 (fail closed), a throwing query is a 503 (R2 §A.8 F-A-16).
 */
async function liveness(c: Context<GuardedEnv>): Promise<Response> {
  const database = resolveDatabase(c.env);
  if (database === undefined || database === null) return internalError();
  try {
    await pingDatabase(database);
  } catch {
    return respond(503, JSON.stringify({ error: "unavailable" }), {
      contentType: "application/json",
      cacheControl: DYNAMIC_CACHE,
    });
  }
  const config = await loadForRequest(c.env);
  return respond(200, JSON.stringify(microTimestamp(Date.now())), {
    contentType: "application/json",
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

export async function aliveHandler(c: Context<GuardedEnv>): Promise<Response> {
  // Hono serves HEAD on the GET handler even with an explicit HEAD route
  // registered, so the GET handlers branch: HEAD answers 200 with no body
  // and no content-type (baseline behaviour).
  if (c.req.method === "HEAD") return aliveHeadHandler(c);
  return liveness(c);
}

export async function apiAliveHandler(c: Context<GuardedEnv>): Promise<Response> {
  return liveness(c);
}

export async function aliveHeadHandler(c: Context<GuardedEnv>): Promise<Response> {
  const res = await liveness(c);
  // HEAD answers 200 with no body and no content-type (baseline behaviour).
  return respond(res.status, null, {
    cacheControl: res.headers.get("cache-control") ?? DYNAMIC_CACHE,
    corsOrigin: res.headers.get("access-control-allow-origin") ?? undefined,
  });
}

export async function apiNowHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  return respond(200, JSON.stringify(microTimestamp(Date.now())), {
    contentType: "application/json",
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

export async function apiVersionHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  return respond(200, JSON.stringify(config.serverVersion), {
    contentType: "application/json",
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

/**
 * CORS preflight for one `/api/*` route: 200 with the exact origin when it
 * matches `DOMAIN`, the requested method and headers echoed, credentials
 * always allowed. A foreign origin gets no `Access-Control-Allow-Origin`
 * and an empty allow-headers list (baseline behaviour, R2 OBS-03/OBS-04).
 */
async function apiOptions(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  const origin = c.req.header("origin");
  const matched = origin === config.origin ? origin : undefined;
  const res = respond(200, null, {
    cacheControl: DYNAMIC_CACHE,
    ...(matched !== undefined ? { corsOrigin: matched } : {}),
  });
  res.headers.set("content-type", "text/plain; charset=utf-8");
  res.headers.set(
    "access-control-allow-methods",
    c.req.header("access-control-request-method") ?? "GET",
  );
  res.headers.set(
    "access-control-allow-headers",
    matched !== undefined ? (c.req.header("access-control-request-headers") ?? "") : "",
  );
  res.headers.set("access-control-allow-credentials", "true");
  return res;
}

export async function apiConfigOptionsHandler(c: Context<GuardedEnv>): Promise<Response> {
  return apiOptions(c);
}

export async function apiAliveOptionsHandler(c: Context<GuardedEnv>): Promise<Response> {
  return apiOptions(c);
}

export async function apiNowOptionsHandler(c: Context<GuardedEnv>): Promise<Response> {
  return apiOptions(c);
}

export async function apiVersionOptionsHandler(c: Context<GuardedEnv>): Promise<Response> {
  return apiOptions(c);
}

/** Exact `/api/config` body (R2 §F). Key order follows the fixture. */
export function configResponseBody(config: ServerConfig): Record<string, unknown> {
  return {
    object: "config",
    version: CONFIG_VERSION,
    gitHash: config.gitHash,
    server: { name: "Vaultwarden", url: "https://github.com/dani-garcia/vaultwarden" },
    environment: {
      vault: config.domain,
      api: `${config.domain}/api`,
      identity: `${config.domain}/identity`,
      notifications: `${config.domain}/notifications`,
      sso: "",
      cloudRegion: null,
    },
    push: { pushTechnology: 0, vapidPublicKey: null },
    featureStates: Object.fromEntries(config.featureFlags.map((flag) => [flag, true])),
    settings: {
      disableUserRegistration: !config.signupsAllowed,
      suppressOnboardingInterstitials: config.suppressOnboarding,
    },
    communication: null,
  };
}

export async function apiConfigHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  return respond(200, JSON.stringify(configResponseBody(config)), {
    contentType: "application/json",
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

/** Placeholder vault shell: our own static page, no crypto, no external refs. */
export async function vaultRootHandler(c: Context<GuardedEnv>): Promise<Response> {
  if (c.req.method === "HEAD") return vaultRootHeadHandler(c);
  const config = await loadForRequest(c.env);
  return respond(200, shellPage(), {
    contentType: "text/html; charset=utf-8",
    cacheControl: SHELL_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

export async function vaultRootHeadHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  return respond(200, null, {
    cacheControl: SHELL_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

/** `/index.html` redirects to the vault root (303, prefixed under a subpath). */
export async function indexRedirectHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  const res = respond(303, null, {
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: corsEcho(config, c),
  });
  res.headers.set("location", `${config.basePath}/`);
  return res;
}

/**
 * `app-id.json`: the trusted facets the clients pin. `ids.0` is the bare
 * configured origin (no path prefix); the mobile entries are the well-known
 * public signing identities the official clients expect, observed from the
 * 1.37.4 baseline (black-box behaviour, not vendored code).
 */
export async function appIdHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  const body = {
    trustedFacets: [
      {
        ids: [
          config.origin,
          "ios:bundle-id:com.8bit.bitwarden",
          "android:apk-key-hash:dUGFzUzf3lmHSLBDBIv+WaFyZMI",
        ],
        version: { major: 1, minor: 0 },
      },
    ],
  };
  return respond(200, JSON.stringify(body), {
    contentType: "application/fido.trusted-apps+json",
    cacheControl: IMMUTABLE_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

/** `/.well-known/apple-app-site-association`: the official app identifiers. */
export async function appleAssociationHandler(c: Context<GuardedEnv>): Promise<Response> {
  const config = await loadForRequest(c.env);
  const body = {
    webcredentials: {
      apps: ["LTZ2PFU5D6.com.8bit.bitwarden", "LTZ2PFU5D6.com.8bit.bitwarden.beta"],
    },
  };
  return respond(200, JSON.stringify(body), {
    contentType: "application/json",
    cacheControl: IMMUTABLE_CACHE,
    corsOrigin: corsEcho(config, c),
  });
}

/** Whether an unmatched path answers E4 (`/api`, `/api/*`) or E5. */
export function isApiUnknownRoute(pathname: string): boolean {
  return pathname === "/api" || pathname.startsWith("/api/");
}

/**
 * App-level `notFound`: E4 JSON for `/api` routes, E5 HTML otherwise — the
 * same shapes the removed 1.37.4 routes answer (R2 §H.1). The CORS echo
 * compares against `DOMAIN` parsed straight from the Worker vars, never the
 * config store: this handler sits outside the admission guard, so a D1 read
 * here would give an unauthenticated flood of random paths one read per
 * request with no throttle. A broken `DOMAIN` still answers the 404 shape.
 */
export async function notFoundHandler(c: Context<GuardedEnv>): Promise<Response> {
  const rawPath = new URL(c.req.url).pathname;
  let echo: string | undefined;
  try {
    const { origin } = parseDomainVar(c.env.DOMAIN);
    const requestOrigin = c.req.header("origin");
    echo = requestOrigin === origin ? requestOrigin : undefined;
  } catch {
    echo = undefined;
  }
  if (isApiUnknownRoute(rawPath)) {
    return respond(404, JSON.stringify(E4_BODY), {
      contentType: "application/json",
      cacheControl: DYNAMIC_CACHE,
      corsOrigin: echo,
    });
  }
  return respond(404, notFoundPage(), {
    contentType: "text/html; charset=utf-8",
    cacheControl: DYNAMIC_CACHE,
    corsOrigin: echo,
  });
}

/**
 * Edge 404 for a path outside the `DOMAIN` prefix (Worker entry, before
 * routing): same E4/E5 split on the raw path, static headers, no CORS echo.
 */
export function edgeNotFound(rawPathname: string): Response {
  const opts: RespondOptions = { cacheControl: DYNAMIC_CACHE };
  if (isApiUnknownRoute(rawPathname)) {
    return respond(404, JSON.stringify(E4_BODY), {
      ...opts,
      contentType: "application/json",
    });
  }
  return respond(404, notFoundPage(), { ...opts, contentType: "text/html; charset=utf-8" });
}
