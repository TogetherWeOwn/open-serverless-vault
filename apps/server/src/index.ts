// SPDX-License-Identifier: AGPL-3.0-or-later
// Worker entry point: the fetch edge (DOMAIN prefix strip, trailing-slash
// tolerance) plus the scheduled, queue and Workflow handlers.
import { createApp } from "./app";
import { AuthRequestHub } from "./do/auth-request-hub";
import { ConnLease } from "./do/conn-lease";
import { UserHub } from "./do/user-hub";
import type { Env } from "./env";
import { edgeNotFound } from "./http/first-contact";
import { isCanonicalPath, rewriteRequestTarget } from "./http/normalize";
import { runScheduled } from "./jobs/cron";
import { consumeJobs, type JobMessage } from "./jobs/messages";
import { ConfigError, parseDomainVar } from "./services/config";
import { BackupWorkflow } from "./workflows/backup";
import { KeyRotationWorkflow } from "./workflows/key-rotation";
import { PurgeWorkflow } from "./workflows/purge";

export { AuthRequestHub, BackupWorkflow, ConnLease, KeyRotationWorkflow, PurgeWorkflow, UserHub };

const app = createApp();

/**
 * Fetch edge: resolve the routing target before Hono sees the request.
 * Strips the `DOMAIN` path prefix (subpath installs serve only under it;
 * anything else is an edge 404) and tolerates one trailing slash on an
 * otherwise canonical path (the baseline serves `/alive/` and
 * `/api/config/`; contract OBS-01/OBS-02). Non-canonical shapes pass through
 * untouched for the guard (400) or the router (404).
 */
/**
 * Split the raw request target without URL parsing: `new URL().pathname`
 * percent-decodes `%2e` and collapses dot segments, which would hide an
 * encoded traversal (`/%2e%2e`) from the guard and the router before they
 * see it (SELF path-normalization regression). The regex only locates the
 * authority boundary, so the path keeps its exact original bytes.
 */
function splitRawTarget(url: string): { origin: string; path: string; search: string } | null {
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/?#]*)([^?#]*)([\s\S]*)$/.exec(url);
  if (m === null) return null;
  return { origin: m[1] ?? "", path: m[2] === "" ? "/" : (m[2] ?? "/"), search: m[3] ?? "" };
}

/**
 * Resolve the edge outcome: a `Response` answers directly (config failure,
 * unprefixed miss), otherwise the `Request` to forward — either the original
 * untouched, or a copy with only the path rewritten. The original is always
 * forwarded byte-identically (never re-parsed through `new URL`, which would
 * normalize `%2e` dot segments away before the guard sees them).
 */
function routeTarget(request: Request, env: Env): Response | Request {
  let domain: { basePath: string };
  try {
    domain = parseDomainVar(env.DOMAIN);
  } catch (err) {
    if (!(err instanceof ConfigError)) throw err;
    try {
      // DOMAIN validation messages are fixed strings; never log the request or raw config.
      console.error(`request failed: ${err.name}: ${err.message}`);
    } catch {
      // Logging must not prevent the fail-closed response.
    }
    return new Response(JSON.stringify({ error: "internal" }), {
      status: 500,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  }
  const raw = splitRawTarget(request.url);
  // Unparseable target: forward untouched and let the router 404.
  if (raw === null) return request;
  const routed = rewriteRequestTarget(raw.path, domain.basePath);
  if (routed === null) return edgeNotFound(raw.path);
  if (routed === raw.path) return request;
  // Never forward a rewrite whose stripped path is not canonical: a
  // `/vw/../...` prefix strip must not smuggle a traversal past the prefix
  // gate. Forward the original request so the router answers 404.
  if (!isCanonicalPath(routed)) return request;
  const rebuilt = new URL(`${raw.origin}${routed}${raw.search}`);
  // And never let URL parsing silently reshape the path either (dot-segment
  // removal, tab/newline stripping): only route the rewrite when it
  // round-trips byte-identically.
  if (rebuilt.pathname !== routed) return request;
  return withPath(request, rebuilt.href);
}

/** Forward with only the path rewritten: method, headers and body survive. */
function withPath(request: Request, href: string): Request {
  if (href === request.url) return request;
  const init: RequestInit & { duplex?: "half" } = {
    method: request.method,
    headers: new Headers(request.headers),
    redirect: request.redirect,
  };
  if (request.body !== null) {
    init.body = request.body;
    init.duplex = "half";
  }
  return new Request(href, init);
}

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const target = routeTarget(request, env);
    if (target instanceof Response) return Promise.resolve(target);
    return Promise.resolve(app.fetch(target, env, ctx));
  },

  // Cron triggers (`triggers.crons` in wrangler.jsonc). Dispatches through the job registry.
  async scheduled(
    _controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    await runScheduled(env);
  },

  // `JOBS` queue consumer. Handler bodies land with their own cards. The
  // batch arrives untyped; unknown variants throw inside the consumer.
  async queue(batch: MessageBatch, env: Env): Promise<void> {
    await consumeJobs(batch as MessageBatch<JobMessage>, env);
  },
} satisfies ExportedHandler<Env>;
