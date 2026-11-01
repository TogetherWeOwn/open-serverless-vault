// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * TLS front for a lab target. Terminates HTTPS with the mkcert leaf certificate, forwards
 * every request to the plain-HTTP target on loopback, and appends one JSON line per request
 * to the request log. The log is the server-side evidence for a scenario: which client
 * fetched which path, with which client headers, and what status it got back.
 *
 * Only metadata is logged: no bodies, no Authorization or Cookie values, and only the
 * names of query parameters. Synthetic data only, but the log still never carries
 * credentials.
 */
import { appendFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer, type Server } from "node:https";

export interface LogEntry {
  at: string;
  method: string;
  /** Path without the query string. */
  path: string;
  /** Query parameter names only; values can carry tokens. */
  query: string[];
  status: number;
  origin: string | null;
  userAgent: string | null;
  clientName: string | null;
  clientVersion: string | null;
  deviceType: string | null;
}

export interface ProxyOptions {
  listenPort: number;
  upstreamPort: number;
  cert: string;
  key: string;
  logFile: string;
}

function splitUrl(url: string | undefined): { path: string; query: string[] } {
  const u = new URL(url ?? "/", "https://lab.invalid");
  return { path: u.pathname, query: [...u.searchParams.keys()] };
}

function header(value: string | string[] | undefined): string | null {
  if (value === undefined) return null;
  return Array.isArray(value) ? value.join(", ") : value;
}

export function startProxy(opts: ProxyOptions): Promise<Server> {
  const server = createServer({ cert: opts.cert, key: opts.key }, (req, res) => {
    const upstream = httpRequest(
      {
        host: "127.0.0.1",
        port: opts.upstreamPort,
        method: req.method,
        path: req.url,
        // The target sees the public host, as it would behind any TLS front.
        headers: { ...req.headers, "x-forwarded-proto": "https" },
      },
      (up) => {
        const entry: LogEntry = {
          at: new Date().toISOString(),
          method: req.method ?? "",
          ...splitUrl(req.url),
          status: up.statusCode ?? 0,
          origin: header(req.headers.origin),
          userAgent: header(req.headers["user-agent"]),
          clientName: header(req.headers["bitwarden-client-name"]),
          clientVersion: header(req.headers["bitwarden-client-version"]),
          deviceType: header(req.headers["device-type"]),
        };
        appendFileSync(opts.logFile, `${JSON.stringify(entry)}\n`);
        res.writeHead(up.statusCode ?? 502, up.headers);
        up.pipe(res);
      },
    );
    upstream.on("error", (err) => {
      appendFileSync(
        opts.logFile,
        `${JSON.stringify({ at: new Date().toISOString(), method: req.method, ...splitUrl(req.url), status: 502, error: err.message })}\n`,
      );
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end("lab proxy: upstream unavailable");
    });
    req.pipe(upstream);
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.listenPort, "127.0.0.1", () => resolve(server));
  });
}
