// SPDX-License-Identifier: AGPL-3.0-or-later
export interface FixedCounterpartyConfig {
  allowedHosts: readonly string[];
  endpoints: Readonly<Record<string, string>>;
  maxRedirects?: number;
}

export interface FixedCounterpartyOptions {
  method?: "GET" | "POST";
  headers?: HeadersInit;
  body?: string;
}

/** Injected capability only. The transport must honor Request.redirect = manual. */
export type OutboundTransport = (request: Request) => Promise<Response>;

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function refused(): Error {
  // No input, response, transport error or cause belongs in helper diagnostics.
  return new Error("Outbound request refused");
}

function checkedUrl(value: string, hosts: ReadonlySet<string>, base?: URL): URL {
  try {
    if (
      !value ||
      /\s/.test(value) ||
      [...value].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)
    )
      throw refused();
    const url = base ? new URL(value, base) : new URL(value);
    if (
      url.protocol !== "https:" ||
      url.port !== "" ||
      url.username !== "" ||
      url.password !== "" ||
      url.hash !== "" ||
      !hosts.has(url.hostname)
    )
      throw refused();
    return url;
  } catch {
    throw refused();
  }
}

/**
 * Unmounted fixed-endpoint helper; configuration is trusted, never request input.
 * No default fetch, DNS probe, provider adapter or environment binding. Workers
 * exposes neither resolved-IP nor connect control: this is not a rebinding guard.
 */
export function createFixedCounterpartyFetch(
  config: FixedCounterpartyConfig,
  transport: OutboundTransport,
): (endpoint: string, options?: FixedCounterpartyOptions) => Promise<Response> {
  const hosts = new Set<string>();
  for (const host of config.allowedHosts) {
    if (typeof host !== "string" || host.length > 253 || !HOST.test(host)) throw refused();
    hosts.add(host);
  }
  const maxRedirects = config.maxRedirects ?? 3;
  if (
    hosts.size === 0 ||
    !Number.isInteger(maxRedirects) ||
    maxRedirects < 0 ||
    maxRedirects > 10 ||
    typeof transport !== "function"
  )
    throw refused();
  const endpoints = new Map(
    Object.entries(config.endpoints).map(([name, value]) => [name, checkedUrl(value, hosts).href]),
  );

  return async (endpoint, options = {}) => {
    try {
      const configuredUrl = endpoints.get(endpoint);
      if (configuredUrl === undefined) throw refused();
      let url = checkedUrl(configuredUrl, hosts);
      let method = options.method ?? "GET";
      let body = options.body;
      const headers = new Headers(options.headers);
      if (method !== "GET" && method !== "POST") throw refused();
      if (body !== undefined && (typeof body !== "string" || method === "GET")) throw refused();
      const visited = new Set<string>();
      let redirects = 0;
      for (;;) {
        if (visited.has(url.href)) throw refused();
        visited.add(url.href);
        const response = await transport(
          new Request(url.href, { method, headers, body: body ?? null, redirect: "manual" }),
        );
        // A transport which has already followed a redirect violates its contract.
        if (response.redirected) throw refused();
        if (!REDIRECTS.has(response.status)) return response;
        const location = response.headers.get("location");
        // Best-effort cleanup must not wait on a retained streaming tee branch.
        try {
          void response.body?.cancel().catch(() => {});
        } catch {
          // Cleanup failure cannot permit a target or expose transport diagnostics.
        }
        if (location === null || redirects >= maxRedirects) throw refused();
        const next = checkedUrl(location, hosts, url);
        // An allow-list is not permission to transfer credentials between peers.
        // Cross-origin redirects fail closed, including another configured host.
        if (next.origin !== url.origin) throw refused();
        if (
          method === "POST" &&
          (response.status === 301 || response.status === 302 || response.status === 303)
        ) {
          method = "GET";
          body = undefined;
          for (const name of [...headers.keys()]) {
            if (name.startsWith("content-")) headers.delete(name);
          }
        }
        url = next;
        redirects += 1;
      }
    } catch {
      throw refused();
    }
  };
}
