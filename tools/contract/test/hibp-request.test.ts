// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference lib="dom" />
/// <reference lib="dom.iterable" />
import dns from "node:dns";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PRODUCT } from "../../../apps/server/src/product.ts";
import { createFixedCounterpartyFetch } from "../../../apps/server/src/services/outbound-fetch.ts";
import { custom } from "../src/expect.ts";
import {
  buildMockHibpRequest,
  OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL,
} from "../src/offline/hibp-request.ts";
import { checkReport } from "../src/report.ts";
import type { CheckResult } from "../src/run.ts";
import type { Captured } from "../src/types.ts";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/hibp.synthetic.json", import.meta.url), "utf8"),
);
const key = OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL;
const account = "OC4_SYNTHETIC_ACCOUNT@example.invalid";
const secret = "OC4_SYNTHETIC_SECRET /?#%";
const markers = [key, account, secret].flatMap((value) => [value, encodeURIComponent(value)]);
const origin = "https://haveibeenpwned.com";
const prefix = "/api/v3/breachedaccount/";
const query = "?truncateResponse=false";

// Fixed labels and boolean predicates prevent Vitest from echoing sensitive values.
function verify(label: string, predicate: boolean): void {
  expect(predicate, label).toBe(true);
}
function clean(value: unknown): boolean {
  const text = JSON.stringify(value);
  return typeof text === "string" && markers.every((marker) => !text.includes(marker));
}
function requestFor(username = account): Request {
  const result = buildMockHibpRequest({ username, syntheticKey: key });
  if (!result.ok) throw new Error("synthetic request construction failed");
  return result.request;
}
function refused(input: unknown): void {
  const result = buildMockHibpRequest(input);
  verify(
    "fixed builder refusal",
    !result.ok &&
      result.reason === "request-refused" &&
      Object.keys(result).sort().join(",") === "ok,reason" &&
      clean(result),
  );
}
function checkRequest(request: Request, encoded: string, redirect = "error"): void {
  const url = new URL(request.url);
  verify("literal URL", request.url === `${origin}${prefix}${encoded}${query}`);
  verify("fixed origin", url.origin === origin && url.hostname === "haveibeenpwned.com");
  verify("literal path", url.pathname === `${prefix}${encoded}`);
  verify("sole query", url.search === query && [...url.searchParams].length === 1);
  verify(
    "no fragment or authority input",
    !url.hash && !url.username && !url.password && !url.port,
  );
  verify("method and body", request.method === "GET" && request.body === null);
  verify("redirect policy", request.redirect === redirect);
  verify("internal synthetic header", request.headers.get("HIBP-API-KEY") === key);
  verify(
    "product-derived user agent",
    request.headers.get("user-agent") === `${PRODUCT.name} offline-contract`,
  );
  verify(
    "only required headers",
    [...request.headers.keys()].sort().join(",") === "hibp-api-key,user-agent",
  );
}

function recorded(response: () => Response | Promise<Response>) {
  const request = requestFor();
  const seen: Request[] = [];
  const call = createFixedCounterpartyFetch(
    { allowedHosts: ["haveibeenpwned.com"], endpoints: { breach: request.url }, maxRedirects: 0 },
    async (sent) => {
      seen.push(sent);
      return response();
    },
  );
  return { seen, call: () => call("breach", { method: "GET", headers: request.headers }) };
}
async function refusal(action: () => Promise<Response>): Promise<Record<string, unknown>> {
  try {
    await action();
  } catch (error) {
    verify(
      "fixed transport refusal",
      error instanceof Error && error.message === "Outbound request refused",
    );
    verify("no retained cause", error instanceof Error && error.cause === undefined);
    verify(
      "safe error stack",
      error instanceof Error && clean([error.name, error.message, error.stack, error.cause]),
    );
    return { ok: false, reason: "request-refused" };
  }
  throw new Error("expected synthetic transport refusal");
}

beforeEach(() => {
  const forbidden = () => {
    throw new Error("offline request: network forbidden");
  };
  vi.spyOn(globalThis, "fetch").mockImplementation(forbidden);
  vi.spyOn(http, "request").mockImplementation(forbidden);
  vi.spyOn(http, "get").mockImplementation(forbidden);
  vi.spyOn(https, "request").mockImplementation(forbidden);
  vi.spyOn(https, "get").mockImplementation(forbidden);
  vi.spyOn(net, "connect").mockImplementation(forbidden);
  vi.spyOn(net, "createConnection").mockImplementation(forbidden);
  vi.spyOn(tls, "connect").mockImplementation(forbidden);
  vi.spyOn(dns, "lookup").mockImplementation(forbidden);
  vi.spyOn(dns, "resolve").mockImplementation(forbidden);
});
afterEach(() => {
  try {
    for (const guard of [
      globalThis.fetch,
      http.request,
      http.get,
      https.request,
      https.get,
      net.connect,
      net.createConnection,
      tls.connect,
      dns.lookup,
      dns.resolve,
    ]) {
      verify("global network guard uninvoked", vi.mocked(guard).mock.calls.length === 0);
    }
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  }
});

describe("OSV-VAULT-025 offline synthetic keyed-HIBP request (OC-4)", () => {
  it("constructs the exact inert request with literal URL and required semantic headers", () => {
    const request = requestFor("user@example.invalid");
    checkRequest(request, "user%40example.invalid");
    verify("omit credentials", request.credentials === "omit");
    verify("no store", request.cache === "no-store");
  });

  it("encodes independent literal vectors exactly once without normalization", () => {
    const vectors = [
      ["/", "%2F"],
      ["?", "%3F"],
      ["#", "%23"],
      ["%", "%25"],
      ["@", "%40"],
      ["é", "%C3%A9"],
      ["用户", "%E7%94%A8%E6%88%B7"],
      ["é", "e%CC%81"],
      ["%2F", "%252F"],
      ["https://other.invalid/a?b#c", "https%3A%2F%2Fother.invalid%2Fa%3Fb%23c"],
      ["//other.invalid", "%2F%2Fother.invalid"],
      ["\\", "%5C"],
      ["/\\?#%@", "%2F%5C%3F%23%25%40"],
      ["%2e%2e", "%252e%252e"],
      [" A ", "%20A%20"],
      ["😀", "%F0%9F%98%80"],
    ] as const;
    for (const [raw, encoded] of vectors) checkRequest(requestFor(raw), encoded);
    verify("composed and decomposed remain distinct", requestFor("é").url !== requestFor("é").url);
    checkRequest(requestFor("a".repeat(1024)), "a".repeat(1024));
    checkRequest(requestFor("😀".repeat(512)), "%F0%9F%98%80".repeat(512));
  });

  it("refuses invalid bounds, controls, lone surrogates and non-synthetic keys uniformly", () => {
    for (const username of [
      "",
      ".",
      "..",
      "a".repeat(1025),
      "😀".repeat(513),
      "\ud800",
      "\udfff",
      "x\ud800y",
      "\udc00\ud800",
      null,
      undefined,
      1,
      {},
      [],
      true,
    ]) {
      refused({ username, syntheticKey: key });
    }
    for (const code of [...Array.from({ length: 32 }, (_, i) => i), 127]) {
      refused({ username: `a${String.fromCharCode(code)}b`, syntheticKey: key });
    }
    for (const syntheticKey of ["", secret, `${key}x`, null, undefined, 1, {}, [], Object(key)]) {
      refused({ username: account, syntheticKey });
    }
    for (const input of [
      null,
      undefined,
      false,
      1,
      account,
      [],
      {},
      { username: account },
      { syntheticKey: key },
      Object.create({ username: account, syntheticKey: key }),
    ])
      refused(input);
  });

  it("refuses extra override fields, hidden keys and hostile runtime property access", () => {
    for (const field of [
      "origin",
      "url",
      "path",
      "query",
      "headers",
      "userAgent",
      "redirect",
      "transport",
    ]) {
      refused({ username: account, syntheticKey: key, [field]: secret });
    }
    refused({ username: account, syntheticKey: key, [Symbol("extra")]: secret });
    refused(
      Object.defineProperty({ username: account, syntheticKey: key }, "extra", { value: secret }),
    );
    refused({
      get username() {
        throw new Error(secret, { cause: account });
      },
      syntheticKey: key,
    });
    refused(
      new Proxy(
        {},
        {
          ownKeys() {
            throw new Error(secret);
          },
        },
      ),
    );
    const revocable = Proxy.revocable({}, {});
    revocable.revoke();
    refused(revocable.proxy);
    vi.stubGlobal(
      "Request",
      class {
        constructor() {
          throw new Error(secret, { cause: key });
        }
      },
    );
    refused({ username: account, syntheticKey: key });
  });

  it("reuses the fixed-counterparty helper with one recording-only transport and OC-3 response data", async () => {
    // OC-3 data stays unchanged; this is a mock, not an upstream-to-route mapping.
    const mock = recorded(
      () =>
        new Response(JSON.stringify(fixture.upstreamNotFound.body), {
          status: fixture.upstreamNotFound.status,
        }),
    );
    const response = await mock.call();
    verify("one mock invocation", mock.seen.length === 1);
    checkRequest(mock.seen[0]!, "OC4_SYNTHETIC_ACCOUNT%40example.invalid", "manual");
    verify("fixture status", response.status === 404);
    verify("fixture empty object", (await response.text()) === "{}");
  });

  it("refuses every redirect without a follow-up, regardless of Location", async () => {
    for (const status of [301, 302, 303, 307, 308]) {
      for (const location of [
        null,
        "/same-origin",
        `${origin}/same-origin`,
        "https://other.invalid/next",
        "//other.invalid/next",
        "http://haveibeenpwned.com/next",
        "https://user:pass@haveibeenpwned.com/next",
        "http://[bad",
        "",
        `${origin}/next#fragment`,
      ]) {
        const mock = recorded(
          () =>
            new Response(null, {
              status,
              headers: location === null ? {} : { location },
            }),
        );
        await refusal(mock.call);
        verify("no follow-up invocation", mock.seen.length === 1);
      }
    }
    const redirected = new Response(null);
    Object.defineProperty(redirected, "redirected", { value: true });
    const mock = recorded(() => redirected);
    await refusal(mock.call);
    verify("already-redirected refusal has one invocation", mock.seen.length === 1);
  });

  it("keeps contaminated mock bodies, headers, statuses and throws out of diagnostic artifacts", async () => {
    const spies = (["log", "error", "warn", "info", "debug", "trace", "dir", "table"] as const).map(
      (method) => vi.spyOn(console, method).mockImplementation(() => {}),
    );
    const diagnostics: CheckResult[] = [];
    const routeLike = [];
    // Use custom fixed-label predicates, not status/header/equals checks that echo values.
    const empty404 = custom("mock-empty-not-found", (r) =>
      r.status === 404 &&
      r.json !== null &&
      typeof r.json === "object" &&
      !Array.isArray(r.json) &&
      Object.keys(r.json).length === 0
        ? undefined
        : "synthetic response refused",
    );
    const capture = (status: number, json: unknown, header: string): Captured => ({
      status,
      json,
      text: JSON.stringify(json),
      headers: { "x-synthetic-private": header },
    });
    for (const marker of markers) {
      const response = new Response(JSON.stringify({ [marker]: marker }), {
        status: 404,
        statusText: marker,
        headers: { "x-synthetic-private": marker },
      });
      const mock = recorded(() => response);
      const internal = await mock.call();
      const failure = empty404.test(
        capture(
          internal.status,
          await internal.json(),
          internal.headers.get("x-synthetic-private")!,
        ),
      );
      verify("contaminated body rejected", failure === "synthetic response refused");
      diagnostics.push({ case: "hibp-mock", outcome: "fail", failures: [failure!], skipped: [] });
      routeLike.push({ ok: false, reason: "request-refused" });
      const thrown = recorded(() => {
        throw new Error(marker, { cause: new Error(marker) });
      });
      routeLike.push(await refusal(thrown.call));
      verify("throw invokes only mock once", thrown.seen.length === 1);
      const redirect = recorded(
        () => new Response(marker, { status: 302, headers: { location: marker } }),
      );
      routeLike.push(await refusal(redirect.call));
      verify("contaminated redirect invokes only mock once", redirect.seen.length === 1);
      refused({ username: account, syntheticKey: marker, headers: marker });
    }
    // Positive control: OC-3 unchanged fixture yields a passing check/report record.
    verify(
      "fixture check passes",
      empty404.test(capture(404, fixture.upstreamNotFound.body, "")) === undefined,
    );
    diagnostics.push({ case: "hibp-mock", outcome: "pass", failures: [], skipped: [] });
    const artifacts = { diagnostics, report: checkReport("osv", diagnostics), routeLike };
    verify("no sensitive diagnostic artifacts", clean(artifacts));
    verify(
      "no console sink invoked",
      spies.every((spy) => spy.mock.calls.length === 0),
    );
    verify(
      "no sensitive console arguments",
      spies.every((spy) => clean(spy.mock.calls)),
    );
    verify(
      "leak detector positive controls",
      markers.every((marker) => !clean({ body: marker })),
    );
  });
});
