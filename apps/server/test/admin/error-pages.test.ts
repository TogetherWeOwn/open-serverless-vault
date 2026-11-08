// SPDX-License-Identifier: AGPL-3.0-or-later
/** OSV-ADMIN-007: synthetic in-process factory, Worker admission and read-only acceptance. */
import { createExecutionContext, env } from "cloudflare:test";
import { Hono } from "hono";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import migration0001 from "../../migrations/0001_initial.sql?raw";
import migration0002 from "../../migrations/0002_admin_audit.sql?raw";
import migration0003 from "../../migrations/0003_m2_personal_vault.sql?raw";
import migration0004 from "../../migrations/0004_m3_advanced_personal.sql?raw";
import migration0005 from "../../migrations/0005_m4_org_schema.sql?raw";
import migration0006 from "../../migrations/0006_admin_foundation.sql?raw";
import { adminHeaders } from "../../src/auth/admin-guard";
import { deriveCsrfToken, serializeSessionCookie } from "../../src/auth/admin-session";
import { generateToken } from "../../src/auth/admin-token";
import type { Env } from "../../src/env";
import {
  buildErrorPageCheck,
  type CheckIssue,
  handleErrorPagesGet,
} from "../../src/http/admin-error-pages";
import { clearFallbackLimits } from "../../src/http/admission";
import * as firstContact from "../../src/http/first-contact";
import { type GuardedEnv, registerRoute } from "../../src/http/router";
import worker from "../../src/index";
import { applySqlScript } from "../migrations/harness";

const ORIGIN = "https://vault.example";
const PATH = "/admin/api/diagnostics/error-pages";
const NOW = 1_793_000_000_000;
const JSON_404 =
  '{"error":{"code":404,"reason":"Not Found","description":"The requested resource could not be found."}}';
const JSON_500 = '{"error":"internal"}';
const HTML_404 = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Not found</title>
</head>
<body>
<main>
<h1>Not found</h1>
<p>The requested resource could not be found.</p>
</main>
</body>
</html>
`;
const SECURITY = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "SAMEORIGIN",
  "x-robots-tag": "noindex, nofollow",
  "cross-origin-resource-policy": "same-origin",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy":
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
};
const PASS_REPORT =
  '{"object":"errorPageCheck","version":1,"scope":"in_process","result":"pass","checks":[' +
  '{"id":"not_found_json","statusCode":404,"responseClass":"json","result":"pass","issues":[]},' +
  '{"id":"not_found_html","statusCode":404,"responseClass":"html","result":"pass","issues":[]},' +
  '{"id":"internal_json","statusCode":500,"responseClass":"json","result":"pass","issues":[]}]}';
const originalNotFound = firstContact.edgeNotFound;
const originalInternal = firstContact.internalError;
const db = () => (env as Env).DB;
let cookie: string;
let hash: Uint8Array;
let markers: string[];
let bindings: Env;

function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

beforeAll(async () => {
  for (const sql of [
    migration0001,
    migration0002,
    migration0003,
    migration0004,
    migration0005,
    migration0006,
  ]) {
    await applySqlScript(db(), sql);
  }
});

beforeEach(async () => {
  clearFallbackLimits();
  vi.spyOn(Date, "now").mockReturnValue(NOW);
  const secret = crypto.getRandomValues(new Uint8Array(32));
  hash = new Uint8Array(await crypto.subtle.digest("SHA-256", secret));
  cookie = serializeSessionCookie(secret).split(";")[0] ?? "";
  const setup = generateToken(crypto.getRandomValues(new Uint8Array(13)));
  const roots = ["authkek1", "jwtroot1", "prelogn1"].map(
    (kid) => `${kid}.${b64url(crypto.getRandomValues(new Uint8Array(32)))}`,
  );
  const csrf = await deriveCsrfToken(secret);
  const passphrase = 'synthetic-passphrase-"<&-marker';
  const verifier = "synthetic-verifier-marker";
  const email = "synthetic-secret-email@example.invalid";
  const vault = 'synthetic-vault-content-"<&-marker';
  markers = [
    setup,
    cookie,
    cookie.split("=")[1] ?? "",
    b64url(hash),
    csrf,
    passphrase,
    verifier,
    email,
    vault,
    ...roots,
  ];
  bindings = {
    DB: db(),
    DOMAIN: ORIGIN,
    ADMIN_SETUP_TOKEN: setup,
    AUTH_KEK: roots[0],
    JWT_KEY_WRAP: roots[1],
    PRELOGIN_KEY: roots[2],
  } as Env;
  await db().batch(
    [
      "admin_sessions",
      "rate_counters",
      "config_overrides",
      "admin_audit",
      "admin_audit_events",
      "users",
    ].map((table) => db().prepare(`DELETE FROM ${table};`)),
  );
  await db()
    .prepare(
      "INSERT INTO admin_sessions (id_hash, created_at, last_seen_at, idle_expires_at, absolute_expires_at, ip_prefix) VALUES (?1, ?2, ?3, ?4, ?5, '192.0.2.0/24');",
    )
    .bind(
      hash,
      (NOW - 1000) * 1000,
      (NOW - 500) * 1000,
      (NOW + 60_000) * 1000,
      (NOW + 120_000) * 1000,
    )
    .run();
  await db()
    .prepare(
      "UPDATE admin_state SET state = 'sealed', setup_token_gen = ?1, setup_fail_count = 2, admin_verifier_alg = 'pbkdf2-sha256', admin_verifier_iterations = 600000, admin_verifier_salt = ?2, admin_verifier_hash = ?3, sealed_at = ?4 WHERE id = 1;",
    )
    .bind(
      setup,
      new TextEncoder().encode(passphrase),
      new TextEncoder().encode(verifier),
      NOW * 1000,
    )
    .run();
  await db()
    .prepare(
      "INSERT INTO config_overrides (key, value, updated_at) VALUES ('synthetic_marker', ?1, ?2);",
    )
    .bind(csrf, NOW * 1000)
    .run();
  await db()
    .prepare("INSERT INTO rate_counters (key, window_start, count) VALUES (?1, ?2, 2);")
    .bind(hash, NOW * 1000)
    .run();
  await db()
    .prepare(
      "INSERT INTO admin_audit (id, at, event, ip_prefix, detail) VALUES (?1, ?2, 'sealed', NULL, ?3);",
    )
    .bind(crypto.randomUUID(), NOW * 1000, JSON.stringify({ marker: passphrase }))
    .run();
  await db()
    .prepare(
      "INSERT INTO admin_audit_events (id, schema_version, at, event, credential_kind, operation_id, section, target_kind, target_label, risk_panel) VALUES (?1, 1, ?2, 'audit_export', 'admin_passphrase', ?3, 'audit', 'audit_view', 'Audit log', 'not_required');",
    )
    .bind(crypto.randomUUID(), NOW * 1000, crypto.randomUUID())
    .run();
  await db()
    .prepare(
      "INSERT INTO users (id, email, akey, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4);",
    )
    .bind(crypto.randomUUID(), email, vault, NOW * 1000)
    .run();
});

afterEach(() => vi.restoreAllMocks());

function fetchCheck(path = PATH, init: RequestInit = {}, e = bindings): Promise<Response> {
  const headers = new Headers(init.headers);
  if (!headers.has("Cookie")) headers.set("Cookie", cookie);
  return worker.fetch(
    new Request(`${ORIGIN}${path}`, { ...init, headers }),
    e,
    createExecutionContext(),
  );
}

function sampleSpies() {
  return {
    missing: vi.spyOn(firstContact, "edgeNotFound"),
    internal: vi.spyOn(firstContact, "internalError"),
  };
}

function expectNoSamples(spies: ReturnType<typeof sampleSpies>): void {
  expect(spies.missing).not.toHaveBeenCalled();
  expect(spies.internal).not.toHaveBeenCalled();
}

function replaceRow(row: number, make: () => Response) {
  const spies = sampleSpies();
  spies.missing.mockImplementation((path) => {
    if ((row === 0 && path.startsWith("/api/")) || (row === 1 && !path.startsWith("/api/")))
      return make();
    return originalNotFound(path);
  });
  if (row === 2) spies.internal.mockImplementation(make);
  return spies;
}

function baseline(row: number): Response {
  return row === 2 ? originalInternal() : originalNotFound(row === 0 ? "/api/missing" : "/missing");
}

function expectOuter(response: Response): void {
  expect(response.headers.get("content-type")).toBe("application/json");
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(response.headers.get("content-security-policy")).toBe(
    adminHeaders()["Content-Security-Policy"],
  );
  for (const header of [
    "set-cookie",
    "location",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "vary",
  ]) {
    expect(response.headers.has(header), header).toBe(false);
  }
}

function assertNoMarkers(text: string): void {
  for (const marker of markers) {
    for (const form of [
      marker,
      encodeURIComponent(marker),
      JSON.stringify(marker).slice(1, -1),
      btoa(marker),
    ]) {
      expect(text, "synthetic marker must stay private").not.toContain(form);
    }
  }
}

/** No application query except the bound session SELECT is permitted here. */
function sessionOnlyDatabase(onRead?: (count: number) => void) {
  const sql: string[] = [];
  let reads = 0;
  const prepare = vi.fn((query: string) => {
    sql.push(query);
    expect(query).toBe(
      "SELECT created_at, last_seen_at, idle_expires_at, absolute_expires_at, ip_prefix FROM admin_sessions WHERE id_hash = ?1;",
    );
    return {
      bind: (value: Uint8Array) => ({
        first: async () => {
          reads += 1;
          onRead?.(reads);
          return db().prepare(query).bind(value).first();
        },
      }),
    };
  });
  const forbidden = vi.fn(() => {
    throw new Error("unexpected durable operation");
  });
  return {
    database: {
      prepare,
      batch: forbidden,
      exec: forbidden,
      withSession: forbidden,
      dump: forbidden,
    } as unknown as D1Database,
    sql,
    prepare,
    forbidden,
    reads: () => reads,
  };
}

async function snapshot(): Promise<Record<string, unknown[]>> {
  // Cloudflare's protected _cf_* metadata is not application state.
  const tables = await db()
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf_*' ORDER BY name;",
    )
    .all<{ name: string }>();
  const result: Record<string, unknown[]> = {};
  for (const { name } of tables.results) {
    const rows = await db()
      .prepare(`SELECT * FROM "${name.replace(/"/g, '""')}";`)
      .all();
    result[name] = rows.results.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
  }
  return result;
}

describe("fixed factory report", () => {
  it("pins independent production bytes, all headers and the serialized three-row report", async () => {
    for (const [row, body] of [
      [0, JSON_404],
      [1, HTML_404],
      [2, JSON_500],
    ] as const) {
      const response = baseline(row);
      expect(response.status).toBe(row === 2 ? 500 : 404);
      expect(await response.text()).toBe(body);
      expect(Object.fromEntries(response.headers)).toEqual({
        ...SECURITY,
        "cache-control": "no-cache, no-store, max-age=0",
        "content-type": row === 1 ? "text/html; charset=utf-8" : "application/json",
      });
    }
    const spies = sampleSpies();
    const report = await buildErrorPageCheck();
    expect(JSON.stringify(report)).toBe(PASS_REPORT);
    expect(spies.missing.mock.calls).toEqual([
      ["/api/__ad21_not_found__"],
      ["/__ad21_not_found__"],
    ]);
    expect(spies.internal.mock.calls).toEqual([[]]);
    expect(spies.missing.mock.invocationCallOrder[1]).toBeLessThan(
      spies.internal.mock.invocationCallOrder[0] ?? 0,
    );
  });

  const mismatches: [string, CheckIssue, (response: Response) => Response][] = [
    ["status", "status", (r) => new Response(r.body, { status: 418, headers: r.headers })],
    [
      "content type",
      "content_type",
      (r) => {
        r.headers.set("content-type", "text/plain");
        return r;
      },
    ],
    [
      "missing content type",
      "content_type",
      (r) => {
        r.headers.delete("content-type");
        return r;
      },
    ],
    [
      "cache",
      "cache",
      (r) => {
        r.headers.set("cache-control", "public");
        return r;
      },
    ],
    [
      "missing cache",
      "cache",
      (r) => {
        r.headers.delete("cache-control");
        return r;
      },
    ],
    ...Object.keys(SECURITY).flatMap((name): [string, CheckIssue, (r: Response) => Response][] => [
      [
        `changed ${name}`,
        "security_headers",
        (r) => {
          r.headers.set(name, "wrong");
          return r;
        },
      ],
      [
        `missing ${name}`,
        "security_headers",
        (r) => {
          r.headers.delete(name);
          return r;
        },
      ],
    ]),
    [
      "changed body byte",
      "body",
      (r) => new Response("different", { status: r.status, headers: r.headers }),
    ],
    [
      "additional JSON key",
      "body",
      (r) =>
        new Response('{"error":"internal","extra":true}', { status: r.status, headers: r.headers }),
    ],
    [
      "oversized body",
      "body",
      (r) => new Response("x".repeat(4097), { status: r.status, headers: r.headers }),
    ],
    ...[
      "set-cookie",
      "location",
      "access-control-allow-origin",
      "access-control-allow-credentials",
      "vary",
      "x-extra",
    ].map((name): [string, CheckIssue, (r: Response) => Response] => [
      name,
      "unexpected_headers",
      (r) => {
        r.headers.set(name, "synthetic");
        return r;
      },
    ]),
  ];
  function expectFailedReport(
    report: Awaited<ReturnType<typeof buildErrorPageCheck>>,
    failedRows: number[],
    issues: CheckIssue[],
  ): void {
    const expected: Awaited<ReturnType<typeof buildErrorPageCheck>> = JSON.parse(PASS_REPORT);
    expected.result = "needs_a_look";
    expected.checks.forEach((check, index) => {
      if (failedRows.includes(index)) {
        check.result = "needs_a_look";
        check.issues = issues;
      }
    });
    expect(JSON.stringify(report)).toBe(JSON.stringify(expected));
  }

  for (const row of [0, 1, 2]) {
    for (const [name, issue, change] of mismatches) {
      it(`row ${row}: ${name} fails only its category and preserves the other fixed rows`, async () => {
        const spies = replaceRow(row, () => change(baseline(row)));
        const response = await fetchCheck();
        expect(response.status).toBe(200);
        expectOuter(response);
        const report = (await response.json()) as Awaited<ReturnType<typeof buildErrorPageCheck>>;
        expectFailedReport(report, [row], [issue]);
        expect(spies.missing).toHaveBeenCalledTimes(2);
        expect(spies.internal).toHaveBeenCalledTimes(1);
      });
    }
    for (const failure of [
      "throw",
      "rejected stream",
      "missing response",
      "locked body",
    ] as const) {
      it(`row ${row}: ${failure} is isolated check_failed, never a partial pass`, async () => {
        replaceRow(row, () => {
          if (failure === "throw") throw new Error(markers.join("|"));
          if (failure === "missing response") return undefined as unknown as Response;
          const response = baseline(row);
          if (failure === "locked body") {
            response.body?.getReader();
            return response;
          }
          return new Response(
            new ReadableStream({
              start(controller) {
                controller.error(new Error(markers.join("|")));
              },
            }),
            { status: 418, headers: { "x-extra": markers[0] ?? "" } },
          );
        });
        const report = await buildErrorPageCheck();
        expectFailedReport(report, [row], ["check_failed"]);
        assertNoMarkers(JSON.stringify(report));
      });
    }
  }

  it("collects each issue once in enum order and all failures cannot become pass", async () => {
    const make = () =>
      new Response("wrong", {
        status: 418,
        headers: {
          "content-type": "text/plain",
          "cache-control": "public",
          "set-cookie": "wrong",
          location: "wrong",
        },
      });
    const spies = sampleSpies();
    spies.missing.mockImplementation(make);
    spies.internal.mockImplementation(make);
    const report = await buildErrorPageCheck();
    expectFailedReport(
      report,
      [0, 1, 2],
      ["status", "content_type", "cache", "security_headers", "body", "unexpected_headers"],
    );
    for (const row of report.checks) {
      expect(row.result).toBe("needs_a_look");
      expect(row.issues).toEqual([
        "status",
        "content_type",
        "cache",
        "security_headers",
        "body",
        "unexpected_headers",
      ]);
      expect(Object.keys(row)).toEqual(["id", "statusCode", "responseClass", "result", "issues"]);
    }
    expect(Object.keys(report)).toEqual(["object", "version", "scope", "result", "checks"]);
  });

  it("caps streamed bytes at 4096, cancels excess and compares UTF-8 bytes exactly", async () => {
    const cancel = vi.fn();
    replaceRow(
      0,
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new Uint8Array(4096));
              controller.enqueue(new Uint8Array(1));
            },
            cancel,
          }),
          { status: 404, headers: baseline(0).headers },
        ),
    );
    expect((await buildErrorPageCheck()).checks[0].issues).toEqual(["body"]);
    expect(cancel).toHaveBeenCalledOnce();
  });

  it("does not use decoding that could equate different bytes", async () => {
    replaceRow(
      1,
      () => new Response(new Uint8Array([0xff]), { status: 404, headers: baseline(1).headers }),
    );
    expect((await buildErrorPageCheck()).checks[1].issues).toEqual(["body"]);
  });

  it("fails via the existing generic 500 when outer report serialization fails", async () => {
    const stringify = JSON.stringify;
    vi.spyOn(JSON, "stringify").mockImplementation((value, ...args) => {
      if (value?.object === "errorPageCheck") throw new Error("synthetic serialization failure");
      return stringify(value, ...args);
    });
    vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await fetchCheck();
    expect(response.status).toBe(500);
    expect(await response.text()).toBe(JSON_500);
    expect(response.headers.get("cache-control")).toBe("no-cache, no-store, max-age=0");
    expect(response.headers.get("content-security-policy")).toBe(
      SECURITY["content-security-policy"],
    );
  });
});

describe("Worker authorization, input and normalization", () => {
  for (const basePath of ["", "/vault"]) {
    for (const suffix of ["", "/"]) {
      it(`${basePath || "root"}${suffix}: real cookie succeeds without CSRF, Origin or step-up`, async () => {
        const database = sessionOnlyDatabase();
        const response = await fetchCheck(
          `${basePath}${PATH}${suffix}`,
          {},
          { ...bindings, DB: database.database, DOMAIN: `${ORIGIN}${basePath}` },
        );
        expect(response.status).toBe(200);
        expect(await response.text()).toBe(PASS_REPORT);
        expectOuter(response);
        expect(database.reads()).toBe(2);
        expect(database.forbidden).not.toHaveBeenCalled();
      });
    }
    for (const method of ["GET", "HEAD"]) {
      for (const credential of [
        "anonymous",
        "malformed",
        "short",
        "unknown",
        "idle expired",
        "absolute expired",
        "bearer",
        "query",
      ] as const) {
        it(`${basePath || "root"} ${method}: ${credential} cannot run a diagnostic`, async () => {
          const spies = sampleSpies();
          let pair = cookie;
          const headers: Record<string, string> = {};
          let query = "";
          if (credential === "anonymous" || credential === "bearer" || credential === "query")
            pair = "";
          if (credential === "malformed") pair = "__Host-admin_session=!!!";
          if (credential === "short") pair = cookie.replace(/=.*/, "=AAAA");
          if (credential === "unknown")
            pair =
              serializeSessionCookie(crypto.getRandomValues(new Uint8Array(32))).split(";")[0] ??
              "";
          if (credential === "idle expired" || credential === "absolute expired") {
            const column =
              credential === "idle expired" ? "idle_expires_at" : "absolute_expires_at";
            await db()
              .prepare(`UPDATE admin_sessions SET ${column} = ?1;`)
              .bind(NOW * 1000)
              .run();
          }
          if (credential === "bearer") headers.Authorization = `Bearer ${cookie.split("=")[1]}`;
          if (credential === "query") query = `?access_token=${encodeURIComponent(cookie)}`;
          headers.Cookie = pair;
          const database = sessionOnlyDatabase();
          const response = await fetchCheck(
            `${basePath}${PATH}${query}`,
            { method, headers },
            { ...bindings, DOMAIN: `${ORIGIN}${basePath}`, DB: database.database },
          );
          expect(response.status).toBe(401);
          expect(await response.text()).toBe(method === "HEAD" ? "" : '{"error":"unauthorized"}');
          expectOuter(response);
          expectNoSamples(spies);
          expect(database.reads()).toBe(
            ["unknown", "idle expired", "absolute expired"].includes(credential) ? 1 : 0,
          );
        });
      }
    }
  }

  it("rechecks expiry between admission and handler without changing the session", async () => {
    const spies = sampleSpies();
    const before = await snapshot();
    const database = sessionOnlyDatabase((count) => {
      if (count === 1) vi.mocked(Date.now).mockReturnValue(NOW + 60_000);
    });
    const response = await fetchCheck(PATH, {}, { ...bindings, DB: database.database });
    expect(response.status).toBe(401);
    expect(await response.text()).toBe('{"error":"unauthorized"}');
    expect(database.reads()).toBe(2);
    expectNoSamples(spies);
    expect(await snapshot()).toEqual(before);
  });

  for (const failingRead of [1, 2]) {
    it(`session SELECT ${failingRead} failure returns generic 500, not a report`, async () => {
      const spies = sampleSpies();
      vi.spyOn(console, "error").mockImplementation(() => {});
      const database = sessionOnlyDatabase((count) => {
        if (count === failingRead) throw new Error("synthetic session store unavailable");
      });
      const response = await fetchCheck(PATH, {}, { ...bindings, DB: database.database });
      expect(response.status).toBe(500);
      expect(await response.text()).toBe(JSON_500);
      expectNoSamples(spies);
    });
  }

  for (const query of [
    "?code=500",
    "?url=https%3A%2F%2Fexample.invalid",
    "?unknown=1",
    "?code=404&code=500",
    "?bad=%ZZ",
    "?%",
    "?x",
    "?=",
  ]) {
    it(`${query}: rejects any nonempty search after authentication, with no samples or echo`, async () => {
      const spies = sampleSpies();
      for (const method of ["GET", "HEAD"]) {
        const response = await fetchCheck(`${PATH}${query}`, { method });
        expect(response.status).toBe(400);
        expect(await response.text()).toBe(method === "HEAD" ? "" : '{"error":"bad_request"}');
        expectOuter(response);
        const refused = await fetchCheck(`${PATH}${query}`, { method, headers: { Cookie: "" } });
        expect(refused.status).toBe(401);
      }
      expectNoSamples(spies);
    });
  }

  it("treats bare ? as empty search and HEAD as metadata with zero checks", async () => {
    const get = await fetchCheck(`${PATH}?`);
    expect(await get.text()).toBe(PASS_REPORT);
    const spies = sampleSpies();
    const head = await fetchCheck(`${PATH}?`, { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect([...head.headers]).toEqual([...get.headers]);
    expectNoSamples(spies);
  });

  it("refuses present bodies at the raw-handler seam (not an impossible Fetch GET wire request)", async () => {
    const spies = sampleSpies();
    for (const method of ["GET", "HEAD"]) {
      const app = new Hono<GuardedEnv>();
      app.on("POST", PATH, (c) => {
        const raw = new Request(`${ORIGIN}${PATH}`, {
          method: "POST",
          body: "",
          headers: { Cookie: cookie },
        });
        const request = {
          raw,
          method,
          url: `${ORIGIN}${PATH}`,
          header: (name: string) => raw.headers.get(name) ?? undefined,
        };
        return handleErrorPagesGet(
          { env: bindings, req: request, json: c.json.bind(c) } as unknown as Parameters<
            typeof handleErrorPagesGet
          >[0],
          async () => {},
        );
      });
      const response = await app.request(`${ORIGIN}${PATH}`, { method: "POST" }, bindings);
      expect(response.status).toBe(400);
      expect(await response.text()).toBe('{"error":"bad_request"}');
      expectOuter(response);
    }
    expectNoSamples(spies);
  });

  for (const method of ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
    it(`${method}: retains ordinary unmatched HTML 404 without running checks`, async () => {
      const spies = sampleSpies();
      const response = await fetchCheck(PATH, { method });
      expect(response.status).toBe(404);
      expect(await response.text()).toBe(HTML_404);
      expect(response.headers.get("content-type")).toBe("text/html; charset=utf-8");
      expectNoSamples(spies);
    });
  }

  it("keeps raw noncanonical targets out and retains inherited 400/404 outcomes", async () => {
    const spies = sampleSpies();
    const shapes: [string, number][] = [
      [`/admin//api/diagnostics/error-pages`, 404],
      [`${PATH}//`, 404],
      ["/admin/api/diagnostics/../error-pages", 404],
      ["/admin/api/diagnostics/%2e/error-pages", 404],
      ["/admin/api/diagnostics%2ferror-pages", 404],
      ["/admin/api/diagnostics/%5c/error-pages", 404],
      ["/admin/api/diagnostics\\error-pages", 404],
    ];
    for (const basePath of ["", "/vault"]) {
      for (const [shape, status] of shapes) {
        const request = new Request(`${ORIGIN}/unmatched`, { headers: { Cookie: cookie } });
        // Preserve raw target bytes that a WHATWG URL constructor would normalize.
        Object.defineProperty(request, "url", { value: `${ORIGIN}${basePath}${shape}` });
        const response = await worker.fetch(
          request,
          { ...bindings, DOMAIN: `${ORIGIN}${basePath}` },
          createExecutionContext(),
        );
        expect(response.status, `${basePath}${shape}`).toBe(status);
      }
    }
    const unprefixed = await fetchCheck(PATH, {}, { ...bindings, DOMAIN: `${ORIGIN}/vault` });
    expect(unprefixed.status).toBe(404);
    expect(await unprefixed.text()).toBe(HTML_404);
    // This is the edge's ordinary 404 factory invocation, not a diagnostic sample.
    expect(spies.missing.mock.calls).toEqual([[PATH]]);
    spies.missing.mockClear();
    // A router fixture forces a raw malformed target through admission, not a Worker alias.
    const fixture = new Hono<GuardedEnv>({ getPath: () => PATH });
    registerRoute(fixture, { method: "GET", path: PATH, auth: "admin" }, handleErrorPagesGet);
    const guarded = await fixture.request(
      `${ORIGIN}${PATH}/%2f`,
      { headers: { Cookie: cookie } },
      bindings,
    );
    expect(guarded.status).toBe(400);
    expect(await guarded.text()).toBe('{"error":"bad_request"}');
    expectNoSamples(spies);
  });
});

describe("read-only, no egress and nondisclosure", () => {
  it("preserves every application table across repeated pass, failed-row, malformed, refused and HEAD calls", async () => {
    const before = await snapshot();
    for (const name of [
      "admin_sessions",
      "admin_state",
      "config_overrides",
      "rate_counters",
      "admin_audit",
      "admin_audit_events",
      "users",
    ]) {
      expect(before[name]?.length, `non-vacuous ${name}`).toBeGreaterThan(0);
    }
    const database = sessionOnlyDatabase();
    const quota = vi.fn(async (_input: { key: string }) => ({ success: true }));
    const forbidden = vi.fn(() => {
      throw new Error("diagnostic egress forbidden");
    });
    const e = {
      ...bindings,
      DB: database.database,
      RL_GLOBAL: { limit: quota },
      RL_CLIENT: { limit: quota },
    } as Env;
    for (const name of [
      "BLOBS",
      "USER_HUB",
      "AUTH_REQUEST_HUB",
      "CONN_LEASE",
      "JOBS",
      "BACKUP_WF",
      "PURGE_WF",
      "KEYROT_WF",
      "KV",
    ]) {
      Object.defineProperty(e, name, { get: forbidden });
    }
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(forbidden);
    const recursive = vi.spyOn(worker, "fetch");
    const logs = [
      vi.spyOn(console, "error").mockImplementation(() => {}),
      vi.spyOn(console, "warn").mockImplementation(() => {}),
      vi.spyOn(console, "log").mockImplementation(() => {}),
    ];
    const errorHandler = vi.spyOn(firstContact, "onErrorHandler");
    for (let round = 0; round < 2; round += 1) {
      for (const [path, init, status] of [
        [PATH, {}, 200],
        [PATH, { method: "HEAD" }, 200],
        [`${PATH}?code=500`, {}, 400],
        [PATH, { headers: { Cookie: "" } }, 401],
      ] as [string, RequestInit, number][]) {
        const response = await fetchCheck(path, init, e);
        expect(response.status).toBe(status);
        expectOuter(response);
        assertNoMarkers(`${await response.text()}${JSON.stringify([...response.headers])}`);
      }
    }
    const spies = replaceRow(2, () => {
      throw new Error(markers.join("|"));
    });
    const failed = await fetchCheck(PATH, {}, e);
    expect(failed.status).toBe(200);
    expect(((await failed.json()) as { result: string }).result).toBe("needs_a_look");
    expect(spies.internal).toHaveBeenCalledOnce();
    expect(database.reads()).toBe(14);
    expect(database.sql).toHaveLength(14);
    expect(database.forbidden).not.toHaveBeenCalled();
    expect(quota).toHaveBeenCalledTimes(18);
    expect(quota.mock.calls.map(([input]) => input.key)).toEqual(
      Array.from({ length: 9 }, () => ["g:api", "c:unknown"]).flat(),
    );
    expect(forbidden).not.toHaveBeenCalled();
    expect(fetch).not.toHaveBeenCalled();
    expect(recursive).toHaveBeenCalledTimes(9); // Only the nine explicit test requests.
    expect(errorHandler).not.toHaveBeenCalled();
    for (const log of logs) expect(log).not.toHaveBeenCalled();
    expect(await snapshot()).toEqual(before);
  });

  it("retains mandatory quota refusal before session reads and samples", async () => {
    const spies = sampleSpies();
    for (const global of [false, true]) {
      const database = sessionOnlyDatabase();
      const globalLimit = vi.fn(async () => ({ success: global }));
      const clientLimit = vi.fn(async () => ({ success: false }));
      const response = await fetchCheck(PATH, {}, {
        ...bindings,
        DB: database.database,
        RL_GLOBAL: { limit: globalLimit },
        RL_CLIENT: { limit: clientLimit },
      } as unknown as Env);
      expect(response.status).toBe(429);
      expect(await response.text()).toBe('{"error":"rate_limited"}');
      expect(response.headers.get("retry-after")).toBe(global ? "10" : "60");
      expect(database.reads()).toBe(0);
      expect(clientLimit).toHaveBeenCalledTimes(global ? 1 : 0);
    }
    expectNoSamples(spies);
  });

  it("does not expose planted sample body/header/error markers or emit checker logs", async () => {
    const logs = [
      vi.spyOn(console, "error").mockImplementation(() => {}),
      vi.spyOn(console, "warn").mockImplementation(() => {}),
      vi.spyOn(console, "log").mockImplementation(() => {}),
    ];
    const spies = replaceRow(
      0,
      () =>
        new Response(markers.join("|"), {
          status: 418,
          headers: {
            "set-cookie": markers[0] ?? "",
            location: `${ORIGIN}/?secret=${encodeURIComponent(markers[1] ?? "")}`,
          },
        }),
    );
    spies.internal.mockImplementation(() => {
      throw new Error(markers.join("|"));
    });
    for (const [path, method, status] of [
      [PATH, "GET", 200],
      [PATH, "HEAD", 200],
      [`${PATH}?secret=${encodeURIComponent(markers.join("|"))}`, "GET", 400],
    ] as const) {
      const response = await fetchCheck(path, { method });
      expect(response.status).toBe(status);
      expectOuter(response);
      assertNoMarkers(`${await response.text()}${JSON.stringify([...response.headers])}`);
    }
    const refused = await fetchCheck(PATH, { headers: { Cookie: "" } });
    assertNoMarkers(`${await refused.text()}${JSON.stringify([...refused.headers])}`);
    const failedDatabase = sessionOnlyDatabase(() => {
      throw new Error("synthetic store unavailable");
    });
    const failure = await fetchCheck(PATH, {}, { ...bindings, DB: failedDatabase.database });
    expect(failure.status).toBe(500);
    assertNoMarkers(`${await failure.text()}${JSON.stringify([...failure.headers])}`);
    // Upstream generic-error logging is not certified by this diagnostic.
    for (const log of logs) {
      assertNoMarkers(JSON.stringify(log.mock.calls));
    }
    expect(logs[0]?.mock.calls.length).toBeGreaterThan(0);
  });
});
