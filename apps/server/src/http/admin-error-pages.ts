// SPDX-License-Identifier: AGPL-3.0-or-later
/** Bounded, in-process error-factory checks; no request targets or bindings. */
import type { Handler } from "hono";
import { adminHeaders, adminUnauthorized, verifyAdminSession } from "../auth/admin-guard";
import { edgeNotFound, internalError } from "./first-contact";
import type { GuardedEnv } from "./router";

export type CheckResult = "pass" | "needs_a_look";
export type CheckIssue =
  | "status"
  | "content_type"
  | "cache"
  | "security_headers"
  | "body"
  | "unexpected_headers"
  | "check_failed";

export interface ErrorPageCheckRow {
  id: "not_found_json" | "not_found_html" | "internal_json";
  statusCode: 404 | 500;
  responseClass: "json" | "html";
  result: CheckResult;
  issues: CheckIssue[];
}

export interface ErrorPageCheckReport {
  object: "errorPageCheck";
  version: 1;
  scope: "in_process";
  result: CheckResult;
  checks: [ErrorPageCheckRow, ErrorPageCheckRow, ErrorPageCheckRow];
}

// Independent expectations, not values derived from the factories being checked.
const SECURITY_HEADERS = {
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
} as const;
const ALLOWED_HEADERS = new Set([
  "content-type",
  "cache-control",
  ...Object.keys(SECURITY_HEADERS),
]);
const NOT_FOUND_HTML =
  "<!DOCTYPE html>\n" +
  '<html lang="en">\n' +
  "<head>\n" +
  '<meta charset="utf-8">\n' +
  '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
  '<meta name="robots" content="noindex, nofollow">\n' +
  "<title>Not found</title>\n" +
  "</head>\n" +
  "<body>\n" +
  "<main>\n" +
  "<h1>Not found</h1>\n" +
  "<p>The requested resource could not be found.</p>\n" +
  "</main>\n" +
  "</body>\n" +
  "</html>\n";

interface CheckSpec {
  id: ErrorPageCheckRow["id"];
  statusCode: ErrorPageCheckRow["statusCode"];
  responseClass: ErrorPageCheckRow["responseClass"];
  body: string;
  makeResponse: () => Response;
}

/** Compare bytes without decoding or retaining sampled text; cancel on excess. */
async function matchesBody(response: Response, expected: string): Promise<boolean> {
  if (!response.body) return false;
  const bytes = new TextEncoder().encode(expected);
  const reader = response.body.getReader();
  let size = 0;
  let matches = true;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) return matches && size === bytes.length;
      if (size + chunk.value.byteLength > 4096) {
        // Cancellation is cleanup, not another diagnostic property or a retry.
        try {
          await reader.cancel();
        } catch {
          // Oversize remains a body mismatch even if cancellation rejects.
        }
        return false;
      }
      for (const byte of chunk.value) {
        if (byte !== bytes[size]) matches = false;
        size += 1;
      }
    }
  } finally {
    reader.releaseLock();
  }
}

async function checkRow(spec: CheckSpec): Promise<ErrorPageCheckRow> {
  let issues: CheckIssue[] = [];
  try {
    const response = spec.makeResponse();
    if (!(response instanceof Response)) {
      issues = ["check_failed"];
    } else {
      if (response.status !== spec.statusCode) issues.push("status");
      const contentType =
        spec.responseClass === "json" ? "application/json" : "text/html; charset=utf-8";
      if (response.headers.get("content-type") !== contentType) issues.push("content_type");
      if (response.headers.get("cache-control") !== "no-cache, no-store, max-age=0") {
        issues.push("cache");
      }
      if (
        Object.entries(SECURITY_HEADERS).some(
          ([name, value]) => response.headers.get(name) !== value,
        )
      ) {
        issues.push("security_headers");
      }
      if (!(await matchesBody(response, spec.body))) issues.push("body");
      if ([...response.headers.keys()].some((name) => !ALLOWED_HEADERS.has(name))) {
        issues.push("unexpected_headers");
      }
    }
  } catch {
    // A broken sample never prevents the remaining fixed rows from running.
    issues = ["check_failed"];
  }
  return {
    id: spec.id,
    statusCode: spec.statusCode,
    responseClass: spec.responseClass,
    result: issues.length === 0 ? "pass" : "needs_a_look",
    issues,
  };
}

/** Fixed serial work only. Authorization/admission remain outside the runner. */
export async function buildErrorPageCheck(): Promise<ErrorPageCheckReport> {
  const checks: ErrorPageCheckReport["checks"] = [
    await checkRow({
      id: "not_found_json",
      statusCode: 404,
      responseClass: "json",
      body: '{"error":{"code":404,"reason":"Not Found","description":"The requested resource could not be found."}}',
      makeResponse: () => edgeNotFound("/api/__ad21_not_found__"),
    }),
    await checkRow({
      id: "not_found_html",
      statusCode: 404,
      responseClass: "html",
      body: NOT_FOUND_HTML,
      makeResponse: () => edgeNotFound("/__ad21_not_found__"),
    }),
    await checkRow({
      id: "internal_json",
      statusCode: 500,
      responseClass: "json",
      body: '{"error":"internal"}',
      makeResponse: () => internalError(),
    }),
  ];
  return {
    object: "errorPageCheck",
    version: 1,
    scope: "in_process",
    result: checks.every((row) => row.result === "pass") ? "pass" : "needs_a_look",
    checks,
  };
}

export const handleErrorPagesGet: Handler<GuardedEnv> = async (c) => {
  if (!(await verifyAdminSession(c.env, c.req.header("Cookie"), Date.now()))) {
    return adminUnauthorized(c);
  }
  if (new URL(c.req.url).search !== "" || c.req.raw.body !== null) {
    return c.json({ error: "bad_request" }, 400, adminHeaders());
  }
  if (c.req.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: { ...adminHeaders(), "Content-Type": "application/json" },
    });
  }
  return c.json(await buildErrorPageCheck(), 200, adminHeaders());
};
