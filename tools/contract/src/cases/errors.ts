// SPDX-License-Identifier: AGPL-3.0-or-later
// Unknown-route shapes (R2 §0.4 E4 and E5) and the routes 1.37.4 removed (R2 §H.1), which
// must answer exactly like an unknown route.
import { custom, equals, htmlContentType, jsonContentType, status } from "../expect.ts";
import type { CaseRequest, Check, ContractCase } from "../types.ts";

/** R2 §0.4 E4: the body for an unmatched `/api` route. */
export const E4_BODY = {
  error: {
    code: 404,
    reason: "Not Found",
    description: "The requested resource could not be found.",
  },
};

const e4Checks: Check[] = [status(404), jsonContentType, equals("", E4_BODY)];

const e5Checks: Check[] = [
  status(404),
  htmlContentType,
  custom("body", (r) => (/<html/i.test(r.text) ? undefined : "body is not an HTML page")),
];

/** Synthetic ids for path parameters. */
const ID = "00000000-0000-4000-8000-0000000000a1";
const ID2 = "00000000-0000-4000-8000-0000000000b2";

function unknownRoute(
  id: string,
  source: string,
  features: string[],
  request: CaseRequest,
): ContractCase {
  const api = request.path === "/api" || request.path.startsWith("/api/");
  return {
    id,
    source,
    features,
    title: `${request.method} ${request.path} answers like an unknown route (${api ? "E4" : "E5"})`,
    profile: "default",
    request,
    checks: api ? e4Checks : e5Checks,
    compare: { body: api ? "json" : "none", headers: ["cache-control"] },
  };
}

/** R2 §0.4 E7, with the body shape the oracle answered for R2 §H.4 OQ-X-03. */
const E7_JSON_BODY = {
  error: {
    code: 401,
    reason: "Unauthorized",
    description: "The request requires user authentication.",
  },
};

function guardCase(id: string, title: string, headers: Record<string, string>, checks: Check[]) {
  return {
    id,
    source: "R2 §0.4 E7; §H.4 OQ-X-03",
    features: [],
    title,
    profile: "default",
    request: { method: "GET", path: "/api/sync", headers },
    checks: [status(401), ...checks],
    compare: {
      body: checks.includes(jsonContentType) ? "json" : "none",
      headers: ["cache-control"],
    },
  } satisfies ContractCase;
}

const guardCases: ContractCase[] = [
  guardCase("OQ-X-03/no-token", "no access token: 401 HTML page", {}, [htmlContentType]),
  guardCase(
    "OQ-X-03/garbage-token",
    "an undecodable access token: 401 HTML page",
    { authorization: "Bearer not-a-jwt.synthetic.garbage" },
    [htmlContentType],
  ),
  guardCase(
    "OQ-X-03/accept-json",
    "no access token, JSON accepted: 401 JSON",
    { accept: "application/json" },
    [jsonContentType, equals("", E7_JSON_BODY)],
  ),
];

/** R2 §H.1, mapped to the R1 out-of-scope rows OOS-01..04. */
const REMOVED: [oos: string, method: CaseRequest["method"], path: string][] = [
  ["OOS-01", "POST", "/identity/accounts/register"],
  ["OOS-02", "POST", "/api/accounts/prelogin"],
  ["OOS-03", "POST", "/api/sends/access/synthetic-access-id"],
  ["OOS-03", "POST", `/api/sends/${ID}/access/file/synthetic-file-id`],
  ["OOS-03", "POST", "/api/sends/file"],
  ["OOS-04", "POST", "/api/two-factor/disable"],
  ["OOS-04", "POST", `/api/organizations/${ID}`],
  ["OOS-04", "POST", `/api/organizations/${ID}/delete`],
  ["OOS-04", "POST", `/api/organizations/${ID}/collections/${ID2}`],
  ["OOS-04", "POST", `/api/organizations/${ID}/collections/${ID2}/delete`],
  ["OOS-04", "POST", `/api/organizations/${ID}/groups/${ID2}`],
  ["OOS-04", "POST", `/api/organizations/${ID}/groups/${ID2}/delete`],
  ["OOS-04", "POST", `/api/organizations/${ID}/groups/${ID2}/delete-user/${ID}`],
  ["OOS-04", "POST", `/api/organizations/${ID}/users/${ID2}`],
  ["OOS-04", "PUT", `/api/organizations/${ID}/groups/${ID2}/users`],
  ["OOS-04", "PUT", `/api/organizations/${ID}/policies/0/vnext`],
  ["OOS-04", "PUT", `/api/organizations/${ID}/users/${ID2}/reset-password`],
  ["OOS-04", "GET", `/api/organizations/${ID}/billing/metadata`],
];

export const errorCases: ContractCase[] = [
  unknownRoute("E4/get", "R2 §0.4 E4", [], { method: "GET", path: "/api/no-such-route" }),
  unknownRoute("E4/post", "R2 §0.4 E4", [], {
    method: "POST",
    path: "/api/no-such-route",
    json: {},
  }),
  unknownRoute("E4/delete", "R2 §0.4 E4", [], { method: "DELETE", path: "/api/no-such-route" }),
  unknownRoute("E4/api-root", "R2 §0.4 E4", [], { method: "GET", path: "/api" }),
  unknownRoute("E5/get", "R2 §0.4 E5", ["OSV-WEB-001"], { method: "GET", path: "/no-such-page" }),
  unknownRoute("E5/post", "R2 §0.4 E5", ["OSV-WEB-001"], {
    method: "POST",
    path: "/no-such-page",
    json: {},
  }),
  unknownRoute("OQ-A-03/identity", "R2 §A.9 OQ-A-03", [], {
    method: "GET",
    path: "/identity/no-such-route",
    headers: { accept: "application/json" },
  }),
  unknownRoute("OQ-A-03/icons", "R2 §A.9 OQ-A-03", [], {
    method: "GET",
    path: "/icons/no-such-route",
    headers: { accept: "application/json" },
  }),
  unknownRoute("OBS-05", "Oracle observation: route matching is case-sensitive", [], {
    method: "GET",
    path: "/API/config",
  }),
  unknownRoute("OBS-06", "Oracle observation: a known path with an unknown method", [], {
    method: "POST",
    path: "/api/config",
    json: {},
  }),
  ...guardCases,
  ...REMOVED.map(([oos, method, path], i) =>
    unknownRoute(`H.1/${String(i + 1).padStart(2, "0")}`, `R2 §H.1; R1 ${oos}`, [oos], {
      method,
      path,
      ...(method === "GET" ? {} : { json: {} }),
    }),
  ),
];
