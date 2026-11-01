// SPDX-License-Identifier: AGPL-3.0-or-later
// Liveness, time and version routes: R2 §A.5 and fixture F-A-16 (the unauthenticated part).
import {
  emptyBody,
  equals,
  header,
  isJson,
  jsonContentType,
  matches,
  noHeader,
  status,
} from "../expect.ts";
import { RFC3339_MICRO_Z } from "../normalize.ts";
import type { ContractCase } from "../types.ts";

const NO_STORE = /\bno-store\b/;

const timestampCase = (id: string, path: string): ContractCase => ({
  id,
  source: "R2 §A.8 F-A-16",
  features: ["OSV-CONFIG-003"],
  title: `${path} returns the server time as a JSON string`,
  profile: "default",
  request: { method: "GET", path },
  checks: [
    status(200),
    jsonContentType,
    isJson,
    matches("", RFC3339_MICRO_Z),
    header("cache-control", NO_STORE),
  ],
  compare: { body: "json", headers: ["cache-control"] },
});

export const metaCases: ContractCase[] = [
  timestampCase("F-A-16/alive", "/alive"),
  timestampCase("F-A-16/api-alive", "/api/alive"),
  timestampCase("F-A-16/api-now", "/api/now"),
  {
    id: "F-A-16/alive-head",
    source: "R2 §A.5 (HEAD /alive)",
    features: ["OSV-CONFIG-003"],
    title: "HEAD /alive answers 200 with no body",
    profile: "default",
    request: { method: "HEAD", path: "/alive" },
    checks: [status(200), emptyBody],
    compare: { body: "none", headers: ["cache-control"] },
  },
  {
    id: "F-A-16/api-version",
    source: "R2 §A.8 F-A-16; §F route table",
    features: ["OSV-CONFIG-003"],
    title: "/api/version returns a JSON string",
    profile: "default",
    request: { method: "GET", path: "/api/version" },
    checks: [
      status(200),
      jsonContentType,
      isJson,
      // The value is the server's own build version; only its type is part of the contract.
      {
        name: "body",
        test: (r) => (typeof r.json === "string" ? undefined : "body is not a JSON string"),
      },
    ],
    compare: { body: "json", headers: ["cache-control"], typeOnly: [""] },
  },
  {
    id: "OQ-F-07/alive",
    source: "R2 §F open question 7 (DOMAIN with a path)",
    features: ["OSV-CONFIG-003", "OSV-CONFIG-004"],
    title: "/alive is served under the DOMAIN path prefix",
    profile: "subpath",
    request: { method: "GET", path: "/alive" },
    checks: [status(200), isJson, matches("", RFC3339_MICRO_Z)],
    compare: { body: "json", headers: ["cache-control"] },
  },
  {
    id: "OBS-02",
    source: "Oracle observation: /alive with a trailing slash",
    features: ["OSV-CONFIG-003"],
    title: "/alive/ reaches /alive",
    profile: "default",
    request: { method: "GET", path: "/alive/" },
    checks: [status(200), isJson],
    compare: { body: "json", headers: ["cache-control"] },
  },
  {
    id: "OBS-03",
    source: "Oracle observation: OPTIONS preflight from the DOMAIN origin",
    features: ["OSV-CONFIG-004"],
    title: "CORS preflight from the configured origin is allowed with credentials",
    profile: "default",
    request: {
      method: "OPTIONS",
      path: "/api/config",
      headers: {
        origin: "https://vault.example.test",
        "access-control-request-method": "GET",
        "access-control-request-headers": "authorization,content-type,bitwarden-client-version",
      },
    },
    checks: [
      status(200),
      header("access-control-allow-origin", "https://vault.example.test"),
      header("access-control-allow-credentials", "true"),
      header("access-control-allow-headers", /authorization/i),
    ],
    compare: {
      body: "none",
      headers: [
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
      ],
    },
  },
  {
    id: "OBS-04",
    source: "Oracle observation: CORS from a foreign or extension origin",
    features: ["OSV-CONFIG-004"],
    title: "a foreign origin gets no Access-Control-Allow-Origin",
    profile: "default",
    request: {
      method: "GET",
      path: "/api/config",
      headers: { origin: "chrome-extension://nngceckbapebfimnlniiiahkandclblb" },
    },
    checks: [status(200), noHeader("access-control-allow-origin"), equals("object", "config")],
    compare: { body: "none", headers: ["access-control-allow-origin"] },
  },
];
