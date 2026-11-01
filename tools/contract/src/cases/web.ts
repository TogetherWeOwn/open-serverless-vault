// SPDX-License-Identifier: AGPL-3.0-or-later
// Web hosting routes the clients rely on: R2 §A.5 and fixture F-A-19 (the parts that do
// not depend on the baseline's own patched web vault).
import { custom, equals, header, htmlContentType, isJson, matches, status } from "../expect.ts";
import type { ContractCase } from "../types.ts";

const IMMUTABLE_WEEK = "public, immutable, max-age=604800";

export const webCases: ContractCase[] = [
  {
    id: "F-A-19/app-id",
    source: "R2 §A.8 F-A-19; §A.5 /app-id.json",
    features: ["OSV-WEB-001"],
    title: "/app-id.json lists the trusted facets",
    profile: "default",
    request: { method: "GET", path: "/app-id.json" },
    checks: [
      status(200),
      header("content-type", /^application\/fido\.trusted-apps\+json\b/),
      header("cache-control", IMMUTABLE_WEEK),
      isJson,
      equals("trustedFacets.0.version", { major: 1, minor: 0 }),
      equals("trustedFacets.0.ids.0", "https://vault.example.test"),
      equals("trustedFacets.0.ids.1", "ios:bundle-id:com.8bit.bitwarden"),
      matches("trustedFacets.0.ids.2", /^android:apk-key-hash:/),
    ],
    compare: { body: "json", headers: ["cache-control"] },
  },
  {
    id: "OQ-F-07/app-id",
    source: "R2 §F open question 7 (DOMAIN with a path); §A.5 /app-id.json",
    features: ["OSV-WEB-001", "OSV-CONFIG-004"],
    title: "/app-id.json under a path prefix lists the bare origin",
    profile: "subpath",
    request: { method: "GET", path: "/app-id.json" },
    checks: [status(200), isJson, equals("trustedFacets.0.ids.0", "https://h.example.test")],
    compare: { body: "json", headers: ["cache-control"] },
  },
  {
    id: "A.5/apple-app-site-association",
    source: "R2 §A.5 /.well-known/apple-app-site-association",
    features: ["OSV-WEB-001"],
    title: "the Apple association file names the official apps",
    profile: "default",
    request: { method: "GET", path: "/.well-known/apple-app-site-association" },
    checks: [
      status(200),
      header("content-type", /^application\/json\b/),
      header("cache-control", IMMUTABLE_WEEK),
      equals("", {
        webcredentials: {
          apps: ["LTZ2PFU5D6.com.8bit.bitwarden", "LTZ2PFU5D6.com.8bit.bitwarden.beta"],
        },
      }),
    ],
    compare: { body: "json", headers: ["cache-control"] },
  },
  {
    id: "F-A-19/index-redirect",
    source: "R2 §A.8 F-A-19; §A.5 /index.html",
    features: ["OSV-WEB-001"],
    title: "/index.html redirects to the vault root",
    profile: "default",
    request: { method: "GET", path: "/index.html" },
    checks: [status(303), header("location", "/")],
    compare: { body: "none", headers: ["location"] },
  },
  {
    id: "OQ-F-07/index-redirect",
    source: "R2 §F open question 7 (DOMAIN with a path); §A.5 /index.html",
    features: ["OSV-WEB-001", "OSV-CONFIG-004"],
    title: "/index.html under a path prefix redirects to the prefixed root",
    profile: "subpath",
    request: { method: "GET", path: "/index.html" },
    checks: [status(303), header("location", "/vw/")],
    compare: { body: "none", headers: ["location"] },
  },
  {
    id: "A.5/vault-root",
    source: "R2 §A.5 GET /",
    features: ["OSV-WEB-001"],
    title: "the vault root serves an HTML page",
    profile: "default",
    request: { method: "GET", path: "/" },
    checks: [
      status(200),
      htmlContentType,
      custom("body", (r) => (/<html/i.test(r.text) ? undefined : "body is not an HTML document")),
    ],
    // Our vault shell is our own page; only status and the compared headers matter.
    compare: { body: "none" },
  },
  {
    id: "A.5/vault-root-head",
    source: "R2 §A.5 HEAD /",
    features: ["OSV-WEB-001"],
    title: "HEAD / answers 200 for uptime monitors",
    profile: "default",
    request: { method: "HEAD", path: "/" },
    checks: [status(200)],
    compare: { body: "none" },
  },
];
