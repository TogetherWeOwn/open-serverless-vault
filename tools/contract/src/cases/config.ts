// SPDX-License-Identifier: AGPL-3.0-or-later
// `/api/config`: the R2 §F fixtures F-CONFIG-01..05 plus the DOMAIN path-prefix question.
import { absent, custom, equals, isJson, jsonContentType, oneOf, status } from "../expect.ts";
import type { Check, Compare, ContractCase } from "../types.ts";

const ORIGIN = "https://vault.example.test";

const configCompare: Compare = { body: "json", headers: ["cache-control"], typeOnly: ["gitHash"] };

/** Every field of the F-CONFIG-01 body except `featureStates` and `settings`. */
function configShape(origin: string): Check[] {
  return [
    status(200),
    jsonContentType,
    isJson,
    equals("object", "config"),
    equals("version", "2026.6.0"),
    oneOf("gitHash", ["string", "null"]),
    equals("server", { name: "Vaultwarden", url: "https://github.com/dani-garcia/vaultwarden" }),
    equals("environment.vault", origin),
    equals("environment.api", `${origin}/api`),
    equals("environment.identity", `${origin}/identity`),
    equals("environment.notifications", `${origin}/notifications`),
    equals("environment.sso", ""),
    equals("environment.cloudRegion", null),
    equals("push", { pushTechnology: 0, vapidPublicKey: null }),
    equals("communication", null),
  ];
}

const defaults: Check[] = [
  ...configShape(ORIGIN),
  equals("settings", { disableUserRegistration: false, suppressOnboardingInterstitials: false }),
  absent("settings.enableEmailVerification"),
  equals("featureStates", { "pm-19148-innovation-archive": true }),
];

const CAMEL = /^[a-z][A-Za-z0-9]*$/;

function badKeys(value: unknown, path: string, out: string[]): void {
  if (value === null || typeof value !== "object") return;
  for (const [k, v] of Object.entries(value)) {
    const p = path ? `${path}.${k}` : k;
    if (!CAMEL.test(k)) out.push(p);
    // Flag names inside featureStates are kebab-case by design.
    if (p !== "featureStates") badKeys(v, p, out);
  }
}

export const configCases: ContractCase[] = [
  {
    id: "F-CONFIG-01",
    source: "R2 §F F-CONFIG-01",
    features: ["OSV-CONFIG-001", "OSV-CONFIG-004"],
    title: "config shape with defaults",
    profile: "default",
    request: { method: "GET", path: "/api/config" },
    checks: defaults,
    compare: configCompare,
  },
  {
    id: "F-CONFIG-02",
    source: "R2 §F F-CONFIG-02",
    features: ["OSV-CONFIG-001", "OSV-CONFIG-002"],
    title: "operator feature flags filtered through the allow-list",
    profile: "flags",
    request: { method: "GET", path: "/api/config" },
    checks: [
      status(200),
      isJson,
      equals("featureStates", {
        "enable-basic-auth-response": true,
        "pm-19148-innovation-archive": true,
        "pm-32009-new-item-types": true,
      }),
    ],
    compare: configCompare,
  },
  {
    id: "F-CONFIG-02/onboarding",
    source: "R2 §F ConfigResponse settings.suppressOnboardingInterstitials",
    features: ["OSV-CONFIG-001", "OSV-CONFIG-008"],
    title: "CLIENT_SUPPRESS_ONBOARDING drives the settings flag",
    profile: "flags",
    request: { method: "GET", path: "/api/config" },
    checks: [status(200), isJson, equals("settings.suppressOnboardingInterstitials", true)],
    compare: configCompare,
  },
  {
    id: "F-CONFIG-03",
    source: "R2 §F F-CONFIG-03",
    features: ["OSV-CONFIG-001"],
    title: "a garbage bearer token is ignored",
    profile: "default",
    request: {
      method: "GET",
      path: "/api/config",
      headers: { authorization: "Bearer not-a-jwt.synthetic.garbage" },
    },
    checks: defaults,
    compare: configCompare,
  },
  {
    id: "F-CONFIG-04",
    source: "R2 §F F-CONFIG-04",
    features: ["OSV-CONFIG-001", "OSV-CONFIG-005"],
    title: "registration closed is reported",
    profile: "closed",
    request: { method: "GET", path: "/api/config" },
    checks: [status(200), isJson, equals("settings.disableUserRegistration", true)],
    compare: configCompare,
  },
  {
    id: "F-CONFIG-05",
    source: "R2 §F F-CONFIG-05",
    features: ["OSV-CONFIG-001"],
    title: "every key is camelCase (flag names excepted)",
    profile: "default",
    request: { method: "GET", path: "/api/config" },
    checks: [
      status(200),
      isJson,
      custom("casing", (r) => {
        const bad: string[] = [];
        badKeys(r.json, "", bad);
        return bad.length === 0 ? undefined : `keys not camelCase: ${bad.join(", ")}`;
      }),
    ],
    compare: configCompare,
  },
  {
    id: "OQ-F-07",
    source: "R2 §F open question 7 (DOMAIN with a path)",
    features: ["OSV-CONFIG-001", "OSV-CONFIG-004"],
    title: "environment URLs keep the DOMAIN path prefix",
    profile: "subpath",
    request: { method: "GET", path: "/api/config" },
    checks: configShape("https://h.example.test/vw"),
    compare: configCompare,
  },
  {
    id: "OQ-F-07/root",
    source: "R2 §F open question 7 (DOMAIN with a path)",
    features: ["OSV-CONFIG-004"],
    title: "with a path prefix, the unprefixed route is not served",
    profile: "subpath",
    request: { method: "GET", path: "/api/config", fromOrigin: true },
    checks: [status(404)],
    compare: { body: "none" },
  },
  {
    id: "OBS-01",
    source: "Oracle observation: path normalization (input to the AT-09 tests)",
    features: ["OSV-CONFIG-001"],
    title: "a trailing slash reaches the same route",
    profile: "default",
    request: { method: "GET", path: "/api/config/" },
    checks: [status(200), isJson, equals("object", "config")],
    compare: configCompare,
  },
];
