// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { CASES } from "../src/cases/index.ts";
import { classify, covers, diffResponses } from "../src/diff.ts";
import { normalize, normalizeHeader, normalizeJson } from "../src/normalize.ts";
import { loadRegistry, validate } from "../src/registry.ts";
import { diffNormalized, runChecks } from "../src/run.ts";
import type { Captured, ContractCase, Deviation } from "../src/types.ts";

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "same-origin",
  "x-robots-tag": "noindex, nofollow",
  "x-frame-options": "SAMEORIGIN",
  "cross-origin-resource-policy": "same-origin",
  "content-security-policy": "default-src 'none'",
  "permissions-policy": "camera=()",
};

/** A config response with the shape the oracle returned when this test was written. */
function configResponse(overrides: Record<string, unknown> = {}): Captured {
  const json = {
    communication: null,
    environment: {
      api: "https://vault.example.test/api",
      cloudRegion: null,
      identity: "https://vault.example.test/identity",
      notifications: "https://vault.example.test/notifications",
      sso: "",
      vault: "https://vault.example.test",
    },
    featureStates: { "pm-19148-innovation-archive": true },
    gitHash: "7c188967",
    object: "config",
    push: { pushTechnology: 0, vapidPublicKey: null },
    server: { name: "Vaultwarden", url: "https://github.com/dani-garcia/vaultwarden" },
    settings: { disableUserRegistration: false, suppressOnboardingInterstitials: false },
    version: "2026.6.0",
    ...overrides,
  };
  return {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-cache, no-store, max-age=0",
      ...SECURITY_HEADERS,
    },
    text: JSON.stringify(json),
    json,
  };
}

function getCase(id: string): ContractCase {
  const c = CASES.find((x) => x.id === id);
  if (!c) throw new Error(`no case ${id}`);
  return c;
}

describe("registry", () => {
  it("loads the committed case, pending and deviation files", () => {
    const reg = loadRegistry();
    expect(reg.cases.length).toBeGreaterThan(0);
  });

  it("rejects duplicate ids, unknown references and misnumbered rows", () => {
    const c = getCase("F-CONFIG-01");
    const dv: Deviation = { id: "DV-2", case: "nope", where: ["weird"], reason: "", decision: "x" };
    const problems = validate({
      cases: [c, c],
      pending: [{ case: "ghost", reason: "" }],
      deviations: [dv],
    });
    expect(problems).toEqual(
      expect.arrayContaining([
        "duplicate case id F-CONFIG-01",
        "pending.json: unknown case ghost",
        "pending.json: ghost has no reason",
        "deviations.json: row 1 must be DV-1, got DV-2",
        "DV-2: unknown case nope",
        "DV-2: no reason",
        "DV-2: bad where weird",
      ]),
    );
  });

  it("cites only well-formed feature ids", () => {
    for (const c of CASES)
      for (const f of c.features) expect(f).toMatch(/^(OSV-[A-Z]+-\d{3}|OOS-\d{2})$/);
  });
});

describe("checks", () => {
  it("F-CONFIG-01 passes on the baseline shape", () => {
    const { failures } = runChecks(getCase("F-CONFIG-01"), configResponse(), new Set());
    expect(failures).toEqual([]);
  });

  it("F-CONFIG-01 names each wrong field", () => {
    const res = configResponse({ version: "2026.10.1", communication: {} });
    const { failures } = runChecks(getCase("F-CONFIG-01"), res, new Set());
    expect(failures).toHaveLength(2);
    expect(failures[0]).toMatch(/^body\.version: /);
    expect(failures[1]).toMatch(/^body\.communication: /);
  });

  it("skips checks a deviation row names", () => {
    const res = configResponse({ server: { name: "Other", url: "https://example.test" } });
    const out = runChecks(getCase("F-CONFIG-01"), res, new Set(["body.server"]));
    expect(out.failures).toEqual([]);
    expect(out.skipped).toEqual(["body.server"]);
  });

  it("F-CONFIG-05 flags non-camelCase keys outside featureStates", () => {
    const res = configResponse({ Settings: {}, featureStates: { "kebab-flag": true } });
    const { failures } = runChecks(getCase("F-CONFIG-05"), res, new Set());
    expect(failures).toEqual(["casing: keys not camelCase: Settings"]);
  });

  it("every case also checks the global security headers", () => {
    for (const c of CASES)
      expect(c.checks.map((k) => k.name)).toContain("header:x-content-type-options");
  });
});

describe("normalizer", () => {
  it("tokenizes timestamps but keeps their format", () => {
    expect(normalizeJson("2026-11-01T07:06:24.089724Z")).toBe("<timestamp:rfc3339-micro-z>");
    expect(normalizeJson("2026-11-01T07:06:24.089Z")).toBe("<timestamp:other-format>");
    expect(normalizeJson("not a date")).toBe("not a date");
  });

  it("sorts keys and replaces type-only paths", () => {
    const out = normalizeJson({ b: 1, a: { gitHash: "abc" } }, ["a.gitHash"]);
    expect(JSON.stringify(out)).toBe('{"a":{"gitHash":"<type:string>"},"b":1}');
    expect(normalizeJson("1.37.4", [""])).toBe("<type:string>");
  });

  it("removes formatting-only header differences", () => {
    expect(normalizeHeader("content-type", "application/json; charset=UTF-8")).toBe(
      "application/json;charset=utf-8",
    );
    expect(normalizeHeader("cache-control", "no-store, max-age=0,no-cache")).toBe(
      "max-age=0, no-cache, no-store",
    );
    expect(normalizeHeader("expires", "Sun, 8 Nov 2026 07:06:24 GMT")).toBe("<http-date>");
  });
});

describe("differential", () => {
  it("finds no difference between identical responses", () => {
    const c = getCase("F-CONFIG-01");
    expect(diffNormalized(c, configResponse(), configResponse({ gitHash: null }))).toEqual([
      { where: "body.gitHash", oracle: "<type:string>", osv: "<type:null>" },
    ]);
    expect(diffNormalized(c, configResponse(), configResponse({ gitHash: "0123abcd" }))).toEqual(
      [],
    );
  });

  it("reports status, header and body differences by location", () => {
    const c = getCase("F-CONFIG-01");
    const osv = configResponse({ extra: 1 });
    osv.status = 201;
    osv.headers["x-frame-options"] = "DENY";
    const where = diffResponses(
      normalize(configResponse(), c.compare),
      normalize(osv, c.compare),
    ).map((d) => d.where);
    expect(where).toEqual(["status", "header:x-frame-options", "body.extra"]);
  });

  it("accepts only differences a DV row covers", () => {
    expect(covers("body.server", "body.server.name")).toBe(true);
    expect(covers("body.server", "body.serverX")).toBe(false);
    const dv: Deviation = {
      id: "DV-1",
      case: "F-CONFIG-01",
      where: ["body.server"],
      reason: "r",
      decision: "d",
    };
    const { accepted, unlisted } = classify(
      [
        { where: "body.server.name", oracle: "a", osv: "b" },
        { where: "status", oracle: 200, osv: 500 },
      ],
      [dv],
    );
    expect(accepted.map((a) => a.dv)).toEqual(["DV-1"]);
    expect(unlisted.map((u) => u.where)).toEqual(["status"]);
  });
});

describe("unreachable target", () => {
  it("a transport error fails the check even for a pending case", async () => {
    const { checkTarget } = await import("../src/run.ts");
    const c = getCase("F-CONFIG-01");
    process.env.CONTRACT_OSV_DEFAULT_URL = "http://127.0.0.1:9";
    try {
      const [r] = await checkTarget("osv", {
        cases: [c],
        pending: [{ case: c.id, reason: "r" }],
        deviations: [],
      });
      expect(r?.outcome).toBe("error");
    } finally {
      delete process.env.CONTRACT_OSV_DEFAULT_URL;
    }
  });
});
