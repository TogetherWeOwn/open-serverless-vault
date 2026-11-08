// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { validateEncString } from "../../../apps/server/src/crypto/encstring.ts";
import {
  ORG_CORPUS_PROVENANCE,
  ORG_VALUES,
} from "../../../apps/server/test/migrations/org-corpus.ts";
import { CASES } from "../src/cases/index.ts";
import {
  ORG_CONTRACT_FIXTURES,
  ORG_PENDING,
  ORG_ROUTE_CONTRACTS,
  ORG_SETUP,
  ORG_SOURCES,
} from "../src/offline/org-contracts.ts";

/** Integrity of approved research data only; these tests make zero HTTP requests. */
describe("offline org source corpus, not differential or lab acceptance", () => {
  it("covers every R2 section D fixture and all six route groups with pinned provenance", () => {
    const expected = [
      ...Array.from({ length: 4 }, (_, i) => `F-ORG-0${i + 1}`),
      ...Array.from({ length: 5 }, (_, i) => `F-COL-0${i + 1}`),
      "F-IMP-01",
      "F-GRP-01",
      "F-GRP-02",
      ...Array.from({ length: 4 }, (_, i) => `F-POL-0${i + 1}`),
      ...Array.from({ length: 9 }, (_, i) => `F-MEM-0${i + 1}`),
      ...Array.from({ length: 4 }, (_, i) => `F-EVT-0${i + 1}`),
      "F-PUB-01",
    ];
    expect(ORG_CONTRACT_FIXTURES.map((f) => f.id).sort()).toEqual(expected.sort());
    expect(new Set(ORG_CONTRACT_FIXTURES.map((f) => f.group)).size).toBe(6);
    for (const fixture of ORG_CONTRACT_FIXTURES) {
      expect(fixture.source.revision).toBe(ORG_SOURCES.research.revision);
      expect(fixture.source.section).toContain(fixture.id);
      expect(fixture.claim).toBe("source-fixture-only");
      expect(fixture.runtimeParity).toBe("pending");
      expect(fixture.steps.length).toBeGreaterThan(0);
      for (const step of fixture.steps) {
        expect(step.actor.length).toBeGreaterThan(0);
        expect(step.path).toMatch(/^\/(api|events)\//);
        expect(step.expected.assertions.length).toBeGreaterThan(0);
      }
    }
  });

  it("preserves the 70 sourced route contracts separately from the live CASES registry", () => {
    expect(ORG_ROUTE_CONTRACTS.kind).toBe("offline-source-contracts-not-runtime-results");
    expect(ORG_ROUTE_CONTRACTS.source.revision).toBe(ORG_SOURCES.research.revision);
    expect(ORG_ROUTE_CONTRACTS.routes).toHaveLength(70);
    const identities = ORG_ROUTE_CONTRACTS.routes.map((r) => `${r.method} ${r.path}`);
    expect(new Set(identities).size).toBe(70);
    expect(
      ORG_ROUTE_CONTRACTS.routes.reduce<Record<string, number>>((counts, route) => {
        counts[route.section] = (counts[route.section] ?? 0) + 1;
        return counts;
      }, {}),
    ).toEqual({ "D.1": 15, "D.2": 14, "D.3": 9, "D.4": 6, "D.5": 21, "D.6": 5 });
    for (const route of ORG_ROUTE_CONTRACTS.routes) {
      for (const value of [
        route.auth,
        route.permission,
        route.request,
        route.response,
        route.errors,
      ]) {
        expect(value.length).toBeGreaterThan(0);
      }
    }
    const ids = new Set(CASES.map((c) => c.id));
    for (const fixture of ORG_CONTRACT_FIXTURES) expect(ids.has(fixture.id)).toBe(false);
    expect(ORG_SETUP.config.mail).toBe(false);
  });

  it("leaves lab-dependent answers unresolved, including exact-byte and status ambiguities", () => {
    const expected = [
      ...Array.from({ length: 11 }, (_, i) => `OQ-D-${String(i + 1).padStart(2, "0")}`),
      "C1-D",
      "C2-B",
      "C2-C",
      "C3-C",
      "C4-F4",
      "Q5",
      "Q8",
      "Q11",
      "Q13",
      "OQ-17",
    ];
    expect(ORG_PENDING.map((p) => p.id).sort()).toEqual(expected.sort());
    for (const pending of ORG_PENDING) {
      expect(pending.value).toBeNull();
      expect(pending.requirement.length).toBeGreaterThan(0);
    }
    const flat = ORG_CONTRACT_FIXTURES.find((f) => f.id === "F-POL-01")?.steps[1];
    if (!flat) throw new Error("missing flat-policy fixture");
    expect(flat.expected.status).toBe("4xx");
    expect(flat.expected.body).toBeNull();
  });

  it("uses the same syntax-only type-3 corpus as the schema overlay, without claiming decryption", () => {
    const enrolment = ORG_CONTRACT_FIXTURES.find((f) => f.id === "F-MEM-09")?.steps[0];
    if (!enrolment) throw new Error("missing recovery-enrolment fixture");
    expect(enrolment.body).toMatchObject({
      resetPasswordKey: ORG_VALUES.resetPasswordKey,
    });
    expect(validateEncString(ORG_VALUES.resetPasswordKey, "key-sharing")).toBe(true);
    expect(validateEncString(ORG_VALUES.membershipAkey, "key-sharing")).toBe(true);
    expect(ORG_CORPUS_PROVENANCE.decryptable).toBe(false);
    expect(ORG_CORPUS_PROVENANCE.claim).toBe("syntax-and-storage-only");
  });
});
