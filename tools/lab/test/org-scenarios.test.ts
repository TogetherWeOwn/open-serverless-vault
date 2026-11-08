// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Fixture integrity for the offline organization scenario specifications. These tests read
 * data only. They are not live acceptance: they do not run a client, a server or the oracle,
 * and they do not discharge AC-8, AC-11 or any ORG-11/ORG-12 lab result.
 */
import { describe, expect, it } from "vitest";
import { checkOrgScenarios, KV_06_ORG, ORG_11, ORG_12 } from "../src/org-scenarios.ts";

describe("org scenario fixtures (integrity only, not live acceptance)", () => {
  it("are well formed", () => {
    expect(checkOrgScenarios()).toEqual([]);
  });

  it.each([
    "232e1a43-740c-4ac4-852e-437893892e8b",
    "14f9f3cd-d283-46bb-90bc-05cd865cb313",
    "unknown-revision",
  ])("reject a revision not approved for its document: %s", (revision) => {
    const org11 = structuredClone(ORG_11);
    const source = org11.rows
      .flatMap((r) => r.source)
      .find((r) => r.doc === "org-crypto-review");
    if (!source) throw new Error("no crypto review source");
    source.revision = revision;
    expect(checkOrgScenarios(org11)).toContain(
      `incorrect revision for ${source.doc} ${source.section}`,
    );
  });

  it("keep ORG-11 open on the unproved inputs and the weaker assumptions", () => {
    expect(ORG_11.closesOnlyWith).toEqual(["Q8", "Q11", "OQ-17"]);
    const rotation = ORG_11.rows.find((r) => r.id === "user-key-rotation");
    expect(rotation?.blockedBy).toEqual(["Q8", "Q11", "OQ-17"]);
    expect(ORG_11.assumptions.join(" ")).toMatch(/re-wraps cipher\.key/);
  });

  it("require both ORG-12 halves", () => {
    expect(ORG_12.halves.map((h) => h.id)).toEqual(["server-deny", "kept-key-decrypts"]);
  });

  it("carry no KV-06-ORG values, pins or evidence", () => {
    expect(
      KV_06_ORG.contexts.every((c) => c.goldenPhrase === null && c.derivationInfo === null),
    ).toBe(true);
    expect(KV_06_ORG.clientCapture).toEqual({ pin: null, artifact: null, evidence: null });
    expect(KV_06_ORG.independentImplementation).toEqual({
      pin: null,
      artifact: null,
      evidence: null,
    });
  });

  it("detect tampering", () => {
    const kv = structuredClone(KV_06_ORG);
    const [ctx] = kv.contexts;
    if (!ctx) throw new Error("no context");
    (ctx as { goldenPhrase: unknown }).goldenPhrase = "a b c";
    (kv.clientCapture as { evidence: unknown }).evidence = "x";
    const o11 = structuredClone(ORG_11);
    o11.rotation.supersetCheckRequiresOrgCiphers = true;
    o11.closesOnlyWith = ["Q8"];
    const problems = checkOrgScenarios(o11, ORG_12, kv);
    expect(problems).toContain("confirm/member-public-key: golden phrase must be null");
    expect(problems).toContain("KV-06-ORG clientCapture slot is filled");
    expect(problems).toContain("superset check must not require org ciphers");
    expect(problems).toContain("ORG-11 does not list Q11 as closing input");
  });
});
