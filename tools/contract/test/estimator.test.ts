// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from "vitest";
import { estimatorBoundary } from "../src/offline/estimator.ts";
import {
  evaluateReports,
  type Fixture,
  type FixtureItem,
} from "../src/offline/report-evaluation.ts";

function item(id: string, password: string | null): FixtureItem {
  return {
    id,
    name: "synthetic name never used as context",
    ownerSubjectId: "subject",
    organizationId: null,
    shared: false,
    trash: false,
    archived: false,
    data: { state: "decrypted", type: "login", password, uris: [], authenticator: "not-stored" },
  };
}

function fixture(items: FixtureItem[]): Fixture {
  return { kind: "oc5-synthetic-v1", subjectId: "subject", items, directory: null };
}

// OSV-WEB-009 / OC-5: these are fault-injection/forwarding controls, NOT real-library vectors.
describe("offline estimator boundary (fault injection)", () => {
  it("forwards full scalar strings unchanged with a fresh empty context each time", () => {
    const contexts: unknown[] = [];
    const forwarded: string[] = [];
    const adapter = estimatorBoundary((password: string, context: unknown) => {
      forwarded.push(password);
      contexts.push(context);
      return { score: 2, password: "must not escape", feedback: {} };
    });
    const values = [
      " ",
      " a",
      "a ",
      "A",
      "a",
      "é",
      "é",
      "a\0b",
      "x".repeat(99),
      "x".repeat(100),
      "😀".repeat(50),
    ];
    for (const value of values) expect(adapter.estimateScore(value)).toBe(2);
    expect(forwarded).toEqual(values);
    expect(contexts.every((context) => Array.isArray(context) && context.length === 0)).toBe(true);
    expect(new Set(contexts).size).toBe(values.length);
  });

  it("rejects malformed, empty and over-bound inputs without invoking the callable", () => {
    const call = vi.fn(() => ({ score: 0 }));
    const adapter = estimatorBoundary(call);
    for (const value of [
      null,
      1,
      {},
      new String("x"),
      "",
      "x".repeat(101),
      "😀".repeat(51),
      "\ud800",
      "\udc00",
    ])
      expect(adapter.estimateScore(value as string)).toBeUndefined();
    expect(call).not.toHaveBeenCalled();
  });

  it("contains exceptions, malformed results and hostile property access without fallback", () => {
    for (const value of [
      undefined,
      null,
      {},
      { score: NaN },
      { score: Infinity },
      { score: 1.5 },
      { score: -1 },
      { score: 5 },
      { score: "2" },
      { score: null },
      { score: {} },
      {
        get score() {
          throw new Error("synthetic detail");
        },
      },
    ]) {
      expect(estimatorBoundary(() => value).estimateScore("synthetic")).toBeUndefined();
    }
    expect(
      estimatorBoundary(() => {
        throw new Error("synthetic detail");
      }).estimateScore("synthetic"),
    ).toBeUndefined();
    for (const value of [null, {}, "not callable"])
      expect(estimatorBoundary(value).estimateScore("synthetic")).toBeUndefined();
    for (const score of [0, 1, 2, 3, 4])
      expect(estimatorBoundary(() => ({ score })).estimateScore("synthetic")).toBe(score);
  });

  it("retains pre-library null/empty/exclusion precedence and weak <3", () => {
    const call = vi.fn(() => ({ score: 3 }));
    const items = [
      item("empty", ""),
      item("null", null),
      item("long", "x".repeat(101)),
      item("eligible", "synthetic"),
    ];
    items.push({ ...item("shared", "synthetic"), shared: true });
    items.push({ ...item("org", "synthetic"), organizationId: "org" });
    items.push({ ...item("owner", "synthetic"), ownerSubjectId: "other" });
    items.push({ ...item("trash", "synthetic"), trash: true });
    items.push({ ...item("unavailable", null), data: { state: "unavailable" } });
    items.push({
      ...item("other", "synthetic"),
      data: {
        state: "decrypted",
        type: "other",
        password: "synthetic",
        uris: [],
        authenticator: "not-stored",
      },
    });
    const services = {
      ...estimatorBoundary(call),
      domainResolverId: "injected-registrable-domain-v1" as const,
      registrableDomain: () => null,
    };
    const result = evaluateReports(fixture(items), services);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error("fixture rejected");
    expect(call).toHaveBeenCalledTimes(1);
    expect(result.weak.findings).toEqual([{ id: "empty", category: "empty_password" }]);
    expect(result.weak.items).toContainEqual({
      id: "long",
      state: "could-not-check",
      reason: "password-too-long",
    });
    const invalid = fixture([item("bad", "\ud800")]);
    expect(evaluateReports(invalid, services)).toEqual({ ok: false, reason: "invalid-input" });
    expect(call).toHaveBeenCalledTimes(1);
  });

  it("maps unavailable to a fixed reason without affecting the other reports", () => {
    const services = {
      ...estimatorBoundary(() => {
        throw new Error("synthetic detail");
      }),
      domainResolverId: "injected-registrable-domain-v1" as const,
      registrableDomain: () => null,
    };
    const input = fixture([item("one", "synthetic"), item("two", "synthetic")]);
    const result = evaluateReports(input, services);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error("fixture rejected");
    expect(result.weak.items.every((entry) => entry.reason === "estimator-unavailable")).toBe(true);
    expect(result.reused.findings).toEqual([{ itemIds: ["one", "two"] }]);
    expect(JSON.stringify(result)).not.toContain("synthetic detail");
    expect(JSON.stringify(result)).not.toContain("password\":");
  });
});

afterEach(() => {
  vi.doUnmock("zxcvbn");
  vi.resetModules();
});

it("contains library load failure separately from execution failure (fault injection)", async () => {
  vi.doMock("zxcvbn", () => {
    throw new Error("synthetic load failure");
  });
  const { loadOfflineEstimator } = await import("../src/offline/estimator.ts");
  expect((await loadOfflineEstimator()).estimateScore("synthetic")).toBeUndefined();
});

it("contains a non-callable CommonJS export (fault injection)", async () => {
  vi.doMock("zxcvbn", () => ({ default: {} }));
  const { loadOfflineEstimator } = await import("../src/offline/estimator.ts");
  expect((await loadOfflineEstimator()).estimateScore("synthetic")).toBeUndefined();
});
