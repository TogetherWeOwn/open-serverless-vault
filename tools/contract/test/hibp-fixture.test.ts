// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CASES } from "../src/cases/index.ts";
import { custom, status } from "../src/expect.ts";
import { checkReport } from "../src/report.ts";
import type { Captured, Check } from "../src/types.ts";

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/hibp.synthetic.json", import.meta.url), "utf8"),
);
const fields = [
  "name",
  "title",
  "domain",
  "breachDate",
  "addedDate",
  "description",
  "logoPath",
  "pwnCount",
  "dataClasses",
];
const e1Fields = [
  "message",
  "validationErrors",
  "errorModel",
  "error",
  "error_description",
  "exceptionMessage",
  "exceptionStackTrace",
  "innerExceptionMessage",
  "object",
];

function objectWithFields(value: unknown, want: string[]): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === want.length &&
    want.every((field) => Object.hasOwn(value, field))
  );
}

// R2 §0.4 E1 validation only; this is not a server serializer or a message contract.
function isE1(value: unknown): boolean {
  if (!objectWithFields(value, e1Fields)) return false;
  if (!objectWithFields(value.validationErrors, [""])) return false;
  if (!objectWithFields(value.errorModel, ["message", "object"])) return false;
  const messages = value.validationErrors[""];
  return (
    typeof value.message === "string" &&
    Array.isArray(messages) &&
    messages.length === 1 &&
    messages[0] === value.message &&
    value.errorModel.message === value.message &&
    value.errorModel.object === "error" &&
    value.error === "" &&
    value.error_description === "" &&
    value.exceptionMessage === null &&
    value.exceptionStackTrace === null &&
    value.innerExceptionMessage === null &&
    value.object === "error"
  );
}

// Do not use value-echoing checks on bodies: even synthetic diagnostics must be safe.
const noKeyChecks: Check[] = [
  status(200),
  custom("no-key-shape", (r) =>
    objectWithFields(r.json, fields)
      ? undefined
      : "expected one camelCase breach object with the recorded fields",
  ),
];
const notFoundChecks: Check[] = [
  status(404),
  custom("not-found-shape", (r) =>
    objectWithFields(r.json, []) ? undefined : "expected an empty JSON object",
  ),
];
const upstreamErrorChecks: Check[] = [
  status(400),
  custom("upstream-error-shape", (r) =>
    isE1(r.json) ? undefined : "expected the R2 E1 envelope and consistent message positions",
  ),
];

function captured(response: { status: number; body: unknown }): Captured {
  return {
    status: response.status,
    headers: {},
    json: response.body,
    text: JSON.stringify(response.body),
  };
}

function failures(checks: Check[], response: Captured): string[] {
  return checks.flatMap((check) => {
    const failure = check.test(response);
    return failure === undefined ? [] : [`${check.name}: ${failure}`];
  });
}

beforeEach(() => {
  vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("offline fixture: network forbidden"));
});
afterEach(() => {
  try {
    expect(vi.mocked(globalThis.fetch).mock.calls.length).toBe(0);
  } finally {
    vi.restoreAllMocks();
  }
});

describe("OSV-VAULT-025 offline HIBP fixtures (R2 §A.5; m5-contracts §A.2 OC-3)", () => {
  it("pins approved source revisions and explicitly retains unrecorded details", () => {
    expect(fixture.provenance.feature).toBe("OSV-VAULT-025");
    expect(fixture.provenance.sources).toEqual([
      {
        document: "R2 research",
        revision: "14f9f3cd-d283-46bb-90bc-05cd865cb313",
        section: "A.5 /api/hibp/breach?username= row",
      },
      {
        document: "m5-contracts",
        revision: "f28fc2de-001a-41c0-9e39-6aa7a1335ae1",
        section: "A.2 OC-3",
      },
    ]);
    const unknown = fixture.provenance.unknown;
    expect(Object.keys(unknown.fieldTypesAndValues).sort()).toEqual([...fields].sort());
    for (const detail of [
      ...Object.values(unknown.fieldTypesAndValues),
      unknown.noKeyMessage,
      unknown.upstreamErrorMessage,
    ]) {
      expect(String(detail).startsWith("UNKNOWN")).toBe(true);
    }
    // These are uncertainty markers, not claimed response values or JSON types.
    expect(Object.values(fixture.noKey.body).every((v) => v === "SYNTHETIC UNKNOWN")).toBe(true);
  });

  it("asserts one camelCase no-key object, not the keyed PascalCase array", () => {
    expect(failures(noKeyChecks, captured(fixture.noKey))).toEqual([]);
    const pascalCase = Object.fromEntries(
      fields.map((f) => [f.charAt(0).toUpperCase() + f.slice(1), "SYNTHETIC UNKNOWN"]),
    );
    for (const body of [
      [],
      [pascalCase],
      pascalCase,
      null,
      {},
      { ...fixture.noKey.body, extra: true },
    ]) {
      expect(failures(noKeyChecks, captured({ status: 200, body })).length).toBeGreaterThan(0);
    }
    for (const field of fields) {
      const body = { ...fixture.noKey.body };
      delete body[field];
      expect(failures(noKeyChecks, captured({ status: 200, body })).length).toBeGreaterThan(0);
    }
    expect(
      failures(noKeyChecks, captured({ ...fixture.noKey, status: 201 })).length,
    ).toBeGreaterThan(0);
  });

  it("preserves exact upstream-not-found mapping 404 {} (not null, array or empty text)", () => {
    expect(failures(notFoundChecks, captured(fixture.upstreamNotFound))).toEqual([]);
    for (const body of [null, [], "", { error: "SYNTHETIC" }]) {
      expect(failures(notFoundChecks, captured({ status: 404, body })).length).toBeGreaterThan(0);
    }
    expect(failures(notFoundChecks, captured({ status: 400, body: {} })).length).toBeGreaterThan(0);
  });

  it("reuses the approved static E1 contract for 400 without claiming exact-message parity", () => {
    expect(fixture.upstreamError.contract).toBe("R2 §0.4 E1");
    expect(fixture.upstreamError.body.message.startsWith("SYNTHETIC UNKNOWN")).toBe(true);
    expect(failures(upstreamErrorChecks, captured(fixture.upstreamError))).toEqual([]);
    const body = fixture.upstreamError.body;
    for (const malformed of [
      null,
      [],
      {},
      { ...body, extra: true },
      { ...body, message: 1 },
      { ...body, validationErrors: { "": [] } },
      { ...body, validationErrors: { "": [body.message, body.message] } },
      { ...body, validationErrors: { "": ["SYNTHETIC different"] } },
      { ...body, errorModel: { ...body.errorModel, message: "SYNTHETIC different" } },
      { ...body, errorModel: { ...body.errorModel, object: "SYNTHETIC different" } },
    ]) {
      expect(
        failures(upstreamErrorChecks, captured({ status: 400, body: malformed })).length,
      ).toBeGreaterThan(0);
    }
    for (const field of e1Fields) {
      const missing = { ...body };
      delete missing[field];
      expect(isE1(missing)).toBe(false);
    }
    for (const field of [
      "error",
      "error_description",
      "exceptionMessage",
      "exceptionStackTrace",
      "innerExceptionMessage",
      "object",
    ]) {
      expect(isE1({ ...body, [field]: "SYNTHETIC wrong" })).toBe(false);
    }
    expect(
      failures(upstreamErrorChecks, captured({ ...fixture.upstreamError, status: 500 })).length,
    ).toBeGreaterThan(0);
  });

  it("keeps synthetic key/email/secret sentinels out of serialized diagnostics and logs", () => {
    const logs = ["log", "error", "warn", "info", "debug"] as const;
    const spies = logs.map((method) => vi.spyOn(console, method).mockImplementation(() => {}));
    const sentinels = [
      "SYNTHETIC_KEY_SENTINEL",
      "SYNTHETIC_EMAIL_SENTINEL@example.invalid",
      "SYNTHETIC_SECRET_SENTINEL",
    ];
    const diagnostics = [];
    for (const sentinel of sentinels) {
      for (const [checks, code] of [
        [noKeyChecks, 200],
        [notFoundChecks, 404],
        [upstreamErrorChecks, 400],
      ] as const) {
        const response = captured({ status: code, body: { [sentinel]: sentinel } });
        response.headers["x-synthetic-private"] = sentinel;
        const rejected = failures(checks, response);
        expect(rejected.length > 0).toBe(true);
        diagnostics.push({
          case: "hibp-synthetic",
          outcome: "fail" as const,
          failures: rejected,
          skipped: [],
        });
      }
      const body = { ...fixture.upstreamError.body, exceptionMessage: sentinel };
      const rejected = failures(upstreamErrorChecks, captured({ status: 400, body }));
      expect(rejected.length > 0).toBe(true);
      diagnostics.push({
        case: "hibp-synthetic",
        outcome: "fail" as const,
        failures: rejected,
        skipped: [],
      });
    }
    const artifacts = JSON.stringify({
      diagnostics,
      report: checkReport("osv", diagnostics),
      fixture,
    });
    // Boolean assertions prevent a failing sentinel check from echoing a payload.
    expect(sentinels.some((s) => artifacts.includes(s))).toBe(false);
    expect(spies.every((spy) => spy.mock.calls.length === 0)).toBe(true);
  });

  it("does not enroll an unmounted route in live CASES", () => {
    expect(
      CASES.some((c) => c.request.path.includes("/hibp/") || c.features.includes("OSV-VAULT-025")),
    ).toBe(false);
  });
});
