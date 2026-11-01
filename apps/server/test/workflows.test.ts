// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 B5 CI test: Workflow steps persist return values as instance state, so
 * steps return ids, keys, hashes, counts and cursors only. Runtime half runs
 * the allow-list validator; static half scans the inlined `src/workflows/`
 * sources for D1 access (steps must not read rows they could then return).
 */
import { describe, expect, it } from "vitest";
import backupSource from "../src/workflows/backup.ts?raw";
import keyRotationSource from "../src/workflows/key-rotation.ts?raw";
import purgeSource from "../src/workflows/purge.ts?raw";
import { assertStepOutput, StepOutputError } from "../src/workflows/step-output";
import stepOutputSource from "../src/workflows/step-output.ts?raw";

const SOURCES: Readonly<Record<string, string>> = {
  "backup.ts": backupSource,
  "key-rotation.ts": keyRotationSource,
  "purge.ts": purgeSource,
  "step-output.ts": stepOutputSource,
};

describe("workflow step allow-list", () => {
  it("accepts ids, keys, hashes, counts and cursors", () => {
    expect(() =>
      assertStepOutput("backup.page", {
        objectKey: "backup/run-1/page-0003",
        contentHash: "9f2c4a01",
        count: 500,
        cursor: "opaque-primary-key",
        ids: ["a", "b"],
        pages: [{ index: 0, count: 500 }],
      }),
    ).not.toThrow();
  });

  it("rejects credential-shaped fields at any depth", () => {
    expect(() => assertStepOutput("purge.run", { email: "a@example.com" })).toThrow(
      StepOutputError,
    );
    expect(() => assertStepOutput("backup.page", { rows: [{ passwordHash: "abc" }] })).toThrow(
      StepOutputError,
    );
    expect(() => assertStepOutput("keyrot.stage", { deviceTokenHash: "abc" })).toThrow(
      StepOutputError,
    );
  });

  it("rejects non-JSON values", () => {
    expect(() => assertStepOutput("purge.run", { callback: () => {} })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { at: new Date() })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { n: Number.NaN })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { big: 10n })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { blob: "x".repeat(5000) })).toThrow(
      StepOutputError,
    );
  });

  it("keeps workflow bodies free of D1 access", () => {
    const forbidden = ["env.DB", ".prepare(", ".batch(", "withSession("];
    for (const [file, code] of Object.entries(SOURCES)) {
      for (const api of forbidden) {
        expect(code, `${file} must not touch D1 (${api})`).not.toContain(api);
      }
    }
  });
});
