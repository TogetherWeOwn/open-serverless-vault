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
import {
  assertStepOutput,
  StepOutputError,
  type StepOutputSchema,
} from "../src/workflows/step-output";
import stepOutputSource from "../src/workflows/step-output.ts?raw";

const SOURCES: Readonly<Record<string, string>> = {
  "backup.ts": backupSource,
  "key-rotation.ts": keyRotationSource,
  "purge.ts": purgeSource,
  "step-output.ts": stepOutputSource,
};

const UUID_A = "11111111-1111-4111-8111-111111111111";
const UUID_B = "22222222-2222-4222-8222-222222222222";

const BACKUP_PAGE_SCHEMA = {
  objectKey: "objectKey",
  contentHash: "hash",
  count: "count",
  cursor: { kind: "cursor", optional: true },
  ids: { arrayOf: "id" },
  pages: { arrayOf: { object: { index: "count", count: "count" } } },
} as const satisfies StepOutputSchema;

function validBackupPage(): Record<string, unknown> {
  return {
    objectKey: "backup/run-20261101",
    contentHash: "9f2c4a01ab",
    count: 500,
    cursor: "opaque-primary-key",
    ids: [UUID_A, UUID_B],
    pages: [{ index: 0, count: 500 }],
  };
}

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

describe("workflow step allow-list schemas", () => {
  it("accepts a valid schematized page, with the optional cursor absent", () => {
    const { cursor: _omitted, ...rest } = validBackupPage();
    expect(() => assertStepOutput("backup.page", rest, BACKUP_PAGE_SCHEMA)).not.toThrow();
    expect(() =>
      assertStepOutput("backup.page", validBackupPage(), BACKUP_PAGE_SCHEMA),
    ).not.toThrow();
    expect(() =>
      assertStepOutput("backup.page", { ...validBackupPage(), cursor: null }, BACKUP_PAGE_SCHEMA),
    ).not.toThrow();
  });

  it("rejects an unknown field even when it looks harmless", () => {
    expect(() =>
      assertStepOutput(
        "backup.page",
        { ...validBackupPage(), note: "harmless" },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
  });

  it("rejects inherited property names as unknown fields", () => {
    expect(() =>
      assertStepOutput("backup.page", { ...validBackupPage(), constructor: 1 }, BACKUP_PAGE_SCHEMA),
    ).toThrow(StepOutputError);
  });

  it("matches short denylist fragments on whole tokens, not substrings", () => {
    const schema = {
      cutoffTimestamp: "count",
      snapshotPath: "hash",
    } as const satisfies StepOutputSchema;
    expect(() =>
      assertStepOutput(
        "purge.run",
        { cutoffTimestamp: 1730000000, snapshotPath: "9f2c4a01" },
        schema,
      ),
    ).not.toThrow();
    // The sensitive halves still fail: `security` + `stamp`, bare `otp`.
    expect(() => assertStepOutput("purge.run", { securityStamp: "x" })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { otp: "123456" })).toThrow(StepOutputError);
    expect(() => assertStepOutput("purge.run", { cutoffTimestamp: 1, mfa: true }, schema)).toThrow(
      StepOutputError,
    );
  });

  it("rejects all-caps and acronym field names as sensitive tokens", () => {
    for (const field of ["KDF", "SALT", "OTP", "JWT", "MFA", "userJWT", "JWTToken"]) {
      expect(() => assertStepOutput("purge.run", { [field]: "x" })).toThrow(StepOutputError);
    }
  });

  it("rejects plural and prefixed denylist tokens, including pbkdf", () => {
    for (const field of ["salts", "userSalts", "pbkdf2Iterations", "otps"]) {
      expect(() => assertStepOutput("purge.run", { [field]: "x" })).toThrow(StepOutputError);
    }
    // `timestamps` tokenizes as one word, so it stays allowed.
    expect(() => assertStepOutput("purge.run", { timestamps: 1 })).not.toThrow();
  });

  it("rejects RSA-style EncStrings with no pipe", () => {
    const rsa = `4.${"a".repeat(344)}`;
    expect(() => assertStepOutput("keyrot.stage", { blob: rsa })).toThrow(StepOutputError);
    expect(() =>
      assertStepOutput("backup.page", { ...validBackupPage(), cursor: rsa }, BACKUP_PAGE_SCHEMA),
    ).toThrow(StepOutputError);
  });

  it("rejects user/device/key material the denylist used to miss", () => {
    // EncString payload (protected symmetric key) in any field.
    expect(() => assertStepOutput("keyrot.stage", { cursor: "2.aGk6bW9|Y3Q=|bWFj" })).toThrow(
      StepOutputError,
    );
    expect(() =>
      assertStepOutput(
        "keyrot.stage",
        { ...validBackupPage(), cursor: "2.aGk6bW9|Y3Q=|bWFj" },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
    // Expanded denylist fragments fire even without a schema.
    for (const field of [
      "securityStamp",
      "hint",
      "salt",
      "kdfIterations",
      "credentialId",
      "jwt",
      "sessionCookie",
      "otp",
      "mfaEnabled",
      "twoFactorProvider",
    ]) {
      expect(() => assertStepOutput("purge.run", { [field]: "x" })).toThrow(StepOutputError);
    }
    // Display names, keys and request metadata are unknown fields under a schema.
    for (const extra of [
      { name: "Ada" },
      { publicKey: "aGVsbG8=" },
      { userAgent: "Mozilla/5.0", ip: "10.0.0.1" },
      { key: "2.aGk6bW9|Y3Q=|bWFj" },
    ]) {
      expect(() =>
        assertStepOutput("backup.page", { ...validBackupPage(), ...extra }, BACKUP_PAGE_SCHEMA),
      ).toThrow(StepOutputError);
    }
  });

  it("rejects payloads stuffed into innocuous fields", () => {
    // 4 KiB blob in a cursor: the opaque-cursor cap (256) stops it.
    expect(() =>
      assertStepOutput(
        "backup.page",
        { ...validBackupPage(), cursor: "x".repeat(4000) },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
  });

  it("enforces per-kind shapes", () => {
    expect(() =>
      assertStepOutput(
        "backup.page",
        { ...validBackupPage(), ids: ["not-a-uuid"] },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
    expect(() =>
      assertStepOutput(
        "backup.page",
        { ...validBackupPage(), contentHash: "not a hash!!" },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
    expect(() =>
      assertStepOutput("backup.page", { ...validBackupPage(), count: -1 }, BACKUP_PAGE_SCHEMA),
    ).toThrow(StepOutputError);
    expect(() =>
      assertStepOutput("backup.page", { ...validBackupPage(), count: 1.5 }, BACKUP_PAGE_SCHEMA),
    ).toThrow(StepOutputError);
    expect(() =>
      assertStepOutput(
        "backup.page",
        { ...validBackupPage(), objectKey: "custom/client-path" },
        BACKUP_PAGE_SCHEMA,
      ),
    ).toThrow(StepOutputError);
    expect(() => assertStepOutput("backup.page", { count: 1 }, BACKUP_PAGE_SCHEMA)).toThrow(
      StepOutputError,
    );
  });
});
