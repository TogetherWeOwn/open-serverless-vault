// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import {
  type AccessMutationChange,
  canonicalAccessAuditChange,
  canonicalAccessMutation,
  redactAccessMutation,
} from "../../src/db/admin-access-config-types";
import {
  canonicalLegacyMutation,
  isSettingKey,
  SETTING_METADATA,
} from "../../src/db/admin-foundation-types";

const policy = { beforeRequired: false, afterRequired: true };
const issuer = "https://synthetic-issuer.example.invalid";
const audience = "synthetic-audience-canary";
const change = (key: "CF_ACCESS_ISSUER" | "CF_ACCESS_AUDIENCE"): AccessMutationChange => ({
  key,
  before: { override: null, source: "default", effective: null },
  after: {
    override: key === "CF_ACCESS_ISSUER" ? issuer : audience,
    source: "admin",
    effective: key === "CF_ACCESS_ISSUER" ? issuer : audience,
  },
});

// OSV-ADMIN-005: inert config audit preparation, not runtime editor delivery.
// These helpers prepare a later producer; no Access key is admitted to the store.
describe("inert closed Access audit preparation", () => {
  it.each(["CF_ACCESS_ISSUER", "CF_ACCESS_AUDIENCE"] as const)(
    "redacts %s without copying any raw value into JSON",
    (key) => {
      const raw = change(key);
      const redacted = redactAccessMutation(raw, policy);
      expect(redacted).toEqual({
        v: 2,
        key,
        before: { overridePresent: false, source: "default", required: false },
        after: { overridePresent: true, source: "admin", required: true },
      });
      expect(JSON.stringify(redacted)).not.toContain(issuer);
      expect(JSON.stringify(redacted)).not.toContain(audience);
      expect(canonicalAccessAuditChange(JSON.parse(JSON.stringify(redacted)))).toEqual(redacted);
      expect(Object.isFrozen(redacted)).toBe(true);
      expect(Object.isFrozen(redacted.after)).toBe(true);
      raw.after.override = "changed-after-redaction";
      policy.afterRequired = false;
      expect(redacted.after.required).toBe(true);
      policy.afterRequired = true;
    },
  );

  it("copies and freezes raw snapshots before projection", () => {
    const raw = change("CF_ACCESS_ISSUER");
    const copy = canonicalAccessMutation(raw);
    expect(copy).not.toBe(raw);
    expect(copy.after).not.toBe(raw.after);
    raw.after.effective = "changed-after-copy";
    expect(copy.after.effective).toBe(issuer);
    expect(Object.isFrozen(copy)).toBe(true);
    expect(Object.isFrozen(copy.before)).toBe(true);
    expect(Object.isFrozen(copy.after)).toBe(true);
  });

  it("requires whole-policy context and checks REQUIRED against it", () => {
    const raw: AccessMutationChange = {
      key: "CF_ACCESS_REQUIRED",
      before: { override: null, source: "default", effective: false },
      after: { override: true, source: "admin", effective: true },
    };
    expect(redactAccessMutation(raw, policy).after.required).toBe(true);
    expect(() =>
      redactAccessMutation(raw, { beforeRequired: false, afterRequired: false }),
    ).toThrow("invalid_input");
    expect(() =>
      redactAccessMutation(raw, { beforeRequired: "false", afterRequired: true } as never),
    ).toThrow("invalid_input");
    expect(() =>
      redactAccessMutation(raw, { ...policy, claims: "synthetic-claims" } as never),
    ).toThrow("invalid_input");
  });

  it("records shadowed removals and same-source changes using only presence/source/policy", () => {
    const raw: AccessMutationChange = {
      key: "CF_ACCESS_AUDIENCE",
      before: { override: audience, source: "deploy", effective: "synthetic-deploy-audience" },
      after: { override: null, source: "deploy", effective: "synthetic-deploy-audience" },
    };
    expect(redactAccessMutation(raw, { beforeRequired: true, afterRequired: true })).toEqual({
      v: 2,
      key: "CF_ACCESS_AUDIENCE",
      before: { overridePresent: true, source: "deploy", required: true },
      after: { overridePresent: false, source: "deploy", required: true },
    });
    const edit = change("CF_ACCESS_AUDIENCE");
    edit.before = {
      override: "synthetic-old-audience",
      source: "admin",
      effective: "synthetic-old-audience",
    };
    const redacted = redactAccessMutation(edit, { beforeRequired: true, afterRequired: true });
    expect(redacted.before).toEqual(redacted.after);
    expect(JSON.stringify(redacted)).not.toContain("synthetic-old-audience");
  });

  it.each(["issuer", "audience", "assertion", "header", "claims", "kid", "key", "bundle"])(
    "rejects %s canaries at every closed boundary instead of spreading payloads",
    (field) => {
      const raw = change("CF_ACCESS_ISSUER");
      const extra = { [field]: `synthetic-${field}-canary` };
      expect(() => redactAccessMutation({ ...raw, ...extra } as never, policy)).toThrow(
        "invalid_input",
      );
      expect(() =>
        redactAccessMutation({ ...raw, after: { ...raw.after, ...extra } } as never, policy),
      ).toThrow("invalid_input");
      const audit = redactAccessMutation(raw, policy);
      expect(() => canonicalAccessAuditChange({ ...audit, ...extra })).toThrow("invalid_input");
      expect(() =>
        canonicalAccessAuditChange({ ...audit, before: { ...audit.before, ...extra } }),
      ).toThrow("invalid_input");
      expect(() =>
        canonicalAccessAuditChange({ ...audit, after: { ...audit.after, ...extra } }),
      ).toThrow("invalid_input");
    },
  );

  it("rejects incorrect audit versions, keys, sources, types and presence", () => {
    const audit = redactAccessMutation(change("CF_ACCESS_ISSUER"), policy);
    for (const invalid of [
      { ...audit, v: 1 },
      { ...audit, key: "CF_ACCESS_TRUST_BUNDLE" },
      { ...audit, key: "SIGNUPS_ALLOWED" },
      { ...audit, after: { ...audit.after, source: "unknown" } },
      { ...audit, after: { ...audit.after, required: "true" } },
      { ...audit, after: { ...audit.after, overridePresent: 1 } },
      { ...audit, after: { ...audit.after, overridePresent: false } },
      { ...audit, before: { ...audit.before, overridePresent: true } },
      { ...audit, before: null },
      { ...audit, after: { source: "admin", required: true } },
    ])
      expect(() => canonicalAccessAuditChange(invalid)).toThrow("invalid_input");
  });

  it("rejects invalid raw values and source inconsistencies even when shadowed", () => {
    for (const [key, invalid] of [
      ["CF_ACCESS_REQUIRED", "true"],
      ["CF_ACCESS_AUDIENCE", ""],
      ["CF_ACCESS_AUDIENCE", "with space"],
      ["CF_ACCESS_AUDIENCE", "x".repeat(257)],
      ["CF_ACCESS_ISSUER", "http://access.example.invalid"],
      ["CF_ACCESS_ISSUER", "https://access.example.invalid/"],
      ["CF_ACCESS_ISSUER", "https://127.0.0.1"],
      ["CF_ACCESS_ISSUER", "https://access.example.invalid:443"],
      ["CF_ACCESS_ISSUER", "https://user@access.example.invalid"],
    ] as const) {
      const raw = {
        key,
        before: {
          override: null,
          source: "default",
          effective: key === "CF_ACCESS_REQUIRED" ? false : null,
        },
        after: {
          override: invalid,
          source: "deploy",
          effective: key === "CF_ACCESS_REQUIRED" ? false : issuer,
        },
      };
      expect(() => canonicalAccessMutation(raw)).toThrow("invalid_input");
    }
    const raw = change("CF_ACCESS_AUDIENCE");
    expect(() =>
      canonicalAccessMutation({ ...raw, after: { ...raw.after, effective: "different" } }),
    ).toThrow("invalid_input");
    expect(() =>
      canonicalAccessMutation({ ...raw, after: { ...raw.after, source: "default" } }),
    ).toThrow("invalid_input");
    expect(() => canonicalAccessMutation({ ...raw, key: "CF_ACCESS_TRUST_BUNDLE" })).toThrow(
      "invalid_input",
    );
    expect(() =>
      canonicalAccessMutation({ ...raw, after: { ...raw.after, override: null } }),
    ).toThrow("invalid_input");
  });

  it("does not widen the legacy registry or mutation boundary", () => {
    expect(Object.keys(SETTING_METADATA)).toEqual([
      "SIGNUPS_ALLOWED",
      "EXPERIMENTAL_CLIENT_FEATURE_FLAGS",
    ]);
    for (const key of [
      "CF_ACCESS_REQUIRED",
      "CF_ACCESS_ISSUER",
      "CF_ACCESS_AUDIENCE",
      "CF_ACCESS_TRUST_BUNDLE",
    ]) {
      expect(isSettingKey(key)).toBe(false);
      expect(() => canonicalLegacyMutation({ ...change("CF_ACCESS_ISSUER"), key })).toThrow(
        "invalid_input",
      );
    }
  });
});
