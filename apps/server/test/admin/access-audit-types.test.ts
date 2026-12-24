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

  it.each([
    ["root", "key"],
    ["root", "before"],
    ["root", "after"],
    ["before", "override"],
    ["before", "source"],
    ["before", "effective"],
    ["after", "override"],
    ["after", "source"],
    ["after", "effective"],
  ] as const)("rejects mutation accessors at %s.%s without invoking them", (location, field) => {
    const raw = change("CF_ACCESS_ISSUER");
    const target = location === "root" ? raw : raw[location];
    let reads = 0;
    Object.defineProperty(target, field, {
      enumerable: true,
      get: () => {
        reads += 1;
        throw new Error("synthetic-mutation-accessor-canary");
      },
    });
    expect(() => canonicalAccessMutation(raw)).toThrow("invalid_input");
    expect(reads).toBe(0);
  });

  it.each([
    ["root", "v"],
    ["root", "key"],
    ["root", "before"],
    ["root", "after"],
    ["before", "overridePresent"],
    ["before", "source"],
    ["before", "required"],
    ["after", "overridePresent"],
    ["after", "source"],
    ["after", "required"],
  ] as const)("rejects audit accessors at %s.%s without invoking them", (location, field) => {
    const audit = JSON.parse(
      JSON.stringify(redactAccessMutation(change("CF_ACCESS_ISSUER"), policy)),
    );
    const target = location === "root" ? audit : audit[location];
    const original = target[field];
    let reads = 0;
    Object.defineProperty(target, field, {
      enumerable: true,
      get: () => (++reads === 1 ? original : "synthetic-claims-canary"),
    });
    expect(() => canonicalAccessAuditChange(audit)).toThrow("invalid_input");
    expect(reads).toBe(0);
  });

  it.each(["beforeRequired", "afterRequired"] as const)(
    "rejects policy accessors at %s without invoking them",
    (field) => {
      let reads = 0;
      const rawPolicy = { ...policy };
      Object.defineProperty(rawPolicy, field, {
        enumerable: true,
        get: () => (++reads === 1 ? policy[field] : "synthetic-policy-canary"),
      });
      expect(() => redactAccessMutation(change("CF_ACCESS_ISSUER"), rawPolicy)).toThrow(
        "invalid_input",
      );
      expect(reads).toBe(0);
    },
  );

  it("rejects a changing required getter even when its first value is a boolean", () => {
    let reads = 0;
    const audit = {
      v: 2,
      key: "CF_ACCESS_ISSUER",
      before: {
        overridePresent: false,
        source: "default",
        get required() {
          return ++reads === 1 ? true : "synthetic-claims-canary";
        },
      },
      after: { overridePresent: true, source: "admin", required: true },
    };
    expect(() => canonicalAccessAuditChange(audit)).toThrow("invalid_input");
    expect(reads).toBe(0);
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

  it.each(["before", "after"] as const)(
    "rejects REQUIRED default-source true in the %s audit state",
    (side) => {
      const audit = {
        v: 2,
        key: "CF_ACCESS_REQUIRED",
        before: { overridePresent: false, source: "default", required: false },
        after: { overridePresent: true, source: "admin", required: true },
      };
      audit[side] = { overridePresent: false, source: "default", required: true };
      expect(() => canonicalAccessAuditChange(audit)).toThrow("invalid_input");
    },
  );

  it.each(["CF_ACCESS_REQUIRED", "CF_ACCESS_ISSUER", "CF_ACCESS_AUDIENCE"] as const)(
    "retains valid key-specific default audit states for %s",
    (key) => {
      const audit = {
        v: 2,
        key,
        before: {
          overridePresent: false,
          source: "default",
          required: key !== "CF_ACCESS_REQUIRED",
        },
        after: {
          overridePresent: false,
          source: "default",
          required: key !== "CF_ACCESS_REQUIRED",
        },
      };
      expect(canonicalAccessAuditChange(audit)).toEqual(audit);
      if (key !== "CF_ACCESS_REQUIRED") {
        expect(
          redactAccessMutation(change(key), { beforeRequired: true, afterRequired: true }).before,
        ).toEqual(audit.before);
      }
    },
  );

  it.each([
    [253, true],
    [254, false],
    [319, false],
  ] as const)("enforces the total issuer DNS hostname bound at %i characters", (length, valid) => {
    const host =
      length === 319
        ? Array(5).fill("a".repeat(63)).join(".")
        : [...Array(3).fill("a".repeat(63)), "a".repeat(length - 192)].join(".");
    expect(host).toHaveLength(length);
    const value = `https://${host}`;
    for (const field of ["override", "effective"] as const) {
      const raw = change("CF_ACCESS_ISSUER");
      raw.after = { override: null, source: "deploy", effective: issuer };
      raw.after[field] = value;
      if (valid) expect(canonicalAccessMutation(raw).after[field]).toBe(value);
      else expect(() => canonicalAccessMutation(raw)).toThrow("invalid_input");
    }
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
