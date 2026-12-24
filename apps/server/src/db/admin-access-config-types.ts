// SPDX-License-Identifier: AGPL-3.0-or-later
/** Pure preparation only: no registry membership, SQL writer or runtime caller. */
import {
  isRecord,
  type PublicChange,
  requireFoundation,
  type Source,
} from "./admin-foundation-types";

export type AccessSettings = {
  CF_ACCESS_REQUIRED: boolean;
  CF_ACCESS_ISSUER: string;
  CF_ACCESS_AUDIENCE: string;
};
export type AccessKey = keyof AccessSettings;
export type AccessMutationChange = {
  [K in AccessKey]: {
    key: K;
    before: {
      override: AccessSettings[K] | null;
      source: Source;
      effective: K extends "CF_ACCESS_REQUIRED" ? boolean : string | null;
    };
    after: {
      override: AccessSettings[K] | null;
      source: Source;
      effective: K extends "CF_ACCESS_REQUIRED" ? boolean : string | null;
    };
  };
}[AccessKey];
export type AccessAuditState = Readonly<{
  overridePresent: boolean;
  source: Source;
  required: boolean;
}>;
export type AccessAuditChange = Readonly<{
  v: 2;
  key: AccessKey;
  before: AccessAuditState;
  after: AccessAuditState;
}>;
export type ConfigAuditChange = PublicChange | AccessAuditChange;
export type AccessAuditPolicy = Readonly<{ beforeRequired: boolean; afterRequired: boolean }>;

/** Validate stable own data properties only; never invoke input accessors. */
function closedRecord(value: unknown, keys: readonly string[]): Record<string, unknown> {
  requireFoundation(isRecord(value));
  const prototype = Object.getPrototypeOf(value);
  requireFoundation(prototype === Object.prototype || prototype === null);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  requireFoundation(
    Reflect.ownKeys(descriptors).length === keys.length &&
      keys.every((key) => Object.hasOwn(descriptors, key)),
  );
  const result: Record<string, unknown> = Object.create(null);
  for (const key of keys) {
    const descriptor = descriptors[key];
    requireFoundation(descriptor && "value" in descriptor);
    result[key] = descriptor.value;
  }
  return result;
}

function isAccessKey(key: unknown): key is AccessKey {
  return key === "CF_ACCESS_REQUIRED" || key === "CF_ACCESS_ISSUER" || key === "CF_ACCESS_AUDIENCE";
}

function isAccessValue(key: AccessKey, value: unknown): boolean {
  if (key === "CF_ACCESS_REQUIRED") return typeof value === "boolean";
  if (typeof value !== "string") return false;
  if (key === "CF_ACCESS_AUDIENCE") return /^[\x21-\x7e]{1,256}$/.test(value);
  if (!/^[\x21-\x7e]{1,512}$/.test(value)) return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === "https:" &&
      url.origin === value &&
      url.port === "" &&
      url.hostname.length <= 253 &&
      !/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) &&
      url.hostname.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    );
  } catch {
    return false;
  }
}

function mutationState(key: AccessKey, value: unknown): AccessMutationChange["before"] {
  const raw = closedRecord(value, ["override", "source", "effective"]);
  requireFoundation(raw.override === null || isAccessValue(key, raw.override));
  requireFoundation(
    isAccessValue(key, raw.effective) || (key !== "CF_ACCESS_REQUIRED" && raw.effective === null),
  );
  requireFoundation(raw.source === "deploy" || raw.source === "admin" || raw.source === "default");
  if (raw.source === "admin")
    requireFoundation(raw.override !== null && raw.effective === raw.override);
  if (raw.source === "deploy") requireFoundation(raw.effective !== null);
  if (raw.source === "default")
    requireFoundation(
      raw.override === null && raw.effective === (key === "CF_ACCESS_REQUIRED" ? false : null),
    );
  return Object.freeze({
    override: raw.override,
    source: raw.source,
    effective: raw.effective,
  }) as AccessMutationChange["before"];
}

export function canonicalAccessMutation(value: unknown): AccessMutationChange {
  const raw = closedRecord(value, ["key", "before", "after"]);
  requireFoundation(isAccessKey(raw.key));
  return Object.freeze({
    key: raw.key,
    before: mutationState(raw.key, raw.before),
    after: mutationState(raw.key, raw.after),
  }) as AccessMutationChange;
}

function auditState(key: AccessKey, value: unknown): AccessAuditState {
  const raw = closedRecord(value, ["overridePresent", "source", "required"]);
  requireFoundation(typeof raw.overridePresent === "boolean" && typeof raw.required === "boolean");
  requireFoundation(raw.source === "deploy" || raw.source === "admin" || raw.source === "default");
  requireFoundation(
    raw.source === "deploy" ||
      (raw.source === "admin" ? raw.overridePresent : !raw.overridePresent),
  );
  if (key === "CF_ACCESS_REQUIRED" && raw.source === "default")
    requireFoundation(raw.required === false);
  return Object.freeze({
    overridePresent: raw.overridePresent,
    source: raw.source,
    required: raw.required,
  });
}

/** Reject rather than strip extra properties in untrusted redacted JSON. */
export function canonicalAccessAuditChange(value: unknown): AccessAuditChange {
  const raw = closedRecord(value, ["v", "key", "before", "after"]);
  requireFoundation(raw.v === 2 && isAccessKey(raw.key));
  return Object.freeze({
    v: 2,
    key: raw.key,
    before: auditState(raw.key, raw.before),
    after: auditState(raw.key, raw.after),
  });
}

/**
 * Construct only the allowlisted fields; raw states are never spread into audit.
 * A future producer must derive policy from authoritative whole-policy before/after
 * state: issuer/audience mutations alone cannot establish whether Access is required.
 */
export function redactAccessMutation(
  value: AccessMutationChange,
  context: AccessAuditPolicy,
): AccessAuditChange {
  const mutation = canonicalAccessMutation(value);
  const policy = closedRecord(context, ["beforeRequired", "afterRequired"]);
  requireFoundation(
    typeof policy.beforeRequired === "boolean" && typeof policy.afterRequired === "boolean",
  );
  if (mutation.key === "CF_ACCESS_REQUIRED")
    requireFoundation(
      mutation.before.effective === policy.beforeRequired &&
        mutation.after.effective === policy.afterRequired,
    );
  return canonicalAccessAuditChange({
    v: 2,
    key: mutation.key,
    before: {
      overridePresent: mutation.before.override !== null,
      source: mutation.before.source,
      required: policy.beforeRequired,
    },
    after: {
      overridePresent: mutation.after.override !== null,
      source: mutation.after.source,
      required: policy.afterRequired,
    },
  });
}
