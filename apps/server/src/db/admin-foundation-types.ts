// SPDX-License-Identifier: AGPL-3.0-or-later
/** Closed, non-secret storage contract. Auth/services supply validated context
 * and effective projections; this module is not a deployment resolver or auth. */
import type { AdminAuditEvent } from "./admin";

export type SectionId =
  | "access.who-can-join"
  | "access.sign-in-rules"
  | "access.admin-protection"
  | "features"
  | "integrations"
  | "email"
  | "backups.schedule";

export type InitialSettings = {
  SIGNUPS_ALLOWED: boolean;
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: readonly string[];
};
export type SettingKey = keyof InitialSettings;
export type SettingEdit = {
  [K in SettingKey]: { key: K; op: "set"; value: InitialSettings[K] } | { key: K; op: "remove" };
}[SettingKey];
export type SaveSection = { expectedRevision: string; edits: readonly SettingEdit[] };
export type ResetSection = { expectedRevision: string };
export type AdminWriteContext = {
  sessionIdHash: Uint8Array;
  nowUs: number;
  ipPrefix: string | null;
};
export type Source = "deploy" | "admin" | "default";
export type PublicState<T> = { override: T | null; source: Source; effective: T };
export type PublicChange = {
  [K in SettingKey]: {
    v: 1;
    key: K;
    before: PublicState<InitialSettings[K]>;
    after: PublicState<InitialSettings[K]>;
  };
}[SettingKey];
/** Mutation input has no audit version or caller-supplied audit payload. */
export type LegacyMutationChange = {
  [K in SettingKey]: {
    key: K;
    before: PublicState<InitialSettings[K]>;
    after: PublicState<InitialSettings[K]>;
  };
}[SettingKey];
export type ConfigAuditEvent = "config_set" | "config_remove" | "config_reset";
export type AuditRow = {
  id: string;
  timestampUtc: string;
  event: AdminAuditEvent | ConfigAuditEvent | "audit_export";
  credentialKind: "admin_passphrase" | "legacy_unknown";
  section: SectionId | "audit" | "admin-auth" | "admin-recovery";
  operationId: string | null;
  target: { kind: "setting" | "audit_view"; id: string | null; label: string | null } | null;
  settingKey: SettingKey | null;
  change: PublicChange | null;
  riskPanel: "not_required" | "completed";
  ipPrefix: string | null;
};

export const SETTING_METADATA = Object.freeze({
  SIGNUPS_ALLOWED: Object.freeze({
    section: "access.who-can-join",
    label: "Who can create an account",
  }),
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS: Object.freeze({
    section: "integrations",
    label: "Client feature flags",
  }),
} as const);

// The existing operator-settable vocabulary, without the server-owned forced flag.
// The later resolver integration consumes this shared registry; no service import
// is permitted from db/ and no startup behaviour changes in this producer.
export const ADMIN_FEATURE_FLAGS: readonly string[] = Object.freeze([
  "pm-5594-safari-account-switching",
  "pm-32413-multi-client-password-management",
  "ssh-agent-v2",
  "pm-30529-webauthn-related-origins",
  "pm-32009-new-item-types",
  "pm-34171-card-scanner",
  "enable-basic-auth-response",
  "undetermined-cipher-scenario-logic",
  "windows-native-credential-sync",
]);
export const ADMIN_FORCED_FEATURE_FLAG = "pm-19148-innovation-archive";
export const MAX_STORED_REVISION = "9007199254740991";

export class AdminFoundationError extends Error {
  constructor(readonly code: "invalid_input" | "store_unavailable") {
    super(code);
    this.name = "AdminFoundationError";
  }
}

export function requireFoundation(condition: unknown): asserts condition {
  if (!condition) throw new AdminFoundationError("invalid_input");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return (
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key))
  );
}

export function isSettingKey(value: unknown): value is SettingKey {
  return value === "SIGNUPS_ALLOWED" || value === "EXPERIMENTAL_CLIENT_FEATURE_FLAGS";
}

export function isStoredRevision(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^(0|[1-9][0-9]*)$/.test(value) &&
    (value.length < MAX_STORED_REVISION.length ||
      (value.length === MAX_STORED_REVISION.length && value <= MAX_STORED_REVISION))
  );
}

export function isTimeUs(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function isUuid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value)
  );
}

/** Accept only the existing canonical display prefix, never a request IP. */
export function isIpPrefix(value: unknown): value is string | null {
  if (value === null) return true;
  if (typeof value !== "string") return false;
  if (/^(?:[0-9]{1,3}\.){3}0\/24$/.test(value)) {
    return value
      .slice(0, -3)
      .split(".")
      .every((part) => String(Number(part)) === part && Number(part) <= 255);
  }
  return /^(?:0|[1-9a-f][0-9a-f]{0,3}):(?:0|[1-9a-f][0-9a-f]{0,3}):(?:0|[1-9a-f][0-9a-f]{0,3}):(?:0|[1-9a-f][0-9a-f]{0,3})::\/64$/.test(
    value,
  );
}

function isSettingValue(key: SettingKey, value: unknown, effective: boolean): boolean {
  if (key === "SIGNUPS_ALLOWED") return typeof value === "boolean";
  return (
    Array.isArray(value) &&
    value.length <= ADMIN_FEATURE_FLAGS.length + (effective ? 1 : 0) &&
    value.every(
      (flag, i) =>
        typeof flag === "string" &&
        (ADMIN_FEATURE_FLAGS.includes(flag) || (effective && flag === ADMIN_FORCED_FEATURE_FLAG)) &&
        (i === 0 || value[i - 1] < flag),
    )
  );
}

function isPublicState(key: SettingKey, value: unknown): boolean {
  if (!isRecord(value) || !exactKeys(value, ["override", "source", "effective"])) return false;
  if (value.override !== null && !isSettingValue(key, value.override, false)) return false;
  if (!isSettingValue(key, value.effective, true)) return false;
  if (value.source === "deploy") return true;
  if (value.source === "default") return value.override === null;
  return value.source === "admin" && value.override !== null;
}

/** Rebuild rather than spread stored JSON: no extra/raw payload survives. */
export function canonicalPublicChange(value: unknown): PublicChange {
  requireFoundation(isRecord(value) && exactKeys(value, ["v", "key", "before", "after"]));
  requireFoundation(value.v === 1 && isSettingKey(value.key));
  requireFoundation(
    isPublicState(value.key, value.before) && isPublicState(value.key, value.after),
  );
  const state = (raw: unknown): PublicState<boolean | readonly string[]> => {
    const v = raw as PublicState<boolean | readonly string[]>;
    return {
      override: Array.isArray(v.override) ? [...v.override] : v.override,
      source: v.source,
      effective: Array.isArray(v.effective) ? [...v.effective] : v.effective,
    };
  };
  return {
    v: 1,
    key: value.key,
    before: state(value.before),
    after: state(value.after),
  } as PublicChange;
}

/** Freeze a closed copy before the builder derives persistence and audit parts. */
export function canonicalLegacyMutation(value: unknown): LegacyMutationChange {
  requireFoundation(isRecord(value) && exactKeys(value, ["key", "before", "after"]));
  requireFoundation(isSettingKey(value.key));
  requireFoundation(
    isPublicState(value.key, value.before) && isPublicState(value.key, value.after),
  );
  const state = (raw: unknown): PublicState<boolean | readonly string[]> => {
    const v = raw as PublicState<boolean | readonly string[]>;
    return Object.freeze({
      override: Array.isArray(v.override) ? Object.freeze([...v.override]) : v.override,
      source: v.source,
      effective: Array.isArray(v.effective) ? Object.freeze([...v.effective]) : v.effective,
    });
  };
  return Object.freeze({
    key: value.key,
    before: state(value.before),
    after: state(value.after),
  }) as LegacyMutationChange;
}

export function storedValue(value: boolean | readonly string[] | null): string | null {
  return value === null ? null : typeof value === "boolean" ? String(value) : value.join(",");
}
