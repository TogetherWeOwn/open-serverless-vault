// SPDX-License-Identifier: AGPL-3.0-or-later
/** Additive audit envelope. Legacy detail is deliberately absent from SQL. */
import type { Env } from "../env";
import {
  AdminFoundationError,
  type AuditRow,
  type ConfigAuditEvent,
  canonicalLegacyMutation,
  canonicalPublicChange,
  isIpPrefix,
  isRecord,
  isSettingKey,
  isTimeUs,
  isUuid,
  type LegacyMutationChange,
  type PublicChange,
  requireFoundation,
  SETTING_METADATA,
} from "./admin-foundation-types";

const LEGACY_EVENTS = [
  "setup_failed",
  "setup_disabled",
  "sealed",
  "login_failed",
  "login_throttled",
  "login_ok",
  "signout",
  "recover_armed",
] as const;

/** The guarded builder derives the legacy v1 envelope, never accepts one as a mutation. */
export function legacyMutationAudit(value: LegacyMutationChange): PublicChange {
  const mutation = canonicalLegacyMutation(value);
  return canonicalPublicChange({
    v: 1,
    key: mutation.key,
    before: {
      override: mutation.before.override,
      source: mutation.before.source,
      effective: mutation.before.effective,
    },
    after: {
      override: mutation.after.override,
      source: mutation.after.source,
      effective: mutation.after.effective,
    },
  });
}

export interface ConfigAuditInsert {
  id: string;
  operationId: string;
  at: number;
  ipPrefix: string | null;
  event: ConfigAuditEvent;
  change: PublicChange;
}

/** A closed statement part, consumed only inside the guarded config batch.
 * There is intentionally no standalone new-envelope append runner. */
export function buildConfigAuditInsert(input: ConfigAuditInsert): {
  readonly sql: string;
  readonly params: readonly unknown[];
} {
  const change = canonicalPublicChange(input.change);
  requireFoundation(
    isUuid(input.id) &&
      isUuid(input.operationId) &&
      isTimeUs(input.at) &&
      isIpPrefix(input.ipPrefix),
  );
  requireFoundation(
    input.event === "config_set" ||
      input.event === "config_remove" ||
      input.event === "config_reset",
  );
  requireFoundation(
    input.event === "config_set"
      ? change.after.override !== null
      : change.after.override === null && change.before.override !== null,
  );
  const json = JSON.stringify(change);
  requireFoundation(new TextEncoder().encode(json).length <= 2048);
  const metadata = SETTING_METADATA[change.key];
  return Object.freeze({
    sql: "INSERT INTO admin_audit_events (id, schema_version, at, event, credential_kind, operation_id, section, target_kind, target_id, target_label, setting_key, change_json, risk_panel, ip_prefix) VALUES (?1, 1, ?2, ?3, 'admin_passphrase', ?4, ?5, 'setting', ?6, ?7, ?6, ?8, 'not_required', ?9);",
    params: Object.freeze([
      input.id,
      input.at,
      input.event,
      input.operationId,
      metadata.section,
      change.key,
      metadata.label,
      json,
      input.ipPrefix,
    ]),
  });
}

function timestampUtc(at: number): string {
  const seconds = Math.floor(at / 1_000_000);
  return new Date(seconds * 1000)
    .toISOString()
    .replace(".000Z", `.${String(at % 1_000_000).padStart(6, "0")}Z`);
}

function normalise(row: Record<string, unknown>): AuditRow {
  // Legacy auth writes the explicit sentinel when no usable IP was present.
  const prefix = row.source === "legacy" && row.ip_prefix === "unknown" ? null : row.ip_prefix;
  requireFoundation(
    typeof row.id === "string" && row.id.length > 0 && isTimeUs(row.at) && isIpPrefix(prefix),
  );
  const common = { id: row.id, timestampUtc: timestampUtc(row.at), ipPrefix: prefix };
  if (row.source === "legacy") {
    const event = LEGACY_EVENTS.find((event) => event === row.event);
    requireFoundation(event !== undefined && row.id.startsWith("legacy:") && row.id.length > 7);
    return {
      ...common,
      event,
      credentialKind: "legacy_unknown",
      section: event === "recover_armed" ? "admin-recovery" : "admin-auth",
      operationId: null,
      target: null,
      settingKey: null,
      change: null,
      riskPanel: "not_required",
    };
  }
  requireFoundation(
    row.source === "v2" &&
      row.schema_version === 1 &&
      row.id.startsWith("v2:") &&
      isUuid(row.id.slice(3)) &&
      isUuid(row.operation_id),
  );
  requireFoundation(
    row.credential_kind === "admin_passphrase" && row.risk_panel === "not_required",
  );
  if (row.event === "audit_export") {
    requireFoundation(
      row.section === "audit" &&
        row.target_kind === "audit_view" &&
        row.target_id === null &&
        row.target_label === "Audit log" &&
        row.setting_key === null &&
        row.change_json === null,
    );
    return {
      ...common,
      event: "audit_export",
      credentialKind: "admin_passphrase",
      section: "audit",
      operationId: row.operation_id,
      target: { kind: "audit_view", id: null, label: "Audit log" },
      settingKey: null,
      change: null,
      riskPanel: "not_required",
    };
  }
  requireFoundation(
    row.event === "config_set" || row.event === "config_remove" || row.event === "config_reset",
  );
  requireFoundation(
    isSettingKey(row.setting_key) &&
      row.target_kind === "setting" &&
      row.target_id === row.setting_key,
  );
  const metadata = SETTING_METADATA[row.setting_key];
  requireFoundation(
    row.section === metadata.section &&
      row.target_label === metadata.label &&
      typeof row.change_json === "string" &&
      new TextEncoder().encode(row.change_json).length <= 2048,
  );
  const change = canonicalPublicChange(JSON.parse(row.change_json));
  requireFoundation(change.key === row.setting_key);
  requireFoundation(
    row.event === "config_set"
      ? change.after.override !== null
      : change.after.override === null && change.before.override !== null,
  );
  return {
    ...common,
    event: row.event,
    credentialKind: "admin_passphrase",
    section: metadata.section,
    operationId: row.operation_id,
    target: { kind: "setting", id: row.setting_key, label: metadata.label },
    settingKey: row.setting_key,
    change,
    riskPanel: "not_required",
  };
}

/** One consistent UNION, with binary namespaced-id tie breaking. This bounded
 * read is not a paged snapshot or an export implementation. */
export async function readAdminAuditRows(env: Env, limit = 200): Promise<AuditRow[]> {
  requireFoundation(Number.isInteger(limit) && limit >= 1 && limit <= 1000);
  try {
    const result = await env.DB.prepare(
      "SELECT 'legacy' AS source, 'legacy:' || id AS id, at, event, ip_prefix, " +
        "NULL AS schema_version, NULL AS credential_kind, NULL AS operation_id, NULL AS section, NULL AS target_kind, NULL AS target_id, NULL AS target_label, NULL AS setting_key, NULL AS change_json, NULL AS risk_panel FROM admin_audit " +
        "UNION ALL SELECT 'v2' AS source, 'v2:' || id AS id, at, event, ip_prefix, schema_version, credential_kind, operation_id, section, target_kind, target_id, target_label, setting_key, change_json, risk_panel FROM admin_audit_events ORDER BY at DESC, id COLLATE BINARY DESC LIMIT ?1;",
    )
      .bind(limit)
      .all<Record<string, unknown>>();
    return result.results.map((row) => {
      requireFoundation(isRecord(row));
      return normalise(row);
    });
  } catch {
    throw new AdminFoundationError("store_unavailable");
  }
}
