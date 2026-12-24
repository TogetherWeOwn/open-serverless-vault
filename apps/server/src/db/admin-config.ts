// SPDX-License-Identifier: AGPL-3.0-or-later
/** DB-only config CAS. Services validate the deployment/candidate projection;
 * only these closed mutations may enter the frozen, session-guarded batch. */
import type { Env } from "../env";
import { buildConfigAuditInsert, legacyMutationAudit } from "./admin-audit";
import {
  AdminFoundationError,
  type AdminWriteContext,
  type ConfigAuditEvent,
  canonicalLegacyMutation,
  exactKeys,
  isIpPrefix,
  isRecord,
  isStoredRevision,
  isTimeUs,
  type LegacyMutationChange,
  MAX_STORED_REVISION,
  requireFoundation,
  SETTING_METADATA,
  type SectionId,
  storedValue,
} from "./admin-foundation-types";

export interface AdminConfigState {
  readonly storedRevision: string;
  /** Raw compatibility rows, including unknown and deploy-only keys. */
  readonly overrides: ReadonlyMap<string, string>;
}

type StateRaw = { revision: string; key: string | null; value: string | null };
const STATE_SQL =
  "SELECT CAST(s.revision AS TEXT) AS revision, c.key, c.value FROM admin_config_state s LEFT JOIN config_overrides c ON 1 = 1 WHERE s.id = 1 ORDER BY c.key;";

function stateFromRows(rows: StateRaw[]): AdminConfigState {
  const revision = rows[0]?.revision;
  if (!isStoredRevision(revision)) throw new AdminFoundationError("store_unavailable");
  const overrides = new Map<string, string>();
  for (const row of rows) {
    if (
      row.revision !== revision ||
      (row.key !== null && (typeof row.key !== "string" || typeof row.value !== "string"))
    )
      throw new AdminFoundationError("store_unavailable");
    if (row.key !== null && row.value !== null) overrides.set(row.key, row.value);
  }
  return { storedRevision: revision, overrides };
}

/** A single statement observes the revision and every override consistently.
 * Unlike the startup reader, absent tables are never an empty-store fallback. */
export async function readAdminConfigState(env: Env): Promise<AdminConfigState> {
  try {
    return stateFromRows((await env.DB.prepare(STATE_SQL).all<StateRaw>()).results);
  } catch {
    throw new AdminFoundationError("store_unavailable");
  }
}

export interface AdminConfigCommitInput {
  context: AdminWriteContext;
  state: AdminConfigState;
  section: SectionId;
  mode: "save" | "reset";
  /** Typed, validated before/after projections from the service resolver. */
  changes: readonly { event: ConfigAuditEvent; mutation: LegacyMutationChange }[];
}

type Part = { readonly sql: string; readonly params: readonly unknown[] };
export interface BuiltAdminConfigCommit {
  readonly parts: readonly Part[];
  readonly operationId: string | null;
  readonly auditCount: number;
}

type CommitData = {
  parts: readonly Part[];
  session: readonly number[];
  nowUs: number;
  expectedRevision: string;
  operationId: string | null;
  auditCount: number;
};
const commits = new WeakMap<BuiltAdminConfigCommit, CommitData>();
const SECTIONS: readonly SectionId[] = [
  "access.who-can-join",
  "access.sign-in-rules",
  "access.admin-protection",
  "features",
  "integrations",
  "email",
  "backups.schedule",
];

/** Builds no caller-supplied SQL, no vault identity and no unguarded append.
 * Captures copies of all mutable input, including the session digest. */
export function buildAdminConfigCommit(input: AdminConfigCommitInput): BuiltAdminConfigCommit {
  requireFoundation(
    input.context.sessionIdHash instanceof Uint8Array && input.context.sessionIdHash.length === 32,
  );
  requireFoundation(isTimeUs(input.context.nowUs) && isIpPrefix(input.context.ipPrefix));
  requireFoundation(
    isStoredRevision(input.state.storedRevision) && SECTIONS.includes(input.section),
  );
  requireFoundation(input.mode === "save" || input.mode === "reset");
  requireFoundation(
    Array.isArray(input.changes) &&
      input.changes.length <= 32 &&
      (input.mode === "reset" || input.changes.length > 0),
  );
  const session = Object.freeze(Array.from(input.context.sessionIdHash));
  const nowUs = input.context.nowUs;
  const expectedRevision = input.state.storedRevision;
  const overrides = new Map(input.state.overrides);
  const parts: Part[] = [
    {
      sql: "INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM admin_sessions a JOIN admin_state s ON s.id = 1 WHERE a.id_hash = ?1 AND a.idle_expires_at > ?2 AND a.absolute_expires_at > ?2 AND s.state = 'sealed');",
      params: [session, nowUs],
    },
    {
      sql: "INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM admin_config_state WHERE id = 1 AND CAST(revision AS TEXT) = ?1);",
      params: [expectedRevision],
    },
    // No-op commits must also reject an unmigrated audit store.
    { sql: "SELECT seq FROM admin_audit_events LIMIT 0;", params: [] },
  ];
  const mutations: Part[] = [];
  const audits: Part[] = [];
  const seen = new Set<string>();
  const operationId = crypto.randomUUID();
  for (const item of input.changes) {
    requireFoundation(isRecord(item) && exactKeys(item, ["event", "mutation"]));
    const mutation = canonicalLegacyMutation(item.mutation);
    requireFoundation(
      !seen.has(mutation.key) && SETTING_METADATA[mutation.key].section === input.section,
    );
    seen.add(mutation.key);
    requireFoundation(
      item.event === "config_set" ||
        item.event === "config_remove" ||
        item.event === "config_reset",
    );
    requireFoundation(
      input.mode === "reset" ? item.event === "config_reset" : item.event !== "config_reset",
    );
    requireFoundation(
      item.event === "config_set"
        ? mutation.after.override !== null && mutation.before.source !== "deploy"
        : mutation.after.override === null,
    );
    requireFoundation((mutation.before.override !== null) === overrides.has(mutation.key));
    const before = overrides.get(mutation.key) ?? null;
    const after = storedValue(mutation.after.override);
    // CAS covers participating writers. Exact pre-state guards also prevent
    // silent success if an older/out-of-band override changed without a bump.
    parts.push({
      sql: "INSERT INTO abort_guard SELECT 1 WHERE NOT ((?2 IS NULL AND NOT EXISTS (SELECT 1 FROM config_overrides WHERE key = ?1)) OR EXISTS (SELECT 1 FROM config_overrides WHERE key = ?1 AND value = ?2));",
      params: [mutation.key, before],
    });
    if (before === after) continue;
    if (after === null) {
      mutations.push({
        sql: "DELETE FROM config_overrides WHERE key = ?1;",
        params: [mutation.key],
      });
    } else {
      mutations.push({
        sql: "INSERT INTO config_overrides (key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
        params: [mutation.key, after, nowUs],
      });
    }
    audits.push(
      buildConfigAuditInsert({
        id: crypto.randomUUID(),
        operationId,
        at: nowUs,
        ipPrefix: input.context.ipPrefix,
        event: item.event,
        change: legacyMutationAudit(mutation),
      }),
    );
  }
  if (input.mode === "reset") {
    for (const key of Object.keys(SETTING_METADATA) as (keyof typeof SETTING_METADATA)[]) {
      requireFoundation(
        SETTING_METADATA[key].section !== input.section || !overrides.has(key) || seen.has(key),
      );
    }
  }
  if (mutations.length > 0) {
    if (expectedRevision === MAX_STORED_REVISION)
      throw new AdminFoundationError("store_unavailable");
    parts.push(...mutations, ...audits, {
      sql: "UPDATE admin_config_state SET revision = revision + 1 WHERE id = 1;",
      params: [],
    });
  }
  parts.push({ sql: STATE_SQL, params: [] });
  const frozen = Object.freeze(
    parts.map((part) => Object.freeze({ sql: part.sql, params: Object.freeze([...part.params]) })),
  );
  const built = Object.freeze({
    parts: frozen,
    operationId: mutations.length > 0 ? operationId : null,
    auditCount: audits.length,
  });
  commits.set(built, {
    parts: frozen,
    session,
    nowUs,
    expectedRevision,
    operationId: built.operationId,
    auditCount: built.auditCount,
  });
  return built;
}

export type AdminConfigCommitResult =
  | { ok: true; state: AdminConfigState; operationId: string | null; auditCount: number }
  | {
      ok: false;
      error: "session_invalid" | "revision_conflict" | "store_unavailable";
      state?: AdminConfigState;
    };

/** Exactly one transactional batch, never a retry after an uncertain result. */
export async function runAdminConfigCommit(
  env: Env,
  built: BuiltAdminConfigCommit,
): Promise<AdminConfigCommitResult> {
  const data = commits.get(built);
  requireFoundation(data !== undefined);
  try {
    const out = await env.DB.batch(
      data.parts.map((part) => env.DB.prepare(part.sql).bind(...part.params)),
    );
    if (out.some((result) => !result.success)) return { ok: false, error: "store_unavailable" };
    const rows = out.at(-1)?.results as StateRaw[] | undefined;
    if (!rows) return { ok: false, error: "store_unavailable" };
    return {
      ok: true,
      state: stateFromRows(rows),
      operationId: data.operationId,
      auditCount: data.auditCount,
    };
  } catch (error) {
    // Only a known abort guard refusal can become a session/CAS conflict.
    // Transport/unknown-commit and other storage failures remain unavailable.
    if (!String(error).includes("CHECK constraint failed: x = 0"))
      return { ok: false, error: "store_unavailable" };
    // Classification is read-only. It cannot repeat a mutation or expose D1
    // errors, candidate values, environment strings or session material.
    try {
      const session = await env.DB.prepare(
        "SELECT 1 AS live FROM admin_sessions a JOIN admin_state s ON s.id = 1 WHERE a.id_hash = ?1 AND a.idle_expires_at > ?2 AND a.absolute_expires_at > ?2 AND s.state = 'sealed';",
      )
        .bind(data.session, data.nowUs)
        .first<{ live: number }>();
      if (session?.live !== 1) return { ok: false, error: "session_invalid" };
      const state = await readAdminConfigState(env);
      if (state.storedRevision !== data.expectedRevision)
        return { ok: false, error: "revision_conflict", state };
    } catch {
      return { ok: false, error: "store_unavailable" };
    }
    return { ok: false, error: "store_unavailable" };
  }
}
