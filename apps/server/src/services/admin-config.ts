// SPDX-License-Identifier: AGPL-3.0-or-later
/** Typed section orchestration. Auth supplies the context; db owns every SQL
 * statement and the single guarded config/audit/revision commit. */
import {
  type AdminConfigState,
  buildAdminConfigCommit,
  readAdminConfigState,
  runAdminConfigCommit,
} from "../db/admin-config";
import {
  type AdminWriteContext,
  type ConfigAuditEvent,
  exactKeys,
  type InitialSettings,
  isRecord,
  isSettingKey,
  isStoredRevision,
  isTimeUs,
  type LegacyMutationChange,
  SETTING_METADATA,
  type SectionId,
  type SettingEdit,
  type SettingKey,
  type Source,
  storedValue,
} from "../db/admin-foundation-types";
import type { Env } from "../env";
import type { resolveConfigCandidate, ServerConfig, VAR_NAMES } from "./config";

export type { AdminWriteContext } from "../db/admin-foundation-types";

/** Auth retains identity and supplies trusted time only at batch submission. */
export interface AdminConfigWriteAuthorization {
  readonly admissionContext: Readonly<AdminWriteContext>;
  readonly captureCommitContext: () => AdminWriteContext;
}

/** HTTP composes the config-owned parser and cache without a cross-service edge. */
export interface AdminConfigResolver {
  readonly variableNames: typeof VAR_NAMES;
  readonly allowedFlags: readonly string[];
  readonly forcedFlag: string;
  readonly resolveCandidate: (
    env: Env,
    overrides: ReadonlyMap<string, string>,
    strictFlags?: boolean,
  ) => ReturnType<typeof resolveConfigCandidate>;
  readonly isConfigError: (error: unknown) => boolean;
  readonly invalidateCache: () => void;
}

type SettingProjection = {
  [K in SettingKey]: {
    key: K;
    source: Source;
    effective: InitialSettings[K];
    overridePresent: boolean;
    savedOverride: InitialSettings[K] | null;
  };
}[SettingKey];
export interface AdminSection {
  section: SectionId;
  revision: string;
  settings: SettingProjection[];
}
type SectionSuccess = AdminSection & { operationId?: string | null; auditCount?: number };
export type AdminConfigResult =
  | { ok: true; value: SectionSuccess }
  | {
      ok: false;
      status: 400 | 401 | 404 | 409 | 413 | 422 | 503;
      body: {
        error: string;
        fieldErrors?: { key: SettingKey; code: string }[];
      } & Partial<AdminSection>;
    };

const KEYS = Object.keys(SETTING_METADATA) as SettingKey[];
function sectionKeys(section: string): SettingKey[] {
  return KEYS.filter((key) => SETTING_METADATA[key].section === section);
}
function failure(
  status: 400 | 401 | 404 | 409 | 413 | 422 | 503,
  error: string,
): AdminConfigResult {
  return { ok: false, status, body: { error } };
}

interface Revision {
  v: 1;
  storedRevision: string;
  deployDigest: string;
}
function encodeRevision(revision: Revision): string {
  return `c1.${btoa(JSON.stringify(revision)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")}`;
}
function decodeRevision(token: unknown): Revision | null {
  if (typeof token !== "string" || token.length > 512 || !/^c1\.[A-Za-z0-9_-]+$/.test(token))
    return null;
  try {
    const text = token.slice(3).replace(/-/g, "+").replace(/_/g, "/");
    const raw: unknown = JSON.parse(atob(text + "=".repeat((4 - (text.length % 4)) % 4)));
    if (
      !isRecord(raw) ||
      !exactKeys(raw, ["v", "storedRevision", "deployDigest"]) ||
      raw.v !== 1 ||
      !isStoredRevision(raw.storedRevision) ||
      typeof raw.deployDigest !== "string" ||
      !/^[0-9a-f]{64}$/.test(raw.deployDigest)
    )
      return null;
    const revision: Revision = {
      v: 1,
      storedRevision: raw.storedRevision,
      deployDigest: raw.deployDigest,
    };
    return encodeRevision(revision) === token ? revision : null;
  } catch {
    return null;
  }
}

/** Only the six public startup variables enter this public concurrency token. */
async function deploymentDigest(resolver: AdminConfigResolver, env: Env): Promise<string | null> {
  const tuples = [];
  for (const name of resolver.variableNames) {
    const raw = env[name];
    if (raw !== undefined && typeof raw !== "string") return null;
    tuples.push([name, raw !== undefined, raw ?? null]);
  }
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(tuples)),
  );
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function typedValue<K extends SettingKey>(config: ServerConfig, key: K): InitialSettings[K] {
  return (
    key === "SIGNUPS_ALLOWED" ? config.signupsAllowed : config.featureFlags
  ) as InitialSettings[K];
}
function project(
  resolver: AdminConfigResolver,
  env: Env,
  section: SectionId,
  state: AdminConfigState,
  deployDigest: string,
  strictFlags = false,
): AdminSection {
  const resolved = resolver.resolveCandidate(env, state.overrides, strictFlags);
  // Reads and resets match startup filtering; only save candidates are strict.
  // Parse only this section's saved values, even when shadowed. The real
  // environment above still validates the whole effective configuration.
  const keys = sectionKeys(section);
  const saved = resolver.resolveCandidate(
    { DOMAIN: resolved.config.domain } as Env,
    new Map([...state.overrides].filter(([key]) => isSettingKey(key) && keys.includes(key))),
    strictFlags,
  ).config;
  const settings = keys.map((key): SettingProjection => {
    const overridePresent = state.overrides.has(key);
    const savedOverride = !overridePresent
      ? null
      : key === "SIGNUPS_ALLOWED"
        ? saved.signupsAllowed
        : saved.featureFlags.filter((flag) => flag !== resolver.forcedFlag);
    return {
      key,
      source: resolved.sources[key],
      effective: typedValue(resolved.config, key),
      overridePresent,
      savedOverride,
    } as SettingProjection;
  });
  return {
    section,
    revision: encodeRevision({ v: 1, storedRevision: state.storedRevision, deployDigest }),
    settings,
  };
}

export async function readAdminSection(
  resolver: AdminConfigResolver,
  env: Env,
  section: string,
  nowUs: number,
): Promise<AdminConfigResult> {
  if (sectionKeys(section).length === 0) return failure(404, "not_found");
  if (!isTimeUs(nowUs)) return failure(503, "store_unavailable");
  try {
    const state = await readAdminConfigState(env);
    const digest = await deploymentDigest(resolver, env);
    if (digest === null) return failure(503, "store_unavailable");
    return {
      ok: true,
      value: project(resolver, env, section as SectionId, state, digest),
    };
  } catch {
    return failure(503, "store_unavailable");
  }
}

type ValidatedEdits = { ok: true; edits: SettingEdit[] } | { ok: false; result: AdminConfigResult };
function validateEdits(
  resolver: AdminConfigResolver,
  section: string,
  raw: unknown,
): ValidatedEdits {
  if (!Array.isArray(raw) || raw.length === 0)
    return { ok: false, result: failure(400, "bad_request") };
  if (raw.length > 32) return { ok: false, result: failure(413, "operation_limit") };
  const seen = new Set<SettingKey>();
  const edits: SettingEdit[] = [];
  for (const edit of raw) {
    if (
      !isRecord(edit) ||
      !isSettingKey(edit.key) ||
      SETTING_METADATA[edit.key].section !== section ||
      seen.has(edit.key) ||
      (edit.op !== "set" && edit.op !== "remove") ||
      !exactKeys(edit, edit.op === "set" ? ["key", "op", "value"] : ["key", "op"])
    )
      return { ok: false, result: failure(400, "bad_request") };
    seen.add(edit.key);
    if (edit.op === "remove") {
      edits.push({ key: edit.key, op: "remove" });
    } else if (edit.key === "SIGNUPS_ALLOWED") {
      if (typeof edit.value !== "boolean")
        return { ok: false, result: failure(422, "invalid_value") };
      edits.push({ key: edit.key, op: "set", value: edit.value });
    } else {
      if (!Array.isArray(edit.value)) return { ok: false, result: failure(422, "invalid_value") };
      if (edit.value.length > resolver.allowedFlags.length)
        return { ok: false, result: failure(413, "operation_limit") };
      if (
        edit.value.some(
          (flag) => typeof flag !== "string" || !resolver.allowedFlags.includes(flag),
        ) ||
        new Set(edit.value).size !== edit.value.length
      )
        return { ok: false, result: failure(422, "invalid_value") };
      edits.push({ key: edit.key, op: "set", value: [...edit.value].sort() });
    }
  }
  return { ok: true, edits };
}

export async function saveAdminSection(
  resolver: AdminConfigResolver,
  env: Env,
  authorization: AdminConfigWriteAuthorization,
  section: string,
  input: unknown,
): Promise<AdminConfigResult> {
  return writeSection(resolver, env, authorization, section, input, "save");
}
export async function resetAdminSection(
  resolver: AdminConfigResolver,
  env: Env,
  authorization: AdminConfigWriteAuthorization,
  section: string,
  input: unknown,
): Promise<AdminConfigResult> {
  return writeSection(resolver, env, authorization, section, input, "reset");
}

async function writeSection(
  resolver: AdminConfigResolver,
  env: Env,
  authorization: AdminConfigWriteAuthorization,
  section: string,
  input: unknown,
  mode: "save" | "reset",
): Promise<AdminConfigResult> {
  const keys = sectionKeys(section);
  if (keys.length === 0) return failure(404, "not_found");
  if (
    !isRecord(input) ||
    !exactKeys(input, mode === "save" ? ["expectedRevision", "edits"] : ["expectedRevision"])
  )
    return failure(400, "bad_request");
  const expected = decodeRevision(input.expectedRevision);
  if (!expected) return failure(400, "bad_request");
  let edits: SettingEdit[] = [];
  if (mode === "save") {
    const validated = validateEdits(resolver, section, input.edits);
    if (!validated.ok) return validated.result;
    edits = validated.edits;
  }
  try {
    const state = await readAdminConfigState(env);
    const digest = await deploymentDigest(resolver, env);
    if (digest === null) return failure(422, "invalid_value");
    const before = project(resolver, env, section as SectionId, state, digest);
    if (expected.storedRevision !== state.storedRevision || expected.deployDigest !== digest)
      return { ok: false, status: 409, body: { error: "revision_conflict", ...before } };
    // An ordinary remove is a policy change too. Neither client assertions nor
    // a reset's accepted exception can stand in for actual step-up on a save.
    if (mode === "save" && section === "access.who-can-join")
      return failure(409, "step_up_unavailable");
    if (mode === "reset")
      edits = keys.filter((key) => state.overrides.has(key)).map((key) => ({ key, op: "remove" }));
    const overrides = new Map(state.overrides);
    for (const edit of edits) {
      if (edit.op === "set") {
        if (env[edit.key] !== undefined) return failure(422, "deploy_read_only");
        overrides.set(edit.key, storedValue(edit.value) as string);
      } else overrides.delete(edit.key);
    }
    let after: AdminSection;
    try {
      after = project(
        resolver,
        env,
        section as SectionId,
        { ...state, overrides },
        digest,
        mode === "save",
      );
    } catch {
      return failure(422, "invalid_value");
    }
    const changes = edits.map((edit) => {
      const prior = before.settings.find((item) => item.key === edit.key);
      const next = after.settings.find((item) => item.key === edit.key);
      if (!prior || !next) throw new Error("invalid_projection");
      return {
        event: (mode === "reset"
          ? "config_reset"
          : edit.op === "set"
            ? "config_set"
            : "config_remove") as ConfigAuditEvent,
        mutation: {
          key: edit.key,
          before: {
            override: prior.savedOverride,
            source: prior.source,
            effective: prior.effective,
          },
          after: { override: next.savedOverride, source: next.source, effective: next.effective },
        } as LegacyMutationChange,
      };
    });
    const context = authorization.captureCommitContext();
    const result = await runAdminConfigCommit(
      env,
      buildAdminConfigCommit({ context, state, section: section as SectionId, mode, changes }),
    );
    if (!result.ok) {
      if (result.error === "session_invalid") return failure(401, "unauthorized");
      if (result.error === "revision_conflict" && result.state)
        return {
          ok: false,
          status: 409,
          body: {
            error: "revision_conflict",
            ...project(resolver, env, section as SectionId, result.state, digest),
          },
        };
      return failure(503, "store_unavailable");
    }
    if (result.auditCount > 0) resolver.invalidateCache();
    return {
      ok: true,
      value: {
        ...project(resolver, env, section as SectionId, result.state, digest),
        operationId: result.operationId,
        auditCount: result.auditCount,
      },
    };
  } catch (error) {
    return resolver.isConfigError(error)
      ? failure(422, "invalid_value")
      : failure(503, "store_unavailable");
  }
}
