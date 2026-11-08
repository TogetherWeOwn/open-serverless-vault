// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `db/admin` — every D1 statement the admin bootstrap and session flows run
 * (ADR-008 §8.4.2–§8.4.3, §8.6–§8.7). Auth-layer callers pass the whole
 * `Env`; nothing outside `db/` touches the `DB` binding for admin state.
 *
 * Conventions: all `*_at` times are epoch microseconds passed in by the
 * caller (helpers never read the clock, so tests pin time). Single
 * statements are atomic on their own; the seal travels as one guarded
 * batch (abort guard first, R6 P8), and a guard failure rolls everything
 * back so the caller can re-read and answer 404.
 *
 * Login counting is atomic the same way: `recordLoginAttempt` runs the
 * pre-state SELECTs and the unconditional `count = count + 1` upserts in
 * one batch, so parallel attempts serialize with exact counts and the
 * caller can refuse an already-live delay before running the KDF. There
 * is no read-check-KDF-write cycle anywhere on the login path.
 */

import type { Env } from "../env";

export type AdminStateName = "unsealed" | "sealed" | "recovering";

export interface AdminStateRow {
  state: AdminStateName;
  setupTokenGen: string | null;
  setupFailCount: number;
  setupBurned: boolean;
  setupLastFailAt: number | null;
  verifierAlg: string | null;
  verifierIterations: number | null;
  verifierSalt: Uint8Array | null;
  verifierHash: Uint8Array | null;
  sealedAt: number | null;
  updatedAt: number;
}

export interface AdminSessionRow {
  createdAt: number;
  lastSeenAt: number;
  idleExpiresAt: number;
  absoluteExpiresAt: number;
  ipPrefix: string | null;
}

export interface ThrottleCounterRow {
  windowStart: number;
  count: number;
  delayUntil: number | null;
}

export type AdminAuditEvent =
  | "setup_failed"
  | "setup_disabled"
  | "sealed"
  | "login_failed"
  | "login_throttled"
  | "login_ok"
  | "signout"
  | "recover_armed";

/**
 * D1 returns BLOBs as ArrayBuffer; the test-run D1 shim returns plain number
 * arrays; fixtures and callers use Uint8Array. Anything else is null, and
 * the callers fail closed on a null verifier component.
 */
export function toBytes(value: unknown): Uint8Array | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (
    Array.isArray(value) &&
    value.every((n) => typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 255)
  ) {
    return new Uint8Array(value as number[]);
  }
  return null;
}

interface AdminStateRaw {
  state: string;
  setup_token_gen: string | null;
  setup_fail_count: number;
  setup_burned: number;
  setup_last_fail_at: number | null;
  admin_verifier_alg: string | null;
  admin_verifier_iterations: number | null;
  admin_verifier_salt: ArrayBuffer | null;
  admin_verifier_hash: ArrayBuffer | null;
  sealed_at: number | null;
  updated_at: number;
}

/** Primary read of the singleton admin row (ADR-008 §8.6 step 2). */
export async function readAdminState(env: Env): Promise<AdminStateRow | null> {
  const raw = await env.DB.prepare(
    "SELECT state, setup_token_gen, setup_fail_count, setup_burned, setup_last_fail_at, " +
      "admin_verifier_alg, admin_verifier_iterations, admin_verifier_salt, " +
      "admin_verifier_hash, sealed_at, updated_at FROM admin_state WHERE id = 1;",
  ).first<AdminStateRaw>();
  if (!raw) return null;
  if (raw.state !== "unsealed" && raw.state !== "sealed" && raw.state !== "recovering") {
    return null;
  }
  return {
    state: raw.state,
    setupTokenGen: raw.setup_token_gen,
    setupFailCount: raw.setup_fail_count,
    setupBurned: raw.setup_burned === 1,
    setupLastFailAt: raw.setup_last_fail_at,
    verifierAlg: raw.admin_verifier_alg,
    verifierIterations: raw.admin_verifier_iterations,
    verifierSalt: toBytes(raw.admin_verifier_salt),
    verifierHash: toBytes(raw.admin_verifier_hash),
    sealedAt: raw.sealed_at,
    updatedAt: raw.updated_at,
  };
}

/**
 * Adopt the env generation on first run (ADR-008 §8.6 step 3, unsealed arm).
 * Resets the counters for the new generation. Returns changed rows (0 when
 * another request already adopted it).
 */
export async function adoptGeneration(env: Env, gen: string, nowUs: number): Promise<number> {
  const res = await env.DB.prepare(
    "UPDATE admin_state SET setup_token_gen = ?1, setup_fail_count = 0, " +
      "setup_burned = 0, updated_at = ?2 WHERE id = 1 AND state = 'unsealed' " +
      "AND (setup_token_gen IS NULL OR setup_token_gen != ?1);",
  )
    .bind(gen, nowUs)
    .run();
  return res.meta.changes ?? 0;
}

/**
 * Reserve one attempt against the current generation (ADR-008 §8.6 step 5).
 * Returns the new `setup_fail_count` (1–5), or null when no row changed —
 * burned out, wrong generation, sealed, or a racer took the last try.
 */
export async function reserveSetupAttempt(
  env: Env,
  gen: string,
  nowUs: number,
): Promise<number | null> {
  const row = await env.DB.prepare(
    "UPDATE admin_state SET setup_fail_count = setup_fail_count + 1, " +
      "setup_last_fail_at = ?1, updated_at = ?1 WHERE id = 1 " +
      "AND setup_token_gen = ?2 AND setup_burned = 0 AND setup_fail_count < 5 " +
      "AND state IN ('unsealed', 'recovering') RETURNING setup_fail_count AS n;",
  )
    .bind(nowUs, gen)
    .first<{ n: number }>();
  return row ? row.n : null;
}

export interface AuditWrite {
  id: string;
  at: number;
  event: AdminAuditEvent;
  ipPrefix: string | null;
  detail: string | null;
}

function auditInsertSql(): string {
  return "INSERT INTO admin_audit (id, at, event, ip_prefix, detail) VALUES (?1, ?2, ?3, ?4, ?5);";
}

function auditParams(audit: AuditWrite): unknown[] {
  return [audit.id, audit.at, audit.event, audit.ipPrefix, audit.detail];
}

/**
 * Wrong-code batch (ADR-008 §8.6 step 6): set `setup_burned = 1` only on the
 * 5th attempt, and always write the audit row. `burned` comes from the
 * reservation's own RETURNING count, never a separate read. The burn UPDATE
 * is guarded on the generation the reservation ran under, so a re-arm that
 * lands between the reservation and this write cannot burn the fresh
 * generation.
 */
export async function recordSetupFailure(
  env: Env,
  audit: AuditWrite,
  gen: string,
  burned: boolean,
): Promise<void> {
  if (burned) {
    await env.DB.batch([
      env.DB.prepare(
        "UPDATE admin_state SET setup_burned = 1, updated_at = ?1 " +
          "WHERE id = 1 AND setup_token_gen = ?2;",
      ).bind(audit.at, gen),
      env.DB.prepare(auditInsertSql()).bind(...auditParams(audit)),
    ]);
    return;
  }
  await env.DB.prepare(auditInsertSql())
    .bind(...auditParams(audit))
    .run();
}

export interface SealInput {
  gen: string;
  alg: string;
  iterations: number;
  salt: Uint8Array;
  hash: Uint8Array;
  sealedAt: number;
  auditId: string;
  auditIpPrefix: string | null;
  /** `JSON.stringify({ from })` naming the pre-seal state (unsealed/recovering). */
  auditDetail: string | null;
}

/**
 * The seal (ADR-008 §8.6 step 7): state, verifier, timestamps, counters,
 * audit row and session wipe in one guarded batch. Guarded on open state,
 * current generation and unburned; a guard failure rolls the batch back and
 * the caller re-reads and answers 404 (S7/S20).
 */
export async function sealAdmin(env: Env, input: SealInput): Promise<void> {
  const guard =
    "INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS " +
    "(SELECT 1 FROM admin_state WHERE id = 1 AND state IN ('unsealed', 'recovering') " +
    "AND setup_token_gen = ?1 AND setup_burned = 0);";
  const seal =
    "UPDATE admin_state SET state = 'sealed', admin_verifier_alg = ?1, " +
    "admin_verifier_iterations = ?2, admin_verifier_salt = ?3, admin_verifier_hash = ?4, " +
    "sealed_at = ?5, setup_fail_count = 0, updated_at = ?5 WHERE id = 1;";
  await env.DB.batch([
    env.DB.prepare(guard).bind(input.gen),
    env.DB.prepare(seal).bind(input.alg, input.iterations, input.salt, input.hash, input.sealedAt),
    env.DB.prepare(auditInsertSql()).bind(
      ...auditParams({
        id: input.auditId,
        at: input.sealedAt,
        event: "sealed",
        ipPrefix: input.auditIpPrefix,
        detail: input.auditDetail,
      }),
    ),
    env.DB.prepare("DELETE FROM admin_sessions;"),
  ]);
}

/** Standalone audit write (login/signout paths, outside any batch). */
export async function writeAudit(env: Env, audit: AuditWrite): Promise<void> {
  await env.DB.prepare(auditInsertSql())
    .bind(...auditParams(audit))
    .run();
}

/** Read a session row by id hash (SHA-256 of the cookie secret). */
export async function readSession(env: Env, idHash: Uint8Array): Promise<AdminSessionRow | null> {
  const row = await env.DB.prepare(
    "SELECT created_at, last_seen_at, idle_expires_at, absolute_expires_at, ip_prefix " +
      "FROM admin_sessions WHERE id_hash = ?1;",
  )
    .bind(idHash)
    .first<{
      created_at: number;
      last_seen_at: number;
      idle_expires_at: number;
      absolute_expires_at: number;
      ip_prefix: string | null;
    }>();
  if (!row) return null;
  return {
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
    idleExpiresAt: row.idle_expires_at,
    absoluteExpiresAt: row.absolute_expires_at,
    ipPrefix: row.ip_prefix,
  };
}

/** Insert a fresh session row (issued only after the passphrase verifies). */
export async function createSession(
  env: Env,
  idHash: Uint8Array,
  createdAt: number,
  idleExpiresAt: number,
  absoluteExpiresAt: number,
  ipPrefix: string | null,
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO admin_sessions (id_hash, created_at, last_seen_at, idle_expires_at, " +
      "absolute_expires_at, ip_prefix) VALUES (?1, ?2, ?2, ?3, ?4, ?5);",
  )
    .bind(idHash, createdAt, idleExpiresAt, absoluteExpiresAt, ipPrefix)
    .run();
}

/** Delete one session (sign-out). */
export async function deleteSession(env: Env, idHash: Uint8Array): Promise<void> {
  await env.DB.prepare("DELETE FROM admin_sessions WHERE id_hash = ?1;").bind(idHash).run();
}

/**
 * Slide the idle timer (keepalive, A-3): moves only `idle_expires_at`,
 * capped by the caller at `absolute_expires_at`, and only while the session
 * is still live. `last_seen_at` moves at most once per 60 s so polling
 * clients do not churn the row on every call. Returns true when the row moved.
 */
export async function slideSessionIdle(
  env: Env,
  idHash: Uint8Array,
  idleExpiresAt: number,
  nowUs: number,
): Promise<boolean> {
  const res = await env.DB.prepare(
    "UPDATE admin_sessions SET last_seen_at = CASE WHEN last_seen_at + 60000000 <= ?1 " +
      "THEN ?1 ELSE last_seen_at END, idle_expires_at = ?2 " +
      "WHERE id_hash = ?3 AND idle_expires_at > ?1 AND absolute_expires_at > ?1;",
  )
    .bind(nowUs, idleExpiresAt, idHash)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/** Read a Tier 2 counter row by HMAC row key (null when absent). */
export async function readCounter(env: Env, key: Uint8Array): Promise<ThrottleCounterRow | null> {
  const row = await env.DB.prepare(
    "SELECT window_start, count, delay_until FROM rate_counters WHERE key = ?1;",
  )
    .bind(key)
    .first<{ window_start: number; count: number; delay_until: number | null }>();
  if (!row) return null;
  return { windowStart: row.window_start, count: row.count, delayUntil: row.delay_until };
}

/** Clear a Tier 2 counter row (successful login clears the per-prefix row). */
export async function deleteCounter(env: Env, key: Uint8Array): Promise<void> {
  await env.DB.prepare("DELETE FROM rate_counters WHERE key = ?1;").bind(key).run();
}

/**
 * Compensate one unconditional increment (successful login must not consume
 * the global ceiling: failures count, successes do not). Single atomic
 * statement, floored at zero, so concurrent successes cannot drive the
 * counter negative or lose a failure's increment.
 */
export async function decrementCounter(env: Env, key: Uint8Array): Promise<void> {
  await env.DB.prepare(
    "UPDATE rate_counters SET count = CASE WHEN count > 0 THEN count - 1 ELSE 0 END " +
      "WHERE key = ?1;",
  )
    .bind(key)
    .run();
}

function counterSelectSql(): string {
  return "SELECT window_start, count, delay_until FROM rate_counters WHERE key = ?1;";
}

/**
 * Per-prefix increment (ADR-008 §8.4.3): unconditional `count = count + 1`
 * with the progressive delay ladder folded into the same statement. A live
 * delay is kept (a refused attempt extends nothing); otherwise the new
 * count sets the delay, or clears it while still free. The ladder mirrors
 * `prefixDelaySeconds` in `auth/admin-throttle.ts` exactly (pinned by the
 * login-throttle integration tests): counts 1–5 free, 6 → 1 s doubling to
 * 512 s at 15, 16+ capped at 900 s.
 */
function prefixIncrementSql(): string {
  return (
    "INSERT INTO rate_counters (key, window_start, count, delay_until) " +
    "VALUES (?1, ?2, 1, NULL) ON CONFLICT (key) DO UPDATE SET " +
    "count = rate_counters.count + 1, delay_until = CASE " +
    "WHEN rate_counters.delay_until IS NOT NULL AND rate_counters.delay_until > ?2 " +
    "THEN rate_counters.delay_until " +
    "WHEN rate_counters.count + 1 <= 5 THEN NULL " +
    "WHEN rate_counters.count + 1 = 6 THEN ?2 + 1000000 " +
    "WHEN rate_counters.count + 1 = 7 THEN ?2 + 2000000 " +
    "WHEN rate_counters.count + 1 = 8 THEN ?2 + 4000000 " +
    "WHEN rate_counters.count + 1 = 9 THEN ?2 + 8000000 " +
    "WHEN rate_counters.count + 1 = 10 THEN ?2 + 16000000 " +
    "WHEN rate_counters.count + 1 = 11 THEN ?2 + 32000000 " +
    "WHEN rate_counters.count + 1 = 12 THEN ?2 + 64000000 " +
    "WHEN rate_counters.count + 1 = 13 THEN ?2 + 128000000 " +
    "WHEN rate_counters.count + 1 = 14 THEN ?2 + 256000000 " +
    "WHEN rate_counters.count + 1 = 15 THEN ?2 + 512000000 " +
    "ELSE ?2 + 900000000 END;"
  );
}

/**
 * Global-ceiling increment: unconditional `count = count + 1` with the 24 h
 * restart and the 50-failures → 1 h delay folded into the same statement.
 * Mirrors `evaluateThrottle`'s restart rule and `ceilingDelaySeconds` (pinned
 * by the login-throttle integration tests).
 */
function ceilingIncrementSql(): string {
  return (
    "INSERT INTO rate_counters (key, window_start, count, delay_until) " +
    "VALUES (?1, ?2, 1, NULL) ON CONFLICT (key) DO UPDATE SET " +
    "count = CASE WHEN rate_counters.window_start + 86400000000 <= ?2 THEN 1 " +
    "ELSE rate_counters.count + 1 END, " +
    "window_start = CASE WHEN rate_counters.window_start + 86400000000 <= ?2 THEN ?2 " +
    "ELSE rate_counters.window_start END, " +
    "delay_until = CASE " +
    "WHEN rate_counters.delay_until IS NOT NULL AND rate_counters.delay_until > ?2 " +
    "THEN rate_counters.delay_until " +
    "WHEN rate_counters.window_start + 86400000000 <= ?2 THEN NULL " +
    "WHEN rate_counters.count + 1 >= 50 THEN ?2 + 3600000000 " +
    "ELSE rate_counters.delay_until END;"
  );
}

export interface LoginAttemptCounters {
  /** Per-prefix row as it stood before this attempt's increment (null: first try). */
  prefix: ThrottleCounterRow | null;
  /** Global-ceiling row as it stood before this attempt's increment. */
  ceiling: ThrottleCounterRow | null;
}

function counterFromBatch(result: D1Result | undefined): ThrottleCounterRow | null {
  const rows = result?.results as
    | Array<{ window_start: number; count: number; delay_until: number | null }>
    | undefined;
  const row = Array.isArray(rows) ? rows.at(0) : undefined;
  if (!row) return null;
  return { windowStart: row.window_start, count: row.count, delayUntil: row.delay_until };
}

/**
 * Count one login attempt before the KDF (ADR-008 §8.4.3, A-3): the two
 * pre-state SELECTs and the two unconditional increments run as one batch,
 * so parallel attempts serialize — every attempt is counted exactly once,
 * and the caller refuses on an already-live pre-state delay without ever
 * reaching the KDF. Refused attempts still count (they consumed a try at
 * the counter), but they set no new delay: the increment keeps a live one.
 */
export async function recordLoginAttempt(
  env: Env,
  prefixKey: Uint8Array,
  ceilingKey: Uint8Array,
  nowUs: number,
): Promise<LoginAttemptCounters> {
  const out = await env.DB.batch([
    env.DB.prepare(counterSelectSql()).bind(prefixKey),
    env.DB.prepare(prefixIncrementSql()).bind(prefixKey, nowUs),
    env.DB.prepare(counterSelectSql()).bind(ceilingKey),
    env.DB.prepare(ceilingIncrementSql()).bind(ceilingKey, nowUs),
  ]);
  return { prefix: counterFromBatch(out.at(0)), ceiling: counterFromBatch(out.at(2)) };
}

/** Applied migration names from `d1_migrations`, or null when unreadable. */
export async function readAppliedMigrations(env: Env): Promise<string[] | null> {
  try {
    const rows = await env.DB.prepare("SELECT name FROM d1_migrations;").all<{ name: string }>();
    return rows.results.map((r) => r.name);
  } catch {
    return null;
  }
}

/**
 * Migration file names in order (schema + pending computation). Mirrors
 * `migrations/manifest.json` `files` keys, pinned by test — the arch lint
 * bans importing the JSON from `src/`, so the list lives here as a const.
 */
export const ADMIN_MANIFEST_FILES: readonly string[] = [
  "0001_initial.sql",
  "0002_admin_audit.sql",
  "0003_m2_personal_vault.sql",
  "0004_m3_advanced_personal.sql",
  "0005_m4_org_schema.sql",
  "0006_admin_foundation.sql",
];
