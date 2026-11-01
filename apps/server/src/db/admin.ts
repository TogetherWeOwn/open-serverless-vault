// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `db/admin` — every D1 statement the admin bootstrap and session flows run
 * (ADR-008 §8.4.2–§8.4.3, §8.6–§8.7). Routes call these helpers; nothing
 * outside `db/` touches `env.DB` for admin state.
 *
 * Conventions: all `*_at` times are epoch microseconds passed in by the
 * caller (helpers never read the clock, so tests pin time). Single
 * statements are atomic on their own; the seal travels as one guarded
 * batch (abort guard first, R6 P8), and a guard failure rolls everything
 * back so the caller can re-read and answer 404.
 */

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
export async function readAdminState(db: D1Database): Promise<AdminStateRow | null> {
  const raw = await db
    .prepare(
      "SELECT state, setup_token_gen, setup_fail_count, setup_burned, setup_last_fail_at, " +
        "admin_verifier_alg, admin_verifier_iterations, admin_verifier_salt, " +
        "admin_verifier_hash, sealed_at, updated_at FROM admin_state WHERE id = 1;",
    )
    .first<AdminStateRaw>();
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
export async function adoptGeneration(
  db: D1Database,
  gen: string,
  nowUs: number,
): Promise<number> {
  const res = await db
    .prepare(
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
  db: D1Database,
  gen: string,
  nowUs: number,
): Promise<number | null> {
  const row = await db
    .prepare(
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
 * reservation's own RETURNING count, never a separate read.
 */
export async function recordSetupFailure(
  db: D1Database,
  audit: AuditWrite,
  burned: boolean,
): Promise<void> {
  if (burned) {
    await db.batch([
      db
        .prepare("UPDATE admin_state SET setup_burned = 1, updated_at = ?1 WHERE id = 1;")
        .bind(audit.at),
      db.prepare(auditInsertSql()).bind(...auditParams(audit)),
    ]);
    return;
  }
  await db.prepare(auditInsertSql()).bind(...auditParams(audit)).run();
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
export async function sealAdmin(db: D1Database, input: SealInput): Promise<void> {
  const guard =
    "INSERT INTO abort_guard SELECT 1 WHERE NOT EXISTS " +
    "(SELECT 1 FROM admin_state WHERE id = 1 AND state IN ('unsealed', 'recovering') " +
    "AND setup_token_gen = ?1 AND setup_burned = 0);";
  const seal =
    "UPDATE admin_state SET state = 'sealed', admin_verifier_alg = ?1, " +
    "admin_verifier_iterations = ?2, admin_verifier_salt = ?3, admin_verifier_hash = ?4, " +
    "sealed_at = ?5, setup_fail_count = 0, updated_at = ?5 WHERE id = 1;";
  await db.batch([
    db.prepare(guard).bind(input.gen),
    db
      .prepare(seal)
      .bind(input.alg, input.iterations, input.salt, input.hash, input.sealedAt),
    db
      .prepare(auditInsertSql())
      .bind(
        ...auditParams({
          id: input.auditId,
          at: input.sealedAt,
          event: "sealed",
          ipPrefix: input.auditIpPrefix,
          detail: input.auditDetail,
        }),
      ),
    db.prepare("DELETE FROM admin_sessions;"),
  ]);
}

/** Standalone audit write (login/signout paths, outside any batch). */
export async function writeAudit(db: D1Database, audit: AuditWrite): Promise<void> {
  await db.prepare(auditInsertSql()).bind(...auditParams(audit)).run();
}

/** Read a session row by id hash (SHA-256 of the cookie secret). */
export async function readSession(
  db: D1Database,
  idHash: Uint8Array,
): Promise<AdminSessionRow | null> {
  const row = await db
    .prepare(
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
  db: D1Database,
  idHash: Uint8Array,
  createdAt: number,
  idleExpiresAt: number,
  absoluteExpiresAt: number,
  ipPrefix: string | null,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO admin_sessions (id_hash, created_at, last_seen_at, idle_expires_at, " +
        "absolute_expires_at, ip_prefix) VALUES (?1, ?2, ?2, ?3, ?4, ?5);",
    )
    .bind(idHash, createdAt, idleExpiresAt, absoluteExpiresAt, ipPrefix)
    .run();
}

/** Delete one session (sign-out). */
export async function deleteSession(db: D1Database, idHash: Uint8Array): Promise<void> {
  await db.prepare("DELETE FROM admin_sessions WHERE id_hash = ?1;").bind(idHash).run();
}

/**
 * Slide the idle timer (keepalive, A-3): moves only `idle_expires_at`,
 * capped by the caller at `absolute_expires_at`, and only while the session
 * is still live. Returns true when the row moved.
 */
export async function slideSessionIdle(
  db: D1Database,
  idHash: Uint8Array,
  lastSeenAt: number,
  idleExpiresAt: number,
  nowUs: number,
): Promise<boolean> {
  const res = await db
    .prepare(
      "UPDATE admin_sessions SET last_seen_at = ?1, idle_expires_at = ?2 " +
        "WHERE id_hash = ?3 AND idle_expires_at > ?4 AND absolute_expires_at > ?4;",
    )
    .bind(lastSeenAt, idleExpiresAt, idHash, nowUs)
    .run();
  return (res.meta.changes ?? 0) > 0;
}

/** Read a Tier 2 counter row by HMAC row key (null when absent). */
export async function readCounter(
  db: D1Database,
  key: Uint8Array,
): Promise<ThrottleCounterRow | null> {
  const row = await db
    .prepare("SELECT window_start, count, delay_until FROM rate_counters WHERE key = ?1;")
    .bind(key)
    .first<{ window_start: number; count: number; delay_until: number | null }>();
  if (!row) return null;
  return { windowStart: row.window_start, count: row.count, delayUntil: row.delay_until };
}

/** Upsert a Tier 2 counter row. */
export async function writeCounter(
  db: D1Database,
  key: Uint8Array,
  windowStart: number,
  count: number,
  delayUntil: number | null,
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO rate_counters (key, window_start, count, delay_until) " +
        "VALUES (?1, ?2, ?3, ?4) ON CONFLICT (key) DO UPDATE SET " +
        "window_start = ?2, count = ?3, delay_until = ?4;",
    )
    .bind(key, windowStart, count, delayUntil)
    .run();
}

/** Clear a Tier 2 counter row (successful login clears the per-prefix row). */
export async function deleteCounter(db: D1Database, key: Uint8Array): Promise<void> {
  await db.prepare("DELETE FROM rate_counters WHERE key = ?1;").bind(key).run();
}
