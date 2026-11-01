// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deterministic synthetic fixture generator for migration tests (MT-1..MT-6).
 *
 * Synthetic data only: every value is derived from a fixed seed with a tiny
 * PRNG. Nothing here is a real credential, key, or user record, and nothing
 * may ever be replaced with one. The output must be byte-stable for a given
 * generator version: MT-3 asserts the committed fixture file matches this
 * generator exactly, so changing any value requires committing the regenerated
 * fixture in the same PR (and MT-2 treats that as a new fixture).
 *
 * Kept free of non-erasable TypeScript (no enums, namespaces, or parameter
 * properties) so the offline regen script (`scripts/migrations.mjs`) can
 * import it with plain Node type-stripping.
 */

export const FIXTURE_GENERATOR_VERSION = 1;

/** Fixed seed: output stability is a tested property, not an accident. */
export const FIXTURE_SEED = 20261101;

/** Fixed microsecond base (~2026-11-01T00:00:00Z). Never `now()`. */
export const FIXTURE_BASE_US = 1793491200000000;

export interface FixtureTable {
  name: string;
  /** INSERT column order. */
  columns: string[];
  /** One value per column; Uint8Array renders as X'..', null as NULL. */
  rows: Array<Array<string | number | Uint8Array | null>>;
}

/** Tiny deterministic PRNG (mulberry32). Not crypto: fixtures only. */
export function prng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hexBytes(rand: () => number, n: number): string {
  let out = "";
  for (let i = 0; i < n; i += 1) {
    out += Math.floor(rand() * 256)
      .toString(16)
      .padStart(2, "0");
  }
  return out;
}

/** Deterministic bytes for BLOB columns (STRICT tables reject TEXT here). */
function rawBytes(rand: () => number, n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) out[i] = Math.floor(rand() * 256);
  return out;
}

function opaqueText(rand: () => number, prefix: string, bytes = 48): string {
  const raw: number[] = [];
  for (let i = 0; i < bytes; i += 1) raw.push(Math.floor(rand() * 256));
  // Node and workerd both provide Buffer/btoa differently; build base64 by hand.
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let bits = 0;
  let acc = 0;
  let out = "";
  for (const b of raw) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += chars[(acc >>> bits) & 63];
    }
  }
  if (bits > 0) out += chars[(acc << (6 - bits)) & 63];
  while (out.length % 4 !== 0) out += "=";
  return `${prefix}.${out}`;
}

function uuidLike(rand: () => number, tag: number): string {
  const h = hexBytes(rand, 16);
  const t = tag.toString(16).padStart(2, "0");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 30)}${t}`;
}

/**
 * Encrypted/secret columns that must be byte-identical before and after every
 * migration, unless the migration is an explicitly reviewed crypto migration
 * (allow-listed in `CRYPTO_MIGRATION_ALLOWLIST`). Registry form:
 * `table.column`.
 */
export const ENCRYPTED_COLUMNS: string[] = [
  "users.akey",
  "users.public_key",
  "users.private_key_wrapped",
  "users.verifier_hash",
  "users.verifier_salt",
  "users.api_key_wrapped",
  "devices.refresh_token_hash",
  "devices.twofactor_remember_hash",
  "devices.push_token",
  "server_keys.public_jwk",
  "server_keys.private_wrapped",
  "admin_state.admin_verifier_hash",
  "admin_state.admin_verifier_salt",
  "admin_state.setup_token_gen",
  "admin_sessions.id_hash",
  "rate_counters.key",
  "backups.manifest_sha256",
];

/** Migrations whose documented purpose is to transform crypto material. */
export const CRYPTO_MIGRATION_ALLOWLIST: string[] = [];

/**
 * Columns that look secret by name (see SENSITIVE_NAME_RULES in the MT-3
 * completeness test) but are explicitly reviewed as non-secret, in
 * `table.column` form. Empty in v0: every sensitive-looking column is in
 * ENCRYPTED_COLUMNS. A later migration that adds a ciphertext column must
 * either register it in ENCRYPTED_COLUMNS or justify an entry here, or the
 * MT-3 completeness test goes red.
 */
export const ENCRYPTED_COLUMN_EXCLUSIONS: string[] = [];

const T = (minutes: number): number => FIXTURE_BASE_US + minutes * 60_000_000;

export function generateFixtureTables(): FixtureTable[] {
  const rand = prng(FIXTURE_SEED);

  const user1 = uuidLike(rand, 1);
  const user2 = uuidLike(rand, 2);
  const stamp1 = uuidLike(rand, 3);
  const stampOld = uuidLike(rand, 4);

  const verifierBytes1 = rawBytes(rand, 32);
  const apiKey1 = opaqueText(rand, "akey");
  const userKey1 = opaqueText(rand, "userkey");
  const privWrapped1 = opaqueText(rand, "priv");
  const pub1 = opaqueText(rand, "pub");

  const refreshHash1 = rawBytes(rand, 32);
  const rememberHash1 = rawBytes(rand, 32);
  const pushToken1 = opaqueText(rand, "push", 32);

  const op1 = uuidLike(rand, 5);
  const backup1 = uuidLike(rand, 6);
  const installId = uuidLike(rand, 7);
  const keyKidActive = hexBytes(rand, 8);
  const keyKidRetired = hexBytes(rand, 8);
  const wrapKid = hexBytes(rand, 8);
  const sessionHash = rawBytes(rand, 32);
  const throttleKey1 = rawBytes(rand, 32);
  const throttleKey2 = rawBytes(rand, 32);
  const setupGen = hexBytes(rand, 32);
  const adminSalt = rawBytes(rand, 32);
  const adminHash = rawBytes(rand, 32);
  const manifest = hexBytes(rand, 32);
  const serverPriv1 = opaqueText(rand, "srvpriv");
  const serverPub1 = opaqueText(rand, "srvpub");
  const serverPriv2 = opaqueText(rand, "srvpriv");
  const serverPub2 = opaqueText(rand, "srvpub");

  return [
    {
      name: "users",
      columns: [
        "id",
        "email",
        "email_verified",
        "name",
        "enabled",
        "status",
        "verifier_hash",
        "verifier_salt",
        "verifier_iterations",
        "verifier_alg",
        "kdf_type",
        "kdf_iterations",
        "kdf_memory",
        "kdf_parallelism",
        "akey",
        "key_id",
        "public_key",
        "private_key_wrapped",
        "security_stamp",
        "revision_ms",
        "api_key_wrapped",
        "password_hint",
        "avatar_color",
        "equivalent_domains",
        "excluded_global_domains",
        "created_at",
        "updated_at",
        "last_active_at",
      ],
      rows: [
        [
          user1,
          "fixture-alice@example.test",
          1,
          "Fixture Alice",
          1,
          "enabled",
          verifierBytes1,
          verifierBytes1,
          600000,
          "pbkdf2-sha256",
          0,
          600000,
          null,
          null,
          userKey1,
          "0123456789abcdef0123456789abcdef",
          pub1,
          privWrapped1,
          stamp1,
          1793491200000,
          apiKey1,
          null,
          "#4a90d9",
          null,
          null,
          T(0),
          T(10),
          T(10),
        ],
        [
          user2,
          "fixture-invited@example.test",
          0,
          null,
          1,
          "invited",
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          0,
          null,
          null,
          null,
          null,
          null,
          T(0),
          T(0),
          null,
        ],
      ],
    },
    {
      name: "user_stamp_exceptions",
      columns: ["user_id", "old_stamp", "routes", "expires_at"],
      rows: [[user1, stampOld, '["post_rotatekey"]', T(2 * 24 * 60)]],
    },
    {
      name: "devices",
      columns: [
        "user_id",
        "identifier",
        "name",
        "type",
        "refresh_token_hash",
        "push_uuid",
        "push_token",
        "twofactor_remember_hash",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          user1,
          uuidLike(rand, 8),
          "Fixture Laptop",
          1,
          refreshHash1,
          null,
          pushToken1,
          rememberHash1,
          T(1),
          T(10),
        ],
        [user1, uuidLike(rand, 9), "Fixture Phone", 0, null, null, null, null, T(5), T(5)],
      ],
    },
    {
      name: "ops",
      columns: ["op_id", "kind", "user_id", "stamp_at_start", "status", "created_at", "expires_at"],
      rows: [[op1, "key_rotation", user1, stamp1, "staging", T(10), T(70)]],
    },
    {
      name: "backups",
      columns: [
        "id",
        "kind",
        "status",
        "attempt",
        "freeze_until",
        "manifest_sha256",
        "abort_reason",
        "started_at",
        "finished_at",
      ],
      rows: [[backup1, "manual", "sealed", 1, T(-60), manifest, null, T(-70), T(-60)]],
    },
    {
      name: "system_state",
      columns: [
        "id",
        "install_id",
        "schema_version",
        "write_freeze_until",
        "write_freeze_backup_id",
        "last_backup_at",
        "last_backup_status",
        "restore_state",
      ],
      rows: [[1, installId, 1, null, null, T(-60), "ok", "none"]],
    },
    {
      // The migration seeds (1, <now>); the fixture pins deterministic values.
      name: "__update_admin_state__",
      columns: [
        "setup_token_gen",
        "setup_fail_count",
        "setup_burned",
        "setup_last_fail_at",
        "admin_verifier_alg",
        "admin_verifier_iterations",
        "admin_verifier_salt",
        "admin_verifier_hash",
        "sealed_at",
        "updated_at",
      ],
      rows: [[setupGen, 2, 0, T(9), "pbkdf2-sha256", 600000, adminSalt, adminHash, null, T(10)]],
    },
    {
      name: "admin_sessions",
      columns: [
        "id_hash",
        "created_at",
        "last_seen_at",
        "idle_expires_at",
        "absolute_expires_at",
        "ip_prefix",
      ],
      rows: [[sessionHash, T(10), T(10), T(30), T(490), "198.51.100.0/24"]],
    },
    {
      name: "server_keys",
      columns: [
        "kid",
        "alg",
        "public_jwk",
        "private_wrapped",
        "wrap_kid",
        "created_at",
        "retired_at",
        "revoked_at",
      ],
      rows: [
        [keyKidActive, "RS256", serverPub1, serverPriv1, wrapKid, T(0), null, null],
        [keyKidRetired, "RS256", serverPub2, serverPriv2, wrapKid, T(-10080), T(-1440), null],
      ],
    },
    {
      name: "config_overrides",
      columns: ["key", "value", "updated_at"],
      rows: [
        ["events_days_retain", "365", T(0)],
        ["push_mode", "off", T(0)],
      ],
    },
    {
      name: "rate_counters",
      columns: ["key", "window_start", "count", "delay_until"],
      rows: [
        [throttleKey1, T(10), 2, null],
        [throttleKey2, T(10), 5, T(11)],
      ],
    },
  ];
}

function sqlLiteral(v: string | number | Uint8Array | null): string {
  if (v === null) return "NULL";
  if (typeof v === "number") return String(v);
  if (v instanceof Uint8Array) {
    let h = "";
    for (const b of v) h += b.toString(16).padStart(2, "0");
    return `X'${h}'`;
  }
  return `'${v.replace(/'/g, "''")}'`;
}

/** Renders the fixture as one SQL script, FK order, byte-stable. */
export function generateFixtureSql(): string {
  const tables = generateFixtureTables();
  const lines: string[] = [
    "-- SPDX-License-Identifier: AGPL-3.0-or-later",
    `-- Synthetic fixture, generator v${FIXTURE_GENERATOR_VERSION}, seed ${FIXTURE_SEED}.`,
    "-- Generated output only: never hand-edit, never add real data.",
    "-- Regenerate with: pnpm migrations:regen",
  ];
  for (const t of tables) {
    if (t.name === "__update_admin_state__") {
      const sets = t.columns.map((c, i) => `${c} = ${sqlLiteral(t.rows[0]?.[i] ?? null)}`);
      lines.push(`UPDATE admin_state SET ${sets.join(", ")} WHERE id = 1;`);
      continue;
    }
    for (const row of t.rows) {
      lines.push(
        `INSERT INTO ${t.name} (${t.columns.join(", ")}) VALUES (${row.map(sqlLiteral).join(", ")});`,
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

/**
 * Plaintext record for MT-4 (decrypt-after-migration) wiring. Every opaque
 * value above is PRNG output, so there is nothing to decrypt yet: this record
 * lets the MT-4 runner verify the vector plumbing end to end, and the first
 * released schema version replaces the PRNG record with real KDF vectors.
 */
export function plaintextRecord(): { generator: number; seed: number; decryptable: boolean } {
  return { generator: FIXTURE_GENERATOR_VERSION, seed: FIXTURE_SEED, decryptable: false };
}
