// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deterministic synthetic fixture generator for migration tests (MT-1..MT-6).
 *
 * Synthetic data only: every value is derived from a fixed seed with a tiny
 * PRNG. Nothing here is a real credential, key, or user record, and nothing
 * may ever be replaced with one. The output must be byte-stable for a given
 * fixture version: MT-3 asserts each committed fixture file matches what
 * this generator emits for that version, so changing any value requires
 * committing the regenerated fixture in the same PR (and MT-2 treats that
 * as a new fixture).
 *
 * Version history: generator v1 emits the 0001/0002 bytes (the 0002 table
 * ships empty, so v0002 is byte-identical to v0001); generator v2 adds the
 * 0003 M2 columns (users kdf_legacy/mfa_epoch, device family/remember
 * fields, rate_counters expires_at) and the ciphers/folders tables. The v1
 * code path is frozen: v0001.sql and v0002.sql must regenerate byte-identical
 * forever (the MT-4 parity test pins this). Generator v3 adds the 0004
 * files, Sends and session-class MFA state after the frozen v2 stream.
 * Generator v4 adds the 0005 organization files after the frozen v3 stream.
 *
 * R-1 seeding boundary (A3 section 7.1, migration 0003): no deployed build
 * (routes, admin, generator) may create 2FA provider rows. Provider rows are
 * seedable ONLY in the test harness, through seedTwoFactorForTest() below.
 * The default fixture for every version contains no `twofactor` table, the
 * secret-inventory lint fails CI if anything under apps/server/src references
 * that helper or test/migrations, and the MT-2 R-1 test pins both halves.
 *
 * Kept free of non-erasable TypeScript (no enums, namespaces, or parameter
 * properties) so the offline regen script (`scripts/migrations.mjs`) can
 * import it with plain Node type-stripping.
 */

export const FIXTURE_GENERATOR_VERSION = 4;

/** Generator version that emits each fixture version's bytes (v1 path frozen). */
export const FIXTURE_GENERATOR_VERSIONS_BY_VERSION: Record<string, number> = {
  "0001": 1,
  "0002": 1,
  "0003": 2,
  "0004": 3,
  "0005": 4,
  // 0006 adds an empty audit envelope and a migration-seeded singleton only.
  "0006": 4,
};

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
  // Migration 0003 (M2): every new ciphertext or secret column registers
  // here, so MT-3 compares it across later migrations byte-identical.
  "ciphers.name",
  "ciphers.notes",
  "ciphers.data",
  "ciphers.fields",
  "ciphers.password_history",
  "ciphers.key",
  "folders.name",
  "refresh_records.token_hash",
  "one_shot_tokens.token_hash",
  "short_code_challenges.code_hash",
  "auth_requests.access_code_hash",
  "auth_requests.enc_key",
  "auth_requests.master_password_hash",
  "twofactor.secret_aead",
  "twofactor.recovery_code_hash",
  "success_markers.key",
  "mail_outbox.token_hash",
  // Migration 0004: opaque file/Send metadata and session comparison state.
  "attachments.file_name",
  "attachments.akey",
  "attachments.content_sha256",
  "sends.name",
  "sends.notes",
  "sends.data",
  "sends.akey",
  "sends.password_hash",
  "sends.password_salt",
  "sends.content_sha256",
  "webauthn_challenges.challenge",
  "webauthn_challenges.library_state",
  "duo_states.state_hash",
  "duo_states.nonce_hash",
  "user_verification_tokens.token_hash",
  // Migration 0005: organization key material and names. Fixture values are
  // opaque PRNG bytes; membership keys carry a type-3 label only (storage
  // corpus), they are not decryptable vectors.
  "organizations.public_key",
  "organizations.private_key_wrapped",
  "memberships.akey",
  "memberships.reset_password_key",
  "collections.name",
  "org_api_keys.api_key_wrapped",
];

/** Migrations whose documented purpose is to transform crypto material. */
export const CRYPTO_MIGRATION_ALLOWLIST: string[] = [];

/**
 * Columns that look secret by name (see SENSITIVE_NAME_RULES in the MT-3
 * completeness test) but are explicitly reviewed as non-secret, in
 * `table.column` form. A later migration that adds a ciphertext column must
 * either register it in ENCRYPTED_COLUMNS or justify an entry here, or the
 * MT-3 completeness test goes red.
 *
 * - `config_overrides.key` matches the `key`-exact name rule but is a
 *   settings key name (A1 section 2.2: `config.json` equivalent), never
 *   secret material. Its `value` column is admin-editable settings, never
 *   secrets in clear by the same section.
 */
// twofactor.data is public provider metadata under the M2 compatibility minute.
export const ENCRYPTED_COLUMN_EXCLUSIONS: string[] = [
  "config_overrides.key",
  "twofactor.data",
  "org_policies.data", // ADR-002 policy configuration JSON, not vault ciphertext.
];

const T = (minutes: number): number => FIXTURE_BASE_US + minutes * 60_000_000;

/**
 * Fixture tables for one schema version. "0001" and "0002" return the frozen
 * v1 bytes; "0003" extends them with the M2 columns and tables. Unknown
 * versions throw (fail-closed: no silent fallback to another version).
 */
export function generateFixtureTables(version: string): FixtureTable[] {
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

  // The v1 path below is frozen: v0001.sql and v0002.sql regenerate from
  // exactly these draws, in this order. v0003 extras draw after it.
  const tables: FixtureTable[] = [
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

  if (version === "0001" || version === "0002") return tables;
  if (version !== "0003" && version !== "0004" && version !== "0005" && version !== "0006") {
    throw new Error(`unknown fixture version: ${version}`);
  }

  // v0003 extras: drawn after the frozen v1 stream, so v1 bytes never move.
  const family1 = hexBytes(rand, 8);
  const cipher1 = uuidLike(rand, 10);
  const cipher2 = uuidLike(rand, 11);
  const folder1 = uuidLike(rand, 12);
  const folder2 = uuidLike(rand, 13);
  const cipherName1 = opaqueText(rand, "enc");
  const cipherNotes1 = opaqueText(rand, "enc");
  const cipherData1 = opaqueText(rand, "enc");
  const cipherKey1 = opaqueText(rand, "enckey");
  const cipherName2 = opaqueText(rand, "enc");
  const cipherNotes2 = opaqueText(rand, "enc");
  const cipherData2 = opaqueText(rand, "enc");
  const folderName1 = opaqueText(rand, "enc");
  const folderName2 = opaqueText(rand, "enc");

  const users = mustFind(tables, "users");
  users.columns.push("kdf_legacy", "mfa_epoch");
  users.rows[0]?.push(0, 0);
  users.rows[1]?.push(null, 0);

  const devices = mustFind(tables, "devices");
  devices.columns.push("family", "pruned_through", "remember_epoch", "remember_expires_at");
  devices.rows[0]?.push(family1, 0, 0, T(30 * 24 * 60));
  devices.rows[1]?.push(null, null, null, null);

  const counters = mustFind(tables, "rate_counters");
  counters.columns.push("expires_at");
  counters.rows[0]?.push(null);
  counters.rows[1]?.push(null);

  tables.push(
    {
      name: "ciphers",
      columns: [
        "id",
        "user_id",
        "organization_id",
        "type",
        "name",
        "notes",
        "data",
        "fields",
        "password_history",
        "key",
        "reprompt",
        "encrypted_for",
        "deleted_at",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          cipher1,
          user1,
          null,
          1,
          cipherName1,
          cipherNotes1,
          cipherData1,
          null,
          null,
          cipherKey1,
          0,
          null,
          null,
          T(12),
          T(12),
        ],
        [
          cipher2,
          user1,
          null,
          2,
          cipherName2,
          cipherNotes2,
          cipherData2,
          null,
          null,
          null,
          0,
          null,
          T(20),
          T(12),
          T(20),
        ],
      ],
    },
    {
      name: "folders",
      columns: ["id", "user_id", "name", "created_at", "updated_at"],
      rows: [
        [folder1, user1, folderName1, T(11), T(11)],
        [folder2, user1, folderName2, T(11), T(11)],
      ],
    },
  );
  if (version === "0003") return tables;

  // v0004 draws only after the frozen v2 stream. Values are opaque synthetic
  // bytes, not real ciphertext, hashes or usable credentials (MT-4 stays wired).
  const attachment1 = uuidLike(rand, 14);
  const attachment2 = uuidLike(rand, 15);
  const send1 = uuidLike(rand, 16);
  const send2 = uuidLike(rand, 17);
  const sendFile = uuidLike(rand, 18);
  const deviceId = String(devices.rows[0]?.[1]);
  tables.push(
    {
      name: "attachments",
      columns: [
        "id",
        "cipher_id",
        "file_name",
        "akey",
        "declared_size",
        "size",
        "status",
        "r2_key",
        "content_sha256",
        "pending_expires_at",
        "created_at",
      ],
      rows: [
        [
          attachment1,
          cipher1,
          opaqueText(rand, "enc"),
          opaqueText(rand, "enckey"),
          128,
          128,
          "available",
          `att/${cipher1}/${attachment1}`,
          rawBytes(rand, 32),
          T(30),
          T(12),
        ],
        [
          attachment2,
          cipher1,
          opaqueText(rand, "enc"),
          opaqueText(rand, "enckey"),
          256,
          null,
          "pending",
          `att/${cipher1}/${attachment2}`,
          null,
          T(30),
          T(12),
        ],
      ],
    },
    {
      name: "sends",
      columns: [
        "id",
        "user_id",
        "type",
        "name",
        "notes",
        "data",
        "akey",
        "password_hash",
        "password_salt",
        "password_iter",
        "max_access_count",
        "access_count",
        "deletion_at",
        "expiration_at",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          send1,
          user1,
          0,
          opaqueText(rand, "enc"),
          opaqueText(rand, "enc"),
          opaqueText(rand, "enc"),
          opaqueText(rand, "enckey"),
          rawBytes(rand, 32),
          rawBytes(rand, 64),
          100000,
          5,
          2,
          T(1440),
          T(720),
          T(12),
          T(12),
        ],
      ],
    },
    {
      name: "sends",
      columns: [
        "id",
        "user_id",
        "type",
        "name",
        "data",
        "akey",
        "file_id",
        "declared_file_size",
        "file_size",
        "file_status",
        "r2_key",
        "content_sha256",
        "pending_expires_at",
        "deletion_at",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          send2,
          user1,
          1,
          opaqueText(rand, "enc"),
          opaqueText(rand, "enc"),
          opaqueText(rand, "enckey"),
          sendFile,
          512,
          512,
          "available",
          `send/${send2}/${sendFile}`,
          rawBytes(rand, 32),
          T(30),
          T(1440),
          T(12),
          T(12),
        ],
      ],
    },
    {
      name: "short_code_challenges",
      columns: [
        "challenge_id",
        "purpose",
        "user_id",
        "subject",
        "code_hash",
        "kid",
        "attempts",
        "created_at",
        "expires_at",
        "consumed_at",
        "invalidated_at",
      ],
      rows: [
        [
          uuidLike(rand, 19),
          "email-2fa-login:v1",
          user1,
          null,
          rawBytes(rand, 32),
          wrapKid,
          0,
          T(10),
          T(20),
          null,
          null,
        ],
        [
          uuidLike(rand, 20),
          "email-2fa-enrol:v1",
          user1,
          "fixture-mfa@example.test",
          rawBytes(rand, 32),
          wrapKid,
          1,
          T(10),
          T(20),
          null,
          T(11),
        ],
      ],
    },
    {
      name: "webauthn_challenges",
      columns: [
        "challenge_id",
        "user_id",
        "kind",
        "challenge",
        "library_state",
        "expires_at",
        "consumed_at",
      ],
      rows: [[uuidLike(rand, 21), user1, "register", hexBytes(rand, 32), null, T(15), null]],
    },
    {
      name: "duo_states",
      columns: [
        "state_hash",
        "nonce_hash",
        "user_id",
        "device_identifier",
        "expires_at",
        "consumed_at",
      ],
      rows: [
        [rawBytes(rand, 32), rawBytes(rand, 32), user1, "fixture-pending-device", T(15), null],
      ],
    },
    {
      name: "user_verification_tokens",
      columns: ["token_hash", "user_id", "device_id", "purpose", "expires_at"],
      rows: [[rawBytes(rand, 32), user1, deviceId, "2fa-manage", T(20)]],
    },
    {
      name: "delayed_object_deletions",
      columns: ["r2_key", "trash_key", "delete_after", "created_at"],
      rows: [
        [
          "att/fixture-deleted/fixture-object",
          "trash/att/fixture-deleted/fixture-object",
          T(30 * 1440),
          T(10),
        ],
      ],
    },
  );
  if (version === "0004") return tables;

  // v0005 draws only after the frozen v3 stream. Opaque synthetic values; the
  // type-3-labelled membership keys are storage-shape corpus, not vectors.
  const orgA = uuidLike(rand, 22);
  const orgB = uuidLike(rand, 23);
  const mAOwner = uuidLike(rand, 24);
  const mAAccepted = uuidLike(rand, 25);
  const mAInvited = uuidLike(rand, 26);
  const mBAdmin = uuidLike(rand, 27);
  const mBRevoked = uuidLike(rand, 28);
  const colA1 = uuidLike(rand, 29);
  const colA2 = uuidLike(rand, 30);
  const colB1 = uuidLike(rand, 31);
  const grpA1 = uuidLike(rand, 32);
  const grpA2 = uuidLike(rand, 33);
  const grpB1 = uuidLike(rand, 34);
  const orgCipherA = uuidLike(rand, 35);
  const orgCipherB = uuidLike(rand, 36);
  const policyA1 = uuidLike(rand, 37);
  const policyA2 = uuidLike(rand, 38);
  const policyB1 = uuidLike(rand, 39);
  const user1Id = String(users.rows[0]?.[0]);
  const user2Id = String(users.rows[1]?.[0]);
  tables.push(
    {
      name: "organizations",
      columns: [
        "id",
        "name",
        "billing_email",
        "public_key",
        "private_key_wrapped",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          orgA,
          "Fixture Org Alpha",
          "fixture-billing-alpha@example.test",
          opaqueText(rand, "pub"),
          opaqueText(rand, "priv"),
          T(40),
          T(41),
        ],
        [orgB, "Fixture Org Beta", null, null, null, T(42), T(42)],
      ],
    },
    {
      name: "org_api_keys",
      columns: ["organization_id", "type", "api_key_wrapped", "revision"],
      rows: [
        [orgA, 0, opaqueText(rand, "orgapikey"), 0],
        [orgA, 1, opaqueText(rand, "orgapikey"), 3],
        [orgB, 0, opaqueText(rand, "orgapikey"), 1],
      ],
    },
    {
      name: "memberships",
      columns: [
        "id",
        "organization_id",
        "user_id",
        "email",
        "akey",
        "status",
        "type",
        "access_all",
        "permissions",
        "reset_password_key",
        "external_id",
        "invited_by_email",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          mAOwner,
          orgA,
          user1Id,
          "fixture-alice@example.test",
          opaqueText(rand, "3"),
          2,
          0,
          1,
          null,
          opaqueText(rand, "3"),
          "fixture-ext-owner",
          null,
          T(40),
          T(41),
        ],
        [
          mAAccepted,
          orgA,
          user2Id,
          "fixture-invited@example.test",
          null,
          1,
          2,
          0,
          null,
          null,
          null,
          "fixture-alice@example.test",
          T(43),
          T(44),
        ],
        [
          mAInvited,
          orgA,
          null,
          "fixture-pending@example.test",
          null,
          0,
          3,
          0,
          '{"fixture":true}',
          null,
          null,
          "fixture-alice@example.test",
          T(45),
          T(45),
        ],
        [
          mBAdmin,
          orgB,
          user1Id,
          "fixture-alice@example.test",
          opaqueText(rand, "3"),
          2,
          1,
          0,
          null,
          null,
          null,
          null,
          T(42),
          T(46),
        ],
        [
          mBRevoked,
          orgB,
          user2Id,
          "fixture-invited@example.test",
          opaqueText(rand, "3"),
          -1,
          4,
          0,
          '{"fixture":"custom"}',
          opaqueText(rand, "3"),
          null,
          "fixture-alice@example.test",
          T(43),
          T(47),
        ],
      ],
    },
    {
      name: "collections",
      columns: ["id", "organization_id", "name", "external_id", "created_at", "updated_at"],
      rows: [
        [colA1, orgA, opaqueText(rand, "enc"), "fixture-ext-collection", T(48), T(48)],
        [colA2, orgA, opaqueText(rand, "enc"), null, T(48), T(49)],
        [colB1, orgB, opaqueText(rand, "enc"), null, T(48), T(48)],
      ],
    },
    {
      name: "groups",
      columns: [
        "id",
        "organization_id",
        "name",
        "access_all",
        "external_id",
        "created_at",
        "updated_at",
      ],
      rows: [
        [grpA1, orgA, "Fixture Group One", 0, "fixture-ext-group", T(48), T(48)],
        [grpA2, orgA, "Fixture Group Two", 1, null, T(48), T(49)],
        [grpB1, orgB, "Fixture Group Three", 0, null, T(48), T(48)],
      ],
    },
    {
      name: "collections_users",
      columns: [
        "organization_id",
        "collection_id",
        "membership_id",
        "read_only",
        "hide_passwords",
        "manage",
      ],
      rows: [
        [orgA, colA1, mAOwner, 0, 0, 1],
        [orgA, colA1, mAAccepted, 1, 1, 0],
        [orgB, colB1, mBAdmin, 0, 0, 0],
      ],
    },
    {
      name: "groups_users",
      columns: ["organization_id", "group_id", "membership_id"],
      rows: [
        [orgA, grpA1, mAOwner],
        [orgA, grpA1, mAAccepted],
        [orgB, grpB1, mBAdmin],
      ],
    },
    {
      name: "collections_groups",
      columns: [
        "organization_id",
        "collection_id",
        "group_id",
        "read_only",
        "hide_passwords",
        "manage",
      ],
      rows: [
        [orgA, colA1, grpA1, 0, 0, 0],
        [orgA, colA2, grpA1, 1, 1, 0],
        [orgB, colB1, grpB1, 0, 0, 1],
      ],
    },
    {
      // Second ciphers entry: organization-owned rows (user_id NULL, XOR owner).
      // Callers aggregating row counts must sum entries sharing a name.
      name: "ciphers",
      columns: [
        "id",
        "user_id",
        "organization_id",
        "type",
        "name",
        "notes",
        "data",
        "fields",
        "password_history",
        "key",
        "reprompt",
        "encrypted_for",
        "deleted_at",
        "created_at",
        "updated_at",
      ],
      rows: [
        [
          orgCipherA,
          null,
          orgA,
          1,
          opaqueText(rand, "enc"),
          opaqueText(rand, "enc"),
          opaqueText(rand, "enc"),
          null,
          null,
          opaqueText(rand, "enckey"),
          0,
          null,
          null,
          T(50),
          T(50),
        ],
        [
          orgCipherB,
          null,
          orgB,
          2,
          opaqueText(rand, "enc"),
          null,
          opaqueText(rand, "enc"),
          null,
          null,
          null,
          0,
          null,
          null,
          T(50),
          T(51),
        ],
      ],
    },
    {
      name: "ciphers_collections",
      columns: ["organization_id", "cipher_id", "collection_id"],
      rows: [
        [orgA, orgCipherA, colA1],
        [orgA, orgCipherA, colA2],
        [orgB, orgCipherB, colB1],
      ],
    },
    {
      name: "org_policies",
      columns: ["id", "organization_id", "type", "enabled", "data", "updated_at"],
      rows: [
        [policyA1, orgA, 1, 1, '{"fixture":"policy-a1"}', T(52)],
        [policyA2, orgA, 2, 0, null, T(52)],
        [policyB1, orgB, 1, 1, null, T(53)],
      ],
    },
    {
      // Historical identifiers, deliberately not relations: the last row
      // names ids that exist nowhere in the fixture.
      name: "events",
      columns: [
        "id",
        "type",
        "user_id",
        "organization_id",
        "cipher_id",
        "collection_id",
        "group_id",
        "membership_id",
        "acting_user_id",
        "policy_id",
        "device_type",
        "ip_address",
        "date_at",
      ],
      rows: [
        [
          uuidLike(rand, 40),
          1000,
          user1Id,
          null,
          null,
          null,
          null,
          null,
          null,
          null,
          1,
          "198.51.100.7",
          T(54),
        ],
        [
          uuidLike(rand, 41),
          1500,
          user2Id,
          orgA,
          orgCipherA,
          colA1,
          grpA1,
          mAAccepted,
          user1Id,
          policyA1,
          0,
          "198.51.100.8",
          T(55),
        ],
        [
          uuidLike(rand, 42),
          1600,
          null,
          uuidLike(rand, 43),
          uuidLike(rand, 44),
          uuidLike(rand, 45),
          uuidLike(rand, 46),
          uuidLike(rand, 47),
          null,
          uuidLike(rand, 48),
          null,
          null,
          T(56),
        ],
      ],
    },
    {
      // AZ-D17 policy-revocation mail, synthetic purpose only (no renderer).
      name: "mail_outbox",
      columns: ["id", "purpose", "recipient", "user_id", "token_hash", "created_at", "sent_at"],
      rows: [
        [
          uuidLike(rand, 49),
          "fixture-policy-revoked",
          "fixture-invited@example.test",
          user2Id,
          null,
          T(47),
          null,
        ],
      ],
    },
  );
  return tables;
}

function mustFind(tables: FixtureTable[], name: string): FixtureTable {
  const found = tables.find((t) => t.name === name);
  if (!found) throw new Error(`fixture has no ${name} table to extend`);
  return found;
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

/**
 * Renders one version's fixture as one SQL script, FK order, byte-stable.
 * Unknown versions throw (fail-closed); the regen script maps versions.
 */
export function generateFixtureSql(version: string): string {
  const tables = generateFixtureTables(version);
  const gen = FIXTURE_GENERATOR_VERSIONS_BY_VERSION[version] ?? "?";
  const lines: string[] = [
    "-- SPDX-License-Identifier: AGPL-3.0-or-later",
    `-- Synthetic fixture, generator v${String(gen)}, seed ${FIXTURE_SEED}.`,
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

/**
 * R-1 harness-only 2FA seeder (A3 section 7.1): inserts one enabled provider
 * row for a harness user. This is the ONLY sanctioned way to create provider
 * rows outside product code, and it lives in the test tree precisely so no
 * deployed build can import it — the secret-inventory lint fails CI if
 * anything under apps/server/src references this helper or test/migrations.
 */
export async function seedTwoFactorForTest(
  db: D1Database,
  userId: string,
  type = 0,
): Promise<void> {
  const rand = prng(FIXTURE_SEED ^ 0x2fa);
  const columns = await db.prepare("PRAGMA table_info(twofactor);").all<{ name: string }>();
  if (!columns.results.some((c) => c.name === "secret_aead")) {
    // Frozen M2 harness representation; migration must preserve it untouched.
    await db
      .prepare(
        "INSERT INTO twofactor (user_id, type, enabled, data, kek_kid, last_used, updated_at) VALUES (?1, ?2, 1, ?3, ?4, NULL, ?5);",
      )
      .bind(userId, type, opaqueText(rand, "mfa"), hexBytes(rand, 8), FIXTURE_BASE_US)
      .run();
    return;
  }
  const protectsSecret = [0, 2, 8].includes(type);
  await db
    .prepare(
      "INSERT INTO twofactor (user_id, type, enabled, data, kek_kid, last_used, updated_at, id, secret_aead, recovery_code_hash) VALUES (?1, ?2, 1, ?3, ?4, NULL, ?5, ?6, ?7, ?8);",
    )
    .bind(
      userId,
      type,
      "{}",
      protectsSecret ? hexBytes(rand, 8) : null,
      FIXTURE_BASE_US,
      crypto.randomUUID(),
      protectsSecret ? opaqueText(rand, "mfa") : null,
      type === 8 ? rawBytes(rand, 32) : null,
    )
    .run();
}
