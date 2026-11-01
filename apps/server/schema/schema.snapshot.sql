-- SPDX-License-Identifier: AGPL-3.0-or-later
-- schema.snapshot.sql: pinned schema after applying every migration in order.
-- Do not hand-edit. Regenerate: pnpm migrations:regen
CREATE TABLE abort_guard ( x INTEGER CHECK (x = 0) ) STRICT;

CREATE TABLE admin_audit ( id TEXT PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL CHECK (event IN ('setup_failed', 'setup_disabled', 'sealed', 'login_failed', 'login_throttled', 'login_ok', 'signout', 'recover_armed')), ip_prefix TEXT NULL, detail TEXT NULL ) STRICT;

CREATE TABLE admin_sessions ( id_hash BLOB PRIMARY KEY, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, idle_expires_at INTEGER NOT NULL, absolute_expires_at INTEGER NOT NULL, ip_prefix TEXT NULL ) STRICT;

CREATE TABLE admin_state ( id INTEGER PRIMARY KEY, state TEXT NOT NULL DEFAULT 'unsealed' CHECK (state IN ('unsealed', 'sealed', 'recovering')), setup_token_gen TEXT NULL, setup_fail_count INTEGER NOT NULL DEFAULT 0 CHECK (setup_fail_count BETWEEN 0 AND 5), setup_burned INTEGER NOT NULL DEFAULT 0 CHECK (setup_burned IN (0, 1)), setup_last_fail_at INTEGER NULL, admin_verifier_alg TEXT NULL, admin_verifier_iterations INTEGER NULL, admin_verifier_salt BLOB NULL, admin_verifier_hash BLOB NULL, sealed_at INTEGER NULL, updated_at INTEGER NOT NULL, CHECK (id = 1), CHECK (state = 'unsealed' OR admin_verifier_hash IS NOT NULL) ) STRICT;

CREATE TABLE backups ( id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('scheduled', 'manual')), status TEXT NOT NULL CHECK (status IN ('running', 'sealed', 'signed', 'failed', 'aborted')), attempt INTEGER NOT NULL DEFAULT 1, freeze_until INTEGER NULL, manifest_sha256 TEXT NULL, abort_reason TEXT NULL, started_at INTEGER NOT NULL, finished_at INTEGER NULL ) STRICT;

CREATE TABLE config_overrides ( key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL ) STRICT;

CREATE TABLE devices ( user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, identifier TEXT NOT NULL, name TEXT NULL, type INTEGER NULL, refresh_token_hash BLOB NULL, push_uuid TEXT NULL, push_token TEXT NULL, twofactor_remember_hash BLOB NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, identifier) ) STRICT;

CREATE TABLE ops ( op_id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('import', 'key_rotation', 'purge', 'bulk_share')), user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, stamp_at_start TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('staging', 'flipped', 'aborted')), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE rate_counters ( key BLOB PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, delay_until INTEGER NULL ) STRICT;

CREATE TABLE server_keys ( kid TEXT PRIMARY KEY CHECK (length(kid) = 16 AND kid NOT GLOB '*[^0-9a-f]*'), alg TEXT NOT NULL CHECK (alg = 'RS256'), public_jwk TEXT NOT NULL, private_wrapped TEXT NOT NULL, wrap_kid TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NULL, revoked_at INTEGER NULL, CHECK (revoked_at IS NULL OR retired_at IS NOT NULL) ) STRICT;

CREATE TABLE system_state ( id INTEGER PRIMARY KEY, install_id TEXT NOT NULL, schema_version INTEGER NOT NULL DEFAULT 1, write_freeze_until INTEGER NULL, write_freeze_backup_id TEXT NULL, last_backup_at INTEGER NULL, last_backup_status TEXT NULL, restore_state TEXT NOT NULL DEFAULT 'none' CHECK (restore_state IN ('none', 'open', 'done')), CHECK (id = 1) ) STRICT;

CREATE TABLE user_stamp_exceptions ( user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, old_stamp TEXT NOT NULL, routes TEXT NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE users ( id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE CHECK (email = lower(email)), email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)), name TEXT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)), status TEXT NOT NULL DEFAULT 'enabled' CHECK (status IN ('invited', 'enabled')), verifier_hash BLOB NULL, verifier_salt BLOB NULL, verifier_iterations INTEGER NULL, verifier_alg TEXT NULL, kdf_type INTEGER NULL, kdf_iterations INTEGER NULL, kdf_memory INTEGER NULL, kdf_parallelism INTEGER NULL, akey TEXT NULL, key_id TEXT NULL CHECK (key_id IS NULL OR (length(key_id) = 32 AND key_id NOT GLOB '*[^0-9a-f]*')), public_key TEXT NULL, private_key_wrapped TEXT NULL, security_stamp TEXT NULL, revision_ms INTEGER NOT NULL DEFAULT 0, api_key_wrapped TEXT NULL, password_hint TEXT NULL, avatar_color TEXT NULL, equivalent_domains TEXT NULL, excluded_global_domains TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_active_at INTEGER NULL ) STRICT;

CREATE INDEX devices_refresh_token_hash ON devices (refresh_token_hash);

CREATE INDEX idx_admin_audit_at ON admin_audit (at);

CREATE UNIQUE INDEX server_keys_one_active ON server_keys (alg) WHERE retired_at IS NULL;
