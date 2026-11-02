-- SPDX-License-Identifier: AGPL-3.0-or-later
-- schema.snapshot.sql: pinned schema after applying every migration in order.
-- Do not hand-edit. Regenerate: pnpm migrations:regen
CREATE TABLE abort_guard ( x INTEGER CHECK (x = 0) ) STRICT;

CREATE TABLE admin_audit ( id TEXT PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL CHECK (event IN ('setup_failed', 'setup_disabled', 'sealed', 'login_failed', 'login_throttled', 'login_ok', 'signout', 'recover_armed')), ip_prefix TEXT NULL, detail TEXT NULL ) STRICT;

CREATE TABLE admin_sessions ( id_hash BLOB PRIMARY KEY, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, idle_expires_at INTEGER NOT NULL, absolute_expires_at INTEGER NOT NULL, ip_prefix TEXT NULL ) STRICT;

CREATE TABLE admin_state ( id INTEGER PRIMARY KEY, state TEXT NOT NULL DEFAULT 'unsealed' CHECK (state IN ('unsealed', 'sealed', 'recovering')), setup_token_gen TEXT NULL, setup_fail_count INTEGER NOT NULL DEFAULT 0 CHECK (setup_fail_count BETWEEN 0 AND 5), setup_burned INTEGER NOT NULL DEFAULT 0 CHECK (setup_burned IN (0, 1)), setup_last_fail_at INTEGER NULL, admin_verifier_alg TEXT NULL, admin_verifier_iterations INTEGER NULL, admin_verifier_salt BLOB NULL, admin_verifier_hash BLOB NULL, sealed_at INTEGER NULL, updated_at INTEGER NOT NULL, CHECK (id = 1), CHECK (state = 'unsealed' OR admin_verifier_hash IS NOT NULL) ) STRICT;

CREATE TABLE auth_requests ( id TEXT PRIMARY KEY, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, request_device_identifier TEXT NULL, device_type INTEGER NULL, request_ip TEXT NULL, public_key TEXT NOT NULL, access_code_hash BLOB NOT NULL, enc_key TEXT NULL, master_password_hash TEXT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')), response_device_id TEXT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, responded_at INTEGER NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE backups ( id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('scheduled', 'manual')), status TEXT NOT NULL CHECK (status IN ('running', 'sealed', 'signed', 'failed', 'aborted')), attempt INTEGER NOT NULL DEFAULT 1, freeze_until INTEGER NULL, manifest_sha256 TEXT NULL, abort_reason TEXT NULL, started_at INTEGER NOT NULL, finished_at INTEGER NULL ) STRICT;

CREATE TABLE ciphers ( id TEXT PRIMARY KEY, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, organization_id TEXT NULL, type INTEGER NOT NULL CHECK (type BETWEEN 1 AND 8), name TEXT NOT NULL, notes TEXT NULL, data TEXT NULL, fields TEXT NULL, password_history TEXT NULL, key TEXT NULL, reprompt INTEGER NOT NULL DEFAULT 0 CHECK (reprompt IN (0, 1)), encrypted_for TEXT NULL, deleted_at INTEGER NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, CHECK ((user_id IS NULL) <> (organization_id IS NULL)) ) STRICT;

CREATE TABLE config_overrides ( key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL ) STRICT;

CREATE TABLE devices ( user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, identifier TEXT NOT NULL, name TEXT NULL, type INTEGER NULL, refresh_token_hash BLOB NULL, push_uuid TEXT NULL, push_token TEXT NULL, twofactor_remember_hash BLOB NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, family TEXT NULL, pruned_through INTEGER NULL, remember_epoch INTEGER NULL, remember_expires_at INTEGER NULL, PRIMARY KEY (user_id, identifier) ) STRICT;

CREATE TABLE folders ( id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, name TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL ) STRICT;

CREATE TABLE mail_outbox ( id TEXT PRIMARY KEY, purpose TEXT NOT NULL, recipient TEXT NOT NULL, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, token_hash BLOB NULL, created_at INTEGER NOT NULL, sent_at INTEGER NULL ) STRICT;

CREATE TABLE one_shot_tokens ( token_hash BLOB PRIMARY KEY, purpose TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL ) STRICT;

CREATE TABLE ops ( op_id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('import', 'key_rotation', 'purge', 'bulk_share')), user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, stamp_at_start TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('staging', 'flipped', 'aborted')), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE rate_counters ( key BLOB PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, delay_until INTEGER NULL , expires_at INTEGER NULL) STRICT;

CREATE TABLE refresh_records ( user_id TEXT NOT NULL, device_identifier TEXT NOT NULL, family TEXT NOT NULL, generation INTEGER NOT NULL, token_hash BLOB NOT NULL, issued_at INTEGER NOT NULL, replaced_at INTEGER NULL, PRIMARY KEY (user_id, device_identifier, family, generation), FOREIGN KEY (user_id, device_identifier) REFERENCES devices (user_id, identifier) ON DELETE CASCADE ) STRICT;

CREATE TABLE reverify_counters ( user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, window_start INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, delay_until INTEGER NULL, expires_at INTEGER NULL ) STRICT;

CREATE TABLE server_keys ( kid TEXT PRIMARY KEY CHECK (length(kid) = 16 AND kid NOT GLOB '*[^0-9a-f]*'), alg TEXT NOT NULL CHECK (alg = 'RS256'), public_jwk TEXT NOT NULL, private_wrapped TEXT NOT NULL, wrap_kid TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NULL, revoked_at INTEGER NULL, CHECK (revoked_at IS NULL OR retired_at IS NOT NULL) ) STRICT;

CREATE TABLE short_code_challenges ( challenge_id TEXT PRIMARY KEY, purpose TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, subject TEXT NULL, code_hash BLOB NOT NULL, kid TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL ) STRICT;

CREATE TABLE success_markers ( key BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE system_state ( id INTEGER PRIMARY KEY, install_id TEXT NOT NULL, schema_version INTEGER NOT NULL DEFAULT 1, write_freeze_until INTEGER NULL, write_freeze_backup_id TEXT NULL, last_backup_at INTEGER NULL, last_backup_status TEXT NULL, restore_state TEXT NOT NULL DEFAULT 'none' CHECK (restore_state IN ('none', 'open', 'done')), CHECK (id = 1) ) STRICT;

CREATE TABLE twofactor ( user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, type INTEGER NOT NULL CHECK (type BETWEEN 0 AND 8), enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)), data TEXT NULL, kek_kid TEXT NULL, last_used INTEGER NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (user_id, type) ) STRICT;

CREATE TABLE user_stamp_exceptions ( user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, old_stamp TEXT NOT NULL, routes TEXT NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE users ( id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE CHECK (email = lower(email)), email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)), name TEXT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)), status TEXT NOT NULL DEFAULT 'enabled' CHECK (status IN ('invited', 'enabled')), verifier_hash BLOB NULL, verifier_salt BLOB NULL, verifier_iterations INTEGER NULL, verifier_alg TEXT NULL, kdf_type INTEGER NULL, kdf_iterations INTEGER NULL, kdf_memory INTEGER NULL, kdf_parallelism INTEGER NULL, akey TEXT NULL, key_id TEXT NULL CHECK (key_id IS NULL OR (length(key_id) = 32 AND key_id NOT GLOB '*[^0-9a-f]*')), public_key TEXT NULL, private_key_wrapped TEXT NULL, security_stamp TEXT NULL, revision_ms INTEGER NOT NULL DEFAULT 0, api_key_wrapped TEXT NULL, password_hint TEXT NULL, avatar_color TEXT NULL, equivalent_domains TEXT NULL, excluded_global_domains TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_active_at INTEGER NULL , kdf_legacy INTEGER NULL CHECK (kdf_legacy IS NULL OR kdf_legacy IN (0, 1)), mfa_epoch INTEGER NOT NULL DEFAULT 0) STRICT;

CREATE INDEX auth_requests_expires_at ON auth_requests (expires_at);

CREATE INDEX auth_requests_user_id ON auth_requests (user_id);

CREATE INDEX ciphers_organization_id ON ciphers (organization_id);

CREATE INDEX ciphers_user_id ON ciphers (user_id);

CREATE INDEX devices_refresh_token_hash ON devices (refresh_token_hash);

CREATE INDEX folders_user_id ON folders (user_id);

CREATE INDEX idx_admin_audit_at ON admin_audit (at);

CREATE INDEX mail_outbox_sent_at ON mail_outbox (sent_at);

CREATE INDEX one_shot_tokens_purpose_subject ON one_shot_tokens (purpose, subject);

CREATE INDEX one_shot_tokens_user_id ON one_shot_tokens (user_id);

CREATE UNIQUE INDEX server_keys_one_active ON server_keys (alg) WHERE retired_at IS NULL;

CREATE INDEX short_code_challenges_user_purpose ON short_code_challenges (user_id, purpose);

CREATE INDEX success_markers_user_id ON success_markers (user_id);
