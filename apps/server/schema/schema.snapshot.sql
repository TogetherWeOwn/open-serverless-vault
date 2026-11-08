-- SPDX-License-Identifier: AGPL-3.0-or-later
-- schema.snapshot.sql: pinned schema after applying every migration in order.
-- Do not hand-edit. Regenerate: pnpm migrations:regen
CREATE TABLE abort_guard ( x INTEGER CHECK (x = 0) ) STRICT;

CREATE TABLE admin_audit ( id TEXT PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL CHECK (event IN ('setup_failed', 'setup_disabled', 'sealed', 'login_failed', 'login_throttled', 'login_ok', 'signout', 'recover_armed')), ip_prefix TEXT NULL, detail TEXT NULL ) STRICT;

CREATE TABLE admin_audit_events ( seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE CHECK (length(id) = 36), schema_version INTEGER NOT NULL CHECK (schema_version = 1), at INTEGER NOT NULL CHECK (at >= 0 AND at <= 9007199254740991), event TEXT NOT NULL CHECK (event IN ('config_set', 'config_remove', 'config_reset', 'audit_export')), credential_kind TEXT NOT NULL CHECK (credential_kind = 'admin_passphrase'), operation_id TEXT NOT NULL CHECK (length(operation_id) = 36), section TEXT NOT NULL CHECK (section IN ('access.who-can-join', 'access.sign-in-rules', 'access.admin-protection', 'features', 'integrations', 'email', 'backups.schedule', 'audit')), target_kind TEXT NOT NULL CHECK (target_kind IN ('setting', 'audit_view')), target_id TEXT, target_label TEXT CHECK (target_label IS NULL OR length(CAST(target_label AS BLOB)) <= 320), setting_key TEXT CHECK (setting_key IS NULL OR setting_key IN ('SIGNUPS_ALLOWED', 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS')), change_json TEXT CHECK (change_json IS NULL OR (length(CAST(change_json AS BLOB)) <= 2048 AND json_valid(change_json))), risk_panel TEXT NOT NULL CHECK (risk_panel IN ('not_required', 'completed')), ip_prefix TEXT, -- Initial keys have no RiskPanel toggle; future variants need review. CHECK (risk_panel = 'not_required'), CHECK (COALESCE( (event = 'audit_export' AND section = 'audit' AND target_kind = 'audit_view' AND target_id IS NULL AND target_label = 'Audit log' AND setting_key IS NULL AND change_json IS NULL) OR (event IN ('config_set', 'config_remove', 'config_reset') AND target_kind = 'setting' AND setting_key IS NOT NULL AND target_id = setting_key AND change_json IS NOT NULL AND ((setting_key = 'SIGNUPS_ALLOWED' AND section = 'access.who-can-join' AND target_label = 'Who can create an account') OR (setting_key = 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS' AND section = 'integrations' AND target_label = 'Client feature flags'))), 0)), CHECK (CASE WHEN change_json IS NULL THEN 1 WHEN json_valid(change_json) THEN COALESCE( json_type(change_json, '$') = 'object' AND json_type(change_json, '$.v') = 'integer' AND json_extract(change_json, '$.v') = 1 AND json_extract(change_json, '$.key') = setting_key AND json_type(change_json, '$.before') = 'object' AND json_type(change_json, '$.after') = 'object' AND json_extract(change_json, '$.before.source') IN ('deploy', 'admin', 'default') AND json_extract(change_json, '$.after.source') IN ('deploy', 'admin', 'default') AND ((setting_key = 'SIGNUPS_ALLOWED' AND json_type(change_json, '$.before.override') IN ('null', 'true', 'false') AND json_type(change_json, '$.after.override') IN ('null', 'true', 'false') AND json_type(change_json, '$.before.effective') IN ('true', 'false') AND json_type(change_json, '$.after.effective') IN ('true', 'false')) OR (setting_key = 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS' AND json_type(change_json, '$.before.override') IN ('null', 'array') AND json_type(change_json, '$.after.override') IN ('null', 'array') AND json_type(change_json, '$.before.effective') = 'array' AND json_type(change_json, '$.after.effective') = 'array')) AND ((event = 'config_set' AND json_type(change_json, '$.after.override') <> 'null') OR (event IN ('config_remove', 'config_reset') AND json_type(change_json, '$.before.override') <> 'null' AND json_type(change_json, '$.after.override') = 'null')), 0) ELSE 0 END) ) STRICT;

CREATE TABLE admin_config_state ( id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL CHECK (revision >= 0 AND revision <= 9007199254740991) ) STRICT;

CREATE TABLE admin_sessions ( id_hash BLOB PRIMARY KEY, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, idle_expires_at INTEGER NOT NULL, absolute_expires_at INTEGER NOT NULL, ip_prefix TEXT NULL ) STRICT;

CREATE TABLE admin_state ( id INTEGER PRIMARY KEY, state TEXT NOT NULL DEFAULT 'unsealed' CHECK (state IN ('unsealed', 'sealed', 'recovering')), setup_token_gen TEXT NULL, setup_fail_count INTEGER NOT NULL DEFAULT 0 CHECK (setup_fail_count BETWEEN 0 AND 5), setup_burned INTEGER NOT NULL DEFAULT 0 CHECK (setup_burned IN (0, 1)), setup_last_fail_at INTEGER NULL, admin_verifier_alg TEXT NULL, admin_verifier_iterations INTEGER NULL, admin_verifier_salt BLOB NULL, admin_verifier_hash BLOB NULL, sealed_at INTEGER NULL, updated_at INTEGER NOT NULL, CHECK (id = 1), CHECK (state = 'unsealed' OR admin_verifier_hash IS NOT NULL) ) STRICT;

CREATE TABLE attachments ( id TEXT PRIMARY KEY, cipher_id TEXT NOT NULL REFERENCES ciphers (id) ON DELETE CASCADE, file_name TEXT NOT NULL, akey TEXT NOT NULL, declared_size INTEGER NOT NULL CHECK (declared_size >= 0), size INTEGER NULL CHECK (size IS NULL OR size >= 0), status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'available')), r2_key TEXT NOT NULL UNIQUE, content_sha256 BLOB NULL CHECK (content_sha256 IS NULL OR length(content_sha256) = 32), pending_expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, CHECK (status <> 'available' OR (size IS NOT NULL AND content_sha256 IS NOT NULL)) ) STRICT;

CREATE TABLE auth_requests ( id TEXT PRIMARY KEY, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, request_device_identifier TEXT NULL, device_type INTEGER NULL, request_ip TEXT NULL, public_key TEXT NOT NULL, access_code_hash BLOB NOT NULL, enc_key TEXT NULL, master_password_hash TEXT NULL, status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')), response_device_id TEXT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, responded_at INTEGER NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE backups ( id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('scheduled', 'manual')), status TEXT NOT NULL CHECK (status IN ('running', 'sealed', 'signed', 'failed', 'aborted')), attempt INTEGER NOT NULL DEFAULT 1, freeze_until INTEGER NULL, manifest_sha256 TEXT NULL, abort_reason TEXT NULL, started_at INTEGER NOT NULL, finished_at INTEGER NULL ) STRICT;

CREATE TABLE ciphers ( id TEXT PRIMARY KEY, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, organization_id TEXT NULL, type INTEGER NOT NULL CHECK (type BETWEEN 1 AND 8), name TEXT NOT NULL, notes TEXT NULL, data TEXT NULL, fields TEXT NULL, password_history TEXT NULL, key TEXT NULL, reprompt INTEGER NOT NULL DEFAULT 0 CHECK (reprompt IN (0, 1)), encrypted_for TEXT NULL, deleted_at INTEGER NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, CHECK ((user_id IS NULL) <> (organization_id IS NULL)) ) STRICT;

CREATE TABLE ciphers_collections ( organization_id TEXT NOT NULL, cipher_id TEXT NOT NULL, collection_id TEXT NOT NULL, PRIMARY KEY (organization_id, cipher_id, collection_id), FOREIGN KEY (organization_id, cipher_id) REFERENCES ciphers (organization_id, id) ON DELETE CASCADE, FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE ) STRICT;

CREATE TABLE collections ( id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE, name TEXT NOT NULL, external_id TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE (organization_id, id) ) STRICT;

CREATE TABLE collections_groups ( organization_id TEXT NOT NULL, collection_id TEXT NOT NULL, group_id TEXT NOT NULL, read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)), hide_passwords INTEGER NOT NULL DEFAULT 0 CHECK (hide_passwords IN (0, 1)), manage INTEGER NOT NULL DEFAULT 0 CHECK (manage IN (0, 1)), PRIMARY KEY (organization_id, collection_id, group_id), FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE, FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id) ON DELETE CASCADE ) STRICT;

CREATE TABLE collections_users ( organization_id TEXT NOT NULL, collection_id TEXT NOT NULL, membership_id TEXT NOT NULL, read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)), hide_passwords INTEGER NOT NULL DEFAULT 0 CHECK (hide_passwords IN (0, 1)), manage INTEGER NOT NULL DEFAULT 0 CHECK (manage IN (0, 1)), PRIMARY KEY (organization_id, collection_id, membership_id), FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE, FOREIGN KEY (organization_id, membership_id) REFERENCES memberships (organization_id, id) ON DELETE CASCADE ) STRICT;

CREATE TABLE config_overrides ( key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL ) STRICT;

CREATE TABLE delayed_object_deletions ( r2_key TEXT PRIMARY KEY, trash_key TEXT NOT NULL UNIQUE, delete_after INTEGER NOT NULL, created_at INTEGER NOT NULL, CHECK (delete_after >= created_at) ) STRICT;

CREATE TABLE devices ( user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, identifier TEXT NOT NULL, name TEXT NULL, type INTEGER NULL, refresh_token_hash BLOB NULL, push_uuid TEXT NULL, push_token TEXT NULL, twofactor_remember_hash BLOB NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, family TEXT NULL, pruned_through INTEGER NULL, remember_epoch INTEGER NULL, remember_expires_at INTEGER NULL, PRIMARY KEY (user_id, identifier) ) STRICT;

CREATE TABLE duo_states ( state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32), nonce_hash BLOB NOT NULL CHECK (length(nonce_hash) = 32), user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, device_identifier TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL ) STRICT;

CREATE TABLE events ( id TEXT PRIMARY KEY, type INTEGER NOT NULL, user_id TEXT NULL, organization_id TEXT NULL, cipher_id TEXT NULL, collection_id TEXT NULL, group_id TEXT NULL, membership_id TEXT NULL, acting_user_id TEXT NULL, policy_id TEXT NULL, device_type INTEGER NULL, ip_address TEXT NULL, date_at INTEGER NOT NULL ) STRICT;

CREATE TABLE folders ( id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, name TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL ) STRICT;

CREATE TABLE groups ( id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE, name TEXT NOT NULL, access_all INTEGER NOT NULL DEFAULT 0 CHECK (access_all IN (0, 1)), external_id TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE (organization_id, id) ) STRICT;

CREATE TABLE groups_users ( organization_id TEXT NOT NULL, group_id TEXT NOT NULL, membership_id TEXT NOT NULL, PRIMARY KEY (organization_id, group_id, membership_id), FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id) ON DELETE CASCADE, FOREIGN KEY (organization_id, membership_id) REFERENCES memberships (organization_id, id) ON DELETE CASCADE ) STRICT;

CREATE TABLE mail_outbox ( id TEXT PRIMARY KEY, purpose TEXT NOT NULL, recipient TEXT NOT NULL, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, token_hash BLOB NULL, created_at INTEGER NOT NULL, sent_at INTEGER NULL ) STRICT;

CREATE TABLE memberships ( id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, email TEXT NOT NULL, akey TEXT NULL, status INTEGER NOT NULL CHECK (status IN (-1, 0, 1, 2)), type INTEGER NOT NULL CHECK (type BETWEEN 0 AND 4), access_all INTEGER NOT NULL DEFAULT 0 CHECK (access_all IN (0, 1)), permissions TEXT NULL, reset_password_key TEXT NULL, external_id TEXT NULL, invited_by_email TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE (organization_id, id), UNIQUE (organization_id, user_id) ) STRICT;

CREATE TABLE one_shot_tokens ( token_hash BLOB PRIMARY KEY, purpose TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL ) STRICT;

CREATE TABLE ops ( op_id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('import', 'key_rotation', 'purge', 'bulk_share')), user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, stamp_at_start TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('staging', 'flipped', 'aborted')), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE org_api_keys ( organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE, type INTEGER NOT NULL, api_key_wrapped TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0), PRIMARY KEY (organization_id, type) ) STRICT;

CREATE TABLE org_policies ( id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE, type INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)), data TEXT NULL, updated_at INTEGER NOT NULL, UNIQUE (organization_id, id), UNIQUE (organization_id, type) ) STRICT;

CREATE TABLE organizations ( id TEXT PRIMARY KEY, name TEXT NOT NULL, billing_email TEXT NULL, public_key TEXT NULL, private_key_wrapped TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL ) STRICT, WITHOUT ROWID;

CREATE TABLE rate_counters ( key BLOB PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, delay_until INTEGER NULL , expires_at INTEGER NULL) STRICT;

CREATE TABLE refresh_records ( user_id TEXT NOT NULL, device_identifier TEXT NOT NULL, family TEXT NOT NULL, generation INTEGER NOT NULL, token_hash BLOB NOT NULL, issued_at INTEGER NOT NULL, replaced_at INTEGER NULL, PRIMARY KEY (user_id, device_identifier, family, generation), FOREIGN KEY (user_id, device_identifier) REFERENCES devices (user_id, identifier) ON DELETE CASCADE ) STRICT;

CREATE TABLE reverify_counters ( user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, window_start INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, delay_until INTEGER NULL, expires_at INTEGER NULL ) STRICT;

CREATE TABLE sends ( id TEXT PRIMARY KEY, user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE, organization_id TEXT NULL, type INTEGER NOT NULL CHECK (type IN (0, 1)), name TEXT NOT NULL, notes TEXT NULL, data TEXT NULL, akey TEXT NOT NULL, password_hash BLOB NULL, password_salt BLOB NULL, password_iter INTEGER NULL, max_access_count INTEGER NULL CHECK (max_access_count IS NULL OR max_access_count >= 0), access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0), file_id TEXT NULL, declared_file_size INTEGER NULL CHECK (declared_file_size IS NULL OR declared_file_size >= 0), file_size INTEGER NULL CHECK (file_size IS NULL OR file_size >= 0), file_status TEXT NULL CHECK (file_status IS NULL OR file_status IN ('pending', 'available')), r2_key TEXT NULL UNIQUE, content_sha256 BLOB NULL CHECK (content_sha256 IS NULL OR length(content_sha256) = 32), pending_expires_at INTEGER NULL, hide_email INTEGER NOT NULL DEFAULT 0 CHECK (hide_email IN (0, 1)), disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)), expiration_at INTEGER NULL, deletion_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, CHECK ((user_id IS NULL) <> (organization_id IS NULL)), CHECK ( (password_hash IS NULL AND password_salt IS NULL AND password_iter IS NULL) OR (password_hash IS NOT NULL AND length(password_hash) = 32 AND password_salt IS NOT NULL AND length(password_salt) = 64 AND password_iter IS NOT NULL AND password_iter = 100000) ), CHECK ( (type = 0 AND file_id IS NULL AND declared_file_size IS NULL AND file_size IS NULL AND file_status IS NULL AND r2_key IS NULL AND content_sha256 IS NULL AND pending_expires_at IS NULL) OR (type = 1 AND file_id IS NOT NULL AND declared_file_size IS NOT NULL AND file_status IS NOT NULL AND r2_key IS NOT NULL AND pending_expires_at IS NOT NULL AND (file_status = 'pending' OR (file_size IS NOT NULL AND file_size = declared_file_size AND content_sha256 IS NOT NULL))) ) ) STRICT;

CREATE TABLE server_keys ( kid TEXT PRIMARY KEY CHECK (length(kid) = 16 AND kid NOT GLOB '*[^0-9a-f]*'), alg TEXT NOT NULL CHECK (alg = 'RS256'), public_jwk TEXT NOT NULL, private_wrapped TEXT NOT NULL, wrap_kid TEXT NOT NULL, created_at INTEGER NOT NULL, retired_at INTEGER NULL, revoked_at INTEGER NULL, CHECK (revoked_at IS NULL OR retired_at IS NOT NULL) ) STRICT;

CREATE TABLE short_code_challenges ( challenge_id TEXT PRIMARY KEY, purpose TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, subject TEXT NULL, code_hash BLOB NOT NULL, kid TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL , invalidated_at INTEGER NULL) STRICT;

CREATE TABLE success_markers ( key BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE system_state ( id INTEGER PRIMARY KEY, install_id TEXT NOT NULL, schema_version INTEGER NOT NULL DEFAULT 1, write_freeze_until INTEGER NULL, write_freeze_backup_id TEXT NULL, last_backup_at INTEGER NULL, last_backup_status TEXT NULL, restore_state TEXT NOT NULL DEFAULT 'none' CHECK (restore_state IN ('none', 'open', 'done')), CHECK (id = 1) ) STRICT;

CREATE TABLE twofactor ( user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, type INTEGER NOT NULL CHECK (type BETWEEN 0 AND 8), enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)), data TEXT NULL, kek_kid TEXT NULL, last_used INTEGER NULL, updated_at INTEGER NOT NULL, id TEXT NULL CHECK (id IS NULL OR length(id) = 36), secret_aead TEXT NULL CHECK (secret_aead IS NULL OR (type IN (0, 2, 8) AND id IS NOT NULL)), recovery_code_hash BLOB NULL CHECK (recovery_code_hash IS NULL OR (type = 8 AND length(recovery_code_hash) = 32)), PRIMARY KEY (user_id, type) ) STRICT;

CREATE TABLE user_stamp_exceptions ( user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE, old_stamp TEXT NOT NULL, routes TEXT NOT NULL, expires_at INTEGER NOT NULL ) STRICT;

CREATE TABLE user_verification_tokens ( token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32), user_id TEXT NOT NULL, device_id TEXT NOT NULL, purpose TEXT NOT NULL CHECK (purpose = '2fa-manage'), expires_at INTEGER NOT NULL, FOREIGN KEY (user_id, device_id) REFERENCES devices (user_id, identifier) ON DELETE CASCADE ) STRICT;

CREATE TABLE users ( id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE CHECK (email = lower(email)), email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)), name TEXT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)), status TEXT NOT NULL DEFAULT 'enabled' CHECK (status IN ('invited', 'enabled')), verifier_hash BLOB NULL, verifier_salt BLOB NULL, verifier_iterations INTEGER NULL, verifier_alg TEXT NULL, kdf_type INTEGER NULL, kdf_iterations INTEGER NULL, kdf_memory INTEGER NULL, kdf_parallelism INTEGER NULL, akey TEXT NULL, key_id TEXT NULL CHECK (key_id IS NULL OR (length(key_id) = 32 AND key_id NOT GLOB '*[^0-9a-f]*')), public_key TEXT NULL, private_key_wrapped TEXT NULL, security_stamp TEXT NULL, revision_ms INTEGER NOT NULL DEFAULT 0, api_key_wrapped TEXT NULL, password_hint TEXT NULL, avatar_color TEXT NULL, equivalent_domains TEXT NULL, excluded_global_domains TEXT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_active_at INTEGER NULL , kdf_legacy INTEGER NULL CHECK (kdf_legacy IS NULL OR kdf_legacy IN (0, 1)), mfa_epoch INTEGER NOT NULL DEFAULT 0) STRICT;

CREATE TABLE webauthn_challenges ( challenge_id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('register', 'assert')), challenge TEXT NOT NULL, library_state TEXT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER NULL ) STRICT;

CREATE INDEX admin_audit_events_at_id ON admin_audit_events (at DESC, id DESC);

CREATE INDEX admin_audit_events_operation_id ON admin_audit_events (operation_id);

CREATE INDEX admin_audit_events_section_event_at_id ON admin_audit_events (section, event, at DESC, id DESC);

CREATE INDEX admin_audit_events_target ON admin_audit_events (target_kind, target_id, at DESC, id DESC);

CREATE INDEX attachments_cipher_id ON attachments (cipher_id);

CREATE INDEX attachments_pending ON attachments (status, pending_expires_at);

CREATE INDEX auth_requests_expires_at ON auth_requests (expires_at);

CREATE INDEX auth_requests_user_id ON auth_requests (user_id);

CREATE INDEX ciphers_collections_cipher ON ciphers_collections (cipher_id);

CREATE INDEX ciphers_collections_collection ON ciphers_collections (collection_id);

CREATE UNIQUE INDEX ciphers_org_id ON ciphers (organization_id, id);

CREATE INDEX ciphers_organization_id ON ciphers (organization_id);

CREATE INDEX ciphers_user_id ON ciphers (user_id);

CREATE INDEX collections_groups_group ON collections_groups (group_id);

CREATE INDEX collections_users_membership ON collections_users (membership_id);

CREATE INDEX delayed_object_deletions_delete_after ON delayed_object_deletions (delete_after);

CREATE INDEX devices_refresh_token_hash ON devices (refresh_token_hash);

CREATE INDEX duo_states_expires_at ON duo_states (expires_at);

CREATE INDEX duo_states_user_device ON duo_states (user_id, device_identifier);

CREATE INDEX events_org_date ON events (organization_id, date_at);

CREATE INDEX events_user_date ON events (user_id, date_at);

CREATE INDEX folders_user_id ON folders (user_id);

CREATE INDEX groups_users_membership ON groups_users (membership_id);

CREATE INDEX idx_admin_audit_at ON admin_audit (at);

CREATE INDEX mail_outbox_sent_at ON mail_outbox (sent_at);

CREATE INDEX memberships_org_status ON memberships (organization_id, status);

CREATE INDEX memberships_user_status ON memberships (user_id, status);

CREATE INDEX one_shot_tokens_purpose_subject ON one_shot_tokens (purpose, subject);

CREATE INDEX one_shot_tokens_user_id ON one_shot_tokens (user_id);

CREATE INDEX sends_deletion_at ON sends (deletion_at);

CREATE INDEX sends_organization_id ON sends (organization_id);

CREATE INDEX sends_pending ON sends (file_status, pending_expires_at);

CREATE INDEX sends_user_id ON sends (user_id);

CREATE UNIQUE INDEX server_keys_one_active ON server_keys (alg) WHERE retired_at IS NULL;

CREATE INDEX short_code_challenges_user_purpose ON short_code_challenges (user_id, purpose);

CREATE INDEX short_code_challenges_user_purpose_consumed ON short_code_challenges (user_id, purpose, consumed_at);

CREATE INDEX success_markers_user_id ON success_markers (user_id);

CREATE UNIQUE INDEX twofactor_id ON twofactor (id);

CREATE INDEX user_verification_tokens_expires_at ON user_verification_tokens (expires_at);

CREATE INDEX user_verification_tokens_user_device ON user_verification_tokens (user_id, device_id);

CREATE INDEX webauthn_challenges_expires_at ON webauthn_challenges (expires_at);

CREATE INDEX webauthn_challenges_user_id ON webauthn_challenges (user_id);

CREATE TRIGGER ciphers_org_insert BEFORE INSERT ON ciphers WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id) BEGIN SELECT RAISE(ABORT, 'ciphers organization missing'); END;

CREATE TRIGGER ciphers_org_update BEFORE UPDATE OF organization_id ON ciphers WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id) BEGIN SELECT RAISE(ABORT, 'ciphers organization missing'); END;

CREATE TRIGGER organizations_owned_delete BEFORE DELETE ON organizations WHEN EXISTS (SELECT 1 FROM ciphers WHERE organization_id = OLD.id) OR EXISTS (SELECT 1 FROM sends WHERE organization_id = OLD.id) BEGIN SELECT RAISE(ABORT, 'organization still owns vault rows'); END;

CREATE TRIGGER organizations_owned_insert BEFORE INSERT ON organizations WHEN EXISTS (SELECT 1 FROM ciphers WHERE organization_id = NEW.id) OR EXISTS (SELECT 1 FROM sends WHERE organization_id = NEW.id) BEGIN SELECT RAISE(ABORT, 'organization still owns vault rows'); END;

CREATE TRIGGER organizations_owned_update BEFORE UPDATE OF id ON organizations WHEN NEW.id <> OLD.id AND (EXISTS (SELECT 1 FROM ciphers WHERE organization_id IN (OLD.id, NEW.id)) OR EXISTS (SELECT 1 FROM sends WHERE organization_id IN (OLD.id, NEW.id))) BEGIN SELECT RAISE(ABORT, 'organization still owns vault rows'); END;

CREATE TRIGGER sends_org_insert BEFORE INSERT ON sends WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id) BEGIN SELECT RAISE(ABORT, 'sends organization missing'); END;

CREATE TRIGGER sends_org_update BEFORE UPDATE OF organization_id ON sends WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id) BEGIN SELECT RAISE(ABORT, 'sends organization missing'); END;
