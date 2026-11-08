-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Migration 0004: advanced-personal schema, expand-only on 0003.
-- Source only: no route activation, crypto implementation or live application.
-- Conventions remain STRICT tables, epoch-microsecond timestamps and opaque
-- client ciphertext. Existing short-code, remember and freeze/restore schemes
-- are reused, not duplicated. ADR-002 section 2.2, ADR-006 section 6.3 and
-- the accepted advanced-personal crypto minute sections 4.4, 4.5 and 4.8.
--
-- Provider identity follows the reviewed M2 compatibility minute: preserve
-- the composite PK; add the unique AAD row UUID without rewriting old rows.
-- NULL-id legacy harness rows cannot carry secret_aead and verify nothing.
-- Future writers generate a fresh immutable UUID per enrolment, preserve it
-- on KEK rotation/backup, and never use data (public metadata) as a secret.
-- last_used remains the type-0 TOTP step count, never a timestamp.
ALTER TABLE twofactor ADD COLUMN id TEXT NULL
  CHECK (id IS NULL OR length(id) = 36);
CREATE UNIQUE INDEX twofactor_id ON twofactor (id);
ALTER TABLE twofactor ADD COLUMN secret_aead TEXT NULL
  CHECK (secret_aead IS NULL OR (type IN (0, 2, 8) AND id IS NOT NULL));
ALTER TABLE twofactor ADD COLUMN recovery_code_hash BLOB NULL
  CHECK (recovery_code_hash IS NULL OR (type = 8 AND length(recovery_code_hash) = 32));

-- Attachment reservations: size is the completed actual byte count; the
-- reservation retains declared_size independently. Upload tolerance and caps
-- belong to the later streaming handler, not to a new DDL equality rule.
CREATE TABLE attachments (
  id TEXT PRIMARY KEY,
  cipher_id TEXT NOT NULL REFERENCES ciphers (id) ON DELETE CASCADE,
  file_name TEXT NOT NULL,
  akey TEXT NOT NULL,
  declared_size INTEGER NOT NULL CHECK (declared_size >= 0),
  size INTEGER NULL CHECK (size IS NULL OR size >= 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'available')),
  r2_key TEXT NOT NULL UNIQUE,
  content_sha256 BLOB NULL CHECK (content_sha256 IS NULL OR length(content_sha256) = 32),
  pending_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  CHECK (status <> 'available' OR (size IS NOT NULL AND content_sha256 IS NOT NULL))
) STRICT;
CREATE INDEX attachments_cipher_id ON attachments (cipher_id);
CREATE INDEX attachments_pending ON attachments (status, pending_expires_at);

-- Send metadata is opaque client ciphertext. The password is access control:
-- a PBKDF2 verifier of the client proof, never the fragment seed or a password.
-- The minute pins password_iter (100,000), not the account KDF (600,000).
-- organization_id is reserved, as on ciphers; its FK lands with organizations.
CREATE TABLE sends (
  id TEXT PRIMARY KEY,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  organization_id TEXT NULL,
  type INTEGER NOT NULL CHECK (type IN (0, 1)),
  name TEXT NOT NULL,
  notes TEXT NULL,
  data TEXT NULL,
  akey TEXT NOT NULL,
  password_hash BLOB NULL,
  password_salt BLOB NULL,
  password_iter INTEGER NULL,
  max_access_count INTEGER NULL CHECK (max_access_count IS NULL OR max_access_count >= 0),
  access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
  file_id TEXT NULL,
  declared_file_size INTEGER NULL CHECK (declared_file_size IS NULL OR declared_file_size >= 0),
  file_size INTEGER NULL CHECK (file_size IS NULL OR file_size >= 0),
  file_status TEXT NULL CHECK (file_status IS NULL OR file_status IN ('pending', 'available')),
  r2_key TEXT NULL UNIQUE,
  content_sha256 BLOB NULL CHECK (content_sha256 IS NULL OR length(content_sha256) = 32),
  pending_expires_at INTEGER NULL,
  hide_email INTEGER NOT NULL DEFAULT 0 CHECK (hide_email IN (0, 1)),
  disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
  expiration_at INTEGER NULL,
  deletion_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((user_id IS NULL) <> (organization_id IS NULL)),
  CHECK (
    (password_hash IS NULL AND password_salt IS NULL AND password_iter IS NULL)
    OR (password_hash IS NOT NULL AND length(password_hash) = 32
      AND password_salt IS NOT NULL AND length(password_salt) = 64
      AND password_iter IS NOT NULL AND password_iter = 100000)
  ),
  CHECK (
    (type = 0 AND file_id IS NULL AND declared_file_size IS NULL AND file_size IS NULL
      AND file_status IS NULL AND r2_key IS NULL AND content_sha256 IS NULL
      AND pending_expires_at IS NULL)
    OR (type = 1 AND file_id IS NOT NULL AND declared_file_size IS NOT NULL
      AND file_status IS NOT NULL AND r2_key IS NOT NULL AND pending_expires_at IS NOT NULL
      AND (file_status = 'pending' OR (file_size IS NOT NULL
        AND file_size = declared_file_size AND content_sha256 IS NOT NULL)))
  )
) STRICT;
CREATE INDEX sends_user_id ON sends (user_id);
CREATE INDEX sends_organization_id ON sends (organization_id);
CREATE INDEX sends_deletion_at ON sends (deletion_at);
CREATE INDEX sends_pending ON sends (file_status, pending_expires_at);

-- Reuse M2's code_hash/kid/attempts and subject (= pending enrolment email).
-- code_hash is HMAC-SHA256, not an unkeyed hash. Existing purposes remain
-- grandfathered; new registered purposes: email-2fa-login:v1,
-- email-2fa-enrol:v1 and protected-action-otp:v1. new-device-otp:v1 is reserved
-- only. No purpose CHECK narrows the existing M2 issuance scheme.
ALTER TABLE short_code_challenges ADD COLUMN invalidated_at INTEGER NULL;
CREATE INDEX short_code_challenges_user_purpose_consumed
  ON short_code_challenges (user_id, purpose, consumed_at);

-- All three state tables are session-class, excluded from backup/restore.
-- WebAuthn challenges are public protocol state, not server secrets.
CREATE TABLE webauthn_challenges (
  challenge_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('register', 'assert')),
  challenge TEXT NOT NULL,
  library_state TEXT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NULL
) STRICT;
CREATE INDEX webauthn_challenges_user_id ON webauthn_challenges (user_id);
CREATE INDEX webauthn_challenges_expires_at ON webauthn_challenges (expires_at);

-- Duo state/nonce and UVTs have >=256-bit random inputs; only SHA-256
-- comparison values are persisted. Pending Duo state precedes device creation:
-- retain the submitted identifier for callback binding, not a device FK. UVTs
-- are post-authentication and retain M2's composite device-ownership FK.
CREATE TABLE duo_states (
  state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
  nonce_hash BLOB NOT NULL CHECK (length(nonce_hash) = 32),
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  device_identifier TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NULL
) STRICT;
CREATE INDEX duo_states_user_device ON duo_states (user_id, device_identifier);
CREATE INDEX duo_states_expires_at ON duo_states (expires_at);

CREATE TABLE user_verification_tokens (
  token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
  user_id TEXT NOT NULL,
  device_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose = '2fa-manage'),
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id, device_id)
    REFERENCES devices (user_id, identifier) ON DELETE CASCADE
) STRICT;
CREATE INDEX user_verification_tokens_user_device ON user_verification_tokens (user_id, device_id);
CREATE INDEX user_verification_tokens_expires_at ON user_verification_tokens (expires_at);

-- ADR-006 delayed deletion survives the owning cipher/Send row: no cascading
-- FK to that row, since deleting it must not lose the retained object's timer.
CREATE TABLE delayed_object_deletions (
  r2_key TEXT PRIMARY KEY,
  trash_key TEXT NOT NULL UNIQUE,
  delete_after INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  CHECK (delete_after >= created_at)
) STRICT;
CREATE INDEX delayed_object_deletions_delete_after ON delayed_object_deletions (delete_after);

-- Reused without ADD COLUMN: users.mfa_epoch; devices.twofactor_remember_hash,
-- remember_epoch, remember_expires_at; backups.freeze_until and all existing
-- seal/abort fields; system_state.write_freeze_until/write_freeze_backup_id,
-- schema_version/install_id/restore_state. mail_outbox.purpose already supplies
-- the template/category discriminator; tokens never gain plaintext outbox data.
