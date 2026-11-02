-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Migration 0003: M2 personal-vault schema (plan-M2 card 2).
--
-- Expand-only on M1's v0: new tables plus ADD COLUMNs, no reshapes, no data
-- rewrites. Every addition maps to the A3 section 14 (TWO-465 `adr-authn`)
-- bullet "A1 (TWO-463): the schema must carry ..." or to the A1 section 2.2
-- (TWO-463 `adr-set`) column groups; the source section is cited per table.
-- New KDF/auth behaviour, throttles, token issuance and mail delivery are
-- later cards' feature migrations: this file carries schema only.
--
-- Conventions (A1 section 2.1, as in 0001): ids are TEXT UUIDs, every *_at
-- column is INTEGER epoch microseconds, booleans are INTEGER 0/1, all tables
-- are STRICT. Foreign keys on every relation (R6 pattern 5); ON DELETE
-- CASCADE only where the parent owns the child rows (providers, records,
-- counters and vault rows die with the user; device-bound records die with
-- the device row). Never edit this file once applied: the checksum manifest
-- pins it (A1 section 2.5 rule 3).

-- Refresh families (A3 sections 4.2, 6.1) ------------------------------------
--
-- One row per issued refresh token: (device, family, generation, SHA-256 of
-- the whole token, issued_at, replaced_at = null while live). The device row
-- holds the current family and pruned_through; the 4-live + 64-tombstone ring
-- bound (A3 section 4.2) is enforced by the refresh behaviour (later card),
-- not by DDL: a bound over "most recently replaced" needs ordered deletes
-- the schema cannot express. pruned_through never moves down (same card).
CREATE TABLE refresh_records (
  user_id TEXT NOT NULL,
  device_identifier TEXT NOT NULL,
  family TEXT NOT NULL,
  generation INTEGER NOT NULL,
  token_hash BLOB NOT NULL,
  issued_at INTEGER NOT NULL,
  replaced_at INTEGER NULL,
  PRIMARY KEY (user_id, device_identifier, family, generation),
  FOREIGN KEY (user_id, device_identifier)
    REFERENCES devices (user_id, identifier) ON DELETE CASCADE
) STRICT;

-- Tier-2 exact counters (A3 section 8) ----------------------------------------
--
-- rate_counters (0001) already holds the HMAC-keyed Tier-2 rows, keyed by
-- HMAC-SHA256(throttle sub-key, purpose ‖ normalized email or client_id ‖
-- prefix), independent of the user table. This migration adds only the expiry
-- the cron purge needs: rows expire 24 h after their last failure (A3
-- section 8). NULL means no expiry: the M1 admin-login rows keep their own
-- (brief section 16, C-ADMIN) semantics and are never purged by that cron.
ALTER TABLE rate_counters ADD COLUMN expires_at INTEGER NULL;

-- Success markers (A3 section 8): one row per (prefix with a recent success),
-- keyed HMAC-SHA256(throttle sub-key, "grant-ok" ‖ normalized email or
-- client_id ‖ prefix), holding the user id and expires_at = now + 7 days.
-- A stamp reset deletes the user's markers (revocation card).
CREATE TABLE success_markers (
  key BLOB PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX success_markers_user_id ON success_markers (user_id);

-- Authenticated re-verification counter (A3 section 8 "Authenticated
-- re-verification" row): one exact counter per user id across every
-- masterPasswordHash/otp/email-change-token check on signed-in routes.
-- Refused before any PBKDF2; a correct check clears the row (later card).
CREATE TABLE reverify_counters (
  user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  delay_until INTEGER NULL,
  expires_at INTEGER NULL
) STRICT;

-- One-shot tokens (A3 section 5.4) -------------------------------------------
--
-- Register-verify, email-verify, delete-recover, invites (emergency-access,
-- org) and 2fa-manage tokens (A3 section 7.9): SHA-256 of a >= 128-bit link
-- token, bound to purpose and subject (user id or email), consumed by a
-- guarded state update (later cards). A resend/invalidation lookup by
-- (purpose, subject) is the named query for that index.
CREATE TABLE one_shot_tokens (
  token_hash BLOB PRIMARY KEY,
  purpose TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NULL
) STRICT;
CREATE INDEX one_shot_tokens_user_id ON one_shot_tokens (user_id);
CREATE INDEX one_shot_tokens_purpose_subject ON one_shot_tokens (purpose, subject);

-- Six-digit code challenges (A3 section 5.4, v4 note) -------------------------
--
-- Email-change token, email 2FA login/enrollment codes, optional new-device
-- OTP and protected-action OTP: stored ONLY as
-- HMAC-SHA256(short-code sub-key, length-prefixed(purpose ‖ user id ‖
-- challenge id ‖ code)) under the recorded kid (current or previous during a
-- rotation; fail closed otherwise). The code column carries the
-- hmac-sha256:short-code:v1 storage class in the schema inventory, which the
-- AN-OTP-HASH-01 lint enforces (kid column required, constant-time verify by
-- the consuming card). attempt caps and expiries are per the section 5.4
-- table; behaviour is a later card.
CREATE TABLE short_code_challenges (
  challenge_id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  subject TEXT NULL,
  code_hash BLOB NOT NULL,
  kid TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NULL
) STRICT;
CREATE INDEX short_code_challenges_user_purpose
  ON short_code_challenges (user_id, purpose);

-- 2FA providers (A1 section 2.2, A3 section 7.1) ------------------------------
--
-- One row per provider (type 0,1,2,3,5,7,8; 4/U2F and 6/org-Duo per R2 are
-- accepted by the range but never written by our routes). Secrets (TOTP seed,
-- Duo client secret, recovery code) are AEAD ciphertexts under the AUTH_KEK
-- MFA sub-key with AAD = user id ‖ provider type ‖ row id; kek_kid records
-- the wrapping sub-key id (A3 section 10.4: every ciphertext carries its key
-- id). WebAuthn public keys and YubiKey public ids stay plaintext inside
-- data. last_used is the TOTP anti-replay step (A3 section 7.2).
--
-- R-1 seeding boundary: no deployed build (routes, admin, generator) may
-- create provider rows. Provider rows are seedable ONLY in the test harness
-- (test/migrations/fixtures.ts seedTwoFactorForTest); the schema-inventory
-- lint fails CI if src/ references that helper. See also the "R-1" note in
-- apps/server/migrations/README.md.
CREATE TABLE twofactor (
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  type INTEGER NOT NULL CHECK (type BETWEEN 0 AND 8),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  data TEXT NULL,
  kek_kid TEXT NULL,
  last_used INTEGER NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, type)
) STRICT;

-- Login-with-device requests (A1 section 2.2, A3 section 6.3) ------------------
--
-- public_key is immutable after creation. Approval key/masterPasswordHash
-- are type-4 EncStrings only (A3 section 10.5 auth-request class) and are set
-- to null when the request is consumed, denied or expires (A3 section 6.3).
-- access_code_hash is plain SHA-256 ONLY on the section 6.3 reliance (long
-- random client-generated code treated as >= 128-bit class; 20-64 printable
-- ASCII input bound). status is the guarded-transition state (rule 13);
-- expiry is enforced on every read, and at most 3 pending per user (later
-- card). user_id is NULL for creation attempts that name no account (OQ-5
-- pending); the per-(email, prefix) caps live in Tier-2 rows either way.
CREATE TABLE auth_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  request_device_identifier TEXT NULL,
  device_type INTEGER NULL,
  request_ip TEXT NULL,
  public_key TEXT NOT NULL,
  access_code_hash BLOB NOT NULL,
  enc_key TEXT NULL,
  master_password_hash TEXT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  response_device_id TEXT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  responded_at INTEGER NULL,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX auth_requests_expires_at ON auth_requests (expires_at);
CREATE INDEX auth_requests_user_id ON auth_requests (user_id);

-- Personal vault: ciphers and folders (A1 section 2.2, spec section 3.7) ------
--
-- Types 1-8 (spec section 3.7). user_id is set for personal ciphers;
-- organization_id is reserved for org ciphers (no organizations table yet:
-- the FK lands with it; personal rows always set user_id). Encrypted fields
-- are opaque TEXT EncStrings / type-JSON stored byte-for-byte (A1 section
-- 2.1). updated_at is the per-object revision and optimistic-concurrency
-- token (R6 pattern 2); deleted_at is the trash soft state swept by the
-- cipher card. cipher_user_state (per-user folder/favorite/archive) is NOT
-- here: the cipher card's feature migration adds it with its behaviour.
CREATE TABLE ciphers (
  id TEXT PRIMARY KEY,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  organization_id TEXT NULL,
  type INTEGER NOT NULL CHECK (type BETWEEN 1 AND 8),
  name TEXT NOT NULL,
  notes TEXT NULL,
  data TEXT NULL,
  fields TEXT NULL,
  password_history TEXT NULL,
  key TEXT NULL,
  reprompt INTEGER NOT NULL DEFAULT 0 CHECK (reprompt IN (0, 1)),
  encrypted_for TEXT NULL,
  deleted_at INTEGER NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((user_id IS NULL) <> (organization_id IS NULL))
) STRICT;
CREATE INDEX ciphers_user_id ON ciphers (user_id);
CREATE INDEX ciphers_organization_id ON ciphers (organization_id);

CREATE TABLE folders (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX folders_user_id ON folders (user_id);

-- Mail outbox (spec sections 3.3, M2-R7) --------------------------------------
--
-- Every mail event is an outbox row (verify re-send, hint, new-device,
-- delete-recover, register verify); mail-disabled behaviours and delivery
-- are later cards (M3 owns transport). recipient is the real address (rows
-- are written only for real events, never as an enumeration probe, so no
-- Tier-2 HMAC masking applies here). token_hash carries the SHA-256 of the
-- mailed link token when the mail carries one, for resend-invalidation
-- lookups by the mail cards. sent_at NULL means unsent (the M3 claim query).
CREATE TABLE mail_outbox (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  recipient TEXT NOT NULL,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  token_hash BLOB NULL,
  created_at INTEGER NOT NULL,
  sent_at INTEGER NULL
) STRICT;
CREATE INDEX mail_outbox_sent_at ON mail_outbox (sent_at);

-- User and device columns ------------------------------------------------------
--
-- kdf_legacy (A3 section 2.2, v4 note): set at import when the stored client
-- KDF is below the new-write minimums, counted in the import report, cleared
-- only by the KDF-change batch. NULL means "no client KDF stored" (invited
-- accounts); new-write accounts carry 0.
ALTER TABLE users ADD COLUMN kdf_legacy INTEGER NULL
  CHECK (kdf_legacy IS NULL OR kdf_legacy IN (0, 1));

-- mfa_epoch (A3 sections 5.3, 7.1, 7.7, 9.2): bumped on every provider
-- change, admin 2FA removal, recovery-code use and every stamp reset; the
-- remember token is accepted only when its remember_epoch equals this.
-- Existing rows backfill 0 (no providers, no remember tokens outstanding).
ALTER TABLE users ADD COLUMN mfa_epoch INTEGER NOT NULL DEFAULT 0;

-- Device refresh family (A3 sections 4.2, 6.1): the current refresh family id
-- (16 random bytes base64url, stored plaintext per the section 4.2 design:
-- secrecy of the family id is assumed only pre-reuse-detection, and the
-- server must match it without a hash) and pruned_through (highest pruned
-- generation; never moves down).
ALTER TABLE devices ADD COLUMN family TEXT NULL;
ALTER TABLE devices ADD COLUMN pruned_through INTEGER NULL;

-- Two-factor remember binding (A3 section 7.7): the SHA-256 of the issued
-- osvrm_ token stays in twofactor_remember_hash (0001); these bind it to the
-- issuing epoch with a 30-day expiry. NULL while no remember token stands.
ALTER TABLE devices ADD COLUMN remember_epoch INTEGER NULL;
ALTER TABLE devices ADD COLUMN remember_expires_at INTEGER NULL;
