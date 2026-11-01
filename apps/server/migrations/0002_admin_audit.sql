-- SPDX-License-Identifier: AGPL-3.0-or-later
-- 0002_admin_audit: the admin audit log (ADR-008 §8.4.3, m1-spec §3.2).
--
-- Expand-only: adds one table and one index, touches nothing existing.
-- Rows are non-secret by construction: events name what happened, and
-- `detail` carries only counts and timestamps — never the setup code, the
-- admin passphrase, or session/CSRF secrets. A later migration that stores
-- secret-looking values here must register them in ENCRYPTED_COLUMNS (or
-- justify an exclusion), or the MT-3 completeness test goes red.
CREATE TABLE admin_audit (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  event TEXT NOT NULL CHECK (event IN ('setup_failed', 'setup_disabled', 'sealed', 'login_failed', 'login_throttled', 'login_ok', 'signout', 'recover_armed')),
  ip_prefix TEXT NULL,
  detail TEXT NULL
) STRICT;
CREATE INDEX idx_admin_audit_at ON admin_audit (at);
