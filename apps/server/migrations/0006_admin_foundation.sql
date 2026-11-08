-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Additive admin config CAS and versioned public audit envelope. Existing
-- config_overrides and admin_audit (including its closed CHECK) are untouched.
-- No view storage, route activation, data rewrite or retention policy.

CREATE TABLE admin_config_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL CHECK (revision >= 0 AND revision <= 9007199254740991)
) STRICT;

INSERT INTO admin_config_state (id, revision) VALUES (1, 0);

CREATE TABLE admin_audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE CHECK (length(id) = 36),
  schema_version INTEGER NOT NULL CHECK (schema_version = 1),
  at INTEGER NOT NULL CHECK (at >= 0 AND at <= 9007199254740991),
  event TEXT NOT NULL CHECK (event IN ('config_set', 'config_remove', 'config_reset', 'audit_export')),
  credential_kind TEXT NOT NULL CHECK (credential_kind = 'admin_passphrase'),
  operation_id TEXT NOT NULL CHECK (length(operation_id) = 36),
  section TEXT NOT NULL CHECK (section IN ('access.who-can-join', 'access.sign-in-rules', 'access.admin-protection', 'features', 'integrations', 'email', 'backups.schedule', 'audit')),
  target_kind TEXT NOT NULL CHECK (target_kind IN ('setting', 'audit_view')),
  target_id TEXT,
  target_label TEXT CHECK (target_label IS NULL OR length(CAST(target_label AS BLOB)) <= 320),
  setting_key TEXT CHECK (setting_key IS NULL OR setting_key IN ('SIGNUPS_ALLOWED', 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS')),
  change_json TEXT CHECK (change_json IS NULL OR (length(CAST(change_json AS BLOB)) <= 2048 AND json_valid(change_json))),
  risk_panel TEXT NOT NULL CHECK (risk_panel IN ('not_required', 'completed')),
  ip_prefix TEXT,
  -- Initial keys have no RiskPanel toggle; future variants need review.
  CHECK (risk_panel = 'not_required'),
  CHECK (COALESCE(
    (event = 'audit_export' AND section = 'audit' AND target_kind = 'audit_view'
      AND target_id IS NULL AND target_label = 'Audit log'
      AND setting_key IS NULL AND change_json IS NULL)
    OR
    (event IN ('config_set', 'config_remove', 'config_reset')
      AND target_kind = 'setting' AND setting_key IS NOT NULL
      AND target_id = setting_key AND change_json IS NOT NULL
      AND ((setting_key = 'SIGNUPS_ALLOWED' AND section = 'access.who-can-join'
              AND target_label = 'Who can create an account')
        OR (setting_key = 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS' AND section = 'integrations'
              AND target_label = 'Client feature flags'))), 0)),
  CHECK (CASE WHEN change_json IS NULL THEN 1 WHEN json_valid(change_json) THEN COALESCE(
    json_type(change_json, '$') = 'object'
    AND json_type(change_json, '$.v') = 'integer' AND json_extract(change_json, '$.v') = 1
    AND json_extract(change_json, '$.key') = setting_key
    AND json_type(change_json, '$.before') = 'object' AND json_type(change_json, '$.after') = 'object'
    AND json_extract(change_json, '$.before.source') IN ('deploy', 'admin', 'default')
    AND json_extract(change_json, '$.after.source') IN ('deploy', 'admin', 'default')
    AND ((setting_key = 'SIGNUPS_ALLOWED'
      AND json_type(change_json, '$.before.override') IN ('null', 'true', 'false')
      AND json_type(change_json, '$.after.override') IN ('null', 'true', 'false')
      AND json_type(change_json, '$.before.effective') IN ('true', 'false')
      AND json_type(change_json, '$.after.effective') IN ('true', 'false'))
    OR (setting_key = 'EXPERIMENTAL_CLIENT_FEATURE_FLAGS'
      AND json_type(change_json, '$.before.override') IN ('null', 'array')
      AND json_type(change_json, '$.after.override') IN ('null', 'array')
      AND json_type(change_json, '$.before.effective') = 'array'
      AND json_type(change_json, '$.after.effective') = 'array'))
    AND ((event = 'config_set' AND json_type(change_json, '$.after.override') <> 'null')
      OR (event IN ('config_remove', 'config_reset')
        AND json_type(change_json, '$.before.override') <> 'null'
        AND json_type(change_json, '$.after.override') = 'null')), 0) ELSE 0 END)
) STRICT;

CREATE INDEX admin_audit_events_at_id ON admin_audit_events (at DESC, id DESC);
CREATE INDEX admin_audit_events_section_event_at_id ON admin_audit_events (section, event, at DESC, id DESC);
CREATE INDEX admin_audit_events_operation_id ON admin_audit_events (operation_id);
CREATE INDEX admin_audit_events_target ON admin_audit_events (target_kind, target_id, at DESC, id DESC);
