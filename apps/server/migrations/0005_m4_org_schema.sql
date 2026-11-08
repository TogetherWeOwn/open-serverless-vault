-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Offline org schema only: ADR-002 sections 2.1-2.4, A2 sections 6.3 / 4.4.
-- No routes, keys, backfills or live migration. Application rollback retains DDL.
-- A2 AZ-D5: every relation carries non-null org scope and composite FKs.
-- A2 AZ-R12 supersedes ADR-002 revision_at with an integer revision.

CREATE TABLE organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  billing_email TEXT NULL,
  public_key TEXT NULL,
  private_key_wrapped TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE org_api_keys (
  organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  type INTEGER NOT NULL,
  api_key_wrapped TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
  PRIMARY KEY (organization_id, type)
) STRICT;

CREATE TABLE memberships (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  user_id TEXT NULL REFERENCES users (id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  akey TEXT NULL,
  status INTEGER NOT NULL CHECK (status IN (-1, 0, 1, 2)),
  type INTEGER NOT NULL CHECK (type BETWEEN 0 AND 4),
  access_all INTEGER NOT NULL DEFAULT 0 CHECK (access_all IN (0, 1)),
  permissions TEXT NULL,
  reset_password_key TEXT NULL,
  external_id TEXT NULL,
  invited_by_email TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, user_id)
) STRICT;
CREATE INDEX memberships_user_status ON memberships (user_id, status);
CREATE INDEX memberships_org_status ON memberships (organization_id, status);

CREATE TABLE collections (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  external_id TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, id)
) STRICT;

CREATE TABLE groups (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  access_all INTEGER NOT NULL DEFAULT 0 CHECK (access_all IN (0, 1)),
  external_id TEXT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, id)
) STRICT;

CREATE TABLE collections_users (
  organization_id TEXT NOT NULL,
  collection_id TEXT NOT NULL,
  membership_id TEXT NOT NULL,
  read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
  hide_passwords INTEGER NOT NULL DEFAULT 0 CHECK (hide_passwords IN (0, 1)),
  manage INTEGER NOT NULL DEFAULT 0 CHECK (manage IN (0, 1)),
  PRIMARY KEY (organization_id, collection_id, membership_id),
  FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, membership_id) REFERENCES memberships (organization_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX collections_users_membership ON collections_users (membership_id);

CREATE TABLE groups_users (
  organization_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  membership_id TEXT NOT NULL,
  PRIMARY KEY (organization_id, group_id, membership_id),
  FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, membership_id) REFERENCES memberships (organization_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX groups_users_membership ON groups_users (membership_id);

CREATE TABLE collections_groups (
  organization_id TEXT NOT NULL,
  collection_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1)),
  hide_passwords INTEGER NOT NULL DEFAULT 0 CHECK (hide_passwords IN (0, 1)),
  manage INTEGER NOT NULL DEFAULT 0 CHECK (manage IN (0, 1)),
  PRIMARY KEY (organization_id, collection_id, group_id),
  FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, group_id) REFERENCES groups (organization_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX collections_groups_group ON collections_groups (group_id);

-- A full unique index is eligible as an FK parent; a partial index is not.
-- Personal ciphers remain NULL-scoped and cannot be linked through a non-null org.
CREATE UNIQUE INDEX ciphers_org_id ON ciphers (organization_id, id);
CREATE TABLE ciphers_collections (
  organization_id TEXT NOT NULL,
  cipher_id TEXT NOT NULL,
  collection_id TEXT NOT NULL,
  PRIMARY KEY (organization_id, cipher_id, collection_id),
  FOREIGN KEY (organization_id, cipher_id) REFERENCES ciphers (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, collection_id) REFERENCES collections (organization_id, id) ON DELETE CASCADE
) STRICT;
CREATE INDEX ciphers_collections_collection ON ciphers_collections (collection_id);
CREATE INDEX ciphers_collections_cipher ON ciphers_collections (cipher_id);

CREATE TABLE org_policies (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
  type INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  data TEXT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, type)
) STRICT;

-- ADR-002: historical event identifiers are not relations. No FKs or cascades.
CREATE TABLE events (
  id TEXT PRIMARY KEY,
  type INTEGER NOT NULL,
  user_id TEXT NULL,
  organization_id TEXT NULL,
  cipher_id TEXT NULL,
  collection_id TEXT NULL,
  group_id TEXT NULL,
  membership_id TEXT NULL,
  acting_user_id TEXT NULL,
  policy_id TEXT NULL,
  device_type INTEGER NULL,
  ip_address TEXT NULL,
  date_at INTEGER NOT NULL
) STRICT;
CREATE INDEX events_org_date ON events (organization_id, date_at);
CREATE INDEX events_user_date ON events (user_id, date_at);

-- Existing organization_id columns cannot acquire REFERENCES via ALTER TABLE.
-- Expand-only fallback: equivalent immediate checks, no table rebuild/backfill.
-- Parent removal/rekey is RESTRICT until its ciphers/Sends are explicitly cleaned.
CREATE TRIGGER ciphers_org_insert BEFORE INSERT ON ciphers
WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id)
BEGIN
  SELECT RAISE(ABORT, 'ciphers organization missing');
END;
CREATE TRIGGER ciphers_org_update BEFORE UPDATE OF organization_id ON ciphers
WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id)
BEGIN
  SELECT RAISE(ABORT, 'ciphers organization missing');
END;
CREATE TRIGGER sends_org_insert BEFORE INSERT ON sends
WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id)
BEGIN
  SELECT RAISE(ABORT, 'sends organization missing');
END;
CREATE TRIGGER sends_org_update BEFORE UPDATE OF organization_id ON sends
WHEN NEW.organization_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.organization_id)
BEGIN
  SELECT RAISE(ABORT, 'sends organization missing');
END;
CREATE TRIGGER organizations_owned_delete BEFORE DELETE ON organizations
WHEN EXISTS (SELECT 1 FROM ciphers WHERE organization_id = OLD.id) OR EXISTS (SELECT 1 FROM sends WHERE organization_id = OLD.id)
BEGIN
  SELECT RAISE(ABORT, 'organization still owns vault rows');
END;
-- REPLACE's implicit delete need not fire delete triggers. Check both ids before
-- rekeying, and reject inserts at an owned id before conflict resolution.
CREATE TRIGGER organizations_owned_update BEFORE UPDATE OF id ON organizations
WHEN NEW.id <> OLD.id AND (EXISTS (SELECT 1 FROM ciphers WHERE organization_id IN (OLD.id, NEW.id)) OR EXISTS (SELECT 1 FROM sends WHERE organization_id IN (OLD.id, NEW.id)))
BEGIN
  SELECT RAISE(ABORT, 'organization still owns vault rows');
END;
CREATE TRIGGER organizations_owned_insert BEFORE INSERT ON organizations
WHEN EXISTS (SELECT 1 FROM ciphers WHERE organization_id = NEW.id) OR EXISTS (SELECT 1 FROM sends WHERE organization_id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'organization still owns vault rows');
END;
