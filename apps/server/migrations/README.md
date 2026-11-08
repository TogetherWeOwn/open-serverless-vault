<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# D1 migrations and the migration-test harness (A1 §2.5–§2.6)

Migration `0001_initial.sql` is the v0 schema: only the tables M1 code uses
(A1 ADR-002 §2.2 with ADR-008 rev 3.1 applied). Everything else follows
expand-only with its feature.

## What 0001 contains, and why

| Tables                                                                | Source                                                                                                                                                                                         |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `abort_guard`, `ops`, `system_state`, `backups`                       | Machinery (A1 §2.2, ADR-006 §6)                                                                                                                                                                |
| `admin_state` (setup-token fail count, burned flag, token generation) | ADR-008 §8.4.2 / spec §3.2                                                                                                                                                                     |
| `admin_sessions`                                                      | ADR-008 §8.4.3 (R6 rule 14: session in D1, not KV)                                                                                                                                             |
| `server_keys` (JWT set, wrapped private halves, one-active index)     | ADR-008 §8.4.1                                                                                                                                                                                 |
| `config_overrides`                                                    | A1 §2.2 (`config.json` equivalent)                                                                                                                                                             |
| `users`, `devices`, `user_stamp_exceptions`                           | Rule-1 auth context (R6 rules 1–3)                                                                                                                                                             |
| `rate_counters`                                                       | A1 `login_attempts`, renamed and generalized (ADR-008 §8.4.3). M1 uses it for admin login; the other counters stay M2. Included because the M1 admin code reads it, per the secrets inventory. |

Conventions (A1 §2.1): UUID text ids, INTEGER epoch-microsecond `*_at`,
`INTEGER 0/1` booleans, foreign keys on every relation (`ON DELETE CASCADE`
only where the parent owns the rows), all tables `STRICT` (see OQ-D3 below).
Timestamps in seed/fixture rows are fixed constants, never `now()`, except the
`admin_state` seed `updated_at` which the first admin write replaces.

A3 §14 additions (refresh records, throttle rows and the rest) are M2
migrations and are not here.

## What 0002 contains, and why

Migration `0002_admin_audit.sql` adds the `admin_audit` table (ADR-008
§8.4.3, m1-spec §3.2): the append-only log for admin setup and session
events (`setup_failed`, `setup_disabled`, `sealed`, `login_failed`,
`login_throttled`, `login_ok`, `signout`, `recover_armed`). Rows are
non-secret by construction (`detail` carries only counts and timestamps),
so no new `ENCRYPTED_COLUMNS` entries. Its committed fixture
(`fixtures/v0002.sql`) is byte-identical to v0001: the table ships empty.

## What 0003 contains, and why

Migration `0003_m2_personal_vault.sql` is the M2 personal-vault schema,
expand-only on M1's v0: ten new tables plus four `ADD COLUMN`s, no reshapes,
no data rewrites. Every addition maps to the A3 §14
(`adr-authn`) bullet "A1: the schema must carry ..." or to the A1 §2.2
column groups; the source section is cited per table in the file header.

- Refresh families (`refresh_records` + `devices.family`/`pruned_through`,
  A3 §§4.2, 6.1): one row per issued token; the 4-live + 64-tombstone ring
  bound and `pruned_through`-never-decreasing are enforced by the refresh
  behaviour (later card), not by DDL.
- Tier-2 counters (`rate_counters.expires_at`, `success_markers`,
  `reverify_counters`, A3 §8): HMAC-keyed rows under the
  `auth-kek:throttle-hmac:v1` sub-key; `expires_at` NULL means no expiry for
  the M1 admin-login rows.
- One-shot tokens (`one_shot_tokens`, A3 §5.4) and short-code challenges
  (`short_code_challenges`, A3 §5.4 v4 note): link-token SHA-256
  (`plain-sha256:long-secret`) vs short-code HMAC
  (`hmac-sha256:short-code:v1` with `kid`, enforced by the
  secret-inventory lint).
- 2FA providers (`twofactor`, A3 §7.1): one row per provider type 0–8,
  AEAD data under the AUTH_KEK MFA sub-key with `kek_kid` (A3 §10.4).
- Login-with-device (`auth_requests`, A3 §6.3): `access_code_hash` is plain
  SHA-256 only on the §6.3 entropy reliance; `enc_key`/`master_password_hash`
  are type-4 EncStrings nulled after life.
- Personal vault (`ciphers`, `folders`, A1 §2.2): types 1–8, exactly one
  owner (`user_id` XOR `organization_id`); `organization_id` carries no FK
  until the organizations table lands. Encrypted fields are opaque TEXT
  EncStrings stored byte-for-byte.
- Mail outbox (`mail_outbox`, spec §§3.3, M2-R7): one row per mail event;
  `token_hash` carries the mailed link-token SHA-256 when the mail carries one.
- User/device columns: `users.kdf_legacy` (NULL = no client KDF stored) and
  `users.mfa_epoch` (NOT NULL DEFAULT 0; remember tokens and every 2FA change
  key off it), `devices.remember_epoch`/`remember_expires_at` (30-day binding).

R-1 seeding boundary (A3 §7.1): no deployed build (routes, admin, generator)
may create `twofactor` rows. Provider rows are seedable ONLY in the test
harness, through `seedTwoFactorForTest()` in `test/migrations/fixtures.ts`;
the default fixture for every version contains no `twofactor` rows, the MT-2
R-1 test pins both halves, and the secret-inventory lint (`R-1`) fails CI if
anything under `apps/server/src` references the seeder or `test/migrations`.

## What 0004 contains

`0004_m3_advanced_personal.sql` prepares source schema only. It does not
activate an endpoint, apply a live migration, implement crypto or establish
milestone/auth readiness.

- `twofactor` retains its composite PK and gains a nullable unique UUID `id`,
  `secret_aead` (types 0/2/8 only, non-null id required) and a 32-byte
  `recovery_code_hash` (type 8 only). No row or legacy data is backfilled.
  Existing NULL-id harness rows are inert: no secret_aead, no verification or
  fallback to `data`. That retained column is now non-secret provider metadata;
  `last_used` is the type-0 TOTP step count, not a timestamp.
- Future MFA writers must pair `kek_kid` with `secret_aead`, reject missing or
  non-canonical ids and mismatched kids, and generate an immutable fresh UUID
  on enrolment/replacement. KEK rotation and backups preserve the id. Enrolment
  writes both recovery halves together; no runtime writer is added here.
  No-backfill compatibility depends on the harness-only R-1 boundary and no
  release of 0003 without 0004; if either changes, stop for Engineering review.

- `attachments`: opaque filename/key, independent declared and actual byte
  counts, pending/available state, ciphertext integrity hash and cleanup deadline.
- `sends`: opaque metadata/key, nullable password verifier/salt/iteration triple
  (32/64 bytes and server-set 100,000 iterations), counts, expiry/deletion and
  file reservation/completion fields. Account PBKDF2 remains 600,000.
- M2's `short_code_challenges.code_hash`/`kid`/`attempts` remain the sole short-code
  scheme; `subject` carries a pending enrolment email. Only `invalidated_at` and
  the `(user_id, purpose, consumed_at)` lookup are added. New purposes are
  `email-2fa-login:v1`, `email-2fa-enrol:v1`, `protected-action-otp:v1`;
  `new-device-otp:v1` is reserved, not activated. Existing purposes are unchanged.
- WebAuthn, Duo and user-verification state tables are session-class, excluded
  from backups. WebAuthn challenges are public; opaque library state must be
  reviewed for absence of key material before its runtime writer ships. Duo
  state/nonce and UVTs retain only SHA-256 comparison values for 256-bit inputs.
  Pending Duo state references its user, retaining the submitted device identifier
  without requiring a device row before full authentication. Later callbacks must
  verify that binding. Post-authentication UVTs retain the composite device FK.
- `delayed_object_deletions` retains original/trash locators and the deletion
  deadline after the owning row disappears. No cascading owner FK may erase it.
- Reuse `users.mfa_epoch`, `devices.twofactor_remember_hash`/`remember_epoch`/
  `remember_expires_at`, every existing backup seal/abort/freeze field, and
  `system_state` freeze/restore/install/schema fields. `mail_outbox.purpose`
  already discriminates categories; no plaintext mail-token column is added.

The v0004 fixture adds files, text/password/file Sends and MFA session state;
provider seeding remains harness-only. v0001–v0003 generator streams are frozen.
These are opaque PRNG fixtures, not cryptographic vectors: MT-4/MT-5 retain
pre-release fail-closed activation, and `releases.json` remains unchanged.

### Upgrade and rollback

0004 adds tables, indexes and nullable columns; it removes/renames no M2
field and rewrites no existing row or secret. MT-2 and MT-3 exercise old fixtures
through the chain, while MT-6 continues probing the old guards on the expanded
schema. Source regen uses an ephemeral in-memory SQLite database only; Actions
runs the D1 six-test gate and scratch-only wrangler apply path.

Rollback is to the prior application build while leaving the additive schema
in place; never run a down migration or delete retained objects. Any future
live application still needs its own backup/bookmark and release process.
This card neither selects a backup encryption format nor installs this schema.

## What 0005 contains (offline organization subset)

Inventory before editing: 0001–0004 contained no production org tables. The
existing `ciphers.organization_id` and `sends.organization_id` were nullable
owner columns without org FKs. `mail_outbox` already had `purpose`, recipient,
optional user, token hash and timestamps; it needs no duplicate table/columns.
The `offline_*` relations in the policy harness are test-only facts, not a
second production membership model.

0005 reuses ADR-002 §2.2's canonical `organizations`, `memberships`,
`collections`, `groups`, `org_policies`, `org_api_keys`, `events` and four
relation tables. Membership status is -1/0/1/2, type 0–4, and bound users are
unique within an org (NULL-user invitations remain possible). Permission JSON
stays opaque configuration; no unverified custom-role fields are added.
`org_api_keys.revision` is a non-negative INTEGER per A2 AZ-R12, not the
superseded `revision_at`. Monotonic compare-and-swap remains the future writer's
responsibility. API-key type and policy-type enums are not guessed here.

Every grant/link has non-null `organization_id` and two composite FKs. Parent
`(organization_id, id)` keys are unique. This forbids cross-org endpoints even
when both ids exist, raw user ids in place of membership ids, missing endpoints,
and personal ciphers in org collections. Updates and parent re-scoping are
checked too. Owned relations cascade on deletion; events intentionally do not:
ADR-002's event ids are historical references without FKs, and survive removal
of the described rows.

### Recorded schema deltas and D1 evidence

- **Full, not partial, cipher unique index.** SQLite/D1 cannot use a partial
  unique index as an FK parent. `mt1-org-schema` includes an executable D1
  partial-index probe that rejects even a same-org child with `foreign key
  mismatch`, then exercises real composite FKs backed by the full index.
  A full `(organization_id, id)` unique index is safe because `id` was already
  globally unique; non-null relation scope excludes personal rows. No generated
  column or composite-relation trigger fallback is needed.
- **Existing owner-column enforcement.** D1's SQLite dialect cannot `ALTER
  TABLE ... ADD CONSTRAINT` onto an existing column (the same test pins the
  syntax rejection). Rebuilding `ciphers`/`sends` would violate this subset's
  additive-only boundary. Seven additive triggers instead check org existence on
  cipher/Send insert and owner update and RESTRICT org delete/rekey/replacement
  while either the source or displaced destination owns those rows. The insert
  guard runs before conflict resolution, covering `INSERT OR REPLACE`/`REPLACE`
  without relying on recursive delete triggers (`recursive_triggers=0` in D1).
  It conservatively rejects any insert targeting a vault-owning org id, including
  conflict-ignore/upsert forms; update metadata with `UPDATE`, not an insert.
  New `organizations` is `WITHOUT ROWID`, so its id is the only replacement
  identity; hidden rowid aliases cannot bypass the id guards. MT-1 checks both
  cipher and Send ownership, rejected-write graph preservation, rowid rejection
  and normal metadata/empty-org operations. Cleanup must explicitly remove/move
  the vault rows first; no migration rewrites them. This is not a claim that D1
  lacks composite FKs.
  Legacy orphan owner values, if a future import supplies them, are an explicit
  importer/release prerequisite: these triggers neither repair nor certify
  pre-existing orphan data. The known fixtures contain no such rows.
- **Mail reuse.** The v0005 fixture adds a synthetic policy-revocation mail row
  to the existing purpose-discriminated outbox. Same-commit policy enforcement
  and actual mail delivery remain runtime work; there is no outbox backfill.

The D1 tests and scratch wrangler apply run in Actions. No remote D1 evidence,
live migration, route safety, lab unlock or milestone acceptance is claimed.

### Classification, fixtures and rollback

Org public keys are public; org private halves, membership `akey` and
`reset_password_key` and collection names are opaque client ciphertext. Org API
keys retain ADR-008's AUTH_KEK api-key-aead storage class. The inventories and
MT-3 track each cell, including each `(organization_id, type)` API-key row.
The type-3-labelled fixture wraps are PRNG storage corpus, not decryptable
vectors; no key is generated, wrapped, unwrapped or validated here. Write-once,
atomic confirm, escrow release and lifecycle conditions stay with their route
cards. Offline policy predicates and their pending deny map are unchanged.

The v0005 generator extends the frozen v0001–v0004 streams with two orgs,
all relation tables, membership statuses/roles, policies, API revisions and
historical events. MT-1 pins constraints, MT-2 checks additive upgrade and all
old values, MT-3 checks byte preservation, and MT-4 pins fixture reproducibility.
MT-5 retains its fail-closed released-contract hook and adds a prior personal
SQL-shape read/write probe on the expanded schema; MT-6 keeps the old guard
probes. These are offline compatibility checks, not released-client proof.
`releases.json` is unchanged. Roll back the application only, retain the
expanded schema, never run a down migration or backfill.

## Files

- `0001_initial.sql` — the migration. **Never edit an applied migration.**
  `migrations/` holds _only_ applied-migration files matching
  `NNNN_name.sql`: `wrangler d1 migrations apply` queues every `.sql` file
  in this directory, so anything else here would run in production.
- `manifest.json` — SHA-256 over the normalized bytes of every migration file.
  MT-1 fails CI if a file changes, gains, or loses its entry.
- `../schema/schema.snapshot.sql` — pinned schema after applying every
  migration in order, kept out of `migrations/` for the wrangler reason
  above. MT-1 fails CI on any drift.
- `releases.json` — released schema versions. Empty pre-release; the first
  release pins its version here and MT-2/MT-4/MT-5 activate automatically.
- `../test/migrations/` — the harness: `harness.ts`, `fixtures.ts`
  (deterministic synthetic generator + `ENCRYPTED_COLUMNS` registry +
  harness-only `seedTwoFactorForTest()` for the R-1 boundary),
  `fixtures/v0001.sql` (the v1 fixture, frozen), `fixtures/v0002.sql` and
  `fixtures/v0003.sql` (committed generator output for those versions),
  `mt1`–`mt6` tests.
- `../schema/secret-inventory.json` — the storage-class inventory for every
  server-verified secret column plus exclusion reasons, enforced by
  `scripts/check-secret-inventory.mjs` (`pnpm lint:secrets`, CI job
  `secret-inventory`): AN-OTP-HASH-01 completeness and entropy
  (E1–E4), the AN-ZK re-run proving no plaintext-password /
  plaintext-master-key / plaintext-user-key / plaintext-refresh-secret
  column (E5), and the R-1 src boundary.

## Regenerating (maintainer)

```sh
pnpm migrations:regen   # manifest + snapshot + committed fixtures, all from sources
pnpm migrations:check   # read-only gate for CI (see below)
```

`schema.snapshot.sql` and `fixtures/vNNNN.sql` are generated, never
hand-edited. A migration PR must ship the new fixture for its version or the
MT-2 gate goes red (A1 §2.6: no schema version without a fixture).

`pnpm migrations:check` is the rule-3 gate (A1 §2.5: an applied migration is
never edited). The manifest alone cannot prove that — regen rewrites it from
the same tree — so `check` verifies, read-only: (a) every `migrations/*.sql`
file matches `NNNN_name.sql`, and the directory, the manifest, and the
harness's static `MIGRATION_FILES` imports agree exactly (a file wrangler
would apply but no MT test covers is red); (b) every manifest entry pinned
on `origin/main` is unchanged — only new keys may be added; (c) regen output
matches the committed bytes (no hand edits, no forgotten regen); (d) the
real production path, `wrangler d1 migrations apply DB --local` against a
scratch dir, succeeds (local Miniflare only: no account, no spend).

## The six-test gate (A1 §2.6)

| Test                         | State  | Passes when                                                                                                                                                                                                                                                       |
| ---------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MT-1 fresh apply             | Active | Empty D1 applies cleanly; schema equals the snapshot; `foreign_key_check` empty; manifest pins every file (`migrations:check` additionally pins the directory shape, the merge-base, regen drift, and the real wrangler apply path)                               |
| MT-2 upgrade path            | Wired  | Per released fixture: later migrations apply, FK check empty, row counts preserved. Pre-release: fixture-per-migration rule (v0001/v0002/v0003) + per-version loader + R-1 (empty default `twofactor`, seeder inserts one row)                                    |
| MT-3 ciphertext preservation | Active | Every `ENCRYPTED_COLUMNS` cell byte-identical across later migrations, plus a tamper control that proves the comparator fails                                                                                                                                     |
| MT-4 decrypt after migration | Wired  | Per-version generator reproducibility + committed-fixture parity (v0001/v0002/v0003; v0002 byte-identical to v1 by design); real KDF vectors at the first released version (fail-closed until they land)                                                          |
| MT-5 N-1 compatibility       | Wired  | Previous release contract suite green on the new schema (fail-closed hook)                                                                                                                                                                                        |
| MT-6 guard survival          | Active | R6 probes P6–P10 and P12 green on the migrated schema; P11 (conditional flip) runs live against the real `ciphers` table plus a test-local staging table: the clean flip commits and the stale-snapshot abort holds (rotation owns the production staging tables) |

## Local answers recorded (M1-6)

- **OQ-D3 (`STRICT` tables on D1): answered YES locally.** Miniflare D1
  accepts `CREATE TABLE ... STRICT` and rejects wrongly typed inserts into
  STRICT tables (MT-1 pins both). All 0001 tables are STRICT. Remote
  confirmation rides the verification deploy (M1-17), which asks OQ-D3
  remotely.
- **OQ-D5 (`json_each(?)` for bulk ids, R6 Q6): answered YES locally.**
  `IN (SELECT value FROM json_each(?))` with a bound JSON array works on
  Miniflare D1, and the guard predicate in `harness.ts` uses `json_each`
  over the exception `routes` column in the shape product guards will use.
- **R8 Q4 (FK enforcement and composite FKs): answered YES locally.**
  `PRAGMA foreign_keys = 1` by default, FK violations fail the statement,
  composite foreign keys work, and `PRAGMA foreign_key_check` is available
  (MT-1 asserts the empty check on every run). `PRAGMA defer_foreign_keys`
  for future reshape migrations is VERIFIED per R6 §2.1 and stays the
  documented mechanism; 0001 creates fresh tables and does not reshape.

## Harness notes (test-run D1 shim)

Two behaviours of the local D1 shim shaped the harness; production
`wrangler d1 migrations apply` needs neither workaround:

- `exec()` executes one line per statement, so the harness splits migration
  and fixture scripts into single statements and collapses newlines before
  executing. `splitStatements` is quote- and paren-aware.
- The shim keeps an internal `_cf_METADATA` table. Dumps, table lists, and
  `emptyDatabase` exclude it (and `d1_migrations`, owned by wrangler) via the
  same `GLOB` filter the offline regen script uses. Stored SQL is
  whitespace-canonicalized so the offline snapshot and the D1 view compare
  byte-identical.
