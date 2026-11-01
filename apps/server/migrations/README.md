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
  (deterministic synthetic generator + `ENCRYPTED_COLUMNS` registry),
  `fixtures/v0001.sql` (committed output of the generator), `mt1`–`mt6` tests.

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

| Test                         | State  | Passes when                                                                                                                                                                                                                         |
| ---------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MT-1 fresh apply             | Active | Empty D1 applies cleanly; schema equals the snapshot; `foreign_key_check` empty; manifest pins every file (`migrations:check` additionally pins the directory shape, the merge-base, regen drift, and the real wrangler apply path) |
| MT-2 upgrade path            | Wired  | Per released fixture: later migrations apply, FK check empty, row counts preserved. Pre-release: fixture-per-migration rule + loader wiring                                                                                         |
| MT-3 ciphertext preservation | Active | Every `ENCRYPTED_COLUMNS` cell byte-identical across later migrations, plus a tamper control that proves the comparator fails                                                                                                       |
| MT-4 decrypt after migration | Wired  | Generator reproducibility + committed-fixture parity now; real KDF vectors at the first released version (fail-closed until they land)                                                                                              |
| MT-5 N-1 compatibility       | Wired  | Previous release contract suite green on the new schema (fail-closed hook)                                                                                                                                                          |
| MT-6 guard survival          | Active | R6 probes P6–P10 and P12 green on the migrated schema. P11 (conditional flip) needs cipher/staging tables from a later feature migration: skipped with a tripwire that fails if those tables appear without the probe               |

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
