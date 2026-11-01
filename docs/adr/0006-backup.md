# ADR-006: Backup architecture

Status: Accepted (v0)

## Context

- Backups must be encrypted, scheduled, versioned and validated. They cover D1 data, R2
  attachments and Sends, organization data, and account and key metadata. They must
  restore into a fresh deployment, never contain plaintext vault secrets, keep D1 and R2
  consistent with each other, and handle partial uploads, interrupted backups,
  migrations, object mismatches, deleted references, retention and key rotation. Real
  restoration must be tested.
- D1 Time Travel restores **only in place**. It cannot clone a database to a new copy,
  and there is no documented way to read a past bookmark without restoring it.
  `wrangler d1 export` exists, but a running export blocks other database requests, and
  it is CLI-only. Neither gives a non-blocking, consistent snapshot to a new place, so we
  build our own.
- Vault fields are encrypted by the client. Some server-side columns (emails, verifiers,
  push tokens, and the decrypted form of `AUTH_KEK` ciphertexts) are server-readable and
  must be encrypted in any backup.

## Decision

### 6.1 Layers

| Layer | What                                                                                                                                                  | RPO                 | Where                       | Encrypted                                          |
| ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------- | --------------------------- | -------------------------------------------------- |
| L0    | D1 Time Travel                                                                                                                                        | 1 min, 30 days      | same account, same database | by the platform                                    |
| L1    | **Daily snapshot bundle** (§6.2)                                                                                                                      | 24 h (configurable) | `BLOBS` `backup/<id>/`      | **yes, to the operator's public key**              |
| L2    | **Off-account copy:** `pnpm backup:pull` downloads L1 bundles and the referenced attachment and Send objects to the operator's machine or own storage | operator's schedule | outside Cloudflare          | yes (bundle); objects are already client-encrypted |

L2 is the documented recommendation. L0 and L1 alone do not survive the loss of the
Cloudflare account.

### 6.2 Snapshot bundle and consistency

#### 6.2.1 Write-freeze window

- **Starting a freeze.** The backup Workflow sets
  `system_state.write_freeze_until = now + FREEZE_MAX` (default 300 s) and
  `write_freeze_backup_id = <id>` in one guarded update that succeeds only when **no
  freeze is active** (`write_freeze_until IS NULL OR write_freeze_until <= now`). At most
  one freeze exists at a time. A manual "backup now" from the admin panel is refused when
  the last backup started less than `BACKUP_MIN_INTERVAL` ago (default 1 h, counting
  scheduled runs), and every start is an admin event. So the vault is never write-frozen
  for more than one `FREEZE_MAX` window per interval.
- **Frozen writes.** Every **snapshot-class** write (§6.2.2) that is **not
  security-reducing** adds one predicate to its guard: no active freeze. A frozen write
  returns **503 with `Retry-After`**. This predicate is in addition to the normal write
  guards (ADR-001 §1.3) and changes none of them.
- **Security-reducing writes are never blocked by the freeze.** The closed list is owned
  by the `policy` module as `isSecurityReducing(action)`:
  - every session revocation: deauthorize sessions, password change, KDF change, key
    rotation, email change, admin deauthorize or disable, emergency takeover, org admin
    password reset;
  - removal or revocation of an org membership;
  - collection-access reductions: a user or group link removed, `read_only` or
    `hide_passwords` set, `manage` or `access_all` cleared, a group membership removed;
  - every org policy write;
  - personal or org API key rotation; emergency-access reject or revoke by the grantor;
    Send disable or delete; 2FA provider disable by an admin.
- **How they keep the bundle consistent: abort and retry.** A security-reducing batch
  carries no freeze predicate. It ends with a statement that **cancels any active freeze
  in the same batch**: clear `write_freeze_until` and `write_freeze_backup_id`, and set
  that `backups` row to `aborted` with `abort_reason = <action class>`. The write commits
  at once. The cancelled run cannot seal (§6.2.3) and the Workflow retries it with backoff
  (default 5 min, at most 6 attempts per day). Repeated aborts raise a diagnostics warning
  and an admin email.
- **Error precedence on re-read** when more than one guard can fail: **401** (stamp
  predicate false), then **503** (freeze active and the batch is freeze-guarded), then
  **403/404/409** (permission), then **400** (optimistic concurrency).
- **What keeps working during a freeze:** reads and sync, notifications, logins and token
  refreshes (§6.2.2 shows that their batches touch no frozen column), and every
  security-reducing write. Frozen: ordinary vault edits, org grants and additions, and
  Send access-count increments (the client retries).

#### 6.2.2 Table and column classes

| Class           | Frozen?                                     | Backed up?                                       | Tables and columns                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| --------------- | ------------------------------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Snapshot**    | yes, unless the action is security-reducing | yes, consistent                                  | `users` (identity, keys, KDF and verifier columns, `security_stamp`, `revision_ms`, `api_key_wrapped`, settings), `organizations`, `org_api_keys`, `memberships`, `collections`, `collections_users`, `groups`, `groups_users`, `collections_groups`, `ciphers_collections`, `org_policies`, `ciphers`, `cipher_user_state`, `folders`, `attachments` (`available` only), `sends`, `emergency_access`, `twofactor` (except `last_used`), `config_overrides` |
| **Append-only** | no                                          | yes, rows with `date_at` before the freeze start | `events` (optional, `BACKUP_EVENTS`). Retention deletes by Cron are skipped while a freeze is active.                                                                                                                                                                                                                                                                                                                                                       |
| **Session**     | no                                          | **no**                                           | `devices` token columns (`refresh_token_hash`, `twofactor_remember_hash`; device rows are exported without them), `users.last_active_at`, `twofactor.last_used`, `user_stamp_exceptions`, `auth_requests`, `twofactor_challenges`, `rate_counters`, `admin_sessions`, `ops` and staging tables, `server_keys`                                                                                                                                               |
| **Install**     | no                                          | **no**                                           | `admin_state` (a restored install has its own admin, set by its own first-run setup), `system_state` (its `schema_version` and `install_id` go into the manifest), `backups`, `d1_migrations`                                                                                                                                                                                                                                                               |

`users`, column by column:

| Column(s)                                                 | Written by                                                                 | During a freeze                                                                                                                       |
| --------------------------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `security_stamp`                                          | session revocations only                                                   | security-reducing: commits and cancels the freeze                                                                                     |
| `revision_ms`                                             | the bump inside every write batch (ADR-003)                                | follows the class of the batch it is part of                                                                                          |
| `verifier_*`, `kdf_*`                                     | password or KDF change (security-reducing); KDF-iteration upgrade on login | a password or KDF change commits and cancels; the **login upgrade is skipped while a freeze is active** and retried on the next login |
| `api_key_wrapped`                                         | API key rotation                                                           | security-reducing: commits and cancels                                                                                                |
| `enabled`                                                 | admin disable (security-reducing) or enable (frozen)                       | as stated                                                                                                                             |
| `last_active_at`                                          | login, refresh                                                             | session class: not frozen, not backed up                                                                                              |
| everything else (`name`, `akey`, `public_key`, settings…) | profile and key routes                                                     | frozen (key rotation is a session revocation, so it cancels)                                                                          |

**Login and refresh avoid the freeze predicate by construction.** The login batch writes
the device row and token hashes (session), `last_active_at` (session), the login event
(append-only) and, only when no freeze is active, the KDF upgrade; `twofactor.last_used`
is session-class. The refresh batch writes only device token columns. Neither batch
carries the freeze predicate. A unit test asserts that no `db/write` builder for login or
refresh touches a snapshot-class column other than the conditional KDF upgrade.

#### 6.2.3 Export and sealing

- **Each export step** is one D1 read batch on the primary. Its **first statement
  checks** `write_freeze_backup_id = <this id> AND write_freeze_until > now`, and its next
  statement reads one keyset page. If the check fails (the freeze expired, was cancelled
  by a security-reducing write, or belongs to another run), the step reads nothing and
  the run is marked failed or aborted. The page is serialised as NDJSON, encrypted, and
  written to `backup/<id>/<table>/<n>.ndjson.enc`. The step returns only the key, the
  ciphertext SHA-256, the row count and the next cursor. So a run whose freeze has ended
  cannot keep reading after writes resume.
- **Sealing.** After the last page and the object validation (§6.3), the finalization
  step runs **one guarded batch**. In the same statement that clears the freeze, it
  requires `write_freeze_backup_id = <this id> AND write_freeze_until > now`, and in the
  same batch it sets `backups.status = 'sealed'` with the manifest SHA-256. If that guard
  matches no row, the run is marked `failed`, **no manifest hash is recorded and nothing
  is signed**. The freeze still self-expires at `FREEZE_MAX` if a Workflow crashes, so the
  vault is never frozen longer than that.
- **Signing** (§6.2.4) happens only for a manifest whose hash equals a `sealed` row. A
  retried signing step re-signs the same sealed hash and nothing else. A bundle without a
  valid signature is never offered for restore.
- **If the export cannot finish inside `FREEZE_MAX`**, the run fails (diagnostics and
  admin email) and the vault unfreezes. A **change journal**, written in the same batch
  as each snapshot-class write during a backup, is the fallback for large installs. It is
  specified only if restore-test timings show it is needed.
- **Server-side secret columns in the bundle:** the export step decrypts **every**
  `AUTH_KEK` ciphertext (MFA secrets, recovery-code display copies, API keys, IdP tokens)
  and writes the plaintext **only inside the encrypted bundle part**. Restore re-encrypts
  each one under the target install's `AUTH_KEK` (ADR-008 §8.8). Verifiers are exported
  as stored. Signing keys are not exported. No root secret ever enters a bundle.
  _(Superseded passage: replaces the earlier re-wrap of API keys only, with 2FA seeds
  exported as stored.)_

#### 6.2.4 Manifest, encryption and signature

- **Manifest** (`backup/<id>/manifest.json.enc`): bundle id, `created_at`, **source
  `install_id`**, server version, `schema_version`, backup key id, **signing key id**,
  per-part ciphertext hash and row count, and the **list of referenced object keys** with
  size and SHA-256 (from `attachments.content_sha256` and Send rows). Stored alongside it:
  the detached SHA-256 and a **detached signature** over the encrypted manifest by
  `BACKUP_SIGNING_KEY`.
- **Encryption:** a hybrid public-key envelope through WebCrypto. An ephemeral X25519 or
  RSA-OAEP-3072 wrap of a random AES-256-GCM key per bundle, per-part nonces,
  AAD = bundle id + part path. **The server holds only the public encryption key and
  cannot decrypt its own backups.**
- **Signature:** encryption to a public key proves nothing about who built the bundle, so
  every manifest is **signed** (Ed25519 or ECDSA P-256 through WebCrypto). A signing key
  on the server is acceptable because it gives no decryption path. The **verify key is
  pinned by the operator** at deploy time (ADR-005 step 3) and kept with the backup
  private key, off-account. Restore verifies the signature against the pinned key and
  **refuses unsigned bundles, bundles signed by an unknown key, and any bundle whose parts
  do not match the signed manifest**. So write access to backup storage alone is not
  enough to produce a restorable bundle.
- Signing-key rotation follows backup-key rotation (§6.5). The operator keeps old verify
  keys, labelled by key id, until the bundles made under them expire.

### 6.3 R2 objects

- Attachment and Send objects are **immutable per id** (a new upload gets a new key) and
  are already client-encrypted.
- **Delayed deletion:** deleting an attachment, a Send, or a cipher with attachments moves
  the objects to `trash/<orig-key>` with `delete_after = now + BACKUP_RETENTION_DAYS`
  (default 30). Cron deletes them after that. Any manifest inside the retention window is
  therefore restorable without copying objects every day.
- **The validation step** HEADs every referenced object and fails the run on a missing key
  or a size mismatch.
- **Partial uploads:** `pending` attachments and Sends whose file is not `available` are
  excluded. Their objects are orphans and Cron cleans them up.
- An optional full copy to a second bucket is a deployer option, not a default.

### 6.4 Restore into a clean install

`pnpm restore:cloudflare --bundle <dir|r2-id>` on the operator's machine:

1. **Choose and confirm the bundle.** The CLI lists the available bundles with id,
   `created_at`, source `install_id` and age. If the chosen bundle is **not the newest**
   from that source, or its `install_id` differs from the operator's recorded source
   install, the CLI requires a typed confirmation and states that every change after
   `created_at` (including revocations, password changes and 2FA resets) will be undone.
2. **Verify before anything else.** Check the manifest signature against the operator's
   **pinned verify key**, decrypt locally with the operator's private key, and check every
   part hash against the signed manifest. **Any failure (unsigned, unknown signing key,
   bad signature, hash mismatch, missing part, `schema_version` newer than the code) stops
   before anything is deployed or written.**
3. Deploy a fresh, empty install (ADR-005) at the **same server version** as the bundle's
   `schema_version`, or an older one followed by an upgrade.
4. **Open the restore endpoint.** The CLI sets a dedicated one-time `RESTORE_TOKEN` Worker
   secret (through stdin, never printed; not the admin setup token) and deploys with the
   `RESTORE_ENABLED` var. The endpoint is mounted **only** when that var is set. It accepts
   requests **only** while `system_state.restore_state` can move from `none` to `open` by
   a guarded update that also requires a fresh install with **no users** and first-run
   setup not completed. It is rate-limited. Because it is the most powerful endpoint in
   the system, all of these checks are in its guard, not in the handler.
5. **Load.** Rows go through the endpoint in foreign-key order with `defer_foreign_keys`,
   in batches over TLS. `AUTH_KEK` plaintexts are re-encrypted under the target's
   `AUTH_KEK` (ADR-008 §8.8). Objects are copied to the new bucket under their original
   keys and their SHA-256 is checked. For very large sets, the
   `wrangler d1 execute --file` path is allowed only through a CLI-created temp file in a
   `0700` directory that is deleted on success **and** on failure. The CLI writes
   plaintext rows nowhere else, because they include 2FA secrets and verifiers.
6. **Close the endpoint for good.** A guarded update moves `restore_state` from `open` to
   `done` (it never goes back). The CLI deletes `RESTORE_TOKEN` and redeploys without
   `RESTORE_ENABLED`, so the route is absent afterwards. Even if the var were left set,
   the guard rejects every request once `restore_state = done`.
7. **Post-restore checks and resets:** `PRAGMA foreign_key_check`, row counts and object
   hashes match the manifest. The target **generates its own JWT signing key and rotates
   every user's security stamp**, so all sessions end and users log in again. Users' KDF
   settings and verifiers are kept, so passwords still work. 2FA secrets and
   emergency-access state are preserved. **Personal and org API keys survive a restore**,
   just as the personal API key survives a session deauthorization.
8. **"What this restore can undo" report.** The CLI prints, for the operator, the security
   state the restore has set back to the snapshot: users disabled or not, memberships
   revoked or removed, 2FA providers enabled per user, emergency-access grants and their
   states, org policies and API key ids. When the source install or a newer bundle is
   still available, the report is a **diff** against it (members re-added, users
   re-enabled, 2FA re-enabled, policies reverted). Otherwise it lists the snapshot state
   with the bundle's age. Public registration stays disabled until the operator
   acknowledges the report.
9. Run upgrade migrations if the target version is newer (ADR-002 MT-2 covers this path).

### 6.5 Requirements checklist

| Concern                       | Handling                                                                                                                                                                                                                                                                                                                     |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Partially completed uploads   | excluded (`available` only); orphans swept                                                                                                                                                                                                                                                                                   |
| Interrupted backups           | Workflow steps resume; the freeze self-expires; every step re-checks the freeze it owns; a bundle is restorable only if it was **sealed** by the guarded freeze-release batch and **signed** (§6.2.3); security-reducing writes abort the run, which retries                                                                 |
| Database migrations           | the bundle records `schema_version`; restore at the same version, then migrate forward; deploys refuse to migrate while a freeze is active                                                                                                                                                                                   |
| Object version mismatches     | immutable keys, SHA-256 in the manifest, validation HEAD                                                                                                                                                                                                                                                                     |
| User and org key metadata     | wrapped user keys, RSA key pairs, org key copies, reset-password and emergency keys are snapshot-class rows, exported as stored                                                                                                                                                                                              |
| Deleted attachment references | delayed deletion at least as long as retention                                                                                                                                                                                                                                                                               |
| Backup retention              | `BACKUP_RETENTION_DAYS` (default 30) for bundles and `trash/`; an R2 lifecycle rule as a safety net                                                                                                                                                                                                                          |
| Encryption-key rotation       | user key rotation is a normal data change (rows carry new ciphertext). **Backup key rotation:** manifests record the encryption and signing key ids; the operator keeps old private keys and old verify keys until the bundles made under them expire; diagnostics warns when bundles exist for a key not marked as retained |
| Manual exports                | the admin "backup now" button runs the same Workflow, subject to `BACKUP_MIN_INTERVAL` and the one-freeze rule (§6.2.1). **There is no plaintext server-side export path.** Per-user exports stay client-side (the clients' encrypted JSON export)                                                                           |

### 6.6 Cost

The daily export reads the database once (D1 rows read), uses about 60 Workflow steps per
day, and stores 30 bundles plus `trash/` in R2. At small scale that adds roughly $0 to
$1.24 per month.

### 6.7 Restore test

The backup feature is not called done until this test passes. It runs on a throwaway
verification deploy with synthetic data only. **Every check is automated.**

| Step            | Action                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1 Seed          | Deploy install **A**. The synthetic generator creates at least 5 users (PBKDF2 and Argon2id KDFs; one with a V2 key and `key_id`), every cipher type 1–8, folders, favorites, archive, trash, password history, custom fields, at least 20 attachments (including one over 10 MiB through multipart), text and file Sends (with password, maximum access count, partly used), one org with at least 3 collections, groups, every role, two policies, an invited, an accepted, a confirmed and a revoked member, emergency access in at least three states, TOTP 2FA on one user, and events. The generator records each item's plaintext SHA-256 locally and plants **canary strings** in plaintext fields.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 2 Write load    | **Run 1:** during the freeze, a **deauthorize-sessions** and an **org member removal** are issued. Both must **commit at once** (no 503), the target's tokens must fail within one request, and run 1 must end `aborted`. A key rotation is also issued during run 1. **Run 2** (the Workflow retry): during the freeze, a script makes edits, creates, deletes, an attachment upload and delete, and a Send access. The ordinary writes get 503 with `Retry-After` and the script retries them. Logins and refreshes succeed throughout.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 3 Backup        | Run 2 completes and is sealed and signed. `pnpm backup:pull` copies the bundle and objects off-account. A second, newer bundle is taken afterwards for the old-bundle check (6n).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 4 Clean install | Deploy install **B** with fresh resources under a different prefix. A is kept for comparison, then torn down.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 5 Restore       | `pnpm restore:cloudflare` into B, timed (RTO).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 6 Verify        | (a) Row-level equality between B and the manifest for every snapshot-class table. (b) Every object present with an equal SHA-256. (c) `foreign_key_check` empty. (d) **Consistency:** every step 2 write is either wholly present or wholly absent; the key rotation is all-new or all-old for that user; no attachment row lacks its object and no object is referenced by a missing row. (e) **Official client:** for each synthetic user, the official Bitwarden CLI (pinned version) logs in, syncs, decrypts every item and downloads every attachment, and the plaintext hashes equal the generator's records; plus one desktop or browser-extension unlock. (f) **Org:** a member sees exactly their collections; a non-member and the revoked member see none. (g) TOTP 2FA login works with the restored secret. (h) A Send opens by link with its password and keeps its access count. (i) Emergency-access states are preserved. (j) Pre-restore access and refresh tokens are rejected; a fresh login works; the personal API key (`client_credentials`) **still works** and the API key view returns the same key (§6.4 step 7); the deauthorized user's and the removed member's state from step 2 is present. (k) **Zero knowledge:** a byte search of the decrypted bundle, the R2 objects and D1 for every canary string finds nothing. (l) **Integrity:** a bundle with one flipped byte, a missing part, or a newer `schema_version` is refused before any write; a bundle that is correctly encrypted to the public key but unsigned, or signed by an unknown key, is refused before any deploy or write. (m) **Freeze expiry:** with `FREEZE_MAX` forced below the export time, the run ends `failed`, no `sealed` row and no signature exist, writes resume at expiry, and the restore CLI refuses the bundle. (n) **Old bundle:** choosing the older of the two bundles requires the typed confirmation, and the step 8 report lists what it reverts. (o) **Restore endpoint:** after restore, the route returns 404 and a replayed `RESTORE_TOKEN` request is rejected; a restore into an install that has a user is rejected. |
| 7 Report        | RPO (bundle age), RTO, freeze duration, number of aborted runs and retry delay, bundle size, operation counts.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |

**Pass means every check in step 6 is green.** The same test is re-run at a larger scale
before a later release.

## Alternatives considered

- **Time Travel only:** same account and database, no off-site copy, and restore
  overwrites live data. Kept as L0 only.
- **`wrangler d1 export` from the operator CLI:** blocks every request, reads included,
  for the whole export, and produces a plaintext SQL dump of server-readable columns on
  the operator's machine. Allowed only as an emergency tool, piped straight into the same
  encryption step; not the scheduled path.
- **Restore to a bookmark, export, restore back:** overwrites the live database twice and
  cancels in-flight queries. Rejected.
- **A change journal instead of a freeze:** no write pause, but one extra row per write
  and a replay step. Deferred.
- **Freezing every snapshot-class write, including revocations:** rejected. Revocations
  must never wait for a backup.
- **Letting security-reducing writes commit and marking the bundle dirty:** rejected for
  abort-and-retry. A bundle that exists but must never be used is easy to misuse during a
  stressful restore.
- **Encrypt-only bundles with a detached hash:** rejected. Encryption to a public key does
  not show who made the bundle; signatures do.
- **A server-held backup decryption key:** would give the server a way to decrypt its own
  metadata backups. Rejected.

## Consequences

- A short daily write pause (expected to be seconds at personal scale; to be measured)
  buys a consistent D1 and R2 bundle.
- The operator must keep the backup private key safe; losing it makes every backup
  useless. The deploy guide says so in bold.
- A restore logs everyone out, by design. Restoring an older bundle sets security state
  back to that bundle's time; the old-bundle confirmation and the step 8 report make this
  visible to the operator.
- Security-reducing writes during the window delay the backup, never the write itself.

## Open questions

- How long is the freeze at large-organization scale, and is a change journal needed?
- Which backup envelope format, manifest signature algorithm and library should be used?
- How do the official clients behave on a 503 with `Retry-After` during a freeze?
- Will D1 gain a clone or bookmark-read feature that could replace the freeze?
- What should the defaults be for the backup time, `FREEZE_MAX` and
  `BACKUP_MIN_INTERVAL`?
