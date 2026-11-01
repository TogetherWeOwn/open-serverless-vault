# ADR-003: Sync state machine

Status: Accepted (v0)

## Context

- Clients poll `GET /api/accounts/revision-date` (epoch milliseconds) and run a full
  `GET /api/sync` when it changes. Live notifications trigger targeted updates or a full
  sync. Every hub connect or reconnect runs a full sync.
- The client contract has no delta-sync endpoint. `/api/sync` always returns everything
  the user may see.
- The cipher update path carries a `lastKnownRevisionDate`, and the official clients
  expect a 1-second optimistic concurrency check on it.

## Decision

### 3.1 Server state per user

| State                   | Stored as                                                           | Moves when                                                                                                                                  |
| ----------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Account revision `R(u)` | `users.revision_ms`, **strictly increasing**                        | Any committed change to data `u` can see (§3.2)                                                                                             |
| Per-object revision     | `updated_at` (µs) on ciphers, folders, Sends, collections, policies | That object is saved. Which operations touch it matches what the clients expect.                                                            |
| Session validity        | `security_stamp`, device refresh-token hash                         | Session revocations (password, KDF or email change, key rotation, deauthorize, admin disable, emergency takeover, org admin password reset) |

**Monotonic bump:** `revision_ms = MAX(now_ms, revision_ms + 1)`. Clients compare at
millisecond resolution, so two changes in the same millisecond, or a clock step backwards,
must still produce a new value. This is our own rule. Clients see no difference except
that they never miss a change.

### 3.2 Who gets bumped, and when

- **Same batch, always.** The bump is part of the write batch. A client can never see a
  new `R(u)` before the data, nor the data without a new `R(u)`.
- **The affected-user set is computed inside the batch**, by an
  `UPDATE users … WHERE id IN (<subquery over memberships, collections and groups>)` on
  the same snapshot, not passed in from an earlier read. A membership that changes
  concurrently is therefore either fully before or fully after the bump.
- **Who is affected:** the owner for personal items. For org ciphers, confirmed members
  with access-all or a collection link, plus group routes when groups are enabled.
  Per-user-only changes (folder move, favorite, archive) bump the acting user only.
  Org-wide changes (policy writes, collection-access changes, membership removal) bump
  every affected member.
- **Session revocations bump the target user too**, so devices that still poll see a
  change and then fail the per-request account check.

### 3.3 `/api/sync`

- **One read batch on the primary.** A D1 `batch()` is one SQL transaction, so profile,
  memberships, collections, policies, ciphers, folders and Sends come from **one
  consistent snapshot**. That is stronger than the behavioural reference, which reads
  table by table without a transaction.
- The response has the shape the official clients expect, including
  `organizationsNew`, `policiesNew` and `userDecryption.userKeyId`. SSH-key ciphers are
  filtered by the `Bitwarden-Client-Version` header for clients that cannot read them.
- **Above about 20,000 ciphers** the response is streamed in keyset pages. Pages are
  separate statements, so the snapshot weakens. The handler records `R(u)` before the
  first page and re-reads it after the last. If it moved, it sends a `SyncVault`
  notification to that user after responding, so the client syncs again. No partial state
  is ever cached on the server.

### 3.4 Conflict handling

| Object                                          | Rule                                                                                                                                                                                 | Error on conflict                                                                     |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| Cipher update                                   | The 1-second tolerance is in the `WHERE` clause: the stored `updated_at` must not be more than 1 s newer than `lastKnownRevisionDate`. Skipped if the field is absent or unparsable. | 400 "The client copy of this cipher is out of date. Resync the client and try again." |
| Cipher org mismatch                             | The stored org must equal the request org.                                                                                                                                           | 400 "Organization mismatch…"                                                          |
| Folders, Sends, collections, policies           | Last writer wins.                                                                                                                                                                    | —                                                                                     |
| Update of a hard-deleted or inaccessible object | The guard changes no row; a re-read on the primary decides.                                                                                                                          | 400 or 404, as the clients expect per route                                           |
| Key rotation                                    | Conditional flip (ADR-001 §1.3).                                                                                                                                                     | 400 resync-and-retry                                                                  |
| Concurrent import, bulk share, purge            | `ops` staging plus conditional flip.                                                                                                                                                 | 400 resync                                                                            |

### 3.5 Cipher lifecycle (server view)

| From              | Event                                                             | To                                         | Revision effects                                                    | Notification (UpdateType)   |
| ----------------- | ----------------------------------------------------------------- | ------------------------------------------ | ------------------------------------------------------------------- | --------------------------- |
| —                 | create                                                            | active                                     | `updated_at` = now; bump affected                                   | 1 SyncCipherCreate          |
| active            | update, share or collections change                               | active                                     | `updated_at` = now (not for collection-only changes); bump affected | 0 SyncCipherUpdate          |
| active            | soft delete                                                       | trashed (`deleted_at` set)                 | `updated_at` = now; bump                                            | 0                           |
| trashed           | restore                                                           | active                                     | `updated_at` = now; bump                                            | 0                           |
| active or trashed | hard delete, or trash auto-purge (Cron, `TRASH_AUTO_DELETE_DAYS`) | gone (attachment objects move to `trash/`) | bump                                                                | 2 SyncLoginDelete           |
| any               | per-user folder, favorite or archive                              | same                                       | acting user bump only                                               | 0                           |
| many              | bulk operations, import, purge                                    | —                                          | bump                                                                | 4 SyncCiphers / 5 SyncVault |

### 3.6 Cache invalidation after revocation

- **Server:** there is **no** server-side cache of sync responses, permissions, sessions
  or memberships (ADR-001 §1.5). The per-request account check and every authorization
  read go to the primary. So nothing on the server must be invalidated on revocation; the
  stamp rotation itself is the invalidation.
- **A sync-response cache stays deferred.** It is admitted only if load tests show D1
  saturation from sync storms, and then only under three conditions: it is consulted
  **after** the account check of the same request; its key includes `R(u)`,
  `security_stamp`, the client-version bucket and `excludeDomains`, so a session
  revocation, membership removal, access change or policy change all miss the old entry;
  and it stores the response encrypted under a per-deployment key, because profile and
  org metadata are server-readable.
- **Clients** learn of a revocation in this order: (1) `LogOut` (11) on the hub and the
  socket close (ADR-004); (2) the next API call or refresh fails with 401 or
  `invalid_grant`; (3) the next revision poll. Membership removal sends `SyncOrgKeys` (6)
  so the client drops that org's data.

## Alternatives considered

- **A delta-sync endpoint:** not in the client contract; the official clients would not
  call it.
- **Read replicas with bookmark cookies:** the clients will not echo them.
- **A server-side per-change log for replay:** unnecessary, because every reconnect does a
  full sync.

## Consequences

- Simple correctness: a sync is always a snapshot that reflects every commit before it.
- Full-sync cost grows with vault size; a large organization is the CPU and D1 hot spot.
  The deferred cache is the first lever.

## Open questions

- Under what measured load should the sync-response cache be admitted?
- Does any official client send a concurrency token for folders or Sends that would need
  a conflict check?
- How often do clients poll the revision date when the hub is unavailable?
- Do clients require microsecond precision in RFC 3339 dates, or is millisecond precision
  enough?
