# ADR-001: System architecture

Status: Accepted (v0)

## Context

- The baseline platform is Cloudflare Workers Paid. Services are chosen for correctness,
  security, durability, simplicity and idle cost, not because they exist. An ordinary
  vault must not need Containers or Sandboxes.
- Local measurements show that login (PBKDF2 at 600,000 iterations, about 50 ms), a
  5,000-item sync (about 87 ms) and a 10,000-item import (about 328 ms) fit Worker CPU
  limits, and that the notification hub fits Durable Objects with hibernation.
- D1 has no interactive transactions. `batch()` is the only atomic unit.
- Organization authorization is the most error-prone area in a server of this kind. The
  structural answer is one policy module and one write layer that make an unguarded write
  hard to express.

## Decision

### 1.1 Components and bindings

| Binding (name in `wrangler.jsonc`)   | Service                                             | Purpose                                                                                                                                                                              | Authoritative?                                 |
| ------------------------------------ | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- |
| `ASSETS`                             | Workers Static Assets                               | Our web vault and admin UI. Asset requests are free.                                                                                                                                 | n/a                                            |
| `DB`                                 | D1 (one database)                                   | Every authoritative record (ADR-002), including events.                                                                                                                              | **Yes, the only one**                          |
| `BLOBS`                              | R2 (one private bucket)                             | Attachments `att/…`, Send files `send/…`, backups `backup/…`, delayed-delete `trash/…`. No `r2.dev`, no custom domain.                                                               | Blob bytes only; the D1 row decides visibility |
| `USER_HUB`                           | DO class `UserHub` (SQLite-backed, hibernation API) | One object per user, holding that user's hub sockets.                                                                                                                                | No                                             |
| `AUTH_REQUEST_HUB`                   | DO class `AuthRequestHub`                           | One object per pending auth request (anonymous hub).                                                                                                                                 | No                                             |
| `CONN_LEASE`                         | DO class `ConnLease`                                | Per-client (IPv6 /64 or IPv4) connection leases for the anonymous hub.                                                                                                               | No (abuse damping)                             |
| `JOBS`                               | Queue (one queue, typed messages)                   | Large notification fan-out, `LogOut` retry, non-token email with retries (ADR-007), push sends (ADR-004).                                                                            | No                                             |
| `BACKUP_WF`, `PURGE_WF`, `KEYROT_WF` | Workflows                                           | Backup (ADR-006), account and org purge, key-rotation staging when the payload is too large for one request. Steps carry ids, keys, hashes, counts and cursors only, never row data. | No                                             |
| Cron Triggers                        | Cron                                                | Cleanup, trash and Send purge, event retention, auth-request and emergency-access timers, backup start.                                                                              | n/a                                            |
| `RL_GLOBAL`, `RL_CLIENT`             | Rate Limiting bindings                              | Admission steps 1 and 2. Abuse damping only; exact counters live in D1.                                                                                                              | No                                             |
| —                                    | **KV: not used**                                    | Nothing needs it. If it is ever added, only for data whose staleness cannot grant access.                                                                                            | Never                                          |

**Secrets** are Worker secrets, never in the repo or in build logs. ADR-008 is the full
inventory. In short: three random roots, `JWT_KEY_WRAP`, `AUTH_KEK` and `PRELOGIN_KEY`,
used only through HKDF sub-keys; `ADMIN_SETUP_TOKEN` until first-run setup is sealed;
`BACKUP_SIGNING_KEY` (ADR-006); `RESTORE_TOKEN`, present only during a restore (ADR-006);
the mail credential (ADR-007); and push credentials only if push is enabled (ADR-004).
_(Superseded passage: the earlier secret list here is replaced by ADR-008.)_

**Plain vars:** `DOMAIN`, feature switches, `BACKUP_PUBLIC_KEY` (public, ADR-006) and
`MAX_UPLOAD_BYTES`.

### 1.2 Request flow

1. **Admission:** global rate limit, then per-client rate limit (/64 or /32), then
   syntactic checks and JWT signature and expiry. CPU only, no database.
2. **Auth context:** read the user's security stamp, `enabled` flag, device row and any
   stamp exception from the D1 primary. This per-request account check is never cached.
3. **Policy:** `policy.decide(actor, action, resource)` returns allow or deny (with the
   403, 404 or 400 the official clients expect).
4. **Service:** the domain service builds **one guarded batch** through `db/write`: stamp
   guard, permission guard, revision bump and event.
5. **Commit:** if the batch changed nothing or a guard failed, re-read on the primary and
   map to 401, 403, 404, 409 or 400.
6. **After commit only:** `notify.enqueue(events)` dispatches through `ctx.waitUntil` (DO
   RPC) or the `JOBS` queue for large fan-out and retries.
7. **Response:** JSON in the shape and casing the official clients expect.

Anonymous routes (prelogin, token grants, Send access, auth requests, downloads, the
anonymous hub) run step 1, the route's own guarded D1 write, and steps 5 to 7. The hub
upgrade (`/notifications/hub`) runs steps 1 and 2, then hands the socket to `UserHub`.

### 1.3 Write guards

These patterns apply to every write in every ADR in this set.

- **Guarded writes, not check-then-write.** The authorization predicate is part of the
  write statement. If the write changes no row, the server re-reads on the primary to
  choose the error. The policy module still runs first, for error semantics and the fast
  path; the guard is the correctness backstop.
- **Stamp predicate.** Every write from an authenticated session re-checks, inside its own
  transaction, that the user is still enabled and the session's security stamp still
  matches. A single statement puts this in its `WHERE` clause. A multi-statement batch
  opens with an **abort guard**: an insert into a one-column table with `CHECK (x = 0)`
  that inserts only when the predicate is false, so D1 rolls back the whole batch. A
  stamp-guard failure maps to 401.
- **Credential issuance is guarded too.** Password, refresh-token and API-key grants check
  the stamp read at verification inside the write batch. The refresh grant also
  compare-and-swaps the stored refresh token. The access token is minted only after the
  batch commits.
- **Optimistic concurrency** for cipher updates is in the `WHERE` clause (ADR-003).
- **Multi-step operations** (large import, purge, key rotation) stage rows under an
  operation id and finish with one **conditional flip** batch that re-checks the caller's
  stamp, the id set and every replaced row's `updated_at`. Key rotation always uses the
  conditional flip, so it is all-or-nothing.
- **One-shot tokens and state machines** (auth requests, 2FA challenges, emergency access,
  Send access counts) move by guarded update (`WHERE status = <expected>`), never by
  read-then-delete.
- **No security state in isolate memory or KV.**

### 1.4 Module boundaries

| Module                | Owns                                                                                                                                                                                                                                                                                         | May import                                    | Must not                                                    |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- | ----------------------------------------------------------- |
| `http/`               | Hono app, routes, admission middleware, error mapper, casing                                                                                                                                                                                                                                 | `auth`, `policy`, `services/*`, `notify`      | touch `env.DB` or `env.BLOBS` directly                      |
| `auth/`               | token grants, JWT, device and stamp checks, admin session                                                                                                                                                                                                                                    | `db/read`, `db/write`, `crypto`               | make authorization decisions about resources                |
| **`policy/`**         | **the single central policy module.** Pure functions over facts read on the primary: membership, role, collection and group grants, org policies. It also exports the **SQL permission predicates** that `db/write` embeds as guards, so the decision and the guard come from one definition | `db/read`                                     | write anything; read KV, caches or role claims from the JWT |
| `services/<domain>/`  | vault, folders, sends, orgs, collections, groups, members, policies, emergency, devices, twofactor, admin, import, events                                                                                                                                                                    | `policy`, `db/*`, `storage`, `notify`, `mail` | build raw SQL outside `db/`                                 |
| `db/read`, `db/write` | statements and batches. `db/write` exposes only **guarded batch builders**: an authenticated batch cannot be built without a stamp guard, and an org-scoped one without a `policy` predicate. Revision bumps (ADR-003) are added by the builder, not by callers                              | `policy` (predicates only)                    | run `BEGIN`; read replicas (no `withSession()`)             |
| `storage/`            | R2 streaming upload and download, multipart, key naming, trash                                                                                                                                                                                                                               | —                                             | issue presigned URLs                                        |
| `notify/`             | `Notifier`, hub RPC, push adapter, Queue producer                                                                                                                                                                                                                                            | —                                             | carry vault data (ids only)                                 |
| `mail/`               | `Mailer` and `MailTransport` adapters (ADR-007)                                                                                                                                                                                                                                              | —                                             | receive secrets in template params                          |
| `do/`                 | `UserHub`, `AuthRequestHub`, `ConnLease`                                                                                                                                                                                                                                                     | `notify/protocol` (MessagePack framing)       | read or write D1 (the Worker validates before handing over) |
| `jobs/`               | Cron handlers, Queue consumer, Workflows                                                                                                                                                                                                                                                     | `services/*`, `db/*`                          | return row data from Workflow steps                         |
| `crypto/`             | WebCrypto wrappers: PBKDF2 verifier, JWT RS256, HKDF sub-keys and AEAD under the ADR-008 roots, backup envelope and manifest signature                                                                                                                                                       | —                                             | any decryption path for user vault data                     |

**Enforced in CI:** a dependency-boundary check encodes the "must not" column; a grep test
rejects `env.DB.prepare` and `env.DB.batch` outside `db/` and `withSession(` anywhere; a
unit test asserts that every exported `db/write` builder for authenticated routes includes
the stamp guard; a hibernation test (no timers, `acceptWebSocket`) runs on `do/`; a
Workflow step allow-list test runs on `jobs/`.

### 1.5 Isolate memory

Only immutable values: configuration loaded at isolate start, and the JWT verification key
set under the 60-second maximum age in ADR-008. The push relay access token (ADR-004) may
be cached per isolate. It is an outbound credential, not authorization state; losing it
only costs a token fetch.

## Alternatives considered

- **Split Workers (API, hub, admin) with service bindings.** Rejected: three deploy units
  and three rollback histories for no measured benefit. The `do/` classes already isolate
  the hub. Revisit if admin needs a separate hostname or CSP.
- **An Express-style framework under a Node adapter.** Rejected: it would add an
  abstraction layer over the Cloudflare target. Hono runs natively on Workers and is
  small.
- **A KV session or permission cache.** Rejected: KV is eventually consistent and is never
  authoritative. The per-request account check is under 1 ms of SQL.
- **D1 read replication for latency.** Off. If it is ever enabled, only non-security data
  (icons, static config, `/api/config`, `/alive`) may use replicas.
- **Per-tenant D1 databases.** Rejected for self-hosting: one install is one tenant, and
  10 GB holds about 4 million ciphers.

## Consequences

- Simple single-writer consistency, one deploy unit, one rollback history.
- The policy module and the write layer get the closest review.
- Every authenticated request pays one round trip to the D1 primary.
- A large organization's sync storm is serialized on one D1 database.

## Open questions

- How large is the per-request primary-read latency from regions far from the database?
- Should the single typed `JOBS` queue be split per purpose, so email retries cannot
  delay notification fan-out?
- What is Hono's routing cost at about 300 routes?
