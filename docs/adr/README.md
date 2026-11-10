# Architecture decision records

For product direction, see the [README roadmap](../../README.md#roadmap). These records
remain the authority for architecture rationale and supersession, including historical
future-release and deferred-design notes; they are not an implementation or release schedule.

These records describe the architecture decisions behind the server: what we decided,
why, what we rejected, and what follows. All of them have status **Accepted (v0)**: the
first accepted set, written before most features shipped. Records are numbered in the
order they were written (`0001`–`0008`) and are never renumbered. A later record can
replace part of an earlier one. Where that happened, the earlier record states the current
rule and marks the passage as superseded, naming the record that replaced it. Some
commands and tables named here belong to later releases and are not in the repo yet;
`docs/deploy.md` and `docs/troubleshooting.md` describe what ships today. Client-facing
behaviour follows what the official Bitwarden clients expect; where a record needs a
concrete reference point it names the behavioural reference (Vaultwarden 1.37.4).

| #                                                   | Title                            | Decision in one line                                                                                                                                                                                                                                                          |
| --------------------------------------------------- | -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [ADR-001](0001-system-architecture.md)              | System architecture              | One Worker (API, web vault, admin) with three Durable Object classes, one D1 database, one private R2 bucket, one Queue, three Workflows and Cron; no KV; every authorization decision goes through one `policy` module and every write through one guarded `db/write` layer. |
| [ADR-002](0002-d1-schema-and-migrations.md)         | D1 schema and migrations         | One D1 database; UUID text ids, integer epoch-microsecond timestamps, opaque ciphertext; hand-written expand/contract SQL migrations gated by six migration tests in CI.                                                                                                      |
| [ADR-003](0003-sync-state-machine.md)               | Sync state machine               | A strictly increasing account revision, bumped in the same batch as every change for a user set computed inside that batch; `/api/sync` is one consistent read on the primary; no server-side sync cache.                                                                     |
| [ADR-004](0004-notifications.md)                    | Notifications                    | A per-user hibernating hub on Durable Objects speaking the clients' MessagePack protocol, fed by an after-commit outbox; mobile push is an opt-in adapter, off by default.                                                                                                    |
| [ADR-005](0005-deploy.md)                           | Deploy                           | One deploy script behind the Deploy button, the local CLI and GitHub Actions; environment validation, `OSV-Dnnn` troubleshooting codes, a rollback matrix, and a Docker evaluation profile on `workerd`.                                                                      |
| [ADR-006](0006-backup.md)                           | Backup                           | Daily signed bundles encrypted to an operator-held public key, taken in a short write-freeze window that security-reducing writes always cancel; delayed deletion for R2 objects; a verified restore into a clean install.                                                    |
| [ADR-007](0007-email.md)                            | Email                            | A `Mailer` with typed, secret-free, context-escaped templates over a replaceable `MailTransport` adapter; token-bearing mail is sent inline, other mail through the Queue.                                                                                                    |
| [ADR-008](0008-server-secrets-and-admin-session.md) | Server secrets and admin session | Three random roots (`JWT_KEY_WRAP`, `AUTH_KEK`, `PRELOGIN_KEY`) used only through HKDF labels, plus `ADMIN_SETUP_TOKEN`; the JWT signing key wrapped in D1; a host-only, strict admin session cookie. Supersedes the earlier secret names in ADR-001, -002, -005 and -006.    |
