# ADR-005: Deploy design

Status: Accepted (v0)

## Context

Deployment is a product feature. A deployer should be able to open the repo, pick a
Cloudflare path, authorize, provision, set secrets, migrate, deploy, finish first-run
setup, open the vault and point an official client at the URL.

Platform facts: `wrangler deploy` auto-provisions bindings declared without ids. The
Deploy to Cloudflare button needs a self-contained app directory and can only prompt for
secrets. `wrangler rollback` keeps 100 versions, cannot cross a Durable Object class
migration, and never rolls back D1.

## Decision

### 5.1 Three entry points, one script

`scripts/deploy.mjs` holds all deploy logic (`scripts/deploy` is a thin wrapper). It is
used by:

1. **The Deploy to Cloudflare button.** The deployable app, `apps/server/`, is
   self-contained. `docs/deploy.md` describes how the button path completes the scripted
   steps today.
2. **`pnpm deploy:cloudflare`** on the deployer's machine after `wrangler login`.
3. **GitHub Actions** `deploy.yml` (`workflow_dispatch`) with a scoped
   `CLOUDFLARE_API_TOKEN`. Choose Workers Builds **or** Actions for a given Worker, not
   both.

### 5.2 What the script does, in order

| Step                   | Action                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Fails with                                    |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| 1 Validate environment | wrangler version at or above the pinned floor; authenticated account; Workers Paid active and the zone's request-body limit, where the token can read them (the body limit sets `MAX_UPLOAD_BYTES` and the attachment-size warning); account id unambiguous; `DOMAIN` set and `https://`; compatibility date; required bindings; required secrets present and not a published example value (ADR-008 §8.5); **`ENV=dev` refused on any remote deploy**, which also rules out the `log` mail adapter (ADR-007). Nothing is provisioned until validation passes.                                                                                                                                           | `OSV-D1xx`                                    |
| 2 Provision            | D1, R2 and the Queue (bindings without ids), Durable Object classes from `new_sqlite_classes`, Workflows from config.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `OSV-D2xx`                                    |
| 3 Secrets              | Generate each absent random root (`JWT_KEY_WRAP`, `AUTH_KEK`, `PRELOGIN_KEY`) locally, checked with `wrangler secret list` (presence only), and pipe it to `wrangler secret put` through **stdin**. An existing value is **never regenerated**. Rotation is a separate, named `--rotate-secret <name>` command with documented effects (ADR-008 §8.2). The admin setup token follows ADR-008 §8.5 and §8.6. When backups ship, `BACKUP_SIGNING_KEY` is generated the same way; its verify key is written to the operator's local backup-key directory and only its fingerprint is printed (ADR-006 §6.2.4). _(Superseded passage: the earlier secret list and bootstrap token are replaced by ADR-008.)_ | `OSV-D3xx`                                    |
| 4 Pre-migration safety | Read `system_state.schema_version`; refuse a downgrade; print and record the **Time Travel bookmark**; on upgrades, trigger an on-demand backup (ADR-006) and wait for it unless `--skip-backup` is given.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `OSV-D4xx`                                    |
| 5 Migrate              | `wrangler d1 migrations apply DB --remote` (expand-only migrations, ADR-002).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `OSV-D5xx`, plus the bookmark restore command |
| 6 Deploy               | `wrangler deploy`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | `OSV-D6xx`                                    |
| 7 Health check         | Poll `/alive`, `/api/config` (version equals this release) and the unauthenticated part of `/admin/diagnostics` (schema version as expected, bindings present).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `OSV-D7xx`                                    |
| 8 Hand-off             | Print the server URL, the first-run link `/admin/setup`, the client hint ("Self-hosted → server URL") and a cost note (the $5 plan is not unlimited).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | —                                             |

### 5.3 First-run admin setup

The first admin is created at `/admin/setup` by redeeming the one-time
`ADMIN_SETUP_TOKEN`. The token is checked with reserve-then-compare against burn state in
D1 `admin_state`, at most five comparisons per token. A correct token sets the admin
passphrase verifier (PBKDF2-HMAC-SHA256, 600,000 iterations) and seals the install, after
which every setup route returns 404 and deploy tooling deletes the secret. Public
registration stays **disabled** until the admin enables it. The JWT signing key is
generated by the Worker on first need and stored in `server_keys`, wrapped under
`JWT_KEY_WRAP`. Setup goes through the normal admission order. Full rules: ADR-008 §8.2,
§8.4 and §8.6. _(Superseded passage: the earlier bootstrap design is replaced by
ADR-008.)_

### 5.4 Health checks and diagnostics

- `/alive` and `/api/config` are public, as the clients expect.
- `/admin/diagnostics` (admin session) shows: bindings present; schema version and pending
  migrations; zone body limit and `MAX_UPLOAD_BYTES`; email mode and last send result;
  push mode and last relay error; last backup time, status and size; events row count and
  projected size; the Durable Object hibernation self-test; Cron last-run times. **It never
  prints secret values**, only presence.

### 5.5 Troubleshooting output

Every script failure prints an `OSV-Dnnn` code, the failed check, the likely cause and the
exact next command. Codes are grouped by step (`D1xx` for step 1, and so on, `D8xx` for
rollback, `D9xx` for rotation) and listed in `docs/troubleshooting.md`. Examples:
`OSV-D104` `ENV=dev` refused for a remote target; `OSV-D105` plan and body limit not
readable with this token (informational); `OSV-D402` remote schema newer than this
release, refusing a downgrade; `OSV-D501` migration failed, with the printed
`wrangler d1 time-travel restore DB --bookmark <b>` command; `OSV-D701` `/alive`
unreachable after deploy.

### 5.6 Upgrade and rollback

- **Upgrade** is steps 1 to 8 on a new release tag. Release notes state the schema
  versions and whether a release contains a contraction.
- **Rollback matrix:**

  | Situation                                          | Action                                                                                                                               |
  | -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
  | Code regression, no Durable Object class migration | `wrangler rollback`. Safe because migrations are expand-only and MT-5 (ADR-002) proved the previous release works on the new schema. |
  | Release contained a Durable Object class migration | Roll **forward** with a fix.                                                                                                         |
  | Migration failed part-way                          | Time Travel restore to the printed bookmark. Writes after the bookmark are lost; operator decision.                                  |
  | Data corruption found later                        | Restore from backup (ADR-006); operator decision.                                                                                    |

- `pnpm deploy:cloudflare --rollback` wraps the first row and refuses the second
  (`OSV-D801`).

### 5.7 Node and Docker local option

- The portable target is **the same Worker on `workerd`**, not a second Node backend. The
  `docker/` profile runs the built Worker under Miniflare/`workerd` with local
  SQLite-backed D1, local R2 and local Durable Objects, persisted to a volume. It serves
  local development, CI, client compatibility testing and evaluation self-hosting.
- It is labelled **"evaluation and testing; not the supported production target"** until
  a later ADR decides otherwise. Mail in this profile can use plain SMTP (ADR-007).
- No portability abstraction is added to the Cloudflare code path beyond the bindings
  themselves.

## Alternatives considered

- **Terraform or Pulumi provisioning:** more moving parts than wrangler auto-provisioning
  for a self-hoster. Rejected.
- **A Node.js re-implementation of the bindings** (better-sqlite3, filesystem blobs): a
  second backend to test and secure. Rejected.
- **Printing the setup token in CI logs:** rejected. It is shown only on an interactive
  terminal (ADR-008 §8.5).

## Consequences

- One script to test; all entry points run the same steps.
- Rollback is safe only because ADR-002 forbids non-expand migrations in a release.

## Open questions

- Does `wrangler deploy` provision Workflows from config on the first deploy in every
  path?
- What request-body limit applies on `workers.dev`?
- Can the script detect Workers Paid and the zone plan with the deployer's token scopes?
- Is Miniflare's persistence good enough to call the Docker profile "evaluation", or
  should it say "development only"?
