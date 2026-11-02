# Deploy troubleshooting

Every failure from `scripts/deploy.mjs`, the Deploy button, and
`.github/workflows/deploy.yml` prints a code of the form `<PREFIX>-Dnnn` with
its fix inline. `<PREFIX>` is `OSV` unless `codePrefix` in
`apps/server/src/product.ts` says otherwise. This page mirrors that catalog,
plus the restore and rotation runbooks.

## Failure catalog

| Code     | Step     | Meaning                                                       | Fix                                                                                                                                                                                                                                                   |
| -------- | -------- | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| OSV-D101 | 1        | wrangler executable not found                                 | Install the repo-pinned wrangler (`pnpm install` in `apps/server`) or pass `--wrangler <path>`.                                                                                                                                                       |
| OSV-D102 | 1        | wrangler version below the pinned floor                       | Run `pnpm install` in `apps/server` to get the pinned wrangler, then re-run.                                                                                                                                                                          |
| OSV-D103 | 1        | not authenticated with Cloudflare                             | Run `wrangler login` (local path) or set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` (Actions path).                                                                                                                                           |
| OSV-D104 | 1        | `ENV=dev` against a remote account is refused                 | Unset `ENV` (or set `ENV=prod`) for remote runs; `ENV=dev` is local-only.                                                                                                                                                                             |
| OSV-D105 | 1        | account plan and zone body limit unverifiable with this token | Informational: the deployer token cannot read billing/zone plan. Confirm Workers Paid is active on the account and note the attachment cap in `docs/deploy.md` before uploading large files.                                                          |
| OSV-D106 | 1        | DOMAIN unset or invalid                                       | Set DOMAIN to the public origin with `--set-domain ORIGIN` (or `DOMAIN` env / `domain` workflow input): remote needs `https`, no localhost; local `http://localhost:8787` is fine.                                                                    |
| OSV-D107 | 1        | `wrangler.jsonc` missing required bindings or settings        | Restore the binding (d1 `DB`, r2 `BLOBS`, queues `JOBS`, DO classes, workflows, ratelimits) or `compatibility_date` from `main`.                                                                                                                      |
| OSV-D108 | 1        | published example secret value refused                        | Generate a real value (`docs/deploy.md`); example values from `.dev.vars.example` can never work.                                                                                                                                                     |
| OSV-D109 | 1        | required secret missing with no terminal to read it from      | Pipe the value on stdin, run on an interactive terminal, or set `ADMIN_SETUP_TOKEN` (Actions masked secret).                                                                                                                                          |
| OSV-D110 | 1        | migrations directory or manifest unreadable                   | Restore `apps/server/migrations/` and `manifest.json` from `main`.                                                                                                                                                                                    |
| OSV-D111 | 1        | release version unreadable                                    | Restore `apps/server/src/services/config.ts` (`CONFIG_VERSION`) from `main`.                                                                                                                                                                          |
| OSV-D201 | 2        | provisioning failed                                           | Fix the error above and re-run: a dry-run failure means nothing was created; a D1 failure leaves existing resources untouched.                                                                                                                        |
| OSV-D202 | 2        | rate-limit namespace ids missing or invalid                   | Choose positive-integer ids (`^[1-9][0-9]{0,9}$`) unique on the account and re-run with `--set-ratelimit RL_GLOBAL=<id> --set-ratelimit RL_CLIENT=<id>` (or `RL_GLOBAL_ID` / `RL_CLIENT_ID` env); no provisioning step exists (`docs/deploy.md`).     |
| OSV-D301 | 3        | `wrangler secret list` failed                                 | Check authentication and token scopes (secret read), then re-run. On a first deploy the script runs the schema gate (OSV-D402) and then creates the Worker and retries the list; if that create deploy failed, fix the deploy error above and re-run. |
| OSV-D302 | 3        | `wrangler secret put` failed                                  | Check token scopes (secret write) and re-run; present secrets were kept, absent ones retried.                                                                                                                                                         |
| OSV-D304 | 3        | setup-token generation refused: CI is set                     | The Actions path never generates a token. Enter it as the masked `ADMIN_SETUP_TOKEN` environment secret (on the `production` environment).                                                                                                            |
| OSV-D305 | 3        | setup-token display refused: stdout is not a terminal         | Run on an interactive terminal, pipe a token on stdin, or use `admin:recover`.                                                                                                                                                                        |
| OSV-D306 | 3        | setup token absent and cannot be generated here               | Provide it (interactive terminal, piped stdin, or the masked `ADMIN_SETUP_TOKEN` secret).                                                                                                                                                             |
| OSV-D401 | 4        | remote schema version unreadable                              | Check D1/token scopes and re-run; nothing was migrated.                                                                                                                                                                                               |
| OSV-D402 | 4        | remote schema is newer than this release: refusing downgrade  | Deploy a release at or above the remote schema version; never downgrade. On a first deploy this gate runs before the step-3 create deploy, so nothing is published and no secret is touched.                                                          |
| OSV-D403 | 4        | Time Travel bookmark failed                                   | Check D1/Time Travel availability and re-run; migrations are blocked until a bookmark is recorded.                                                                                                                                                    |
| OSV-D404 | 4        | on-demand backup could not be confirmed                       | Warning in M1 (no backup workflow yet): the bookmark above is the restore point. Pass `--skip-backup` to silence, or confirm the backup completed.                                                                                                    |
| OSV-D501 | 5        | migration apply failed                                        | Restore with the printed time-travel command, fix the migration, then re-run.                                                                                                                                                                         |
| OSV-D601 | 6        | `wrangler deploy` failed                                      | Fix the error above and re-run; D1 still holds the pre-deploy schema (expand-only migrations keep the old version working).                                                                                                                           |
| OSV-D701 | 7        | `/alive` unreachable after deploy                             | Check routes/DNS for the printed URL, then re-run the health check.                                                                                                                                                                                   |
| OSV-D702 | 7        | `/api/config` version mismatch                                | Confirm the deployed version matches this release; roll forward with a fix.                                                                                                                                                                           |
| OSV-D703 | 7        | diagnostics report a schema or binding problem                | Compare the reported `schema_version` and bindings with the release notes; restore or roll forward.                                                                                                                                                   |
| OSV-D801 | rollback | rollback refused across a Durable Object class migration      | Roll forward with a fix instead; `wrangler rollback` cannot cross a DO class migration and D1 is never rolled back.                                                                                                                                   |
| OSV-D802 | rollback | `wrangler rollback` failed                                    | Fix the error above and re-run with `--to <version-id>`; D1 still holds its data.                                                                                                                                                                     |
| OSV-D803 | rollback | no deploy receipt to roll back from                           | Deploy first, or re-run with `--to <version-id>` from `wrangler deployments list` (without a receipt the DO-class gate cannot be verified).                                                                                                           |
| OSV-D901 | rotate   | secret name cannot be rotated by this command                 | Rotate one of `JWT_KEY_WRAP`, `AUTH_KEK`, `PRELOGIN_KEY`; the setup token uses `admin:recover`.                                                                                                                                                       |
| OSV-D902 | rotate   | rotation write failed                                         | Check token scopes and re-run; the previous value is still active.                                                                                                                                                                                    |

(`OSV-D303` is unassigned.)

## Rollback runbook

Prefer rolling **forward** with a fix. Roll back only the Worker code, and
only when the last deploy added no Durable Object migration —
the tool compares the live release's migration tags against the previous
one (`.deploy/receipts/latest-<target>.json` vs `previous-<target>.json`)
and refuses with OSV-D801 on any tag change, or OSV-D803 when the target
history is unavailable. The baseline moves the moment step 6 succeeds
(`deployed-unhealthy`), so a deploy that went live but failed health still
gates rollback; failed runs leave a timestamped diagnostic file and keep
the live baseline. After a rollback the tool records the rolled-back
release as live and drops the older history, so a second rollback further
back is refused. D1 is **never** rolled back; data recovery is the
Time Travel restore below.

Button path (Cloudflare dashboard), where available, mirrors the CLI:

| Situation                             | Dashboard                                                         | CLI                                                                                                    |
| ------------------------------------- | ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Bad Worker version, classes unchanged | Workers & Pages → the Worker → Deployments → Rollback             | `node scripts/deploy.mjs --rollback [--to <version-id>] --target remote`                               |
| Failed migration / data loss          | D1 → the database → Time Travel → restore to the printed bookmark | `wrangler d1 time-travel restore DB --bookmark <id>` (exact command is printed before every migration) |
| Lost track of versions                | Workers & Pages → the Worker → Deployments → list                 | `wrangler deployments list`                                                                            |

`--rollback` never touches D1 and never crosses a DO class migration. `--to`
is required when no receipt exists (OSV-D803).

## Time Travel restore

Before applying migrations the tool records a Time Travel bookmark and prints
it plus the exact restore command; the bookmark is also stored in the deploy
receipt. To restore:

```bash
wrangler d1 time-travel restore DB --bookmark <bookmark-from-output-or-receipt>
```

This is an operator decision only — the tool prints the command but never runs
it. Restoring rewinds D1 to the pre-migration state; re-run the fixed
migration afterwards.

## Suspected secret disclosure

1. Rotate each managed root with `node scripts/deploy.mjs --rotate-secret
   JWT_KEY_WRAP` (likewise `AUTH_KEK`, `PRELOGIN_KEY`). Rotation writes a new
   value and prints the name only, never the value.
2. The admin setup token is **not** rotated by this tool (OSV-D901): rotate it
   through `admin:recover`, which also invalidates the old token at seal time.
3. Revoke the exposed deployer/API token in the Cloudflare dashboard (My
   Profile → API Tokens) and issue a least-privilege replacement
   (`docs/deploy.md`).
4. Check `wrangler audit-logs` / the account audit log for uses of the exposed
   credential between exposure and revocation.

## Supplying the rate-limit namespace ids

The repo ships `ratelimits` entries with `namespace_id: "unprovisioned"`.
Nothing needs creating: each id is a string holding a positive integer you
choose (`^[1-9][0-9]{0,9}$`), unique within the account — bindings that
share an id on the same account share counters, even across Workers, so
pick ids no other Worker uses (and record the pair with the run). No
dashboard page lists namespaces and no extra token permission is needed.
Pass the ids on every remote run — the tool overlays them on a temporary
config and never edits `wrangler.jsonc`:

```bash
node scripts/deploy.mjs --target remote \
  --set-ratelimit RL_GLOBAL=<id> --set-ratelimit RL_CLIENT=<id>
# equivalent: RL_GLOBAL_ID=<id> RL_CLIENT_ID=<id> node scripts/deploy.mjs --target remote
```

In the Actions path the same ids go in as the `rl_global_id` /
`rl_client_id` workflow inputs (mapped to that env; the script validates
the format — never interpolate the inputs into the shell line). Until
valid ids are supplied, remote runs stop at OSV-D202; local runs continue
with a warning.

## Overriding DOMAIN for remote runs

The repo ships `vars.DOMAIN` as `http://localhost:8787`. A remote run
needs the public origin — for a first deploy that is the auto-assigned
`https://<worker-name>.<account-subdomain>.workers.dev` URL — and stops
at OSV-D106 until one is supplied. Pass it on every remote run — the tool
overlays it on a temporary config and never edits `wrangler.jsonc`:

```bash
node scripts/deploy.mjs --target remote \
  --set-domain https://<worker-name>.<account-subdomain>.workers.dev
# equivalent: DOMAIN=https://<worker-name>.<account-subdomain>.workers.dev node scripts/deploy.mjs --target remote
```

In the Actions path the origin goes in as the `domain` workflow input
(mapped to that env; the script validates the origin — never interpolate
the input into the shell line). DOMAIN is not a secret; record the value
with the run.
