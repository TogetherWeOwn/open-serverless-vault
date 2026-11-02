# Deploying OSV to Cloudflare

All paths run the same eight steps in `scripts/deploy.mjs`: (1) validate the
environment first — nothing is provisioned until validation passes,
(2) provision D1/R2/Queue/DO classes/Workflows, (3) generate-if-absent
secrets, (4) record a D1 Time Travel bookmark, (5) apply migrations,
(6) deploy, (7) health-check, (8) hand off. Every failure prints an
`OSV-Dnnn` code with its fix; see `docs/troubleshooting.md`.

## Entry points

| #   | Path                     | Command                                                                                                                                                                                 |
| --- | ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | Cloudflare Deploy button | Points at this repo; Cloudflare provisions the Worker shell from `wrangler.jsonc`. Run the scripted steps below (CLI or Actions) to complete secrets, migrations, health, and hand-off. |
| 2   | Local CLI                | `pnpm deploy:cloudflare` (i.e. `node scripts/deploy.mjs [--target local\|remote]`; `scripts/deploy` is a thin executable wrapper around it)                                             |
| 3   | GitHub Actions           | `.github/workflows/deploy.yml`, `workflow_dispatch` with `mode: validate\|deploy` (deploy runs only from `main`, under the `production` environment, one run at a time)                 |

`validate` is read-only and safe in CI: it checks wrangler, bindings, DOMAIN,
migrations, and authentication without provisioning or writing secrets. The
Deploy button and the workflow both start there.

`ENV=dev` is refused for remote targets (OSV-D104). Local rehearsal
(`--target local`, the default) mirrors the remote flow against Miniflare/
workerd targets: secrets go to `.dev.vars` (mode `0600`), migrations run
locally, and the deploy step is a dry-run rehearsal.

## Cloudflare token permissions (least privilege)

Create the deployer token with only these account permissions, scoped to the
one account; no zone permissions, no billing, no account-settings access:

| Permission group    | Level | Used for                                                                                                                                              |
| ------------------- | ----- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Workers Scripts     | Edit  | `deploy`, `rollback`, `secret put/list`, `deployments list`, Workflows (no separate Workflows group exists; Workflows are covered by Workers Scripts) |
| D1                  | Edit  | database creation, `d1 execute`, migrations, Time Travel bookmark/restore                                                                             |
| R2 (Object Storage) | Edit  | bucket creation                                                                                                                                       |
| Queues              | Edit  | queue creation                                                                                                                                        |

`wrangler whoami` needs nothing beyond a valid token. Confirm the exact group
names against the dashboard permission picker — if a step fails with an auth
error, the missing scope is named in the output (OSV-D103/D301/D302/D403).
Rotate the token by replacing it; the secret values it manages are untouched.

## GitHub environment setup (one time, owner)

Store `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and
`ADMIN_SETUP_TOKEN` as **environment** secrets on the `production`
environment — never as repo secrets. Restrict the `production` environment
to the `main` branch and require a reviewer before the `deploy` job can run
(the workflow additionally refuses any ref other than `main` and serializes
deploys with a `deploy-production` concurrency group). Configuring the
environment itself is an owner setting: it is done in the repo settings, not
by this tooling.

## Secrets and the setup token

Managed roots (`JWT_KEY_WRAP`, `AUTH_KEK`, `PRELOGIN_KEY`) are
generate-if-absent: present secrets are kept after format validation, absent
ones are generated with `crypto.randomBytes` and piped to `wrangler secret
put` over stdin. Values are never passed as argv, never printed, and never
written to logs — the output scrubber redacts them even if a subprocess
echoes them back (covered by the adversarial-echo rehearsal test), and the
Actions step summary lists secret _names_ only. Secret operations require
the Worker to exist, so on a first deploy step 3 deploys once to create it
and then retries the list; step 6 redeploys with the secrets in place.
Worker-not-found does not imply a fresh database (step 2 reuses a surviving
database by name), so step 3 runs the read-only step-4 schema gate first: a
remote schema newer than this release refuses with OSV-D402 before anything
is published and before any secret is generated or put. A surviving database
at or below this release's schema also reaches the create deploy — step 5
migrates it and step 6 redeploys. If the create deploy succeeds and a later
pre-step-7 step fails, the run records `deployed-unhealthy` so the rollback
baseline matches what is serving.

The admin setup token (`ADMIN_SETUP_TOKEN`, 20 Crockford chars shown grouped
5×4) follows the terminal-only delivery rule:

- Interactive CLI run: if no token is piped on stdin and none is in the
  environment, the tool generates one and prints it **once, to an interactive
  terminal only** (refused otherwise: OSV-D304 in CI, OSV-D305 without a TTY).
- Actions run: the tool never generates or prints the token. The operator
  pastes the terminal-shown token into the masked `ADMIN_SETUP_TOKEN`
  **environment** secret once (on the `production` environment, never a repo
  secret); the workflow maps it to the environment, the script consumes it
  via stdin, and a canary assertion in the test suite proves the value cannot
  appear in CI/build output — including the Actions step summary, which lists
  secret names only. That is the whole answer to the masked-secret
  question: masked environment secret in, stdin transport, names-only
  summary, canary test — no generated value, no printed value, no artifact.
- After the first admin completes setup the server seals and the token is
  single-use: it cannot be reused. **Delete every stored copy** (notes, chat
  logs, screenshots) once seal is confirmed; later rotations go through
  `admin:recover`, never through this tool (OSV-D901).
- Piping the token on stdin (`printf '%s' "$TOKEN" | node scripts/deploy.mjs
  ...`) keeps it out of shell history.

## Rate-limit namespaces

The repo ships `ratelimits` with `namespace_id: "unprovisioned"`. There is
no namespace creation step: a rate-limit `namespace_id` is a string holding
a positive integer you choose (`^[1-9][0-9]{0,9}$`), unique within the
account (Cloudflare docs: `workers/runtime-apis/bindings/rate-limit`). No
dashboard page lists them and no extra token permission group is needed —
the deployer token scope above is enough.

Pick two ids no other Worker on the account uses — bindings that share an
id on the same account share counters, even across Workers — and pass them
on every remote run: `--set-ratelimit RL_GLOBAL=<id> --set-ratelimit
RL_CLIENT=<id>` (CLI), `RL_GLOBAL_ID` / `RL_CLIENT_ID` env (same names the
`deploy.yml` workflow maps its `rl_global_id` / `rl_client_id` inputs to;
the script validates the format before use and `--set-ratelimit` flags win
on conflict), or both. The tool overlays them onto a temporary config and
never edits `wrangler.jsonc` (see `docs/troubleshooting.md` for the full
steps). Ids are not secrets, but record the chosen pair with the run so a
later run does not accidentally share counters with it. Remote runs stop at
OSV-D202 until valid ids are supplied.

## DOMAIN origin

The repo ships `vars.DOMAIN` as `http://localhost:8787` (local rehearsal).
A remote run needs the public origin — for a first deploy that is the
auto-assigned `https://<worker-name>.<account-subdomain>.workers.dev` URL —
and stops at OSV-D106 until one is supplied. Pass it on every remote run:
`--set-domain https://<worker-name>.<account-subdomain>.workers.dev`
(CLI), `DOMAIN` env (same name the `deploy.yml` workflow maps its `domain`
input to; the script validates the origin before use and `--set-domain`
wins on conflict), or both. The tool overlays it onto a temporary config
and never edits `wrangler.jsonc`. DOMAIN is not a secret; record the value
with the run.

## D1 provisioning (step 2, remote only)

The repo config ships the D1 binding with no `database_id` on purpose. Step 2
ensures exactly one database named `<worker>-db` (`osv-server-db`): it reuses
the database when present and creates it when absent, then pins the id into
the temporary overlay config — the repo file is never edited. R2 buckets and
Queues auto-provision on the step-6 deploy; nothing else is touched before
then. Local targets skip this entirely (Miniflare owns its state).

## Cost

The Workers Paid plan costs at least $5 a month, and usage above its included
allowances is billed on top. Those allowances are shared by every Worker on
the account. A personal or family install is estimated to stay inside them;
`README.md` (Cost) has the estimates and what they leave out. Confirm Workers
Paid is active before uploading large files (OSV-D105).

## After the deploy

- The hand-off prints the Worker URL and the `/admin/setup` link: open it,
  complete first-admin setup, confirm the seal, then delete stored token
  copies as above.
- Each run writes `.deploy/receipts/<timestamp>-<target>-<outcome>.json`
  with the schema version, DO migration tags, Time Travel bookmark, and
  outcome. Baselines are per target (`latest-<target>.json` /
  `previous-<target>.json`), so a local rehearsal never moves the remote
  baseline. The baseline moves the moment step 6 succeeds — recorded as
  `deployed-unhealthy` until the step-7 health check passes — so a deploy
  that went live but failed health still gates rollback. A failed run leaves
  a diagnostic file and keeps the live baseline. Rollback refuses whenever
  the migration tags changed between the last two deploys (OSV-D801), and
  fails closed when the target history is unavailable (OSV-D803): after a
  rollback the tool records the rolled-back release as live and drops the
  older history, so a second rollback one version further back is refused.
  D1 is never rolled back. Keep the directory with the release it belongs to.
- The step-7 health check compares the serving Worker's `/api/config`
  version against this release's `CONFIG_VERSION` (OSV-D702 on mismatch), so
  a stale route serving an older build cannot pass.
- To roll back Worker code: `node scripts/deploy.mjs --rollback [--to
  <version-id>] --target remote`. D1 is never rolled back; data recovery is
  the printed Time Travel restore command. Full runbook:
  `docs/troubleshooting.md`.
