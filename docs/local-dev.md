# Local development

Everything on this page runs on your machine. It needs no Cloudflare account and deploys
nothing. Use synthetic data only: never put a real vault or real passwords into a local
server.

## Requirements

- Node.js 22.12 or newer (`.nvmrc` pins the major version) and pnpm through Corepack
  (`corepack enable`). The repo pins the pnpm version in `package.json`.
- Docker with Compose v2, only for the evaluation profile, the reference instance and the
  client lab.

## First run

```sh
pnpm install
node docker/gen-secrets.mjs apps/server/.dev.vars   # prints a one-time admin setup code
pnpm --dir apps/server exec wrangler d1 migrations apply DB --local
pnpm dev                                            # http://localhost:8787
```

- `docker/gen-secrets.mjs` writes random local values for the server secrets to
  `apps/server/.dev.vars` (mode `0600`, gitignored) and prints the admin setup code. Keep
  the code until you finish admin setup. `apps/server/.dev.vars.example` documents the
  format, but its placeholder values are deliberately invalid: with them the server starts,
  and admin setup answers 404.
- `wrangler dev` does not apply migrations, so run the `migrations apply` line again after
  you pull a change that adds a file under `apps/server/migrations/`.
- `pnpm dev` runs the Worker under `workerd` with local D1, R2 and Durable Objects (through
  Miniflare). State lives in `apps/server/.wrangler/state/`.

Check it works:

```sh
curl http://localhost:8787/alive
curl http://localhost:8787/api/config
```

Then open `http://localhost:8787/admin/setup`, enter the setup code and choose an admin
passphrase of at least 16 characters. After setup the page answers 404 for good.

To start again from an empty server, stop `pnpm dev`, delete `apps/server/.wrangler/state/`,
and repeat the first-run steps. If you lose the setup code before finishing setup,
generate a new `.dev.vars` the same way.

## Point an official app at it

The [client setup preparation and honest limits](client-setup.md) guide records the
source-derived CHR/LNX/CLI settings and separates offline preparation from future tested
instructions. It is the shared home for planned registration controls and limits, not a
working login recipe. Accounts, login and sync are not built, and the required 600,000-
iteration verifier/M1 exit remain blocked.

An authorised synthetic first-contact lab can point a disposable client at its supplied
base URL; reaching the sign-in step proves no authentication. The browser extension and
some desktop builds need HTTPS; the existing client lab (below) supplies local TLS. Do
not disable certificate validation or change a personal client's server as a docs check.

## Tests and checks

| Command                                      | What it runs                                                                                              |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `pnpm test`                                  | The server test suite in the Workers runtime (`@cloudflare/vitest-plugin`), including the migration tests |
| `pnpm typecheck`                             | Strict TypeScript over every package                                                                      |
| `pnpm lint`                                  | Biome formatting and lint over the whole repo; `pnpm format` fixes formatting                             |
| `pnpm lint:arch`                             | Architecture lints: module boundaries, database and storage access rules                                  |
| `pnpm --filter @osv/server migrations:check` | Applied migrations are unchanged; the migration list applies cleanly                                      |
| `pnpm parity:check`                          | The parity matrix is valid and `parity/MATRIX.md` is up to date                                           |
| `pnpm contract check --target osv --start`   | The API contract cases against local Workers, one per configuration profile                               |
| `pnpm test:deploy`                           | The deploy script's own tests, including a local rehearsal                                                |
| `pnpm check`                                 | Supply-chain and independence guards                                                                      |

CI runs all of these on every pull request; `docs/ci.md` lists the required checks.

### Database migrations

Migrations are hand-written SQL in `apps/server/migrations/`, numbered, and never edited
once merged. Every change must keep the previous release working (add first, remove one
release later). `apps/server/schema/` holds the expected schema snapshot that the migration
tests compare against. After adding a migration, run
`pnpm --filter @osv/server migrations:regen` and commit what it produces.

### Rehearse a deploy

`pnpm deploy:cloudflare` with no target rehearses the full eight-step deploy against local
state: it writes missing secrets to `apps/server/.dev.vars`, applies migrations locally, and
dry-runs the deploy step. Nothing leaves your machine. See `docs/deploy.md`.

## Evaluation profile (Docker)

```sh
docker compose up --build
```

This runs the same Worker under `workerd` in a container, with its database, blobs and
generated dev secrets kept in a Docker volume. The setup code is in the log on first start
(`docker compose logs osv | grep -i "setup token"`). It is for evaluation, CI and the
client lab, not for production. Details: `docker/README.md`.

## Reference instance and client lab

These are test tools. The server never depends on them, and no deploy path starts them.

- `oracle/` starts a pinned public container image of the behavioural reference server on
  `127.0.0.1` with synthetic accounts, so the contract runner can compare responses
  (`pnpm contract diff --start`). Treat it as a black box: observe its HTTP behaviour
  only. Do not read its source, and do not copy anything out of it (see `CONTRIBUTING.md`).
- `tools/lab/` drives unmodified official apps (CLI, browser extension, Linux desktop)
  against the local server. See `tools/lab/README.md`.

## Troubleshooting

- **Port 8787 in use:** stop the other process, or run
  `pnpm --dir apps/server exec wrangler dev --port 8788`.
- **`/admin/setup` answers 404 on a fresh server:** the secrets in `.dev.vars` are the
  example placeholders, or the migrations were not applied. Redo the first-run steps.
- **A log warning says the `config_overrides` table is absent:** the migrations were not
  applied.
- **Deploy codes (`OSV-Dnnn`):** see `docs/troubleshooting.md`.
