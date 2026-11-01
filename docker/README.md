# Evaluation profile (Docker / workerd)

> **Evaluation and testing only; not the supported production target.**
> This profile runs the Worker locally for development, CI and the client lab.
> It is never presented as a production deployment path, and no card except
> the M1-17 verification deploy under the D8 process deploys anything
> anywhere. (Label wording follows A1 §5.7; the Product Lead closed OQ-P4
> as "evaluation" — accurate for the client lab and CI as well as local dev,
> while "not the supported production target" already rules out production.)

## What it is

The same Worker Cloudflare runs in production, executed locally under
`workerd` through the repo-pinned wrangler/Miniflare toolchain (A1 §5.7: no
second Node backend, no portability abstraction beyond the bindings). Local
state stands in for the platform bindings:

| Binding       | Local stand-in                            | Persisted under         |
| ------------- | ----------------------------------------- | ----------------------- |
| D1 `DB`       | SQLite database                           | `/data/miniflare/v3/d1` |
| R2 `BLOBS`    | Local blob store                          | `/data/miniflare/v3/r2` |
| DO namespaces | Local SQLite-backed Durable Objects       | `/data/miniflare/v3/do` |
| Secrets/vars  | Generated `dev-secrets.env` (first start) | `/data/dev-secrets.env` |

Everything under `/data` lives in the `osv-data` named volume, so state —
rows, blobs, object storage and the generated dev secrets — survives container
restarts, `docker compose down`, and image rebuilds. Only `docker compose down
-v` (or deleting the volume) wipes it.

## Quickstart

Prerequisites: Docker with the Compose v2 plugin.

```bash
docker compose up --build
```

Then open `http://localhost:8787/alive` — it answers
`{"status":"ok","product":"Open Serverless Vault"}`. On first start the log
shows the generated admin setup token (synthetic dev value, shown once):

```bash
docker compose logs osv | grep -i "setup token"
```

Stop with Ctrl-C (data stays in the volume); start again with
`docker compose up`. Restart explicitly with `docker compose restart`.

## Resetting state

```bash
docker compose down -v   # deletes the osv-data volume: database, blobs, secrets
docker compose up --build
```

Reset whenever the D1 schema changes in a way local migrations cannot follow,
or when you want a clean lab run. Never copy a real vault into this profile:
synthetic data only.

## For the client lab

Point unmodified official clients at `http://localhost:8787`. The port is
mapped to loopback only, matching the localhost-only lab policy; the lab card
owns the client scenarios, this profile only serves them.

## For CI

The `docker-profile` CI job builds this file, waits for the healthcheck,
serves the slice, then proves persistence with real data: it asserts the boot
migration applied (`migrations list` shows nothing pending), writes a probe
row to a real app table, and reads it back after a restart and after
`down`/`up`. R2 and DO stores ride the same volume but no M1 route writes to
them yet, so the job does not claim their contents persist — that check lands
with the first routes that use those bindings. See
`.github/workflows/ci.yml` and `docs/ci.md`.

## Troubleshooting

- **Port 8787 in use** (local `wrangler dev` running?): stop the other
  process or override the port with `PORT=8788 docker compose up` — the
  published mapping, the container listener and the healthcheck all follow
  `$PORT` together (see `compose.yaml`).
- **Stale state after pulling new migrations**: `docker compose down -v` and
  start fresh. The entrypoint applies `apps/server/migrations/` on every boot
  (`wrangler d1 migrations apply` before `wrangler dev` — `wrangler dev`
  itself never runs migrations); forward-only local state that cannot follow a
  rewritten history needs a fresh volume.
- **Lost setup token**: it is printed only on first start. If you missed it,
  reset state (above) to generate a new one.
- **Rebuilding after dependency changes**: `docker compose up --build`
  re-runs the frozen-lockfile install. The base image digest is pinned in
  `docker/Dockerfile`; bump it like any dependency (Renovate tracks it).

## What this profile is not

- Not production, not a self-hosting recommendation, not a deploy target.
- No real secrets: first-start values are random dev placeholders in the
  volume; nothing secret is baked into the image, and `.dev.vars`/`.env`
  files (including `*.local` variants) are never copied in (see
  `.dockerignore`).
- No mail transport beyond what the app configures; evaluation mail stays
  plain local SMTP per ADR-007 when that card lands.
