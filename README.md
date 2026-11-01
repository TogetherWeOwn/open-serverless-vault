# Open Serverless Vault

A from-scratch, Bitwarden-compatible password manager on Cloudflare.

> **Status:** repo scaffold. Nothing here serves real traffic yet.

## Develop locally

Requirements: Node.js 22.12 or newer, and pnpm (`corepack enable`).

```sh
pnpm install
cp apps/server/.dev.vars.example apps/server/.dev.vars   # placeholder values only
pnpm dev    # http://localhost:8787
```

`pnpm dev` serves the Worker shell locally with `wrangler dev` (workerd with local D1, R2
and Durable Objects). No Cloudflare account is needed and nothing is deployed.

`pnpm test` runs the smoke suite in the Workers pool. `pnpm lint` checks formatting and lint.

## Layout

- `apps/server/` — the deployable app. It is self-contained: everything `wrangler` needs
  lives inside that directory, with no imports from outside it.
- `parity/` — the parity matrix: `matrix.json` is the source of truth and `MATRIX.md` is
  generated from it (`pnpm parity:generate`). See `parity/README.md`.
- Full docs (README, CONTRIBUTING, SECURITY.md, local-dev and troubleshooting guides) land
  with the docs card.

## Licence

AGPL-3.0-or-later (see `LICENSE`). All contributions require DCO sign-off
(`git commit -s`); see `CONTRIBUTING.md`.
