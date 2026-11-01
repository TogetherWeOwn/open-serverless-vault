# Open Serverless Vault — agent notes

## Guardrails (every change)

- Clean room: never read or copy Vaultwarden, NodeWarden, Vaultur or Bitwarden server
  source. Contracts come from the research documents and black-box behaviour only.
- No invented crypto: reviewed libraries and test vectors only.
- Synthetic data only. No spend, no deploys (the one verification deploy is its own card
  under its own process).
- GitHub hygiene: PR text contains no internal card IDs and no threat-model detail.
  Open PRs as drafts; mark ready only when complete.
- Licence: AGPL-3.0-or-later. SPDX headers on source files. Commits need `git commit -s`.
- Product name and troubleshooting-code prefix live in one constant
  (`apps/server/src/product.ts`).

## Layout

- `apps/server/` is the self-contained deployable app (Deploy-button limit): everything
  `wrangler` needs lives inside that directory, with no imports from outside it.
- `tools/contract/` is the contract and differential test runner; `oracle/` runs the
  reference instance it compares against. Both are test tooling: nothing in `apps/` may
  import or call them.

## Architecture lints

- `pnpm lint:arch` (also the `arch-lints` job in `ci.yml`, a required check)
  enforces the module boundary rules, the DB/storage scoping, the
  `withSession`/`BEGIN` bans and the no-decrypt-path rule — see the header of
  `scripts/check-arch.mjs`.
  Reviewed server-secret exceptions go in `scripts/arch-allowlist.json`.
- `apps/server/src/http/route-inventory.ts` is the route auth-class inventory;
  every served route must be listed there with its guard. The completeness
  gate (`INVENTORY_STRICT`) flips true when authentication lands.

## CI

- `docs/ci.md` is the required-check list. Adding a check is one job in
  `.github/workflows/ci.yml` plus one ruleset entry; the `supply-chain` job rejects
  unpinned Actions, write permissions and `pull_request_target`.

## Architecture lints

- `pnpm lint:arch` (also the `arch-lints` CI workflow) enforces the module
  boundary rules, the DB/storage scoping, the `withSession`/`BEGIN` bans and
  the no-decrypt-path rule — see the header of `scripts/check-arch.mjs`.
  Reviewed server-secret exceptions go in `scripts/arch-allowlist.json`.
- `apps/server/src/http/route-inventory.ts` is the route auth-class inventory;
  every served route must be listed there with its guard. The completeness
  gate (`INVENTORY_STRICT`) flips true when authentication lands.
