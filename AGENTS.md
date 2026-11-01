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

## CI

- `docs/ci.md` is the required-check list. Adding a check is one job in
  `.github/workflows/ci.yml` plus one ruleset entry; the `supply-chain` job rejects
  unpinned Actions, write permissions and `pull_request_target`.
