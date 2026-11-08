# CI baseline

Every job in `.github/workflows/ci.yml` is a required check on `main`: the
`main-gate` branch ruleset blocks merging until each one is green. Later cards add
their checks to this baseline (migration tests); this file is the current required-check list.

## Required checks

| Check (job)            | What it runs                                                                                                                                                                                                                                                                                    | Requirement                                                        |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `lint`                 | `pnpm lint` (Biome over the whole repo)                                                                                                                                                                                                                                                         | Baseline                                                           |
| `typecheck`            | `pnpm typecheck` (strict `tsc --noEmit` per package)                                                                                                                                                                                                                                            | Baseline                                                           |
| `unit`                 | `pnpm test`: the server suite in the Workers pool (workerd) via `@cloudflare/vitest-plugin` (includes the MT-1–MT-6 migration tests; MT-2/MT-4/MT-5 stay wired-but-skipped until the first released schema version)                                                                             | Baseline, "unit tests (Workers pool)"                              |
| `docker-profile`       | `docker compose up --build`: the evaluation profile serves `/alive`, the boot migration is asserted (`migrations list` clean), then a probe row in a real D1 table is read back across a restart and a down/up cycle (R2/DO ride the same volume but no M1 route writes to them yet)            | M1-12: `docker compose up` serves the slice with persisted state   |
| `migrations`           | `pnpm --filter @osv/server migrations:check`: migration pin gate (rule 3) plus the real `wrangler d1 migrations apply --local` path on a scratch dir                                                                                                                                            | Migration pin gate                                                 |
| `contract`             | `pnpm contract check --target osv --start`: the contract cases against local OSV Workers, one per config profile (`tools/contract/README.md`). Cases on `pending.json` must fail; one that passes fails the job                                                                                 | AC-6, AC-3 "the M1 contract suite"                                 |
| `parity`               | `pnpm parity:check` (matrix schema, `MATRIX.md` in sync with `matrix.json`, every feature ID cited by a test exists), then `pnpm test:parity` (the checker's own tests)                                                                                                                         | Parity matrix (`parity/README.md`)                                 |
| `builder-independence` | `node scripts/check-builder-independence.mjs`, then the test suite with only documented env vars (`env -i PATH HOME CI`)                                                                                                                                                                        | AC-10: no runtime dependency on the builder's tools                |
| `supply-chain`         | `node --test scripts/test/` (the guards verify themselves), then `node scripts/check-supply-chain.mjs`: every Action pinned by SHA, `contents: read` only, allow-listed triggers only, frozen lockfile, install-script allow-list with no bypass flags, Renovate minimum age                    | R9 AT-73                                                           |
| `dependency-scan`      | `pnpm audit --prod --audit-level high`                                                                                                                                                                                                                                                          | R9 AT-75 (zero known critical/high, or a documented exception)     |
| `gitleaks`             | Pinned gitleaks binary over the full git history                                                                                                                                                                                                                                                | Secret scanning                                                    |
| `sbom`                 | Anchore SBOM over the repo, CycloneDX JSON uploaded as the `sbom-cyclonedx` artifact (90 days)                                                                                                                                                                                                  | R9 AT-74: each release attaches the SBOM built from its own commit |
| `arch-lints`           | `node scripts/check-arch.mjs` (module boundaries, DB/storage scoping, `withSession`/`BEGIN` bans, the AN-ZK-02 no-decrypt-path rule), its self-test (`node --test scripts/check-arch.test.mjs`), and the route auth-class inventory test                                                        | Architecture boundary lints                                        |
| `secret-inventory`     | `node scripts/check-secret-inventory.mjs` (every server-verified secret column declared with its storage class: AN-OTP-HASH-01 completeness + entropy, the AN-ZK re-run, the R-1 harness-only 2FA-seeding boundary), then its self-test (`node --test scripts/check-secret-inventory.test.mjs`) | Secret storage inventory                                           |
| `deploy-plan`          | `pnpm test:deploy` (deploy script suite: validators, rollback gate, SI-02 canary rehearsal), then `node scripts/deploy.mjs validate --target local` with the real pinned wrangler                                                                                                               | Deploy tooling plan check (read-only)                              |

`builder-independence` deliberately checks dependency positions only (manifest names,
lockfile entries, module specifiers, remote hosts, builder env names), not prose:
clean-room documents legitimately name the forbidden sources. See the script header.

`supply-chain` also runs the offline artifact qualification described in
[`tools/qualification/README.md`](../tools/qualification/README.md), inside the existing
required check (no new ruleset context). Native pnpm probes enforce the 4,320-minute
resolution delay and lifecycle-script refusal; the frozen install keeps hooks disabled
and smoke-checks esbuild/workerd's actual binary resolution. The qualification stage
checks all seven new production/dev artifact inventories and registry signatures,
source-bound candidate Sigstore provenance, and a production-and-dev advisory scan,
then runs public vectors without network or inherited credentials. Exact-head per-case
artifacts retain every error and exclusion; a successful job is not actual Worker,
restore-path, reference-CLI authenticity or product-format acceptance evidence.

## Adding a required check (one obvious edit)

1. Add a job to `.github/workflows/ci.yml`. Copy an existing job: `runs-on:
   ubuntu-latest`, the pinned `actions/checkout` step, `./.github/actions/setup`,
   then the command. No `pull_request_target`, no write permissions, no unpinned
   `uses:` — the `supply-chain` job rejects all three.
2. Add the job name to the `main-gate` ruleset's `required_status_checks`
   (procedure below) so it blocks `main`.
3. Add a row to the table above.

## Ruleset procedure

List, show and update the ruleset with `gh api` (the `gh` ruleset subcommands lag
the API; plain `gh pr view`/`gh pr edit` fail on this org's Projects setup, so use
`gh api` for PR writes too):

```bash
gh api repos/TogetherWeOwn/open-serverless-vault/rulesets --jq '.[] | {id, name}'
gh api repos/TogetherWeOwn/open-serverless-vault/rulesets/<id>
```

Required-check entries use the bare job name as `context` with the GitHub Actions
integration id `15368`; reviewer-app checks (e.g. `Devin Review`) carry their own
integration id. Keep `strict_required_status_checks_policy: false` and
`do_not_enforce_on_create: true` unless a card says otherwise.

## Extension points for later cards

- Migration tests: done (the MT-1–MT-6 harness runs inside `unit`; the
  MT-2/MT-4/MT-5 cases stay wired but skipped until the first released schema
  version).
- Architecture lints: done (`arch-lints` job).
- Contract suite: done (`contract` job). The differential run against the oracle is
  `.github/workflows/differential.yml`: nightly, on demand, and on PRs that touch
  `oracle/` or `tools/contract/`. It is not a required check and never in a deploy path.
- Client lab: `.github/workflows/lab.yml` runs R3 scenario 1 with the BCS-1 clients
  against local OSV, plus a one-off KVM probe for the Android emulator, on demand and
  on PRs that touch `tools/lab/`. It is not a required check (see `tools/lab/README.md`).
- Built-bundle gitleaks scan: extend the `gitleaks` job once a build produces
  bundles to scan.
