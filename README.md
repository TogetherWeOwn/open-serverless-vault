# Open Serverless Vault

An independent, open-source password-manager server being built for Cloudflare Workers,
with official Bitwarden® app compatibility as a goal, not a verified capability. It is
written from scratch: no code from any other server implementation.

> **Status: early development. Do not store real passwords here yet.** The server answers
> the routes an official app calls when you add a self-hosted server URL, and it has a
> first-run admin setup. Accounts, login and sync are not built yet. The required 600,000-
> iteration verifier and M1 exit remain blocked; M2 has not passed. The
> [client setup preparation and honest limits](docs/client-setup.md) guide distinguishes
> source contracts from working features. The [parity matrix](parity/MATRIX.md) records
> feature status.

## Roadmap

_Last reviewed: 2026-11-09._

This section is the repository's entry point for product direction and non-goals. These
are **intentions, not delivery commitments or claims of working features**. Active
priorities, assignments and forecast dates are maintained separately, not mirrored here.
For evidenced feature status, use the [parity matrix](parity/MATRIX.md); a merged helper or
schema does not by itself establish client compatibility or milestone acceptance.

### Direction

The milestone labels describe intended outcomes, not a promise that each whole milestone
must finish before independent preparation can begin.

| Milestone                         | Intended outcome                                                                                                                                                                 | Preparation and acceptance boundary                                                                                                                                                                                                          |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| M2 — Personal vault               | Accounts, login, personal items and folders, sync, account/device management and our web vault.                                                                                  | Offline contract fixtures and honest client-setup documentation can be prepared independently. Working authentication, client crypto, negative tests and client-lab evidence are still required.                                             |
| M3 — Advanced personal use        | Attachments, Send, MFA, item-type support, file import/export, email and backup/restore.                                                                                         | Schema, inert mail interfaces, bounded outbound-fetch helpers and backup-format reconciliation are separable preparation. Live routes, delivery and backup/restore need their reviewed contracts, producers and verification.                |
| M4 — Organizations                | Key sharing, membership, collections, groups, policies, recovery, organization sync and administration.                                                                          | Pure policy/actor-matrix tests and offline contract fixtures can advance independently. Route authorization, immediate revocation, consent and client key-sharing evidence remain acceptance requirements.                                   |
| M5 — Remaining capabilities       | Emergency access, notifications, opt-in mobile push, advanced authentication, administration and remaining parity gaps.                                                          | Pure transition guards, metadata-only notification contracts and off-by-default synthetic push adapters are preparation, not live services. SSO and other incomplete contracts need explicit specification and review before implementation. |
| M6 — Compatibility qualification  | Version-pinned browser, desktop, mobile, CLI and web-vault scenarios, including cross-device and organization behavior.                                                          | Offline fixtures and lab bookkeeping do not establish compatibility. Each supported-client claim needs actual client, crypto, error-path and regression evidence; unavailable hardware or accounts cannot be reported as a pass.             |
| M7 — Credential-blind integration | A bounded MCP/OAuth interface and user-paired trusted broker with scoped grants, approvals, revocation and audit.                                                                | Joint integration specification and Security/Crypto review come before implementation. Decryption belongs only in user-unlocked clients and the paired broker on a user-controlled device, not model-visible tools or logs.                  |
| M8 — Release readiness            | Independent assessment, security regression evidence, clean-install backup/restore, supply-chain checks, cost measurements and fresh-user deploy/upgrade/rollback documentation. | These are release-candidate acceptance obligations, not work completed by earlier offline outputs. Publication, verification deployments and production release each retain separate authorization.                                          |

### Qualification and non-goals

- **KDF qualification is not optional.** The required 600,000 PBKDF2 iterations must be
  preserved and qualified on the deployed substrate with reviewed libraries and known-answer
  vectors. Independent offline work does not clear that gate, qualify authentication or
  make the vault ready for real passwords. No release date is committed here.
- No invented crypto, lowered parameters or copied server implementation. Clean-room
  contracts and reviewed crypto remain mandatory.
- No live email, push relay, broker or deployed notification service is implied by an
  offline interface or synthetic fixture. No credentials, paid services, installs or
  deployments are authorized by this roadmap.
- No full-parity, client-verified, security-assessed or production-ready claim follows from
  a plan, merged schema or unit-tested helper. Release evidence must cover the actual built
  system, including documented limitations.

### How existing documents fit

- The [parity source and generated view](parity/README.md) retain feature requirements,
  evidence and historical milestone targets; targets are not live scheduling commitments.
- [Architecture decisions](docs/adr/README.md) retain their accepted rationale, deferred
  alternatives and supersession history. They are design records, not shipping promises.
- Deploy/runbooks and the offline-module guides retain their operational and scope limits;
  future-release wording and the extension points in [CI documentation](docs/ci.md) are
  contextual design/maintenance notes, not a second roadmap. No historical content is removed.

For non-security roadmap questions or suggestions, open a
[repository Issue](https://github.com/TogetherWeOwn/open-serverless-vault/issues).
For vulnerability reporting and the private-contact fallback, follow
[SECURITY.md](SECURITY.md). Do not include vulnerability details in Issues.

## Deploy

You need a Cloudflare account on the **Workers Paid** plan (see [Cost](#cost)), Node.js
22.12 or newer, and pnpm (`corepack enable`).

```sh
git clone https://github.com/TogetherWeOwn/open-serverless-vault.git
cd open-serverless-vault
pnpm install
pnpm --dir apps/server exec wrangler login

# Set "DOMAIN" in apps/server/wrangler.jsonc to the https address the server will answer on,
# for example https://osv-server.<your-subdomain>.workers.dev

# Your two rate-limit namespace IDs (below). Left empty, the deploy stops at OSV-D202.
RL_GLOBAL_ID=
RL_CLIENT_ID=

# Read-only check first, then the deploy.
pnpm deploy:cloudflare validate --target remote \
  --set-ratelimit "RL_GLOBAL=$RL_GLOBAL_ID" --set-ratelimit "RL_CLIENT=$RL_CLIENT_ID"
pnpm deploy:cloudflare --target remote \
  --set-ratelimit "RL_GLOBAL=$RL_GLOBAL_ID" --set-ratelimit "RL_CLIENT=$RL_CLIENT_ID"
```

One script does the whole deploy, in eight steps. It checks your environment first, then
creates the database, storage, queue, Durable Objects and Workflows, generates the server
secrets without printing them, records a database restore point, applies migrations,
deploys, checks health and prints the hand-off. If a step fails, it stops and prints a code
such as `OSV-D106` with the fix (`docs/troubleshooting.md`).

At the end you get your Worker URL and a one-time **admin setup code**, shown once on your
terminal. Open `/admin/setup` on your Worker URL, enter the code and choose an admin
passphrase. The setup page then closes for good. The sign-up configuration defaults to
closed; registration itself and its admin open/close runbook are not implemented yet
(see [registration preparation](docs/client-setup.md#admin-registration-runbook-current-state-and-intended-behaviour)).

Before your first remote deploy, create the two rate-limit namespaces described in
`docs/troubleshooting.md` and pass their IDs as above. A remote run stops with `OSV-D202`
until they exist.

The same script also runs from a **Deploy to Cloudflare** button and a manual GitHub
Actions workflow. `docs/deploy.md` covers all three paths, the least-privilege Cloudflare
API token, rollback and secret rotation. The button needs a public repository, so it works
only once this repository is public.

To try the server on your own machine first, with no Cloudflare account, see
`docs/local-dev.md`.

## Cost

**$5 a month is the Workers Paid minimum, not a flat price.** Cloudflare bills usage above
each plan allowance, and those allowances are shared by every Worker on the account.

Our cost model (estimates from public Cloudflare prices on 2026-11-01, not yet measured on
a real deployment) puts a typical personal or family install, and installs up to about 100
users with ordinary use, inside the included allowances at **about $5 a month**. Some
setups cost more:

| Scenario                                         | Estimated monthly cost |
| ------------------------------------------------ | ---------------------- |
| 1 to 100 users, ordinary use                     | about $5.00            |
| 10 users with 50 GB of attachments               | about $5.69            |
| 100 users with email two-step login twice a day  | about $6.05            |
| 500-user organisation sharing 5,000 items        | about $6.84            |
| The same organisation, syncing 10 times as often | about $10.14           |

Not in these numbers: taxes, a custom domain (the free `workers.dev` address works), a
Cloudflare plan upgrade for attachments above 100 MB, Workers Logs beyond the included
amount (Cloudflare changes log pricing on 2026-12-01), and any later Cloudflare price
change. Other Workers on the same account draw from the same allowances. Check the
Cloudflare billing page for your account; this table is a guide, not a quote.

## What runs where

The foundation uses one Cloudflare Worker for first-contact API routes, admin pages and a
placeholder web shell, with D1 for records. The intended architecture adds our own web
vault, a private R2 bucket for attachments/backups, Durable Objects for notifications, and
Queue/Workflow/Cron background processing. Those bindings do not mean their planned
features are built: M2 specifies polling, not live push. The intended vault stores only
client-encrypted data and never holds vault decryption keys. The architecture decisions
are in `docs/adr/`; the [honest limits](docs/client-setup.md#honest-limits-of-the-planned-personal-vault)
explain what must not be promised.

## Documentation

| Document                                         | What it covers                                                              |
| ------------------------------------------------ | --------------------------------------------------------------------------- |
| `docs/deploy.md`                                 | Deploy paths, API token permissions, secrets, rollback                      |
| `docs/troubleshooting.md`                        | Every `OSV-Dnnn` code and its fix; restore and rotation runbooks            |
| `docs/local-dev.md`                              | Running and testing the server locally                                      |
| [Client setup preparation](docs/client-setup.md) | Source-derived client URLs, planned registration controls and honest limits |
| `docs/adr/`                                      | Architecture decision records                                               |
| `docs/ci.md`                                     | The required CI checks                                                      |
| `docs/third-party-assets.md`                     | Register of third-party assets and their licences                           |
| `parity/MATRIX.md`                               | Feature-by-feature compatibility status                                     |
| `CONTRIBUTING.md`                                | How to contribute: clean-room rules, DCO sign-off                           |
| `SECURITY.md`                                    | How to report a vulnerability                                               |

## Contributing

Read `CONTRIBUTING.md` first. This project follows a strict clean-room process: you may not
read or copy the source of other Bitwarden-compatible servers while you work on it. Every
commit needs a DCO sign-off (`git commit -s`).

## Security

Please do not report vulnerabilities in public issues. See `SECURITY.md`.

## Licence

AGPL-3.0-or-later. See `LICENSE` and `NOTICE`. If you run a modified version for other
people, the AGPL requires you to offer them its source code.

## Trademarks

Bitwarden is a trademark or registered trademark of Bitwarden, Inc. in the United States
and/or other countries. This project is independent. It is not affiliated with or endorsed
by Bitwarden, Inc., and it is not affiliated with the Vaultwarden project. Cloudflare and
Workers are trademarks of Cloudflare, Inc.
