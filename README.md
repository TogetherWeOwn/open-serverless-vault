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
