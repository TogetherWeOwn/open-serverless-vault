# Security policy

## Reporting a vulnerability

**Do not report security problems in public issues, discussions or pull requests.**

Report them privately through GitHub: open the repository's **Security** tab, choose
**Report a vulnerability**, and fill in the form. Only the maintainers can see the report.
If you cannot use GitHub's form, open a public issue that asks for a private contact. Put
no details in that issue.

Please include:

- what an attacker can do, and what they need first (an account, a role, network position,
  access to the Cloudflare account);
- steps to reproduce it against a server you deployed yourself, with the commit or release
  you tested;
- any proof-of-concept, logs or requests. Remove secrets, tokens and real personal data.

## Supported versions

The project has no releases yet. Only the latest commit on `main` gets security fixes.
Once releases begin, this section will list which releases receive fixes.

## Scope

In scope:

- the server in `apps/server/`, including its admin pages and its API;
- the deploy tooling (`scripts/`, the Deploy button configuration and the GitHub Actions
  workflows);
- anything in this repository that would let a server learn or change data that the apps
  encrypt on users' devices.

Out of scope here (report these to their owners):

- the official Bitwarden apps, to Bitwarden, Inc.;
- Cloudflare's platform, to Cloudflare;
- third-party container images and tools used only in testing (`oracle/`, `tools/lab/`),
  to their projects;
- findings that need a deployer to ignore the documentation, for example by committing
  secrets or publishing an admin setup code.

## How we handle a report

1. **Acknowledge.** We reply within 5 business days.
2. **Assess.** Within 10 business days of acknowledging, we tell you whether we accept the
   report, how severe we think it is (CVSS), and what we plan to do. We will ask if
   something is unclear.
3. **Fix in private.** We work on the fix in a GitHub security advisory and its temporary
   private fork. We may invite you to the advisory to review the fix.
4. **Release.** We merge the fix, release it, and tell operators how to update.
5. **Publish.** We publish the advisory with the affected and fixed versions, and request a
   CVE through GitHub where one applies. We credit you by name or handle unless you ask us
   not to.

We aim to publish within 90 days of the report, sooner if a fix ships sooner. If a
vulnerability is being exploited, we may publish earlier, with the mitigations available
at that time. Please give us the chance to publish before you disclose details yourself.

## Good-faith research

We will not take legal action against research that follows this policy. That means:

- test only against a server you deployed yourself, with synthetic data;
- never access, change or keep other people's data;
- no denial-of-service, spam or social engineering, and no attacks on Cloudflare,
  Bitwarden, Inc. or other operators' servers;
- report what you find promptly, and keep it private until the advisory is published.

## Security design, in short

The official apps encrypt vault data on the user's device. The server stores that
encrypted data and is built so that it never holds the keys that decrypt it, and CI
rejects server code that could decrypt it. The server's own secrets are Cloudflare Worker
secrets: they are never committed, and the deploy tooling never prints them. The admin
area has its own one-time setup code and its own credential. An admin credential never
unlocks a vault.

The security of a deployment also depends on things this project does not control: the
Cloudflare account and the API token used to deploy, the devices that run the apps, and how
the operator keeps the server updated. `docs/deploy.md` describes the least-privilege token
and `docs/troubleshooting.md` the response to a suspected secret leak.

This is early-stage software that has not had an independent security audit. Do not use it
for real passwords yet.
