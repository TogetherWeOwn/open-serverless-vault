# Client setup preparation and honest limits

> **Source preparation, not a working password manager.** Do not store real passwords
> here. Accounts, password login, tokens and vault sync are not built. No client
> compatibility, deployed-instance availability or passing M2 milestone is claimed by
> this guide. The web entry is a placeholder, not a vault.

This is the reusable base for the personal-vault (M2) client guide, admin registration
runbook and honest-limits page. It separates source-derived setup facts from intended
behaviour. After the authorised client lab and web-vault evaluation, update this page
with measured instructions and evidence; do not create a second manual.

## What exists, and what does not

| State                      | What it means here                                                                                                                                                                                                      |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Landed foundation          | First-contact configuration routes, a placeholder web shell, first-run admin bootstrap, personal-vault schema and policy/EncString validation scaffolding. These do not implement a usable account or vault.            |
| Specified, not implemented | Registration and its controls, password grants, token lifecycle, devices, personal items/folders and sync, and our own usable web vault. Configuration paths below describe official clients, not successful OSV login. |
| Future tested instructions | Register → login → decrypt → cross-client sync, session revocation, admin open/close and domain restrictions, and web-vault workflows need exact-version lab/evaluation evidence before they can be called working.     |

**The KDF/M1 exit remains blocked.** The required server-verifier PBKDF2-HMAC-SHA256
work factor is **600,000 iterations**. The deployed-runtime verification attempt rejected
iteration counts above 100,000; it did not prove the required verifier works. M1 exit
and the KDF clearance for M2 authentication have not been achieved. Lowering the work
factor is not a workaround. This documentation and the pre-gate schema/policy work do
not discharge those gates or authorise token grants, deployment or live trials.

The [parity matrix](../parity/MATRIX.md) is the feature-status inventory. In particular,
first-contact success or reaching a master-password prompt is not authentication or
compatibility evidence. The [client lab](../tools/lab/README.md) describes the limited
scenario-1 checks; it must not be read as a register/login/sync result.

## Prepare a self-hosted URL without a deployment

Use a scratch checklist, not a personal client profile. Record:

- the official client family and exact version;
- the intended base URL, using `https://vault.example.invalid` for an offline example;
- the URL field and save action from the table below;
- whether the installed version's labels still match the source contract.

`example.invalid` is deliberately non-serving. Do not try to log in to it or replace it
with an unapproved live instance. There is no deployment or credential prerequisite to
preparing this checklist. Do not launch a client just to validate these notes: some
clients contact Bitwarden cloud services on first start, before a self-hosted URL is
saved (see the lab's [first-start notes](../tools/lab/README.md#findings-recorded-by-m1)).

For a future authorised synthetic lab, use the base URL supplied by that lab, with
trusted HTTPS. Do not append `/api`, `/identity` or `/admin` to the base URL. Service URL
overrides are not part of this preparation recipe. Where an instance uses a supported
path prefix, retain its configured base path rather than guessing a service path; see
[DOMAIN rules](deploy.md). Do not disable certificate checks. Local TLS setup belongs to
the existing lab, not to a new deployment recipe on this page.

### Official tier-0 clients: source-derived settings

These paths come from the accepted official-client configuration contract, whose UI
source is Bitwarden Help's [Access your self-hosted server](https://bitwarden.com/help/change-client-environment/)
(accessed for the contract on 2026-11-01). They are not newly measured UI instructions.
The research pins were Chrome extension **2026.10.1**, Linux desktop **2026.10.2** and CLI
**2026.10.1**. They identify the source context, not a supported-version promise.

| Family                          | Where to put the base URL                                                   | Offline preparation / future lab boundary                                                                                                                               |
| ------------------------------- | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CHR — official Chrome extension | Login screen → **Logging in on** → **Self-hosted** → **Server URL** → Save. | Write down the field and intended URL. Saving it in a running client can initiate first contact; successful save/config resolution is not login.                        |
| LNX — official Linux desktop    | Login screen → **Accessing** → **Self-hosted** → **Server URL** → Save.     | Write down the field and intended URL. The source contract permits a different server for each account; do not alter an existing personal account.                      |
| CLI — official `bw`             | The accepted sequence is `bw logout`, then `bw config server <base-url>`.   | Record the command for a disposable lab profile only. `bw logout` signs out the current profile; do not execute this sequence on a real profile as a preparation check. |

For example, the CLI configuration line to record, **not run now**, is:

```sh
bw config server https://vault.example.invalid
```

No login command, password, API key, session token or profile-isolation command is
needed for this source-only output. The lab must supply its reviewed disposable-profile
procedure before executing the CLI sequence. If labels or command behaviour differ,
record the exact client version and raise the source question below; do not silently
substitute guessed flags or seed client storage.

### Our planned web entry

Unlike the official apps, our web vault is intended to be served by the same Worker as
the API. The existing root response says that the web vault is not included in this
build ([first-contact shell](../apps/server/src/http/first-contact.ts)). Opening it does
not provide sign-in, registration or unlock. `/admin/setup` bootstraps the server admin;
it does not create a personal vault account and is not a web-vault login.

The planned M2 web client will handle sign-in/registration entry, local unlock, items
and folders, then security settings and devices. This guide deliberately specifies no
new screen layout or URL for unbuilt screens. Published web entry paths and working
instructions must come from the implemented, evaluated client. No upstream web vault is
bundled as a substitute.

## Admin registration runbook: current state and intended behaviour

### Landed configuration is not registration enforcement

`SIGNUPS_ALLOWED` is a real configuration key and defaults to `false` in both the
[configuration loader](../apps/server/src/services/config.ts) and the
[Worker configuration](../apps/server/wrangler.jsonc). It currently controls the
registration-disabled value advertised to clients by `/api/config`. Registration
routes are not built, so setting it to `true` does **not** make registration work.
Keep it closed; this page is not an instruction to change a live setting.

`DOMAIN` is the serving URL, **not an email-domain allow-list**. Do not use it to
restrict who can register. The domain allow-list is a specified registration control;
this guide has no reviewed implemented configuration name or admin action for it yet.
Do not invent one or write directly to the database to approximate it.

### Planned open/close procedure — not executable yet

The personal-vault contract requires:

1. Start with sign-ups closed by default. Admin bootstrap alone must not open them.
2. Before opening, the admin chooses whether registration is unrestricted or limited to
   an email-domain allow-list, and which mail-disabled behaviour applies. The exact
   allow-list matching rules and saved setting must be confirmed before publishing an
   executable recipe.
3. Through the implemented admin control, explicitly open registration only for the
   intended enrolment window. Future synthetic checks must prove permitted and rejected
   domains and the anonymous/existing-account response behaviour, not just the client
   configuration flag.
4. Close registration again through that control, and prove a new synthetic registration
   is denied. Do not advertise closing sign-ups as revoking existing accounts or sessions;
   session revocation is a separate feature.

Do not run these steps until the underlying feature and its review gates land. The
final runbook must name the actual control, expected confirmation and failure states,
with lab evidence for open → allow/deny → close. No admin URL, CLI flag or configuration
key for the unbuilt allow-list is implied here.

### Mail disabled — specified personal-vault behaviour

M2 is intended to work without an email provider; email delivery is later M3 work.
`MAIL_TRANSPORT` with adapter `none` is the **design vocabulary** in
[ADR-007](adr/0007-email.md), not a working mail-adapter setup instruction in this build.

The personal-vault registration contract requires a verification-token flow even with
mail disabled: while sign-ups are open, the registration verification response returns
the token for the client to finish registration. It is **not** temporary registration
with verification removed. Sign-ups remain closed by default, and the response must not
reveal whether an account already exists. This flow is not implemented or tested here;
no token is shown, generated or requested by this guide.

Other events (verification re-send, hint, new-device notice and delete-recovery) are
specified as outbox events, not delivered email in M2. Do not promise recovery links,
email MFA, or a delivered security notification without a transport. Do not tell a user
to retrieve a hint from the HTTP response: ADR-007's older hint wording and the newer
personal-vault contract require reconciliation before hint instructions are published.
This page does not prescribe internal token persistence or queue handling.

## Honest limits of the planned personal vault

These are required limits on future product claims, **not features working today**.

- **Polling, not push.** M2 freshness is sync-on-open plus revision polling. Changes on
  one client may not appear on another until its next sync/poll; no fixed interval or
  instant notification is promised. There is no M2 SignalR hub, anonymous approval hub or
  mobile push relay. Device-approval updates must not be described as live prompts.
- **Password change is not compromise recovery.** A changed master password does not
  make a retained old database copy and old key material unreadable. Do not promise it
  erases an attacker's earlier access or copies.
- **Rotation has the weaker-case guarantee.** Until measured evidence establishes
  otherwise, assume user-key rotation re-wraps keys and a previous key holder retains
  per-item keys. Do not claim a new user key regenerates every item key, revokes old
  copies, or recovers from compromise. Stronger wording needs the rotation lab capture
  and its review, not an assumption about the word “rotate”.
- **Devices are limited metadata, with sign-out-all only.** The planned device view
  uses a type label, short code and “This device”. Do not invent a friendly name,
  first/last-seen time or a per-device removal action. Sign-out-everywhere is the planned
  session remedy; it also requires the person using it to sign in again. It does not
  erase offline ciphertext or revoke already copied keys. None of this is available in
  the placeholder web shell.
- **No silent KDF downgrade.** PBKDF2 remains at 600,000. The planned legacy/imported-KDF
  prompt asks the user to strengthen encryption settings after unlock; that prompt and
  import support are not implemented by this documentation.

## Product questions and evidence needed before tested instructions

These are explicit unresolved facts, not permission to invent controls or hold up
independent source documentation. Product owns resolving the contract questions with
the existing lab, engineering and security reviewers.

| Question                                                                                                            | Required resolution before the affected instructions can be published                                                                                         |
| ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| What exact admin control/key implements the registration-domain allow-list, and what constitutes a matching domain? | Cite the accepted matching contract and landed control; test open/allowed/disallowed/closed registration with synthetic addresses. Do not repurpose `DOMAIN`. |
| What is the approved disposable CLI profile procedure for the pinned lab client?                                    | Supply the reviewed isolation command/procedure and evidence that no personal session is touched; until then the CLI lines above are records only.            |
| What are the final web entry routes and current CHR/LNX labels?                                                     | Reconcile against the implemented web client, accepted UX evaluation and pinned official-client lab; do not infer paths from the placeholder.                 |
| How should the older ADR's hint wording be reconciled with the personal-vault contract's no-HTTP-hint rule?         | Product and Security record the authoritative user-facing behaviour before any hint/recovery how-to is added.                                                 |
| Does user-key rotation regenerate item keys or only re-wrap them?                                                   | Record the rotation lab result and review; retain the weaker-case wording above until then.                                                                   |

### Source and reconciliation ledger

- Accepted personal-vault specification v1.1 (2026-11-02), §§1.3, 3.2, 3.3, 3.5, 3.8
  and AC-9/AC-12: intended registration, mail, freshness and honest limits. These are
  requirements, not implementation evidence.
- Accepted official-client compatibility research (2026-11-01), §1.5: CHR/LNX UI paths
  and CLI server-URL sequence, derived from the official help page linked above. Its
  historical version pins are not compatibility results.
- [Local development](local-dev.md), [client lab](../tools/lab/README.md),
  [configuration loader](../apps/server/src/services/config.ts),
  [first-contact routes](../apps/server/src/http/first-contact.ts),
  [mail ADR](adr/0007-email.md) and [parity matrix](../parity/MATRIX.md): landed foundation
  and recorded design. A design record is not proof its adapters are shipped.

Final reconciliation must add the exact server SHA, official-client versions, Actions
run/job and client-lab evidence, registration-control outcomes, web evaluation and
rotation verdict beside the affected instructions. A green documentation check alone
does not establish any of those behaviours. No live requests, deployments, credentials,
screenshots or UX/design work are part of this source preparation.
