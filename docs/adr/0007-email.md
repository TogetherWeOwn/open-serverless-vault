# ADR-007: Replaceable email

Status: Accepted (v0)

## Context

- Email carries invitations, verification, login-approval and email 2FA codes,
  emergency-access notices, and new-device and account-security notices. The behavioural
  reference ships 25 templates. We write our own template text.
- Without mail, behaviour must match what the clients expect: invited users who are
  already registered appear as Accepted, email 2FA and account recovery are off, the
  password hint may show on the page, and reset-password auto-enrolment is ignored.
- Workers cannot open outbound connections to **port 25**. Outbound TCP sockets support
  `secureTransport: "starttls"` and `startTls()`, so SMTP submission on 587 (STARTTLS) or
  465 (implicit TLS) is possible in principle. Compatibility with specific relays is not
  yet verified.
- Cloudflare Email Service requires the sending domain to be on Cloudflare DNS.

## Decision

### 7.1 Two layers

- **`Mailer`** (ours) renders our own templates (text and HTML) from a **typed parameter
  object per template**. Parameter types admit only: display names, email addresses, URLs
  built from `DOMAIN`, one-time codes and tokens that are the purpose of the mail
  (verification link, 2FA code, invite link), dates and counts. **No field may hold a
  password, hash, key, EncString, cipher field or any vault data.** A unit test checks
  every template's parameter schema against that allow-list, and a render test with
  canary values checks that no other value appears.
- **Escaping:** every parameter is escaped **by context** at render time: HTML text, HTML
  attribute, URL (only `DOMAIN`-built URLs may appear in `href`, with path segments
  percent-encoded), and plain text with CR and LF stripped for the subject and headers.
  User and org names are user-supplied. The render test puts HTML, attribute, URL and
  header injection canaries in every string parameter and checks that they appear only
  escaped.
- **`MailTransport`** (adapter interface, contract only):
  - `send(message) → {status: "accepted", providerMessageId} | {status: "retryable" | "permanent", code}`.
  - `message = {to: [address], from, replyTo?, subject, text, html, headers, category, idempotencyKey}`.
    Security mails have one recipient per message.
  - `capabilities() → {maxRecipients, maxBytes, supportsIdempotency}`; `healthCheck()`
    for diagnostics (sends nothing).
  - Adapters never log bodies, tokens or full addresses (category and a recipient hash
    only).
- **Delivery:** each template declares `carriesToken`.
  - **Token-bearing templates** (2FA codes, email verification, invitations,
    emergency-access links, login approval, password-hint mails with links) **never enter
    the Queue**. They are rendered and sent after commit from the request through
    `ctx.waitUntil`, with one in-process retry. On failure, the user or admin uses
    "resend", which issues a new token. So no one-time token is ever stored in a Queue
    message or a dead-letter queue. A unit test checks that the Queue producer rejects any
    `carriesToken` template.
  - **All other templates** (notices with names, addresses and dates only) are enqueued
    as `{template, params, to}` on `JOBS` after commit. The consumer renders and calls the
    transport, retries `retryable` with backoff, and drops `permanent` with a diagnostics
    counter. The idempotency key prevents duplicate sends on redelivery.

### 7.2 Adapters (`MAIL_TRANSPORT`)

| Adapter           | Transport                                  | Notes                                                                                                                                                                                                                                                                                                                                                   |
| ----------------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `none` (default)  | —                                          | The no-mail behaviour above.                                                                                                                                                                                                                                                                                                                            |
| `cloudflare`      | Cloudflare Email Service binding           | Needs the sending domain on Cloudflare DNS with DKIM and DMARC.                                                                                                                                                                                                                                                                                         |
| `http:<provider>` | `fetch` to the provider's HTTP API         | One small adapter per provider (SES v2, Postmark, Resend, Mailgun, SMTP2GO, Brevo). Credentials are Worker secrets.                                                                                                                                                                                                                                     |
| `smtp`            | Workers TCP sockets on 587 or 465          | Port 25 is not possible. **TLS is mandatory:** 465 with implicit TLS, or 587 with STARTTLS. If the server does not advertise STARTTLS, the send fails as `permanent`: no plaintext fallback and no `AUTH` before TLS. The certificate is verified against the configured host name. There are no switches to accept invalid certificates or host names. |
| `smtp-plain`      | Docker profile only                        | For the evaluation profile in ADR-005.                                                                                                                                                                                                                                                                                                                  |
| `log`             | development only; refused unless `ENV=dev` | Writes rendered mail to the local console, with synthetic data only. The deploy script refuses `ENV=dev` on any remote deploy (ADR-005 step 1), so this adapter cannot reach production.                                                                                                                                                                |

### 7.3 Provider shortlist

Prices in USD, as of 2026-11-01, from each vendor's pricing page unless marked.

| Provider                      | Free allowance                                                | Cheapest paid                                                                         | Integration                  | Fit                                                                                                                                            |
| ----------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cloudflare Email Service**  | 3,000 outbound per month included with Workers Paid           | $0.35 per 1,000 beyond                                                                | native binding               | **Default recommendation** when the domain is on Cloudflare DNS: $0 at 100 users or fewer. New accounts start with a conservative daily quota. |
| **Amazon SES**                | none SES-specific; new AWS accounts get up to $200 of credits | **$0.10 per 1,000** pay-as-you-go; $0.12/GB of attachments                            | HTTP API (SigV4) or SMTP 587 | Cheapest at volume; needs an AWS account and exit from the SES sandbox.                                                                        |
| **Resend**                    | 3,000 per month, 100 per day, 3 domains                       | Pro $20 per month for 50,000; $0.90 per 1,000 extra                                   | HTTP API, SMTP               | Simple setup; the 100-per-day cap matters for invitation bursts.                                                                               |
| **Postmark**                  | 100 per month (no overage)                                    | Basic $15 per month for 10,000; $1.80 per 1,000 extra                                 | HTTP API, SMTP               | Known for transactional deliverability (not verified by us).                                                                                   |
| **Mailgun**                   | 100 per day                                                   | Basic from $15 per month for 10,000; from $1.80 per 1,000 extra                       | HTTP API, SMTP               |                                                                                                                                                |
| **SMTP2GO**                   | 1,000 per month                                               | Starter $10 per month for 10,000; $1 per 1,000 extra (the page also shows "from $15") | HTTP API, SMTP               | Re-check figures before choosing.                                                                                                              |
| **Brevo**                     | not verified (pricing page did not render)                    | not verified                                                                          | HTTP API, SMTP               | Re-check before choosing.                                                                                                                      |
| Self-hosted or ISP SMTP relay | n/a                                                           | n/a                                                                                   | `smtp` adapter               | The deployer's own relay on 587 or 465.                                                                                                        |

Criteria: cost (above); deliverability (not yet verified for any provider); setup effort
(Cloudflare is lowest when DNS is already there, SES highest); portability (every option
sits behind `MailTransport`, so switching is a configuration change).

Any paid provider is the operator's choice. Cloudflare Email Service within the 3,000
included messages costs nothing extra on Workers Paid, but needs the sending domain
onboarded.

## Alternatives considered

- **SMTP only:** port 25 is blocked and relay TLS compatibility is unverified; HTTP APIs
  are more reliable on Workers. SMTP is kept as one adapter.
- **One hard-coded vendor:** email must stay replaceable. Rejected.
- **Reusing another server's template text:** not reused; we write our own.

## Consequences

- Email is optional and swappable. The no-mail mode is a supported configuration.
- Each HTTP adapter is small, but must be tested against a stub server in CI and against
  the real provider on a verification deploy.

## Open questions

- Does SMTP over Workers sockets work with common submission relays?
- What is the Queue's minimum dead-letter retention for non-token mail, and is inline
  delivery fast enough for 2FA codes?
- What does Brevo cost?
- What deliverability does each provider achieve on a real send?
