# Offline mail contracts

This is source-only preparation for replaceable email (ADR-007), **not mail delivery**.
Nothing outside `src/mail/` imports or registers it. There is no mail configuration
activation, handler, endpoint, provider, network call, database access, outbox operation
or Queue producer. The existing outbox migration remains schema only.

## Catalogue and values

`apps/server/src/mail/catalogue.ts` transcribes the original email template catalogue
v1.0, sections 3, 5 and 6: EM-01 through EM-16 only. Every rendered result explicitly
carries `copyStatus: "S4-pending"`. Copy provenance tests are not copy approval.
EM-01 uses the catalogue's permitted `validForMinutes` substitution rather than a
hard-coded lifetime. Dates use `HH:mm on D Mon YYYY (UTC)`; the renderer does not own
issuance, clocks, validity checks or lifetime policy.

`Mailer.render` accepts a template-discriminated parameter object. Each template has
exactly its catalogue parameter keys. Shared footer configuration is separate:
`domain`, optional instance `serverName` (otherwise the configured host), and the
catalogue's two `replyMonitored` footer variants. Subjects and body sentences share
one canonical template; only the HTML link presentation adds the catalogue's prescribed
copy-address sentence. Text wraps at whitespace, except complete URLs and hint text.
Hint line breaks are preserved and become escaped text with `<br>` in HTML.

`MailValue` separates display names, mailbox addresses, hosts, purpose codes, hint
content, dates, counts, device words, action labels and URLs. Raw strings, other value
classes and secret-shaped objects cannot directly satisfy the parameter types.
`mailValue` is an explicit conversion boundary, not a way to discover whether an
arbitrary string is actually secret. Callers must never convert vault data or other
secrets to display-name fields. Runtime validation rejects missing/unknown fields,
wrong classes, accessors, invalid values and non-plain objects. Errors contain fixed
codes only, never input values or nested causes.

`mailLink(domain, pathSegments, query)` percent-encodes supplied opaque placeholder
segments and query values. It never creates a token. Render-time validation checks
HTTPS, absence of URL credentials and the configured DOMAIN origin/path boundary.
HTML text and attributes are escaped separately from URL construction; subject and
sender names strip header line separators. Body strings are plain text, not HTML.

## Inert transports

`MailTransport` describes the future adapter envelope, one-recipient shape,
capabilities and non-sending health check. Its provider outcomes are contracts only.
The supplied implementations do **not** return `accepted`:

| Transport | `send` result              | Diagnostics                                               |
| --------- | -------------------------- | --------------------------------------------------------- |
| `none`    | `not-sent / mail-disabled` | No output; never inspects or renders a message            |
| `log`     | `not-sent / metadata-only` | Fixed `transport`, allow-listed `category`, `status` only |

The log transport requires explicit `dev` construction and an injected metadata sink.
It never forwards recipients, hashes, subjects, headers, bodies, idempotency keys or
exception objects. A throwing sink produces a fixed permanent diagnostic failure.
Neither adapter offers byte delivery or provider idempotency: `maxBytes` is zero and
`supportsIdempotency` is false. Health checks return `disabled` or `inert`, never a
provider-success claim. No transport chooses or invokes a renderer, and no coordinator
is wired into the application. Thus `none` cannot cause rendering or queueing.

## Acceptance boundaries and remaining inputs

The offline evidence is synthetic tests for all sixteen shapes and strings,
parameter schemas, text/HTML/link/header handling, configured placeholder counts and
dates, and no-payload diagnostics. `scripts/test/offline-mail.test.mjs`, included in
the existing CI guard suite, asserts the closed source-module inventory, denies
network/binding/queue dependencies and asserts no runtime registration. Type contracts
run under the existing server typecheck; render/transport tests run under the existing
Workers unit job. GitHub Actions is the CI of record.

The catalogue's acceptance hooks are intentionally split, not declared complete:

- E-01/E-02/E-03: offline catalogue, exact parameter contracts, provenance and escaping
  checks only. All copy remains pending S4; hint is a separate `hint` purpose-content
  class, never smuggled through a display-name field.
- E-05: renderer count/date perturbation only, not issued-token or live-clock evidence.
- E-07: distinct code subjects/headings only, not cross-flow token verification.
- E-08/E-09: canonical text and structural HTML tests only. No mail-client, contrast,
  zoom, screen-reader or visual-token qualification is claimed by this offline PR.
- E-10/E-11: inert no-send outcomes only. Runtime mail-off contract comparison, admin
  test-send, audit rows and provider-error integration remain future work.
- E-12: the same renderer accepts synthetic sample inputs; no admin preview surface,
  watermark or live/sample integration is activated.
- E-04's execution path and its tests are expressly excluded, as are token issuance,
  resend/retry, lifetimes, Queue rules and runtime rendering-event integration.
- E-06's anti-enumeration event integration and E-13's specialist input decisions remain
  open in the full email implementation.

The catalogue's open inputs are retained rather than silently settled. In particular,
hint admissibility (EM-OI-02), interpolated invite subjects (04), address disclosure
(05), code formatting (07) and device enrichment (08) remain S4 decisions. For offline
fixtures only, device words are the catalogue examples `browser` and `phone`, and the
protected-action label is its example `turn off your second step`. The final fixed
runtime vocabularies (especially EM-OI-12), lifetime facts (03/06), locale (09), visual
tokens (10), mailbox configuration (11) and remaining product decisions are not approved
by these constants. There is no runtime action registry or sender to consume them.

Full email delivery still needs the runtime milestone exit, outbox activation, the
excluded token and Queue rules, provider adapters, specialist copy decisions and real
rendering-event integration. Merging these offline modules completes none of those.
