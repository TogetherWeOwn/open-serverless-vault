# Offline fixed-counterparty outbound helper

`apps/server/src/services/outbound-fetch.ts` is an **unmounted, unused** helper.
It does not enable Yubico, Duo, mail, icons, HIBP, or any other provider. No route,
`/api/config` field, environment variable, caller, provider adapter, DNS probe or
live transport is added. Existing inert mail and push modules are unchanged.

## Contract

Trusted deployment configuration supplies an explicit list of lowercase ASCII DNS
hostnames and a named map of complete HTTPS endpoint URLs. Host entries are exact:
no wildcard, suffix match, URL, port, Unicode spelling or IP literal. Endpoint URLs
must use the default HTTPS port and contain no userinfo or fragment. Use ASCII
punycode if a configured domain needs it. Configuration is validated and copied
when constructing the helper; subsequent mutation cannot change its destinations.

The returned function selects an endpoint **name**, never a caller-supplied URL or
path. Its optional request values are GET/POST, headers, and a string body (POST
only). This is an internal fixed-counterparty capability, not an API for untrusted
endpoint configuration. Future callers must not derive configuration from request
input or treat an endpoint name as authorization.

A transport must be explicitly injected. There is no default implementation and no
call to global `fetch`. The injected transport is trusted to honor each constructed
`Request`'s `redirect: "manual"`; it must not automatically follow redirects.
Responses flagged `redirected` are refused, but that is only contract-violation
detection, not a way to undo egress by a misbehaving transport.

For 301, 302, 303, 307 and 308, the helper parses and validates `Location` against
the HTTPS/host policy **before** another transport call. Relative targets are
resolved against the current URL. Redirects must additionally stay on the same
origin: even another configured host is refused, so headers and bodies cannot
cross counterparty boundaries. Configure a separate named endpoint to call that
host directly. POST becomes GET on 301/302/303 and loses its body and content
headers; 307/308 preserve it. Other response statuses are returned unchanged for a
future caller to interpret.

The default redirect budget is three, configurable from zero to ten. Missing,
empty or malformed targets, repeated normalized URLs and exhausted budgets fail
closed. Redirect bodies are cancelled best-effort. Errors have a fixed message,
with no original cause, target URL, response body, headers or credentials; the
helper does not log. Returned terminal responses are not diagnostics: a future
caller must separately govern response handling and logging. These errors and
limits define helper safety only, not public HTTP response semantics.

## Workers networking residual — not solved here

Workers `fetch` exposes neither the resolved IP address nor control over the
connect-time destination. A configured public-looking hostname can resolve to a
private address or change resolution later. Literal-host checks and redirect
validation do **not** establish connect-time private-IP blocking or DNS-rebinding
safety. A preflight DNS check would be TOCTOU-bound, not a solution; none is added.
Runtime outbound inventory, advisory scoping and this residual still require the
separate runtime Security gate before any provider activation. This offline
subset does not close the full provider feature or runtime audit.

## Verification

`apps/server/test/outbound-fetch.test.ts` uses only synthetic `.test` endpoints and
an injected scripted transport. Global `fetch` is disabled and asserted unused.
Cases cover configured requests, invalid destinations, redirect validation before
dispatch, same-origin redirect behavior, credential canaries, sanitized failures,
loops and bounded hops. GitHub Actions is the full-suite CI of record, including
the unchanged product route/config suites; no provider is contacted by these tests.
