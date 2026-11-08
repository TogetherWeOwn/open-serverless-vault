# Offline HIBP response fixtures

This is a source-linked structural illustration for OSV-VAULT-025, not a breach
lookup or a mounted endpoint. It makes no reference-server, official-client,
provider or other network request. It does not change live `CASES`, the route
auth inventory, pending cases or parity status.

## Provenance and known assertions

`tools/contract/test/fixtures/hibp.synthetic.json` cites:

- Accepted R2 research, revision `14f9f3cd-d283-46bb-90bc-05cd865cb313`,
  §A.5 `/api/hibp/breach?username=` row.
- Reviewed `m5-contracts`, revision `f28fc2de-001a-41c0-9e39-6aa7a1335ae1`,
  §A.2 OC-3.

Those sources fix a 200 no-key response as **one camelCase object**, distinct
from the **PascalCase array** in the keyed path. They enumerate `name`, `title`,
`domain`, `breachDate`, `addedDate`, `description`, `logoPath`, `pwnCount`, and
`dataClasses`. They fix the upstream-not-found mapping as **404 `{}`** and the
upstream-error mapping as **400 E1**.

The HIBP row does **not** record per-field JSON types, date formats, array element
types, numeric constraints, canonical values or exact manual-check/error wording.
Every no-key value is therefore the explicit marker `SYNTHETIC UNKNOWN`. Marker
strings are not wire-type assertions: in particular, this does not claim that
`pwnCount` or `dataClasses` is a string. No breach fact, new product copy,
exact-message parity or byte parity is claimed. The tests validate field names,
object cardinality and source-known status mappings, not unknown value semantics.

## E1 contract data reuse

The upstream-error fixture reuses the approved **R2 §0.4 E1 contract as static
data**, not a server error serializer. This checkout has no shipped E1 serializer
or reusable E1 fixture; the personal-policy module explicitly leaves E1 wrapping
to future routes. The technical scope decision accepts static approved-contract
reuse as the substitute for the originally requested shipped-artifact reuse for
this offline output only. No serializer function or runtime module is introduced.

E1's source-known field types, empty strings, null exception fields, error object
markers and repeated message relationship are checked independently of its
unknown message text. All three message positions use one unmistakably synthetic
UNKNOWN marker. Provenance and per-field unknown metadata stay outside response
bodies. This does not assert production wording or byte parity.

## Offline verification

`tools/contract/test/hibp-fixture.test.ts` runs in the existing unit job (including
the builder-independence run); no workflow or dependencies are added. It reuses
contract check primitives and report rendering. Malformed-shape controls cover
arrays, PascalCase, missing/extra fields and wrong statuses. Diagnostic controls
inject synthetic key/email/secret sentinels into rejected bodies, field names and
headers, assert rejection, and check serialized failure records/reports and console
calls without printing sentinel values. This proves only these offline checks and
artifacts, not any future server/proxy logging path.

Full suites and required checks run in GitHub Actions on the PR's exact head. No
local full suite, oracle, reference container or official client is needed or
permitted for this fixture.

## Retained boundaries

The OC-3 response fixtures introduce no request builder, keyed proxy, runtime
route/auth/config/egress, cache/rate limit, account/email ownership decision,
icon/report/UI work, schema, token path or crypto dependency. This does not consume G-C1 or satisfy full route closure,
milestone acceptance, launch or recovery evidence. The future live route retains
M2 auth, A2-M1 cache/rate and A2-M2 verified-email proof/normalisation/denial facts,
and OD-7 live-provider approval unchanged. Internal icons remain excluded.

## OC-4 synthetic-only request builder

`tools/contract/src/offline/hibp-request.ts` implements the accepted mocked request
contract, revision `4355685e-d77a-4500-ba8c-e38f390425f5`. It synchronously returns
an internal `Request` or the fixed `{ ok: false, reason: "request-refused" }`.
There is no transport, environment lookup, real-key interface or mounted route.
Only the exported `OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL` test sentinel is accepted.
Extra input fields are refused. Usernames are nonempty, at most 1024 UTF-16 units,
with no ASCII controls, lone surrogates or exact dot/double-dot segments. Input is
neither normalized nor decoded; the platform encoder encodes it once as one segment.

The selected mock is GET against the fixed HTTPS HIBP API-v3 origin and lowercase
`/api/v3/breachedaccount/{encodedUsername}?truncateResponse=false`, with a null
body, semantic `hibp-api-key` and `user-agent` headers, `redirect: error`,
`credentials: omit`, and `cache: no-store`. The user agent derives from `PRODUCT.name`
plus the literal ` offline-contract`; branding is not duplicated in tooling.

Provenance is deliberately bounded: GET/API-v3/encoded account and required
semantic headers are documentary facts. The accepted contract cites search-indexed
[official documentation](https://haveibeenpwned.com/API/v3), a mutable
[third-party API reference](https://skmtc.dev/haveibeenpwned/apis/have-i-been-pwned-api-v3/docs/breachedaccount/%3Aaccount/get),
and [commit-pinned client API documentation](https://github.com/wKovacs64/hibp/blob/41a218cd6b879d4572e152dc29e1d14cc3ec5fbb/API.md).
Lowercase path spelling, the explicit full-record query, user-agent value and
safety restrictions are OSV choices, **not reference-server request parity**.
There was no provider capture; exact reference request bytes and live compatibility
remain unknown. This implementation consumes the accepted contract, not server source.

`tools/contract/test/hibp-request.test.ts` exercises literal delimiter/Unicode URLs,
malformed/override inputs, fixed failures and diagnostic contamination. It reuses
the OC-3 not-found fixture plus existing check/report primitives without adding a
response corpus or serializer. The successful sentinel-bearing Request stays inside
the mock; fixed-label boolean checks do not print sensitive values. Mock response
bodies, headers, status text and exceptions are not report payloads. These are offline
artifact assertions, not a claim of production-wide redaction or a live response adapter.

A recording-only integration injects an in-memory transport into the existing
fixed-counterparty helper unchanged, with one trusted host/endpoint and zero
redirects. The helper regenerates a `redirect: manual` Request (distinct from the
builder's `error` policy). Every redirect status, already-followed response and
transport throw refuses without a follow-up call. Global fetch and Node network
entry-point guards must stay uninvoked. The existing Actions unit and
builder-independence jobs discover this test; no local suite, dependency or workflow
change is needed. All later-live prerequisites above remain in force.
