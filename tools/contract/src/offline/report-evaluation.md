# Synthetic injected report evaluation

`evaluateReports(input: unknown, services: ReportServices)` is a synchronous offline
test-tooling consumer of the accepted `oc5-synthetic-v1` contract. The four exported
report functions accept already structurally validated, personal-only items; callers
with unknown snapshots must use the envelope evaluator, which validates metadata,
filters exclusions before inspecting their data, validates in-scope data and then
invokes services. No app or runner registration is included.

## Immutable source ledger

The implementation consumes the report-evaluation contract, semantic revision
`cc559263-534f-48f3-9065-fe8a5cd9be18`, sections 1–5, accepted by independent Security
and QA on 2026-11-08. The source document's proposal status text is historical;
acceptance is recorded separately against that unchanged revision. No reference
server source was consulted. The repository baseline is
`481756820df59a2bca55505074234302d70ec93b`; previous offline work is retained, not
replaced or relabelled as this coverage.

| Source                                    | Immutable revision / pin                                                                                       | Use and limitation                                                                                                                                                                                  |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| M5 contracts, A.3 / OC-5                  | `f28fc2de-001a-41c0-9e39-6aa7a1335ae1`                                                                         | Cohesive reuse, weak, unsecured and inactive2FA tooling; actual directory remains absent.                                                                                                           |
| Scope boundaries, section 4.1             | `c480119e-c1c6-4631-bf7b-b312b9c41e11`                                                                         | Pure synthetic offline computation only, not UI or real-vault authorization.                                                                                                                        |
| R1 research, WEB-009                      | `930011e9-a2d1-49ce-a576-c3e2b3325e5f`                                                                         | Report family; no estimator, parser or directory parity evidence.                                                                                                                                   |
| Personal safety UX, sections 4.1, 7.2–7.5 | `e315b95a-6578-4924-9b44-e93c10ff248b`                                                                         | Personal-only isolation; reuse excludes empty strings; no displayed numeric score or health verdict.                                                                                                |
| M5 safety UX delta, sections 2.2, 8       | `75920db1-c8cd-42ff-8052-87151aa077bb`                                                                         | Missing directory is unavailable, never a clean zero.                                                                                                                                               |
| Future estimator documentation            | [zxcvbn README at v4.4.2](https://github.com/dropbox/zxcvbn/blob/v4.4.2/README.md), source reviewed 2026-11-08 | Integer score vocabulary and forward shared empty-context candidate only. No installed library, generator adapter or real score vectors.                                                            |
| Future estimator licence                  | [MIT licence at v4.4.2](https://github.com/dropbox/zxcvbn/blob/v4.4.2/LICENSE.txt), source reviewed 2026-11-08 | Source contract records MIT compatibility and future copyright/notice retention. Documentation review is not an artifact audit or installation approval. No third-party code is redistributed here. |

## Fixed behavior and limits

All fields are required, with no additional keys. Item metadata, envelope and service
shape are validated before service calls. Exclusions have first-match precedence:
other owner, organization, shared, trash. Archived personal items remain included.
Excluded data is deliberately unexamined, though the metadata must include its key.
Wrong structure, invalid scalar strings or exceeded structural limits return only
`{ok:false,reason:"invalid-input"}`. The directory schema itself is structural;
well-shaped but noncanonical, duplicate or unresolved entries make only inactive2FA
unavailable with `directory-invalid`.

Limits are 256 items, 256 UTF-16 units per name, 16 URIs per decrypted item, 2,048
UTF-16 units per URI, 4,096 directory entries and opaque token IDs of at most 64
characters. Password length is not a structural limit. Reuse compares full exact
strings without normalization, folding, decoding, trimming or truncation. Names and
IDs determine UTF-16 ordering of groups; they never enter estimator context.

The declared estimator identity is `zxcvbn-4.4.2-empty-context-v1`, but the function
is **only injected**. Each eligible nonempty password of at most 100 UTF-16 units is
passed unchanged, once per item; scores must be integer numbers 0–4. Only 0, 1 and 2
produce weak findings. Category identifiers are internal, not display strings.
Null means no password; empty is an explicit `empty_password` finding without an
estimator call. Longer input is unavailable for strength, not truncated for reuse.
Malformed/throwing providers yield fixed unavailability with no fallback score.

Website syntax uses WHATWG URL parsing with explicit no-fixup prechecks. HTTP flags
have no local/private-host exemptions. A finding proves an existential predicate,
not complete URI coverage; HTTPS is not declared safe. Registrable domains come
only from `injected-registrable-domain-v1`; there is no last-two-label heuristic,
PSL package or actual directory. Unknown resolution stays unknown. Directory
matches are exact, deduplicated and sorted. Stored authenticator indicators can
falsify the inactive2FA predicate without resolving item hosts. They do not prove
website-side 2FA status or reveal external authenticators.

Results contain only prescribed IDs, states/reasons, category identifiers, URI
indices and matched synthetic directory domains. They contain no name, password,
hash, raw URL, TOTP, score, provider feedback, exception, health verdict or count.
Directory null is exactly unavailable, including when there are no items.

## Evidence boundary

The adjacent fixture contains the full four-report snapshot and finite explicit
resolver map. All fixture scores are stubs, **not zxcvbn vectors**; resolver facts
are synthetic declarations, **not PSL completeness evidence**. Tests cover exact
partitions, ordering, refusals, unknown states, call scope, mutation, output
minimization and denied network/clock/random/log facilities. Trusted deterministic
injected callbacks are not a sandbox for arbitrary executable providers or proxies.

Existing Actions discovery is unchanged: root `pnpm test` delegates to contract
`vitest run`, whose project includes `test/**/*.test.ts`. Exact-head Actions results,
not a local suite transcript or this document, establish test execution.

There is no app/server import, decrypt path, real vault data, live runner case,
actual library/PSL adapter, fetched/bundled directory, network/oracle call, generator
or UI integration, package/lockfile/workflow change, spend or deployment. No server
compatibility, observed parity, actual directory coverage, library safety or
production readiness is asserted. Future real integrations retain their existing
supply-chain, Security, UX, authorization and release gates.
