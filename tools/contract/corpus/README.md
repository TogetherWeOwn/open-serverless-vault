# Personal contract corpus (offline only)

This is synthetic, source-derived test data, **not endpoint compliance evidence**.
No fixture is automatically registered in `src/cases/index.ts`, added to `pending.json`,
or replayed against either OSV or the oracle. No server route, crypto, verifier or token
grant is implemented here. No parity-matrix status changes.

## Provenance and scope

`manifest.json` joins source rows to numeric feature IDs in `parity/matrix.json` where
applicable; the 18 R2 H.1 removed-route rows intentionally have no feature IDs.
It records the method/path, expected auth/deny contract, field classes, fixture IDs or
an explicit source gap. `source.row` is the ordinal within the named R2 route table,
including excluded rows; gaps in ordinal numbering are intentional. Negative scenario
rows use descriptive anchors rather than pretend route-table ordinals.

Accepted source revisions:

- R2 API compatibility specification v0: `14f9f3cd-d283-46bb-90bc-05cd865cb313`;
  behavior baseline 1.37.4 at `7c188967e7a467b19b2757bc3326f9cf3ccae327`.
- R3 client matrix: `312bb813-38a4-4e73-8b81-b6bf07ab517c`, BCS-1;
  tier-0 target pins CHR 2026.10.1, LNX 2026.10.2, CLI 2026.10.1. These are **targets**,
  not client verification results or downloaded artifact checksums.
- Personal-vault spec: `f0921413-e7eb-40f7-ae1d-7c64085d8627`, §1.1 and AC-3/8/11.

The source documents are the contract authority. No reference-server implementation or
licensed upstream test artifact was consulted or copied to create this corpus.
REA angle: reuse the accepted source-first contract research and the shipped contract
runner rather than add a second engine or call a live reference service.

Scope includes current register/prelogin, personal token errors/challenge shapes,
account/key/device/auth-request routes, personal cipher and folder operations, sync,
domains, personal absent/stub surfaces, and all 18 removed routes in R2 H.1. Admin-named
cipher aliases cover **personal-owner behavior only**, not organization authorization.
Still-served POST aliases and `/identity/accounts/prelogin` are not confused with the
removed `/identity/accounts/register` and `/api/accounts/prelogin` routes.

Excluded positive implementations: SSO, initial-password SSO setup, MFA enrollment,
protected-action OTP, org/share/collection pipelines, attachments, import/export, push,
web/static assets, icons and HIBP. Removed-route negatives remain included even when
the replacement feature is outside this slice. Trash auto-purge is not a request route;
its scheduling and state effects belong to successor integration tests.

## Meaning of the data

All accounts use reserved `.test` addresses. UUIDs, dates, tokens, API keys, wrapped
keys and opaque EncStrings are inert synthetic substitutions. They are **not valid
credentials, RSA keys, encrypted data or cryptographic vectors**. Requests are symbolic
examples: path parameters such as `{id}` require scenario setup/substitution before
any future replay. Known PBKDF2 examples stay at **600,000**; no preset is guessed for
unknown-email decoys.

Each response declares a `match` mode:

- `exact-json`: source-supported JSON **value** example, not raw serialized bytes.
  Fabricated per-account values still require substitution in integration tests.
- `projection`: only the listed fields are constrained. Omitted fields remain
  unspecified; this is never a full-response snapshot.
- `empty`: the accepted source says the response body is empty.

Fixtures may cover just one success or denial scenario for a row. A fixture mapping
is not a claim that every grant, body, version, state transition, owner denial, replay
or race on that route has been covered. The token row models personal grants only;
its original multi-grant source label does not pull SSO/org/Send into this scope.

Field-class metadata distinguishes opaque encrypted content, wrapped keys,
server-verified secrets, public keys and ordinary metadata. It does not decrypt data
or replace the server's reviewed policy and EncString validator. The default E1 body,
refresh `invalid_grant`, challenge provider strings/casing, sync vs token casing,
folder/list discriminators, and E4 unknown-route bodies are source-derived examples.

## Validation and Actions evidence

`src/corpus.ts` loads and validates the manifest and files using the existing contract
Vitest patterns. It checks provenance joins, actual known feature IDs (not just ID
syntax), uniqueness, fixture references, bounded relative paths, shapes and SHA-256
of each fixture's **raw bytes**. `test/corpus.test.ts` exercises malformed/unknown
feature IDs, duplicate row IDs and other negative mutations.

These tests run in the existing required **unit** job (`pnpm test`) of
`.github/workflows/ci.yml`, alongside contract runner tests. They do not run the
endpoint **contract** job themselves, and passing them means only offline corpus
integrity. Full-suite execution and exact-head run/job evidence belong to Actions.
No full suite or CI mirror is run on the shared host.

After an intentional fixture edit, update that fixture's `sha256` in the manifest
from the final formatted file bytes. Checksums establish integrity, not correctness
or verification against a server. A source revision update requires reviewing its
row mappings and gaps; changing a checksum alone cannot settle a source gap.

## Unresolved source/scenario gaps

The complete machine-readable list is `rows` where `gap` is non-null:

- `R2-B1-11`: full key rotation requires a complete prior-state fixture sequence and
  valid crypto material; R2's partial-write baseline must not silently substitute
  for the product's atomic requirement.
- `R2-H1-01`: removed identity registration catcher bytes/content type are not
  established by R2 A.9 OQ-A-03.
- `R2-A10-passkey-options`: absent identity assertion-options has the same catcher gap.
- `R2-A10-registration-clicked`: the current web-registration verification-click call
  is absent at the baseline; R2 A.10 marks its identity-catcher shape unverified.
- `R2-guard-body`: access-guard E7 401 body/content type is explicitly unverified in
  R2 OQ-X-03. Existing runner observations are a separate evidence lineage; they do
  not rewrite the accepted R2 revision or manufacture a new offline capture.
- `R2-prelogin-decoy`: R2 does not list all six decoy presets or map an unknown
  synthetic email to its HMAC-selected response. No byte-level decoy is invented.

Additional limitations are explicit in the manifest: global equivalent-domain data,
profile `_status` enum semantics and complete sync serialization remain outside
projection examples. Generated values, cryptographic validity, side effects, version
filtering, unknown-user/wrong-password byte identity, timing/equal cost, and actual
client interoperability are **unverified** here. Product can clarify the source gaps;
the integration successor must supply actual behavioral evidence.

## Successor boundary: reuse, do not duplicate

Future personal-contract integration/differential work must:

1. Reuse these source row IDs, fixture IDs and revisions in `src/cases/*.ts`.
   Materialize valid synthetic account/key/state data through the existing seed and
   harness paths; replace symbolic IDs/credentials, never fake server routes.
2. Adapt request JSON/form/query data to `CaseRequest`/HTTP transport as needed.
   Add named expectations from `expect.ts` and `runChecks`, respecting projection
   versus full-value comparison and the existing global-header checks.
3. Register a case only when the scenario is genuinely executable; preserve the
   pending-case semantics and use the existing `Compare.typeOnly`/normalizer for
   generated values and timestamps. Do not count corpus lint as an endpoint pass.
4. Run OSV contract, multi-step integration and differential evidence under their
   existing authorized processes. This change authorizes **no oracle call**.
5. Record auth-negative/state/revision/version behavior, resolve source gaps and
   obtain CHR/LNX/CLI evidence before promoting matrix rows to Integration-tested or
   Client-verified. Existing crypto, review, release and milestone gates remain.
