# Offline organization source corpus

This directory is fixture data, **not server behavior or a live differential result**.
It is deliberately not imported by `src/cases/index.ts`, registered in `CASES`, or
added to `pending.json`. The normal contract runner must not become live org qualification.
The existing Actions unit job picks up `test/org-contracts.test.ts`; its green result
means source-fixture integrity only. No new runner, dependency or CI job is needed.

## Source ledger

Only the approved research documents were used, never upstream server source.
References are document keys, immutable revisions and section/fixture identifiers:

| Document            | Approved revision                      | Authority                                                                                                     |
| ------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `research` (R2)     | `14f9f3cd-d283-46bb-90bc-05cd865cb313` | §D.0 conventions, D.1–D.6 route tables, D.M1–15 models, all §D contract fixtures and OQ-D-01–11               |
| `m2-spec`           | `232e1a43-740c-4ac4-852e-437893892e8b` | §4.2 offline card-17 output; §4.3 **C1–C7 acceptance inherited in full**, especially shared C5/C6 and card 17 |
| `org-crypto-review` | `e396a06b-1a6b-4204-905b-c38bd1a65ab3` | C1–C7 conditions; §9 ORG-11/12 and KV-06-ORG; §10 unresolved inputs                                           |

`org-routes.json` transcribes all **70** research table rows, including request,
response, permission, effects and source uncertainty. `sourceStatus: VERIFIED`
means the research author's source classification, not observed OSV behavior.
Descriptions such as “UNVERIFIED” and source-proposed errors are not assertions
that those runtime results have occurred. In particular, reference 401s do not
resolve OSV's retained D-1 deny-map decision.

`org-contracts.ts` expands all **30** named §D fixtures into symbolic request and
response/permission cases. Braced ids are synthetic resource slots, not live ids.
`pendingArtifact` objects stand for missing artifacts, **not valid wire values**;
this corpus has no transport and cannot be used as an executable request list.
`expected.body` describes a partial response shape, not a captured body; `null`
means no exact body asserted, with the assertion text distinguishing empty success
from an unresolved/error body. Assertions are scenario requirements, not results.
R2's abbreviated encrypted strings were replaced with explicitly syntax-only
values or pending artifact slots, never alleged valid encryption or signatures.

`ORG_PENDING` keeps lab-dependent facts null: flat-policy status/body, missing bulk
fields, event content-type/body, pagination boundaries, error text, Manager UI,
policy handling, revisions, old API bearer lifetime, sync coverage, pre-confirm
keys, legitimate re-confirm, confirm display/fingerprint info, per-route
`encryptedFor`/`encryptedByKeyId`, withdraw hash, Q5/Q8/Q11/Q13 and OQ-17.
No new exact bytes or runtime parity status are invented.

## C5 field-class map (specification, not route wiring)

This preserves the review C5 inventory. Actual org-route schema wiring and TM-06
coverage remain on the route cards; no route or auth inventory is changed here.

| Flow                                             | Fields                                                                                                 | Existing class / rule                                                      |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- |
| Org create / key setup                           | creator `key` (where present)                                                                          | `key-sharing`                                                              |
| Org create / key setup                           | `keys.publicKey` (create), `publicKey` (keys POST)                                                     | `public-key` (SPKI RSA-2048 e65537)                                        |
| Org create / key setup                           | `keys.encryptedPrivateKey` (create), `encryptedPrivateKey` (keys POST)                                 | `symmetric`                                                                |
| Org create / collection create/update/import     | `collectionName`, collection `name`                                                                    | `symmetric`                                                                |
| Confirm, single and bulk                         | `key` → membership `akey`                                                                              | `key-sharing`                                                              |
| Org cipher create/update/admin/share/move/import | encrypted cipher fields and `cipher.key`                                                               | `symmetric`                                                                |
| Org attachment v2                                | `key` (attachment `akey`), `fileName`                                                                  | `symmetric`, **not RSA**                                                   |
| Recovery enrolment                               | `resetPasswordKey`                                                                                     | `key-sharing`; empty withdrawal sentinel only as route-scoped C4-F5 action |
| Enrol / recover-account                          | `masterPasswordHash`, `newMasterPasswordHash`                                                          | verifier-input, **not EncString**                                          |
| Recover-account                                  | `key` (re-wrapped user key)                                                                            | `symmetric`, **not key-sharing**                                           |
| Rotation unlock data                             | `organizationAccountRecoveryUnlockData[].resetPasswordKey`, `emergencyAccessUnlockData[].keyEncrypted` | `key-sharing`                                                              |
| Public-key responses                             | stored `publicKey` (`key` in bulk response)                                                            | read-side pass-through; registration/keys route owns write validation      |

The shared validator still owns the allow-list: symmetric `2.`; key-sharing `3.`
**and** `4.` at exactly 256 bytes. Auth-request's `4.`-only rule is not copied to
membership/recovery fields. The offline corpus does not narrow the write class,
add an exact wrapped-private-key length, or implement another validator.

## One additional syntax/storage corpus, frozen fixtures preserved

`apps/server/test/migrations/org-corpus.ts` is the common synthetic value source
used by the contract fixtures and schema-overlay test. Counter bytes yield a
canonical 256-byte type-3 membership `akey` and `reset_password_key`; they are
**not RSA ciphertexts** and are not decryptable vectors. The symmetric value is
likewise syntax-only, not an authenticated encryption result. Negative values
have the same explicit provenance and exercise only the merged validator.

The new `org-corpus.test.ts` uses the shipped migration helpers and frozen 0005
fixture without changing its generator, lineage or bytes. It proves DB read
preservation of old opaque values, validator acceptance/rejection at the
first-client-rewrite class boundary, and DB round-trip of the additional type-3
values. It does **not** prove a loader/route implements that boundary, or that
imported users can unlock or recover. C5-C's real import/unlock/recovery and
MIG-01/MIG-03 / AC-11 evidence remain pending.

## Lab plans and no-value golden scaffold

`tools/lab/src/org-scenarios.ts` holds ORG-11's C6 lifecycle table and ORG-12's two
halves. The latter requires both next-primary-read server denial and retained-key
harness decryption of old **and future obtained** ciphertext. These are plans,
not fake client transcripts. Q8/Q11 remain unproved; the attachment row retains
OQ-17. The plan does not claim rotation regenerates per-item keys or that removing
a member erases their keys.

KV-06-ORG names member-confirm and org-enrolment contexts, with null info/phrase
and null client/second-implementation pin/artifact/evidence slots. Later authorized
work must record unmodified client versions/digests, sanitized synthetic capture
artifacts, exact SPKI bytes and context material, independent implementation
identity/version and reproduction artifacts, equality and one-word-mismatch
results. Evidence must map to **each** context, not a single unlabelled phrase.
Nothing here chooses the unresolved info material, proves key ownership, claims
fingerprint strength or generates a golden. Public standards → unmodified pinned
client capture → second implementation remains the authority order; SDK vector
values are not a source. Real unlock/capture consumes the retained G-C1 gate.

## Non-claims

This offline output is not full card-17 or milestone closure, AC-8 differential,
AC-11 lab unlock, live golden acceptance, or any Crypto/Security/QA sign-off.
No runtime route/auth writes, migration, config or parity-matrix status changes,
real unlock/KDF/client/oracle runs, new crypto/library, spend or deploy are included.
The separate held personal corpus is neither modified nor made a prerequisite.
