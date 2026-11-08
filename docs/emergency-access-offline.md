# Emergency-access offline contracts

This is an **offline metadata model**, not a served feature. It implements the
accepted S1 v1.1 transition contract using this repository's own code. No reference
implementation source was consulted. The existing EncString validator remains the
syntax authority; this model consumes syntax-validity facts, not key bytes.

`apps/server/src/policy/emergency-access.ts` exports a pure reducer and key-free
timer guards. `apps/server/test/policy-emergency-access.test.ts` uses synthetic
actors and explicit epoch-millisecond clock inputs. It never sleeps or contacts a
service. The model does not import authentication, database, storage, crypto, mail
or job code. No application entry point imports it.

## Inputs and results

- `EaGrant` is a trusted metadata snapshot: key and credential-epoch **presence**
  flags, identities, status, type, wait and timestamps. It is not a database schema
  or a response DTO. Neither wrapped key bytes nor actual credential epochs belong
  in it. `EaTimerRow` is the smaller projection needed by the timer planner.
- `EaContext` supplies the current time, feature/mail switches, authenticated actor
  identity and grantor-disabled fact. It does not authenticate anyone. System
  transitions must be invoked only by a trusted adapter, never from a request's
  transition name. Account-deletion adapters supply the deleted user's identity
  as the subject, including when an administrator initiated the deletion.
  T24 removes grants by matching grantee identity. Normalized historical-email
  matching applies only to unbound invitations (`granteeId === null`); a bound
  invitation keeps its identity even when its historical email is reassigned.
- `EaFacts` is prevalidated semantic evidence, **not a proposed request format**.
  `tokenValid` means signature and expiry were checked elsewhere; token grant id
  and normalized email still have to bind to the row/caller. Key syntax, public-key
  availability, password payload validity and epoch equality must be checked by
  their eventual owning modules. New-style KDF/salt equality means every stored
  KDF parameter and normalized grantor-email salt matches in both submitted
  structures; the model neither parses nor adopts submitted KDF parameters.
  T19 requires an explicit password-style fact: absent `newStyle` evidence denies,
  rather than assuming the legacy style. T01 requires a resolved `granteeId` for
  every known account, regardless of the mail switch, before duplicate checks.
  Unknown-account invitations may retain a null identity until registration.
  T04/T05 treat a non-null `granteeId` as authoritative; normalized row-email
  fallback applies only while unbound. A conflicting bound identity yields the
  generic denial without effects, before state-specific checks. Same-ID callers
  still need valid token, grant-id and current normalized token/caller-email
  evidence. T02 recipient behavior and mail-disabled auto-accept rules are unchanged.
- `planEaTransition` returns `plan`, `denied`, `unresolved` or `unused`. A denial
  contains only the contract's status/message pair; future HTTP adapters own the
  existing error envelope. Integer waits outside [1, 90] use exactly HTTP 400 and
  `Emergency access wait time is out-of-bounds!`. Unauthorized actors get the
  generic denial before state/payload details. No rejection returns effect intents.
- A `plan` returns metadata plus **intents**, never delivered mail, persisted
  revisions/audit, ciphertext or plaintext. `access-eligible` is only a guard
  result: it is not permission to release material without integration review.
  T06 emits `replace-wrapped-keys` for just the updated grant when valid replacement
  evidence is supplied; metadata-only updates emit no such intent. The intent
  carries only grant ids. Any future adapter must apply the supplied ciphertext
  atomically with the metadata update without passing key bytes into this model.
  A T22 result is a selected metadata projection, not the full persisted snapshot.
- Every eventual write must re-check the expected status, actor, release predicate
  and (where needed) credential epoch atomically. This pure function is not a
  transaction, lock or concurrent-execution mechanism. Sequential replay tests
  demonstrate guard/idempotency decisions, not SQL race safety.

## Transition coverage

| Transitions | Offline behavior                                                                                                |
| ----------- | --------------------------------------------------------------------------------------------------------------- |
| T01–T05     | Invite/reinvite, mail-off auto-accept, registration binding and token-bound acceptance; stub/mail intents only  |
| T06–T07     | Wait/type update and confirmation from supplied syntax/public-key facts                                         |
| T08         | Explicitly unused in S1                                                                                         |
| T09–T12     | Start, approve, reject and revoke; rejection clears timer/epoch presence and retains the key-presence flag      |
| T13–T14     | Timeout and reminder guards, total deadlines, independent per-row plans, redacted skip intents                  |
| T15         | View guard and lazy timeout metadata; no ciphers or keys                                                        |
| T16         | Unserved attachment behavior (404), not an attachment implementation                                            |
| T17–T19     | Takeover/policies guards, epoch record/compare/advance intents; no credential write or takeover round trip      |
| T20–T24     | Side-specific deletion, read selection and account-deletion cascades, including normalized pending email        |
| T25         | Exact all-or-nothing set validation for owned confirmed-or-later rotation keys; no re-encryption                |
| T26         | Grants unchanged; credential-epoch advancement intent. A future token adapter must check current grantor claims |

The `takeover-atomic-effects` intent denotes the indivisible S1 T19 integration
requirement: replace verifier/wrapped user key, advance epoch and security stamp,
rotate refresh and remember tokens, delete all second factors, remove non-Owner
memberships, emit LogOut and close grantor hub sockets. None runs here. API-key
rotation and pending auth-request cleanup remain unresolved; the intent must not
silently settle those decisions.

## Timers and invariants

`eaDeadline` checks the wait before arithmetic and uses safe-integer epoch
addition. A corrupt wait/timestamp has no deadline and cannot auto-approve.
`eaReleasable` is shared by timeout and lazy-access decisions, including the feature
switch, disabled-grantor rule and wait bound even for already-approved grants.
`eaReminderDue` requires the last-day window and at least one day since the prior
notification. `planEaTimers` skips a malformed row without preventing valid rows
from producing plans. A skip intent contains only grant id and a fixed reason.
It does not log anything itself. Repeated jobs use the previous result's snapshot;
actual delivery idempotency and guarded updates belong to integration.

`assertEaInvariants` asserts I1–I8 **within this metadata boundary**:

- I1: key presence matches state; recorded-epoch presence is approved-only.
- I3–I5: bound grantee shape, no self-grant and unique normalized identities.
  Supply a complete synthetic id-to-email directory to check known-id/pending-email
  aliases. This does not replace a future atomic uniqueness constraint.
- I8: integer wait in [1, 90]. Intentionally invalid timer fixtures fail this
  assertion and are tested as skipped unchanged rows, not valid stored states.
- I2/I6: no secret-bearing fields in model observations, plus no key/crypto inputs
  or imports. These assertions do not claim end-to-end log redaction or server
  blindness of integrations that do not exist yet.
- I7: feature-off decisions produce no mutations or intents (lists are empty).

## Explicit remaining prerequisites

Non-integer wait error status/envelope remains `OQ-EA-11`; the result is unresolved,
never 5xx. Active-recovery type changes remain `OQ-EA-15`. Invite-token lifetime
(`OQ-EA-03`) is not guessed. T07 fingerprint/confirmation UX and the separately
reviewed audit-release amendment remain source prerequisites for their consumers;
this module emits no audit intent and invents no screen or copy.

Route/auth/key consumers still require the accepted authentication substrate,
mail transport, and actual client-lab evidence for `OQ-EA-01`, `OQ-EA-02` and
`OQ-EA-10`. No schema migration or migration number is reserved here. No Cron
schedule, deploy configuration or resource is added. Schema constraint verification,
actual mail, audit persistence, full rotation, decryptability, session revocation
and takeover round trips are **not verified** by these tests. Completion of this
independent offline output is not completion of emergency access or its milestone.
