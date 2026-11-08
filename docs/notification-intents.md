# Offline notification producer contract

`apps/server/src/notify/intents.ts` is a pure, unused producer contract. It does not
emit messages, authorize recipients, query storage, schedule work or implement a hub.
It adds no runtime wiring or resources. Full notifications and the remaining-parity
milestone are **not complete**.

## Sources and boundaries

The clean-room inputs are ADR-004 §4.2–4.3, the accepted API compatibility research
R2 §F (numeric enum, payload semantics and emission sites), R2's detailed auth-request
rows, and A2 AZ-D18 / AZ-R19 (recipient authority). No reference implementation was
read or copied. The event vocabulary is internal, not a new client protocol.

The resolved `userIds` form of ADR-004's `userIds | affectedQuery` is implemented.
There is no executable query form, transport envelope or dispatcher. A future caller
supplies the event, type, resolved recipients, payload, context and explicit origin.
`isNotificationIntent` returns a boolean; it neither strips unknown fields nor includes
input values in errors or logs. All objects have exact field sets. Unsupported type 9,
types 17–29 and the internal no-emission marker 100 cannot form an intent.

## Shape

Payload keys retain the research contract's casing:

| Types               | Payload keys                                                      |
| ------------------- | ----------------------------------------------------------------- |
| 0, 1, 2             | `Id`, `UserId`, `OrganizationId`, `CollectionIds`, `RevisionDate` |
| 3, 7, 8, 12, 13, 14 | `Id`, `UserId`, `RevisionDate`                                    |
| 4, 5, 6, 10, 11     | `UserId`, `Date`                                                  |
| 15, 16              | `Id`, `UserId`                                                    |

Payloads have only UUIDs, UUID lists, nulls and UTC dates. No encrypted vault fields,
plaintext contents, tokens, keys, `Reason`, names or arbitrary extension fields are
accepted. Server UUIDs follow the existing lowercase-hyphenated storage-key idiom.
Dates accept UTC seconds through microsecond precision and reject invalid calendar
values. This is metadata validation, not a claim that an identifier's provenance or a
session's validity has been authenticated.

A personal cipher has a non-null owning `UserId`, null `OrganizationId` and null
`CollectionIds`. An organization cipher has null `UserId`, an organization UUID and
null or unique collection UUIDs. The collection-update path supplies collection ids
and the operation time as `RevisionDate`; the normal path supplies null collections
and the cipher revision date. Producers, not this shape validator, must choose those
values from the committed operation.

`origin` requires all three fields: `senderUserId`, `deviceIdentifier`, `sessionId`.
Server user/session identifiers are UUIDs or explicit nulls. The device identifier is
an opaque nonblank string or null, as R2 specifies, not an assumed server row UUID.
The local shape guard rejects ASCII C0 controls (U+0000–U+001F) and DEL (U+007F),
not Unicode C1 controls (U+0080–U+009F). R2 does not establish a broader character
restriction; this is not a claim of live compatibility for every opaque string.
These inputs contain identifiers only, never session credentials or an HTTP Origin URL.
A missing sender/device/session is represented by null, not inferred from a token,
global or current request. An administrative sender
can differ from the affected owner; shape validation grants them no authority.

`contextId` equals `origin.deviceIdentifier` for cipher, folder and auth-request
events, and for password, KDF and key-rotation logout. It is null for user-level sync,
Sends, and all-device logout (security-stamp/email/admin/recovery). Null device context
is explicit when there is no acting device. Actual socket invalidation and the
acting-device exception remain later authentication/hub work.

## Event map

`EVENT_TO_TYPE` records R2 §F's named emission sites: cipher create/update/delete
(1/0/2), bulk mutations (4), import/purge (5), folder create/update/delete (7/8/3),
Send create/update/delete (12/13/14), domains/settings (10), affected membership
confirm/delete (6), invalidation (11), auth-request creation (15), approval (16).
Share has explicit create/update variants: the consuming cipher service must choose
the variant from its accepted state transition, not guess from this table.

Silent inner operations map to null and cannot pass intent validation. In particular,
key rotation sends a user-level logout but no per-cipher update. Organization import
and bulk share/move inner loops are silent. Auth-request denial is also silent: R2's
detailed auth-request mutation row says only approval emits 16. That detailed row and
its fixtures take precedence over §F's compressed "approve/deny" summary. Approval's
later dispatcher must reach both user and anonymous hubs; the latter has a different
wire envelope with no `ContextId`, not implemented here.

## Recipients remain a policy decision

The caller MUST resolve recipients using the existing A2 policy fragments, never a
new membership query in `notify/`. The validator checks only UUID/list shape and
owner consistency when `Payload.UserId` is set. It allows an empty set; it rejects
duplicate, malformed or foreign-owner recipients. Synthetic org examples are shape
fixtures, **not authorization evidence**. A syntactically valid org recipient set can
still be unauthorized and must never be dispatched without the policy decision.

The consuming prerequisites are:

- Cipher events: A2 `sync_visible(u, c)` after commit; delete/share removing access also
  consume the before-commit visible set captured in the same guarded batch, subject
  to A2's revoked/invited/accepted/no-grant exclusions. The before/after merge is a
  policy responsibility, not a notification-specific implementation.
- Organization collection/vault events: effective membership `eff(u, o) != NONE`.
  R2's user-level payload is built for each selected user; the intent does not invent
  an organization payload for types 4 or 5.
- `SyncOrgKeys`: the affected member only.
- Folders, Sends, settings, logout and auth requests: the owning user only. An
  anonymous-hub subscription is separately bound to its auth-request id by auth.

## Later prerequisites and verification

M2 personal entity mutation, auth/session and guarded-batch producers must supply
committed ids, dates, sender/device/session provenance and the owner recipient set.
M4 organization entities, grants and shared sync/policy fragments must supply the
organization recipient predicates and before/after access inputs. Neither dependency
is replaced by the synthetic fixtures or asserted complete here.

Actual `UserHub` / `AuthRequestHub`, MessagePack/SignalR framing, post-commit dispatch,
push eligibility/adapters and socket lifecycle are later work. Preserve hibernation,
no timers/alarms/keep-alives and zero-idle-cost staging. OQ-N4 (billed time per ping
wake) and OQ-N5 (client refresh after server-initiated close) require their separately
authorized verification window; offline results cannot settle them. No deployment,
relay/network call, new dependency, migration or scheduler is part of this contract.

The table-driven synthetic tests run in the existing server Workers-pool suite on
GitHub Actions. They check the event map, every supported payload family, silent
operations, owner-routing negatives, malformed identifiers/dates, context rules and
unexpected fields. They do not establish live emission, client compatibility or
organization authorization. The notification parity rows remain unchanged.
