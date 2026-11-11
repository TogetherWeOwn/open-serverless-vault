# admin-foundation offline contract corpus

Synthetic expectations only — this directory is fixture data for the admin
foundation audit/view/CSV contract. It is not a server implementation, not a
differential run against any reference server and not a parity claim.

## Provenance

- Contract: TWO-4814 `admin-foundation-contract`, released revision
  `633b6df1-fba6-407f-b418-433d253c3028` (native Security approval pins this
  exact revision; sections 3, 4, 5 and 6.5 wire precision).
- Feature contract: TWO-4389 `m5-contracts`, revision
  `f28fc2de-001a-41c0-9e39-6aa7a1335ae1`, section B.4 OC-B1.

## Schema

`corpus.json` carries `schema: "admin-foundation.corpus.v1"`, tied to the
released envelope above:
- `closedEnums` — section/event/credential/risk registries and the frozen
  sort rule (`at` descending, then namespaced row id descending in binary
  byte order).
- `actionCardinality` — audit rows per committed action for every released
  action class, including no-op/failure classes that write zero rows and the
  pending read-only AD-21 diagnostic.
- `rows` — synthetic logical rows across both stores (`legacy:` and `v2:`
  namespaced ids), with tied timestamps, legacy normalisation, a backdated
  insert and the export row marked `insertedAfterCapture`.
- `scenarios` — save/remove/reset/export successes plus no-op, validation,
  stale-CAS, expired-session and audit-store failures.
- `views`/`viewErrorCases` — filtered/frozen snapshot membership orders,
  time boundaries, `from` operation links, filtered-empty vs empty-log, and
  every view/page/export failure shape.
- `csv` — fixed column order, wire format (BOM, CRLF, quote-all, `\\uXXXX`
  control escapes, apostrophe text sentinel) and the mandatory text vectors
  applied to every text column.
- `pending` — feature actions missing accepted APIs (SSO, IP allow-list,
  Access, AD-21, held SIGNUPS save, live export route). These are pending
  markers, never passing integration claims.
- `futureProjections` — count-only / marker-only examples for not-yet-
  admitted producers; exact CIDRs never appear as audit values.
- `secretScan` — forbidden substrings and allowed IP prefixes; all files in
  this directory must stay free of secret material and exact-CIDR values.

## Consumer

`tools/contract/test/admin-foundation-corpus.test.ts` validates the corpus's
internal contract expectations (membership orders recomputed under the
pinned filters and sort, reversible CSV encoding/decoding, scenario
cardinality and secret absence). It makes zero HTTP requests and asserts
nothing about an unbuilt route, D1 transaction, browser or spreadsheet.
