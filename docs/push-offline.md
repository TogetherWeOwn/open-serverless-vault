# Mobile push: offline contracts, not live delivery

## Shipping state

`PUSH_MODE=off` is the only implemented deployment mode and the code default
(`notify/push.ts`). The off adapter never examines inputs, registers devices,
unregisters devices or sends notifications. There is no credential reader, token
grant, HTTP transport, relay URL, route wiring, storage, queue wiring or scheduler
in this output. Setting an environment variable does not enable relay push.
The existing admin diagnostics remain Off; no admin interface was added.

The separately named fixture adapter requires an injected synthetic transport.
Its `fixture` status is a test-harness label, **not a third deployment mode**.
It exchanges relative contract paths and metadata objects, never authorization
headers or installation keys. Tests replace global network access with a throwing
stub and assert zero fetch calls, including for register/send/delete fixtures.
No real installation key is read. No account or registration is created.

## Contract provenance and limits

This implementation uses accepted clean-room research contracts only:

- Mobile push research R5 revision `43035e32-b9fa-410f-8bc0-a8dc4b07da10`,
  Q1/Q3 and recommendation (2026-11-01).
- HTTP/notification research R2 revision `14f9f3cd`, §F enum and camelCase
  relay payload table; ADR-004 §4.2–4.4.
- Accepted scope boundaries revision `c480119e-c1c6-4631-bf7b-b312b9c41e11`,
  §4 mobile push: off-default, synthetic fixtures, no key or registration.

The fixture mappers describe POST `/push/register`, `/push/send` and body-form
POST `/push/delete` `{id}`. Registration allows the recorded Android (0) and
iOS (1) device types. Send accepts baseline event types 0–8 and 10–16,
exactly one user, and personal metadata only. Cipher collection/organization
fields must be null. Payload schemas are constructed field by field, not spread
from caller objects: IDs and dates only, no names, URIs, notes, ciphertext,
passwords or keys. Registration's push token is opaque delivery metadata and is
never logged or returned in status. UUID-only identifiers, UTC dates and the
4096-character ASCII push-token cap intentionally narrow **fixture inputs**;
they are not a claim that every real device identifier/token follows these
limits. Real client qualification remains necessary.

The mock response status alone is consumed. 401/403 latch the fixture adapter
into no-push for its lifetime; subsequent operations do not call transport.
There is no automatic retry, token refresh, reset or fallback. Already in-flight
calls cannot be recalled; a late success cannot clear the rejection latch.
Other errors return a fixed result, never their body or thrown message. Status
contains only mode, rejection flag and fixed result; it contains no input data.

### Recorded contradictions and missing live proof

- ADR-004 §4.4 and R2 describe `/push/delete/{uuid}`. R5 Q1 explicitly recommends
  `/push/delete` with a JSON body and labels live behavior UNVERIFIED. The fixture
  follows that recommendation, without silently changing the ADR or asserting
  either form works live. No path fallback or probe is implemented.
- R5 records competing EU relay hostnames; canonical live behavior is UNVERIFIED.
  No relay hostname is selected by code.
- Relay eligibility, disabled-installation responses, rate limits and actual
  delivery have not been measured. Mock 401/403 tests are not relay observations.
- iOS pending-request behavior and real client wake/sync timing remain UNVERIFIED.
  Hub-intent producers, authenticated device routes, credential storage and live
  token lifecycle are not delivered by these fixtures.

## User-visible limitation and retained gates

Official store-built Bitwarden mobile apps depend on Bitwarden-operated push
infrastructure for background notifications. This output does not enable it and
makes **no live mobile sync claim**. Without push, users must open the app and
sync manually as needed; background updates, approval prompts and immediate
remote logout are not guaranteed. Exact behavior still needs client testing.
Non-mobile hub delivery is separate work, not proved by these fixtures.

A future relay integration would disclose identifiers, event timing, revision
dates and device push tokens to Bitwarden and its delivery providers (Microsoft,
Google or Apple), but must never disclose vault content, encrypted or plaintext.
It must use the deployer's own authorized installation, never a shared key or a
bypass. Legal/prelaunch written confirmation for third-party relay use remains
required and unresolved; nobody is authorized to contact Bitwarden by this work.
A lab installation remains behind the owner's Credential gate. Any deployment
and cost keep their separate approval gates. No spend, external account, live
relay contact, migration, alarm, recurring resource or keep-alive is introduced.

This is offline-output completion only. Full push and milestone acceptance,
route/auth dependencies and all R5 live questions remain open.
