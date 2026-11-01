# ADR-004: Notifications: hub and mobile push

Status: Accepted (v0)

## Context

- The server must deliver vault, organization, collection, login-request, device and
  session-invalidation notifications, with reconnection and recovery of missed
  notifications. A generic WebSocket will not satisfy the official clients.
- The official clients speak a SignalR-compatible protocol: WebSocket only, MessagePack
  only, no negotiate route, 15-second pings, reconnect after 2 to 5 minutes, and a full
  sync on every connect. Hibernation on Durable Objects was measured locally.
- Official mobile apps receive background notifications only through Bitwarden's push
  relay, which requires the deployer's own self-host installation credentials.

## Decision

### 4.1 Hub

- `UserHub` per user and `AuthRequestHub` per pending auth request, on the Durable Object
  hibernation API.
- Client pings are answered with a ping. The hub sets no timers.
- Messages are sent only after commit. Org fan-out above about 100 recipients goes
  through `JOBS`.
- Sockets are closed on security-stamp rotation and on token expiry.
- The anonymous hub has a fixed admission order, at most 4 connections per token, and
  TTL connection leases (`ConnLease`).
- A failed `LogOut` RPC is retried through `JOBS`.
- There is no replay log.
- A CI test that the hub sets no timers and uses `acceptWebSocket` is mandatory. Without
  hibernation, the estimate at 100 users is about $202 per month; with it, cents.

### 4.2 `Notifier`: one outbox, two channels

- Services do not call Durable Objects. A committed batch returns a list of
  **notification intents** `{type, userIds | affectedQuery, payload ids, contextId}`, and
  `notify/` dispatches them **after commit only**.
- **Channel `hub`** (always on): DO RPC per user, inline through `ctx.waitUntil` up to
  about 100 recipients, otherwise a `JOBS` fan-out message.
- **Channel `push`** (adapter, default `off`; §4.4): receives the **same intents** and
  applies the relay's own eligibility rules.
- **Baseline set:** UpdateTypes 0–8 and 10–16, with the payload keys and `ContextId`
  rules the clients expect. Type 9 and types 17–29 are not sent. Additions (a `LogOut`
  reason, a policy-change type) come only once client testing shows the official clients
  use them.
- **Payloads carry ids and dates only, never vault data.** A unit test asserts the intent
  schema.
- Delivery is best effort. Correctness never depends on a notification: the revision poll
  and full-sync-on-connect recover everything (ADR-003).

### 4.3 Event to notification map

Cipher events follow ADR-003 §3.5. Session invalidation is `LogOut` (11) plus socket close.
On password, KDF and key-rotation changes the acting device is spared from the `LogOut`,
so the client's change-password-then-rotate flow works. Login with device sends 15
`AuthRequest` to the user's hub (and push), and 16 `AuthRequestResponse` on both hubs.

### 4.4 Mobile push: adapter, off by default

**Modes (`PUSH_MODE`):**

- `off` (default): $0, no third-party dependency.
- `bitwarden-relay` (opt-in, not built yet): the deployer's **own** installation id and
  key from Bitwarden's self-host registration; the relay token grant; `/push/register`,
  `/push/delete/{uuid}` and `/push/send`; and the relay's eligibility rules (personal
  ciphers and single-user Sends only; org ciphers are never pushed). Credentials are
  Worker secrets. We never ship, share or embed an installation key, and we never call
  the relay without one.
- There is no third mode. As far as we know, nothing else can wake the official mobile
  apps.

**Behaviour when push is off** (to be confirmed by client testing):

| Function                                | With relay                             | Without relay                                                                                  |
| --------------------------------------- | -------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Vault changes made elsewhere            | background update on the phone         | seen on the next app open, foreground or pull-to-refresh (full sync)                           |
| Login-with-device approval _on_ a phone | push prompt                            | the user opens the app to see the pending request, if the app fetches pending requests on open |
| Login-with-device _from_ a phone        | anonymous hub works if the app uses it | same (the hub is ours)                                                                         |
| `LogOut` on revocation                  | immediate                              | the next API call or refresh fails, and the app logs out                                       |
| Desktop, browser, web, CLI              | unaffected (hub)                       | unaffected (hub)                                                                               |

**Limitation text (draft):** "Official Bitwarden mobile apps receive background
notifications only through Bitwarden's push relay. This server does not use that relay
unless the administrator enables it with their own installation credentials. Without it,
the mobile apps update when opened. This is a limitation of the official client
ecosystem, not a dependency of this server."

The admin diagnostics page shows the push mode and the last relay error, never the key.

## Alternatives considered

- **JSON hub protocol or a negotiate route:** not used by the official clients. Not built.
- **One global hub Durable Object:** a hot object for every user and every ping wake.
  Rejected.
- **A server-side message replay log:** unnecessary (full sync on reconnect), and it would
  store data in Durable Objects. Rejected.
- **Unofficial push gateways, or another installation's key:** not authorized by the
  relay operator. Rejected.

## Consequences

- Cents per month at 100 users with hibernation; ping wakes dominate Durable Object
  requests.
- Revocation is stricter than the behavioural reference, because sockets are closed.
  Clients must reconnect cleanly after a server-initiated close.
- Mobile users without the relay see changes when they open the app. That is disclosed in
  the documentation.

## Open questions

- Do the relay's terms allow its use with a server that is not Bitwarden's?
- Exactly how do the mobile apps behave without push, and do they fetch pending auth
  requests on open?
- Should the relay mode be offered at all?
- How much billed Durable Object time does each ping wake cost?
- Do clients refresh their token cleanly after a server-initiated socket close?
