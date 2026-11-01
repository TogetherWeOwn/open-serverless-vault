// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared hibernation-API upgrade helper for the socket-holding hubs. The
 * socket is accepted with `acceptWebSocket` so the object hibernates between
 * messages; nothing here may set a timer (R6 §4.2). Admission (rate limits,
 * JWT checks) happens in the Worker before it hands the socket over, never
 * in the hub (A1 §1.3).
 */
export function acceptHibernatedUpgrade(state: DurableObjectState, request: Request): Response {
  if (request.headers.get("Upgrade") !== "websocket") {
    return new Response("expected websocket upgrade", { status: 426 });
  }
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  if (client === undefined || server === undefined) {
    return new Response("internal error", { status: 500 });
  }
  state.acceptWebSocket(server);
  return new Response(null, { status: 101, webSocket: client });
}
