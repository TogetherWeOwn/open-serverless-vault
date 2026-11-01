// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";

// Per-client connection leases for the anonymous hub (abuse damping). This
// object holds no sockets, so it takes no WebSocket upgrades; the lease
// protocol and its expiry sweep land with their own card. No timers yet.
export class ConnLease extends DurableObject<Env> {
  override async fetch(_request: Request): Promise<Response> {
    return new Response("lease protocol not yet implemented", { status: 404 });
  }
}
