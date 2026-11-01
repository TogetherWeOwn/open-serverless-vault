// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";
import { acceptHibernatedUpgrade } from "./upgrade";

// Per-user notification hub: one object per user holding that user's
// sockets. The hub protocol (MessagePack framing, fan-out) lands with its own
// card; this shell only declares the binding and the hibernation upgrade
// path. No timers: the object must stay hibernatable (R6 §4.2).
export class UserHub extends DurableObject<Env> {
  override async fetch(request: Request): Promise<Response> {
    return acceptHibernatedUpgrade(this.ctx, request);
  }
}
