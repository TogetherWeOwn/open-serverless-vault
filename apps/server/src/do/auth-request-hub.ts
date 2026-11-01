// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";
import { acceptHibernatedUpgrade } from "./upgrade";

// One object per pending auth request (anonymous hub). Behaviour lands with
// its own card; this shell only declares the binding and the hibernation
// upgrade path. No timers: the object must stay hibernatable (R6 §4.2).
export class AuthRequestHub extends DurableObject<Env> {
  override async fetch(request: Request): Promise<Response> {
    return acceptHibernatedUpgrade(this.ctx, request);
  }
}
