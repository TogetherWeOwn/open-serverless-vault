// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";

// One object per pending auth request (anonymous hub). Behaviour lands with its own card;
// this shell only declares the binding. Hibernation API only, no timers.
export class AuthRequestHub extends DurableObject<Env> {}
