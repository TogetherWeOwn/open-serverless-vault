// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";

// Per-client connection leases for the anonymous hub (abuse damping). Behaviour lands with
// its own card; this shell only declares the binding. Hibernation API only, no timers.
export class ConnLease extends DurableObject<Env> {}
