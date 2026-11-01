// SPDX-License-Identifier: AGPL-3.0-or-later
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";

// Per-user notification hub. The hub protocol lands with its own card;
// this shell only declares the binding. Hibernation API only, no timers.
export class UserHub extends DurableObject<Env> {}
