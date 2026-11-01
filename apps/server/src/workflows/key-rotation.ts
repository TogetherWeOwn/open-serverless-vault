// SPDX-License-Identifier: AGPL-3.0-or-later
import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import type { Env } from "../env";

/** Key-rotation staging for payloads too large for one request. Body lands with its own card. */
export class KeyRotationWorkflow extends WorkflowEntrypoint<Env, unknown> {
  override async run(_event: WorkflowEvent<unknown>, _step: WorkflowStep): Promise<void> {}
}
