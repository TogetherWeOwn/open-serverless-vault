// SPDX-License-Identifier: AGPL-3.0-or-later
import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import type { Env } from "../env";

/** Account/org purge. The body lands with its own card; steps carry ids and counts only. */
export class PurgeWorkflow extends WorkflowEntrypoint<Env, unknown> {
  override async run(_event: WorkflowEvent<unknown>, _step: WorkflowStep): Promise<void> {}
}
