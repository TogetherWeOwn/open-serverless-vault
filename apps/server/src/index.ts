// SPDX-License-Identifier: AGPL-3.0-or-later
// Worker entry point: the Hono shell plus the scheduled, queue and Workflow handlers.
import { createApp } from "./app";
import { AuthRequestHub } from "./do/auth-request-hub";
import { ConnLease } from "./do/conn-lease";
import { UserHub } from "./do/user-hub";
import type { Env } from "./env";
import { runScheduled } from "./jobs/cron";
import { BackupWorkflow } from "./workflows/backup";
import { KeyRotationWorkflow } from "./workflows/key-rotation";
import { PurgeWorkflow } from "./workflows/purge";

export { AuthRequestHub, BackupWorkflow, ConnLease, KeyRotationWorkflow, PurgeWorkflow, UserHub };

const app = createApp();

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return Promise.resolve(app.fetch(request, env, ctx));
  },

  // Cron triggers (`triggers.crons` in wrangler.jsonc). Dispatches through the job registry.
  async scheduled(
    _controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    await runScheduled(env);
  },

  // `JOBS` queue consumer. Typed messages land with the queue card.
  async queue(_batch: MessageBatch<unknown>, _env: Env): Promise<void> {},
} satisfies ExportedHandler<Env>;
