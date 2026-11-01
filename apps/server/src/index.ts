// SPDX-License-Identifier: AGPL-3.0-or-later
// Worker entry point: the Hono shell plus the scheduled, queue and Workflow handlers.
import { createApp } from "./app";
import { AuthRequestHub } from "./do/auth-request-hub";
import { ConnLease } from "./do/conn-lease";
import { UserHub } from "./do/user-hub";
import type { Env } from "./env";
import { runScheduled } from "./jobs/cron";
import { consumeJobs, type JobMessage } from "./jobs/messages";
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

  // `JOBS` queue consumer. Handler bodies land with their own cards. The
  // batch arrives untyped; unknown variants throw inside the consumer.
  async queue(batch: MessageBatch, env: Env): Promise<void> {
    await consumeJobs(batch as MessageBatch<JobMessage>, env);
  },
} satisfies ExportedHandler<Env>;
