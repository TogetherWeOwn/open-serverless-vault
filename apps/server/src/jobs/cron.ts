// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Env } from "../env";

/**
 * Cron registry. Jobs register here and the scheduled handler runs them in order.
 * The first real jobs land with their own cards; the shell runs an empty registry.
 */
export const CRON_JOBS: Record<string, (env: Env) => Promise<void>> = {};

export async function runScheduled(env: Env): Promise<void> {
  for (const job of Object.values(CRON_JOBS)) {
    await job(env);
  }
}
