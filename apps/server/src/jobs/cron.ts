// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Env } from "../env";

/**
 * Cron registry (OSV-CONFIG-006 framework). Jobs register here and the
 * scheduled handler runs them in order. No parity job yet: the first real
 * jobs land with their features.
 */
export interface CronJob {
  readonly name: string;
  readonly description: string;
  run(env: Env): Promise<void>;
}

export const CRON_JOBS: readonly CronJob[] = [];

/** Last-run record per job. The diagnostics surface reads this (M1-10). */
export interface CronLastRun {
  readonly name: string;
  /** Epoch milliseconds when the run finished. */
  readonly finishedAt: number;
  readonly ok: boolean;
  readonly durationMs: number;
  readonly error?: string;
}

const lastRuns = new Map<string, CronLastRun>();

/** Snapshot of the last run of every job that has run since isolate start. */
export function getCronLastRun(): readonly CronLastRun[] {
  return [...lastRuns.values()];
}

/** Run one registry entry and record the outcome. Failures never stop the rest. */
export async function runCronJob(
  job: CronJob,
  env: Env,
  now: () => number = Date.now,
): Promise<CronLastRun> {
  const start = now();
  try {
    await job.run(env);
    const record: CronLastRun = {
      name: job.name,
      finishedAt: now(),
      ok: true,
      durationMs: Math.max(0, now() - start),
    };
    lastRuns.set(job.name, record);
    return record;
  } catch (error) {
    const record: CronLastRun = {
      name: job.name,
      finishedAt: now(),
      ok: false,
      durationMs: Math.max(0, now() - start),
      error: error instanceof Error ? error.message : String(error),
    };
    lastRuns.set(job.name, record);
    return record;
  }
}

/** Run the whole registry in order, recording each job's last run. */
export async function runScheduled(env: Env, now: () => number = Date.now): Promise<void> {
  for (const job of CRON_JOBS) {
    await runCronJob(job, env, now);
  }
}
