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

/**
 * Error text is capped so the diagnostics surface (M1-10) can never persist
 * row contents smuggled through an error message (R6 §5: no row contents in
 * `step.do` errors; the same reasoning covers cron records). Only the error
 * class and message are kept.
 */
const MAX_CRON_ERROR_LENGTH = 200;

function sanitizeCronError(error: unknown): string {
  const name = error instanceof Error ? error.name : "Error";
  const message = error instanceof Error ? error.message : String(error);
  return `${name}: ${message}`.slice(0, MAX_CRON_ERROR_LENGTH);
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
    const finishedAt = now();
    const record: CronLastRun = {
      name: job.name,
      finishedAt,
      ok: true,
      durationMs: Math.max(0, finishedAt - start),
    };
    lastRuns.set(job.name, record);
    return record;
  } catch (error) {
    const finishedAt = now();
    const record: CronLastRun = {
      name: job.name,
      finishedAt,
      ok: false,
      durationMs: Math.max(0, finishedAt - start),
      error: sanitizeCronError(error),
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
