// SPDX-License-Identifier: AGPL-3.0-or-later
import { env } from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";

import { CRON_JOBS, getCronLastRun, runCronJob, runScheduled } from "../src/jobs/cron";
import { consumeJobs, type JobMessage } from "../src/jobs/messages";

/** Minimal in-memory stand-in for a queue batch. */
function fakeBatch(bodies: JobMessage[]): {
  batch: MessageBatch<JobMessage>;
  acked: string[];
  retried: string[];
} {
  const acked: string[] = [];
  const retried: string[] = [];
  const batch = {
    queue: "jobs",
    messages: bodies.map((body) => ({
      id: `${body.type}-1`,
      timestamp: new Date(),
      body,
      attempts: 1,
      ack(): void {
        acked.push(body.type);
      },
      retry(): void {
        retried.push(body.type);
      },
    })),
  } as unknown as MessageBatch<JobMessage>;
  return { batch, acked, retried };
}

describe("cron registry", () => {
  it("ships an empty registry: no parity jobs yet", () => {
    expect(CRON_JOBS).toEqual([]);
  });

  it("resolves with an empty registry", async () => {
    await expect(runScheduled(env)).resolves.toBeUndefined();
  });

  it("records success, failure and order with a fake clock", async () => {
    let now = 1_000;
    const order: string[] = [];
    const calls = {
      ok: vi.fn(async () => {
        order.push("ok");
      }),
      failing: vi.fn(async () => {
        order.push("failing");
        now += 25;
        throw new Error("boom");
      }),
    };
    const okRecord = await runCronJob(
      { name: "probe-ok", description: "probe", run: calls.ok },
      env,
      () => now,
    );
    expect(okRecord.ok).toBe(true);
    expect(okRecord.durationMs).toBe(0);

    now += 40;
    const failRecord = await runCronJob(
      { name: "probe-fail", description: "probe", run: calls.failing },
      env,
      () => now,
    );
    expect(failRecord.ok).toBe(false);
    expect(failRecord.error).toBe("Error: boom");
    expect(failRecord.durationMs).toBe(25);

    const runs = getCronLastRun();
    expect(runs.find((run) => run.name === "probe-ok")?.ok).toBe(true);
    expect(runs.find((run) => run.name === "probe-fail")?.error).toBe("Error: boom");
    expect(order).toEqual(["ok", "failing"]);
  });

  it("derives the duration from a single finish timestamp", async () => {
    // The clock advances while the record is booked: the duration must match
    // `finishedAt`, not a later read.
    const reads = [5_000, 5_020, 5_021];
    let next = 0;
    const record = await runCronJob(
      { name: "probe-clock", description: "probe", run: async () => {} },
      env,
      () => reads[Math.min(next++, reads.length - 1)] ?? 0,
    );
    expect(record.finishedAt).toBe(5_020);
    expect(record.durationMs).toBe(20);
  });

  it("caps last-run error text so diagnostics cannot persist row contents", async () => {
    const big = "x".repeat(500);
    const record = await runCronJob(
      {
        name: "probe-big-error",
        description: "probe",
        run: async () => {
          throw new Error(big);
        },
      },
      env,
    );
    expect(record.ok).toBe(false);
    expect(record.error?.length).toBeLessThanOrEqual(200);
    expect(record.error?.startsWith("Error: ")).toBe(true);
  });
});

describe("jobs queue consumer", () => {
  it("acks every typed message without throwing", async () => {
    const bodies: JobMessage[] = [
      { type: "notify-fanout", eventId: "e1", userIds: ["u1"] },
      { type: "logout-retry", userId: "u1", deviceId: "d1", attempt: 1 },
      { type: "email", messageId: "m1", template: "welcome" },
      { type: "push-send", installationId: "i1", deviceTokenHash: "h1" },
    ];
    const { batch, acked, retried } = fakeBatch(bodies);
    await expect(consumeJobs(batch, env)).resolves.toBeUndefined();
    expect(acked).toEqual(["notify-fanout", "logout-retry", "email", "push-send"]);
    expect(retried).toEqual([]);
  });

  it("retries unknown payloads without aborting the rest of the batch", async () => {
    const bodies = [
      { type: "nope" },
      { type: "email", messageId: "m1", template: "welcome" },
    ] as unknown as JobMessage[];
    const { batch, acked, retried } = fakeBatch(bodies);
    await expect(consumeJobs(batch, env)).resolves.toBeUndefined();
    expect(retried).toEqual(["nope"]);
    expect(acked).toEqual(["email"]);
  });
});
