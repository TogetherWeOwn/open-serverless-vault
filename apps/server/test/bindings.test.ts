// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Every A1 §1.1 binding instantiates under Miniflare. KV is not used in v1
 * and has no test here.
 */
import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { consumeJobs, type JobMessage } from "../src/jobs/messages";

describe("platform bindings", () => {
  it("serves the worker shell", async () => {
    const res = await SELF.fetch("https://example.com/alive");
    expect(res.status).toBe(200);
  });

  it("binds D1", async () => {
    const row = await env.DB.prepare("SELECT 1 AS one").first<{ one: number }>();
    expect(row?.one).toBe(1);
  });

  it("binds R2", async () => {
    await env.BLOBS.put("probe/ping", "pong");
    const head = await env.BLOBS.head("probe/ping");
    expect(head?.size).toBe(4);
    await env.BLOBS.delete("probe/ping");
    await expect(env.BLOBS.get("probe/ping")).resolves.toBeNull();
  });

  it("binds the three Durable Object namespaces", () => {
    expect(env.USER_HUB.idFromName("u")).toBeDefined();
    expect(env.AUTH_REQUEST_HUB.idFromName("a")).toBeDefined();
    expect(env.CONN_LEASE.idFromName("c")).toBeDefined();
    expect(env.USER_HUB.get(env.USER_HUB.idFromName("u"))).toBeDefined();
    expect(env.AUTH_REQUEST_HUB.get(env.AUTH_REQUEST_HUB.idFromName("a"))).toBeDefined();
    expect(env.CONN_LEASE.get(env.CONN_LEASE.idFromName("c"))).toBeDefined();
  });

  it("binds the JOBS queue", async () => {
    const message: JobMessage = { type: "notify-fanout", eventId: "e", userIds: [] };
    await expect(env.JOBS.send(message)).resolves.toBeDefined();
  });

  it("binds the three Workflows", () => {
    expect(env.BACKUP_WF).toBeDefined();
    expect(env.PURGE_WF).toBeDefined();
    expect(env.KEYROT_WF).toBeDefined();
  });

  it("routes queue batches through the typed consumer", async () => {
    const acked: string[] = [];
    const batch = {
      queue: "jobs",
      messages: [
        {
          id: "1",
          timestamp: new Date(),
          body: { type: "email", messageId: "m", template: "t" } satisfies JobMessage,
          attempts: 1,
          ack(): void {
            acked.push("email");
          },
          retry(): void {},
        },
      ],
    } as unknown as MessageBatch<JobMessage>;
    await consumeJobs(batch, env);
    expect(acked).toEqual(["email"]);
  });
});
