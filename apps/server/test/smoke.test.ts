// SPDX-License-Identifier: AGPL-3.0-or-later
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("worker shell", () => {
  it("answers /alive with a microsecond timestamp", async () => {
    const res = await SELF.fetch("https://example.com/alive");
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
  });

  it("answers web misses with the E5 HTML page", async () => {
    const res = await SELF.fetch("https://example.com/no-such-route");
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type")).toMatch(/^text\/html\b/);
    await expect(res.text()).resolves.toMatch(/<html/);
  });

  it("answers /api misses with the E4 JSON shape", async () => {
    const res = await SELF.fetch("https://example.com/api/no-such-route");
    expect(res.status).toBe(404);
    await expect(res.json()).resolves.toEqual({
      error: {
        code: 404,
        reason: "Not Found",
        description: "The requested resource could not be found.",
      },
    });
  });
});
