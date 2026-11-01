// SPDX-License-Identifier: AGPL-3.0-or-later
import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("worker shell", () => {
  it("answers /alive", async () => {
    const res = await SELF.fetch("https://example.com/alive");
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({ status: "ok" });
  });

  it("returns JSON 404 for unknown routes", async () => {
    const res = await SELF.fetch("https://example.com/no-such-route");
    expect(res.status).toBe(404);
    await expect(res.json()).resolves.toMatchObject({ error: "not_found" });
  });
});
