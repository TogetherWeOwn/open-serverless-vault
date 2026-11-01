// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 hibernation CI test: the hubs must use `acceptWebSocket` (hibernation
 * API) and nothing in `src/do/` may keep a DO awake with timers or alarms.
 * Sources are inlined with `?raw` imports: tests run inside workerd, where
 * the source tree is not on disk.
 */
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import authRequestHubSource from "../src/do/auth-request-hub.ts?raw";
import connLeaseSource from "../src/do/conn-lease.ts?raw";
import upgradeSource from "../src/do/upgrade.ts?raw";
import userHubSource from "../src/do/user-hub.ts?raw";

const SOURCES: Readonly<Record<string, string>> = {
  "auth-request-hub.ts": authRequestHubSource,
  "conn-lease.ts": connLeaseSource,
  "upgrade.ts": upgradeSource,
  "user-hub.ts": userHubSource,
};

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
}

describe("do hibernation patterns", () => {
  it("sets no timers or alarms in src/do", () => {
    const forbidden = [
      "setTimeout(",
      "setInterval(",
      "clearTimeout(",
      "clearInterval(",
      "setAlarm(",
    ];
    for (const [file, source] of Object.entries(SOURCES)) {
      const code = stripComments(source);
      for (const api of forbidden) {
        expect(code, `${file} must not use ${api} (it blocks hibernation)`).not.toContain(api);
      }
    }
  });

  it("accepts sockets only through the hibernation API", () => {
    const all = Object.values(SOURCES).map(stripComments).join("\n");
    expect(all).toContain("acceptWebSocket(");
    expect(all, "no raw server-side WebSocket constructor in src/do").not.toContain(
      "new WebSocket(",
    );
    for (const hub of ["user-hub.ts", "auth-request-hub.ts"]) {
      expect(SOURCES[hub], `${hub} is missing`).toBeDefined();
      expect(SOURCES[hub], `${hub} must upgrade through the hibernation helper`).toContain(
        "acceptHibernatedUpgrade(",
      );
    }
  });

  it("instantiates the three DO classes under Miniflare", async () => {
    const userHub = env.USER_HUB.get(env.USER_HUB.idFromName("user-1"));
    const authHub = env.AUTH_REQUEST_HUB.get(env.AUTH_REQUEST_HUB.idFromName("request-1"));
    const lease = env.CONN_LEASE.get(env.CONN_LEASE.idFromName("client-1"));
    expect(userHub).toBeDefined();
    expect(authHub).toBeDefined();
    expect(lease).toBeDefined();

    await expect(userHub.fetch("https://do/hub")).resolves.toMatchObject({ status: 426 });
    await expect(authHub.fetch("https://do/hub")).resolves.toMatchObject({ status: 426 });
    await expect(lease.fetch("https://do/lease")).resolves.toMatchObject({ status: 404 });
  });

  it("answers WebSocket upgrades with 101 via hibernation", async () => {
    const stub = env.USER_HUB.get(env.USER_HUB.idFromName("user-2"));
    const res = await stub.fetch(
      new Request("https://do/hub", { headers: { Upgrade: "websocket" } }),
    );
    expect(res.status).toBe(101);
  });
});
