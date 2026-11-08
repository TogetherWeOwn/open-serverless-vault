// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createFixturePushAdapter,
  createPushAdapter,
  deletionContract,
  PUSH_MODE,
  registrationContract,
  sendContract,
} from "../src/notify/push";

const userId = "00000000-0000-4000-8000-000000000001";
const deviceId = "00000000-0000-4000-8000-000000000002";
const id = "00000000-0000-4000-8000-000000000003";
const date = "2026-11-01T00:00:00.000000Z";
const sentinel = "fixture-installation-key-DO-NOT-LOG-0123456789";
const registration = {
  deviceId,
  pushToken: "synthetic_fcm_token:123",
  userId,
  type: 0,
  identifier: deviceId,
  installationId: id,
};
function event(type = 5, payload: Record<string, unknown> = { userId, date }) {
  return { userIds: [userId], organizationId: null, deviceId, identifier: deviceId, type, payload };
}

// OSV-NOTIF-004/005: every fixture runs with global network disabled.
beforeEach(() => {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => {
      throw new Error("Network disabled");
    }),
  );
});
afterEach(() => {
  expect(fetch).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("push off by default (OSV-NOTIF-004)", () => {
  it("never reads input or registers, sends, or unregisters", async () => {
    const input = new Proxy(
      {},
      {
        get() {
          throw new Error(sentinel);
        },
        ownKeys() {
          throw new Error(sentinel);
        },
      },
    );
    const adapter = createPushAdapter();
    expect(PUSH_MODE).toBe("off");
    expect(await adapter.register(input)).toBe("off");
    expect(await adapter.send(input)).toBe("off");
    expect(await adapter.unregister(input)).toBe("off");
    expect(adapter.status()).toEqual({ mode: "off", rejected: false, lastResult: "off" });
  });
});

describe("synthetic relay contract mapping (OSV-NOTIF-003/004/005)", () => {
  it("maps mobile registration without extra fields and body-form deletion", () => {
    expect(registrationContract(registration)).toEqual({
      method: "POST",
      path: "/push/register",
      body: registration,
    });
    expect(registrationContract({ ...registration, type: 1 })?.body.type).toBe(1);
    expect(registrationContract({ ...registration, type: 2 })).toBeNull();
    expect(registrationContract({ ...registration, installationKey: sentinel })).toBeNull();
    expect(registrationContract({ ...registration, pushToken: "" })).toBeNull();
    expect(deletionContract({ id })).toEqual({
      method: "POST",
      path: "/push/delete",
      body: { id },
    });
    expect(deletionContract({ id: "../secret" })).toBeNull();
  });

  it.each([0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16])(
    "maps baseline event %i to camelCase metadata",
    (type) => {
      const payload = [0, 1, 2].includes(type)
        ? { id, userId, organizationId: null, collectionIds: null, revisionDate: date }
        : [3, 7, 8, 12, 13, 14].includes(type)
          ? { id, userId, revisionDate: date }
          : [15, 16].includes(type)
            ? { id, userId }
            : { userId, date };
      expect(sendContract(event(type, payload))).toEqual({
        method: "POST",
        path: "/push/send",
        body: {
          userId,
          organizationId: null,
          deviceId,
          identifier: deviceId,
          type,
          payload,
          clientType: null,
          installationId: null,
        },
      });
    },
  );

  it("rejects orgs, multiple recipients, cross-user data and unsupported types", () => {
    for (const input of [
      { ...event(), organizationId: id },
      { ...event(), userIds: [userId, id] },
      { ...event(), userIds: [] },
      event(5, { userId: id, date }),
      event(9),
      event(17),
      event(29),
      event(100),
      event(0, { id, userId, organizationId: id, collectionIds: [id], revisionDate: date }),
    ])
      expect(sendContract(input)).toBeNull();
  });

  it("rejects arbitrary payload fields and malformed metadata instead of forwarding it", () => {
    for (const field of [
      "name",
      "notes",
      "uri",
      "password",
      "key",
      "ciphertext",
      "installationKey",
      "Reason",
    ]) {
      expect(sendContract(event(5, { userId, date, [field]: sentinel }))).toBeNull();
      expect(sendContract({ ...event(), [field]: sentinel })).toBeNull();
    }
    for (const input of [
      null,
      [],
      {},
      event(5, { userId, date: sentinel }),
      event(15, { userId, id: sentinel }),
      event(5, { userId, date: "2026-02-30T00:00:00Z" }),
      { ...event(), deviceId: sentinel },
      { ...event(), identifier: "\u0000" },
      { ...event(), userIds: ["０".repeat(36)] },
    ])
      expect(sendContract(input)).toBeNull();
  });
});

describe("injected transport only (OSV-NOTIF-004)", () => {
  it.each([401, 403])(
    "latches off on %i without retries or further registration",
    async (status) => {
      const exchange = vi.fn(async () => ({ status }));
      const adapter = createFixturePushAdapter({ exchange });
      expect(await adapter.send(event())).toBe("rejected");
      expect(await adapter.register(registration)).toBe("rejected");
      expect(await adapter.unregister({ id })).toBe("rejected");
      expect(await adapter.send(event())).toBe("rejected");
      expect(exchange).toHaveBeenCalledTimes(1);
      expect(adapter.status()).toEqual({ mode: "fixture", rejected: true, lastResult: "rejected" });
    },
  );

  it.each(["register", "unregister"] as const)(
    "also latches on %s rejection",
    async (operation) => {
      const exchange = vi.fn(async () => ({ status: 403 }));
      const adapter = createFixturePushAdapter({ exchange });
      expect(await adapter[operation](operation === "register" ? registration : { id })).toBe(
        "rejected",
      );
      expect(await adapter.send(event())).toBe("rejected");
      expect(exchange).toHaveBeenCalledTimes(1);
    },
  );

  it("only hands detached, allowlisted metadata to the mock", async () => {
    const exchange = vi.fn(async () => ({ status: 204 }));
    const adapter = createFixturePushAdapter({ exchange });
    expect(await adapter.send(event())).toBe("accepted");
    expect(exchange).toHaveBeenCalledWith(sendContract(event()));
    expect(await adapter.send(event(5, { userId, date, password: sentinel }))).toBe("invalid");
    expect(exchange).toHaveBeenCalledTimes(1);
  });

  it("does not expose synthetic installation-key-shaped sentinels from errors or response bodies", async () => {
    const logs = ["log", "warn", "error", "info", "debug"].map((method) =>
      vi.spyOn(console, method as "log").mockImplementation(() => {}),
    );
    const exchange = vi
      .fn()
      .mockRejectedValueOnce(new Error(sentinel))
      .mockResolvedValueOnce({ status: 500, body: sentinel })
      .mockResolvedValueOnce({ status: 401, body: sentinel });
    const adapter = createFixturePushAdapter({ exchange });
    for (const expected of ["failed", "failed", "rejected"]) {
      expect(await adapter.send(event())).toBe(expected);
      expect(JSON.stringify(adapter.status())).not.toContain(sentinel);
    }
    for (const log of logs) expect(log).not.toHaveBeenCalled();
  });

  it("does not clear rejection when an earlier in-flight call succeeds later", async () => {
    let finish: (value: { status: number }) => void = () => {};
    const exchange = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise<{ status: number }>((resolve) => {
            finish = resolve;
          }),
      )
      .mockResolvedValueOnce({ status: 403 });
    const adapter = createFixturePushAdapter({ exchange });
    const earlier = adapter.send(event());
    expect(await adapter.send(event())).toBe("rejected");
    finish({ status: 200 });
    expect(await earlier).toBe("rejected");
    expect(adapter.status().rejected).toBe(true);
    expect(await adapter.register(registration)).toBe("rejected");
    expect(exchange).toHaveBeenCalledTimes(2);
  });
});
