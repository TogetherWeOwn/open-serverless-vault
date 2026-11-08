// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic contract tests for the offline notification-intent producer shape
 * (ADR-004 notifications, R2 section F emission sites, A2 AZ-R19 recipients).
 *
 * Scope: internal, already-resolved `userIds` form only. This is neither a wire
 * envelope nor an authorization decision. A valid org fixture here makes NO claim
 * that the listed users have a right to receive it; that is A2 policy territory.
 * The OSV-NOTIF-001/003/005 rows are offline-only here and the matrix is unchanged.
 *
 * The expected event-to-type table below is written out independently of the
 * module's own table so a drifted mapping fails in both directions.
 */
import { describe, expect, it } from "vitest";
import { EVENT_TO_TYPE, isNotificationIntent } from "../src/notify/intents";

// All values are synthetic.
const U1 = "11111111-1111-4111-8111-111111111111";
const U2 = "22222222-2222-4222-8222-222222222222";
const U3 = "33333333-3333-4333-8333-333333333333";
const ORG = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a";
const C1 = "c1c1c1c1-c1c1-4c1c-8c1c-c1c1c1c1c1c1";
const C2 = "c2c2c2c2-c2c2-4c2c-8c2c-c2c2c2c2c2c2";
const ITEM = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const SESSION = "5e5e5e5e-5e5e-45e5-85e5-5e5e5e5e5e5e";
const DEVICE = "synthetic-device-opaque-01"; // opaque, deliberately not a UUID
const DATE = "2026-01-02T03:04:05.123Z";

type Shape = "cipher" | "item" | "user" | "authreq";
type Expect = readonly [type: number | null, shape: Shape | null, deviceContext: boolean];
// event -> [type, payload shape, device context?]  (null type = silent / no notification)
const EXPECTED: Record<string, Expect> = {
  "cipher.create": [1, "cipher", true],
  "cipher.update": [0, "cipher", true],
  "cipher.share.update": [0, "cipher", true],
  "cipher.share.create": [1, "cipher", true],
  "cipher.collections.update": [0, "cipher", true],
  "cipher.collections-admin.update": [0, "cipher", true],
  "attachment.save": [0, "cipher", true],
  "attachment.delete": [0, "cipher", true],
  "cipher.trash": [0, "cipher", true],
  "cipher.restore": [0, "cipher", true],
  "cipher.archive": [0, "cipher", true],
  "cipher.unarchive": [0, "cipher", true],
  "cipher.delete": [2, "cipher", true],
  "cipher.bulk-delete": [4, "user", false],
  "cipher.bulk-restore": [4, "user", false],
  "cipher.bulk-move": [4, "user", false],
  "cipher.bulk-share": [4, "user", false],
  "cipher.bulk-archive": [4, "user", false],
  "vault.import.personal": [5, "user", false],
  "vault.purge.personal": [5, "user", false],
  "vault.purge.organization": [5, "user", false],
  "folder.create": [7, "item", true],
  "folder.update": [8, "item", true],
  "folder.delete": [3, "item", true],
  "send.create": [12, "item", false],
  "send.file-data.create": [12, "item", false],
  "send.update": [13, "item", false],
  "send.password.remove": [13, "item", false],
  "send.access": [13, "item", false],
  "send.delete": [14, "item", false],
  "settings.domains.update": [10, "user", false],
  "member.confirm": [6, "user", false],
  "member.delete": [6, "user", false],
  "account.recovery": [11, "user", false],
  "account.password.change": [11, "user", true],
  "account.kdf.change": [11, "user", true],
  "account.key.rotate": [11, "user", true],
  "account.security-stamp.change": [11, "user", false],
  "account.email.change": [11, "user", false],
  "admin.user.deauthorize": [11, "user", false],
  "admin.user.disable": [11, "user", false],
  "auth-request.create": [15, "authreq", true],
  "auth-request.approve": [16, "authreq", true],
  "cipher.key-rotation.inner": [null, null, false],
  "cipher.organization-import.inner": [null, null, false],
  "cipher.bulk-share.inner": [null, null, false],
  "cipher.bulk-move.inner": [null, null, false],
  "auth-request.deny": [null, null, false],
};

type Obj = Record<string, unknown>;
type Rec = Record<PropertyKey, unknown>;
/** Mutable fixture; fields are loosely typed so malformed variants can be assigned. */
interface Fixture {
  event: string;
  type: unknown;
  userIds: unknown;
  payload: Rec;
  contextId: unknown;
  origin: Rec;
  [key: string]: unknown;
}

function expected(event: string): Expect {
  const row = EXPECTED[event];
  if (row === undefined) throw new Error(`no expectation for ${event}`);
  return row;
}

function numericType(event: string): number {
  const [type] = expected(event);
  if (type === null) throw new Error(`${event} has no type`);
  return type;
}

function payloadFor(shape: Shape, owner: string): Rec {
  switch (shape) {
    case "cipher":
      return {
        Id: ITEM,
        UserId: owner,
        OrganizationId: null,
        CollectionIds: null,
        RevisionDate: DATE,
      };
    case "item":
      return { Id: ITEM, UserId: owner, RevisionDate: DATE };
    case "user":
      return { UserId: owner, Date: DATE };
    case "authreq":
      return { Id: ITEM, UserId: owner };
  }
}

function orgPayload(collections: unknown, extra: Rec = {}): Rec {
  return {
    Id: ITEM,
    UserId: null,
    OrganizationId: ORG,
    CollectionIds: collections,
    RevisionDate: DATE,
    ...extra,
  };
}

function intent(event: string, owner = U1, device: string | null = DEVICE): Fixture {
  const [type, shape, ctx] = expected(event);
  if (shape === null) throw new Error(`${event} has no payload shape`);
  return {
    event,
    type,
    userIds: [owner],
    payload: payloadFor(shape, owner),
    contextId: ctx ? device : null,
    origin: { senderUserId: owner, deviceIdentifier: device, sessionId: SESSION },
  };
}

const MAPPED = Object.keys(EXPECTED).filter((e) => expected(e)[0] !== null);
const SILENT = Object.keys(EXPECTED).filter((e) => expected(e)[0] === null);

describe("event-to-type table", () => {
  it("matches the independent expectation exactly, in both directions", () => {
    expect(Object.keys(EVENT_TO_TYPE).sort()).toEqual(Object.keys(EXPECTED).sort());
    for (const [event, [type]] of Object.entries(EXPECTED)) {
      expect((EVENT_TO_TYPE as Record<string, unknown>)[event], event).toBe(type);
    }
  });

  it("only uses the accepted types 0-8 and 10-16", () => {
    const used = new Set(MAPPED.map((e) => expected(e)[0]));
    for (const t of [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16]) {
      expect(used.has(t), `type ${t}`).toBe(true);
    }
    for (const t of [9, 17, 18, 19, 20, 100]) expect(used.has(t), `type ${t}`).toBe(false);
  });
});

describe("positive fixtures for every notification type", () => {
  it.each(MAPPED)("accepts %s with own recipient", (event) => {
    expect(isNotificationIntent(intent(event))).toBe(true);
  });

  it("accepts an empty recipient set", () => {
    const i = intent("cipher.update");
    i.userIds = [];
    expect(isNotificationIntent(i)).toBe(true);
  });

  it("accepts a personal cipher with null metadata", () => {
    const i = intent("cipher.create");
    expect(i.payload.OrganizationId).toBeNull();
    expect(i.payload.CollectionIds).toBeNull();
    expect(isNotificationIntent(i)).toBe(true);
  });

  it("accepts org cipher shapes: null owner with null or array collections", () => {
    for (const collections of [null, [], [C1], [C1, C2]]) {
      const i = intent("cipher.collections.update");
      i.payload = orgPayload(collections);
      i.userIds = [U1, U2]; // synthetic; no right-to-receive claim is made here
      expect(isNotificationIntent(i), JSON.stringify(collections)).toBe(true);
    }
  });

  it("accepts a sender admin that differs from the payload owner (cross-origin)", () => {
    const i = intent("admin.user.disable", U1);
    i.origin.senderUserId = U3;
    expect(isNotificationIntent(i)).toBe(true);
    const m = intent("member.confirm", U2);
    m.origin.senderUserId = U3;
    expect(isNotificationIntent(m)).toBe(true);
  });

  it("accepts null origin inputs when stated explicitly", () => {
    const i = intent("send.update");
    i.origin = { senderUserId: null, deviceIdentifier: null, sessionId: null };
    expect(isNotificationIntent(i)).toBe(true);
  });

  it("accepts opaque non-UUID device identifiers", () => {
    for (const d of ["a", "ios-14.2/build 7", "SYNTHETIC_DEVICE"]) {
      expect(isNotificationIntent(intent("folder.create", U1, d)), d).toBe(true);
    }
  });

  it("accepts dates with 0 to 6 UTC fractional digits", () => {
    for (const d of [
      "2026-01-02T03:04:05Z",
      "2026-01-02T03:04:05.1Z",
      "2026-01-02T03:04:05.12Z",
      "2026-01-02T03:04:05.123Z",
      "2026-01-02T03:04:05.1234Z",
      "2026-01-02T03:04:05.12345Z",
      "2026-01-02T03:04:05.123456Z",
    ]) {
      const a = intent("folder.update");
      a.payload.RevisionDate = d;
      expect(isNotificationIntent(a), d).toBe(true);
      const b = intent("settings.domains.update");
      b.payload.Date = d;
      expect(isNotificationIntent(b), d).toBe(true);
    }
  });
});

describe("device context", () => {
  it.each(MAPPED)("%s carries the expected contextId", (event) => {
    const ctx = expected(event)[2];
    expect(isNotificationIntent(intent(event))).toBe(true);
    const wrong = intent(event);
    wrong.contextId = ctx ? null : DEVICE;
    expect(isNotificationIntent(wrong), `${event} mismatched context`).toBe(false);
    if (ctx) {
      const other = intent(event);
      other.contextId = "some-other-device";
      expect(isNotificationIntent(other), `${event} other device`).toBe(false);
    }
  });

  it("a device-context event with no acting device uses null on both sides", () => {
    const i = intent("cipher.update", U1, null);
    expect(i.contextId).toBeNull();
    expect(isNotificationIntent(i)).toBe(true);
  });

  it("an all-device logout has a null context even when a device is known", () => {
    const i = intent("account.security-stamp.change");
    expect(i.origin.deviceIdentifier).toBe(DEVICE);
    expect(i.contextId).toBeNull();
    expect(isNotificationIntent(i)).toBe(true);
  });
});

describe("silent operations and unknown events/types", () => {
  it.each(SILENT)("rejects %s (no notification is emitted)", (event) => {
    const base = intent("cipher.update");
    for (const type of [null, 0, 4, 15]) {
      expect(isNotificationIntent({ ...base, event, type })).toBe(false);
    }
  });

  it("rejects unknown and prototype-ish event names", () => {
    for (const event of ["", "cipher.unknown", "toString", "__proto__", "constructor"]) {
      expect(isNotificationIntent({ ...intent("cipher.update"), event }), event).toBe(false);
    }
  });

  it.each([9, 17, 18, 100, -1, 1.5, "0", null, undefined])("rejects type %s", (type) => {
    expect(isNotificationIntent({ ...intent("cipher.update"), type })).toBe(false);
  });

  it.each(MAPPED)("rejects %s with a mismatched type", (event) => {
    const i = intent(event);
    const next = (numericType(event) + 1) % 17;
    i.type = next === 9 ? 10 : next;
    expect(isNotificationIntent(i)).toBe(false);
  });

  it("rejects non-object inputs", () => {
    for (const v of [null, undefined, 0, "", "x", [], [intent("cipher.update")], () => 1]) {
      expect(isNotificationIntent(v)).toBe(false);
    }
  });
});

describe("recipients", () => {
  it("rejects a foreign owner for owner-routed events", () => {
    for (const event of MAPPED) {
      if (event === "cipher.collections.update") continue;
      const i = intent(event, U1);
      i.userIds = [U2];
      expect(isNotificationIntent(i), event).toBe(false);
      i.userIds = [U1, U2];
      expect(isNotificationIntent(i), `${event} mixed`).toBe(false);
    }
  });

  it("rejects duplicate recipients", () => {
    const i = intent("folder.create");
    i.userIds = [U1, U1];
    expect(isNotificationIntent(i)).toBe(false);
    const o = intent("cipher.update");
    o.payload = orgPayload(null);
    o.userIds = [U2, U2];
    expect(isNotificationIntent(o)).toBe(false);
  });

  it.each([
    ["not-a-uuid"],
    [""],
    [42],
    [null],
    [{}],
    ["11111111-1111-4111-8111-11111111111"],
    ["11111111-1111-4111-8111-1111111111111"],
  ])("rejects malformed recipient %j", (bad) => {
    const i = intent("folder.create");
    i.userIds = [bad];
    expect(isNotificationIntent(i)).toBe(false);
    const o = intent("cipher.update");
    o.payload = orgPayload(null);
    o.userIds = [U2, bad];
    expect(isNotificationIntent(o)).toBe(false);
  });

  it("rejects non-array recipient containers", () => {
    for (const v of [null, undefined, U1, { 0: U1 }, new Set([U1])]) {
      expect(isNotificationIntent({ ...intent("folder.create"), userIds: v })).toBe(false);
    }
  });
});

describe("payload metadata", () => {
  it("rejects an org cipher that also names a user owner", () => {
    const i = intent("cipher.update");
    i.payload.OrganizationId = ORG;
    expect(isNotificationIntent(i)).toBe(false);
  });

  it("rejects a personal cipher with a null owner or collection ids", () => {
    const a = intent("cipher.update");
    a.payload.UserId = null;
    expect(isNotificationIntent(a)).toBe(false);
    const b = intent("cipher.update");
    b.payload.CollectionIds = [C1];
    expect(isNotificationIntent(b)).toBe(false);
  });

  it("rejects malformed, duplicate or non-array collection ids", () => {
    for (const ids of [["bad"], [C1, C1], C1, {}, [null], [1]]) {
      const i = intent("cipher.collections.update");
      i.payload = orgPayload(ids);
      i.userIds = [];
      expect(isNotificationIntent(i), JSON.stringify(ids)).toBe(false);
    }
  });

  const BAD_DATES = [
    "",
    "2026-01-02",
    "2026-01-02T03:04:05",
    "2026-01-02T03:04:05+00:00",
    "2026-01-02T03:04:05.123+01:00",
    "2026-01-02 03:04:05Z",
    "2026-01-02T03:04:05.Z",
    "2026-01-02T03:04:05.1234567Z",
    "2026-02-30T03:04:05Z",
    "2026-13-01T03:04:05Z",
    "2026-01-02T24:00:00Z",
    "2026-01-02T03:04:60Z",
    "yesterday",
    1767323045000,
    null,
    undefined,
  ];

  it.each(BAD_DATES.map((d) => [d]))("rejects malformed date %j", (bad) => {
    const cipher = intent("cipher.update");
    cipher.payload.RevisionDate = bad;
    expect(isNotificationIntent(cipher)).toBe(false);
    const item = intent("send.create");
    item.payload.RevisionDate = bad;
    expect(isNotificationIntent(item)).toBe(false);
    const user = intent("cipher.bulk-delete");
    user.payload.Date = bad;
    expect(isNotificationIntent(user)).toBe(false);
  });

  const BAD_IDS = [
    "",
    "x",
    "11111111111111111111111111111111",
    "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
    7,
    null,
  ];
  it.each(BAD_IDS)("rejects malformed payload id %j", (bad) => {
    for (const event of ["cipher.update", "folder.delete", "auth-request.create"]) {
      const i = intent(event);
      i.payload.Id = bad;
      expect(isNotificationIntent(i), event).toBe(false);
    }
    const u = intent("settings.domains.update");
    u.payload.UserId = bad;
    expect(isNotificationIntent(u)).toBe(false);
  });
});

describe("explicit origin inputs", () => {
  it("rejects a missing origin or any missing origin key", () => {
    const noOrigin = intent("cipher.update");
    delete (noOrigin as Obj).origin;
    expect(isNotificationIntent(noOrigin)).toBe(false);
    for (const key of ["senderUserId", "deviceIdentifier", "sessionId"]) {
      const i = intent("cipher.update");
      delete i.origin[key];
      expect(isNotificationIntent(i), key).toBe(false);
      const u = intent("cipher.update");
      u.origin[key] = undefined;
      expect(isNotificationIntent(u), `${key} undefined`).toBe(false);
    }
  });

  it("rejects malformed origin uuids", () => {
    for (const key of ["senderUserId", "sessionId"]) {
      for (const bad of ["", "nope", 5, {}]) {
        const i = intent("cipher.update");
        i.origin[key] = bad;
        expect(isNotificationIntent(i), `${key}=${String(bad)}`).toBe(false);
      }
    }
  });

  it("rejects empty, blank, control-character or non-string device identifiers", () => {
    for (const bad of ["", "   ", "dev\u0000ice", "dev\nice", 5, {}, []]) {
      const i = intent("send.update");
      i.origin.deviceIdentifier = bad;
      expect(isNotificationIntent(i)).toBe(false);
    }
  });

  it("rejects C0 and DEL device identifiers with or without device context", () => {
    const controls = [...Array.from({ length: 32 }, (_, code) => code), 0x7f];
    for (const code of controls) {
      const device = `synthetic-${String.fromCodePoint(code)}-device`;
      for (const event of ["folder.create", "send.update"]) {
        const accepted = isNotificationIntent(intent(event, U1, device));
        expect(accepted, `${event} code ${code}`).toBe(false);
      }
    }
  });

  it("does not extend the ASCII control guard to C1 device identifiers", () => {
    for (let code = 0x80; code <= 0x9f; code++) {
      const device = `synthetic-${String.fromCodePoint(code)}-device`;
      for (const event of ["folder.create", "send.update"]) {
        const accepted = isNotificationIntent(intent(event, U1, device));
        expect(accepted, `${event} code ${code}`).toBe(true);
      }
    }
  });

  it("accepts opaque device characters adjacent to the control ranges", () => {
    for (const code of [0x20, 0x7e, 0xa0]) {
      const device = `synthetic-${String.fromCodePoint(code)}-device`;
      for (const event of ["folder.create", "send.update"]) {
        const accepted = isNotificationIntent(intent(event, U1, device));
        expect(accepted, `${event} code ${code}`).toBe(true);
      }
    }
  });

  it("rejects a missing contextId", () => {
    const i = intent("send.update");
    delete (i as Obj).contextId;
    expect(isNotificationIntent(i)).toBe(false);
  });
});

describe("unknown and secret-bearing fields", () => {
  const EXTRA = [
    "Secret",
    "token",
    "accessToken",
    "key",
    "ciphertext",
    "Key",
    "masterPasswordHash",
    "data",
    "Name",
  ];

  it.each(MAPPED)("rejects extra fields at the top level, origin and payload of %s", (event) => {
    for (const field of EXTRA) {
      const top = intent(event);
      top[field] = "synthetic-value";
      expect(isNotificationIntent(top), `${event} top ${field}`).toBe(false);
      const origin = intent(event);
      origin.origin[field] = "synthetic-value";
      expect(isNotificationIntent(origin), `${event} origin ${field}`).toBe(false);
      const payload = intent(event);
      payload.payload[field] = "synthetic-value";
      expect(isNotificationIntent(payload), `${event} payload ${field}`).toBe(false);
    }
  });

  it("rejects a Reason field on a logout (type 11) payload", () => {
    for (const event of MAPPED.filter((e) => numericType(e) === 11)) {
      const i = intent(event);
      i.payload.Reason = 0;
      expect(isNotificationIntent(i), event).toBe(false);
    }
  });

  it("rejects extra fields in an org cipher payload", () => {
    const i = intent("cipher.collections.update");
    i.payload = orgPayload([C1], { Reason: 0 });
    i.userIds = [];
    expect(isNotificationIntent(i)).toBe(false);
  });

  it("rejects missing payload fields", () => {
    for (const event of MAPPED) {
      for (const key of Object.keys(intent(event).payload)) {
        const i = intent(event);
        delete i.payload[key];
        expect(isNotificationIntent(i), `${event} -${key}`).toBe(false);
      }
    }
  });

  it("rejects symbol-keyed and non-plain objects", () => {
    const withSymbol = intent("send.update");
    withSymbol.payload[Symbol("x")] = 1;
    expect(isNotificationIntent(withSymbol)).toBe(false);
    class Wrapper {}
    const i = Object.assign(new Wrapper(), intent("send.update"));
    expect(isNotificationIntent(i)).toBe(false);
  });

  it("does not mutate or coerce its input", () => {
    const i = intent("cipher.update");
    const before = JSON.stringify(i);
    isNotificationIntent(i);
    expect(JSON.stringify(i)).toBe(before);
    const coerced = intent("cipher.update");
    coerced.type = "0";
    expect(isNotificationIntent(coerced)).toBe(false);
  });
});
