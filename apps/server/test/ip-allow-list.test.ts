// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { matchesAllowList, validateAllowList } from "../src/policy/ip-allow-list";

// OSV-CONFIG-014: synthetic full-address policy cases; no reference-server parity or ingress claim.
const v4 = "192.0.2.10";
const v6 = "2001:db8:1:2::10";
const mapped = ["::ffff:192.0.2.10", "::ffff:c000:20a", "0:0:0:0:0:FFFF:C000:020A"];
const bothFamilies = ["0.0.0.0/0", "::/0"];

const canonicalCases: [string, string][] = [
  [v4, `${v4}/32`],
  [`${v4}/32`, `${v4}/32`],
  ["2001:0DB8:0001:0002:0:0:0:0010", `${v6}/128`],
  [`${v4}/24`, "192.0.2.0/24"],
  ["192.0.2.255/25", "192.0.2.128/25"],
  ["192.0.2.10/31", "192.0.2.10/31"],
  ["2001:db8:1:2:807f:ffff:ffff:ffff/73", "2001:db8:1:2:8000::/73"],
  ...mapped.map((address): [string, string] => [address, `${v4}/32`]),
  ["::ffff:c000:20a/128", `${v4}/32`],
  ["::ffff:c000:20a/120", "192.0.2.0/24"],
  ["::ffff:c000:280/121", "192.0.2.128/25"],
  ["::ffff:c000:20a/96", "0.0.0.0/0"],
  ["::/0", "::/0"],
  ["0.0.0.0/0", "0.0.0.0/0"],
  ["::192.0.2.10", "::c000:20a/128"],
  ["2001:db8::192.0.2.10/128", "2001:db8::c000:20a/128"],
  ["2001:0:0:1:0:0:1:1/128", "2001::1:0:0:1:1/128"],
  ["2001:db8:0:1:2:3:4:5", "2001:db8:0:1:2:3:4:5/128"],
  ["0:0:0:0:0:0:0:0", "::/128"],
  ["1:0:0:0:0:0:0:0", "1::/128"],
  ["0:0:0:0:0:0:0:1", "::1/128"],
  ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"],
  ["1:2:3:4:5:6:192.0.2.10", "1:2:3:4:5:6:c000:20a/128"],
  ["0001:0002:0003:0004:0005:0006:192.0.2.10", "1:2:3:4:5:6:c000:20a/128"],
];

const matchCases: [string, string, boolean][] = [
  [v4, v4, true],
  [`${v4}/32`, v4, true],
  [`${v4}/32`, "192.0.2.11", false],
  [`${v6}/128`, "2001:0DB8:0001:0002:0:0:0:0010", true],
  [`${v6}/128`, "2001:db8:1:2::11", false],
  ...["192.0.2.0", v4, "192.0.2.255"].map((request): [string, string, boolean] => [
    `${v4}/24`,
    request,
    true,
  ]),
  [`${v4}/24`, "192.0.3.10", false],
  ["192.0.2.128/25", "192.0.2.255", true],
  ["192.0.2.128/25", "192.0.2.127", false],
  ["192.0.2.10/31", "192.0.2.10", true],
  ["192.0.2.10/31", "192.0.2.11", true],
  ["192.0.2.10/31", "192.0.2.12", false],
  ["2001:db8:1:2:8000::/73", "2001:db8:1:2:807f:ffff:ffff:ffff", true],
  ["2001:db8:1:2:8000::/73", "2001:db8:1:2:8080::", false],
  ["::/0", "2001:db8::1", true],
  ["::/0", v4, false],
  ...mapped.map((request): [string, string, boolean] => ["::/0", request, false]),
  ["0.0.0.0/0", v4, true],
  ...mapped.map((request): [string, string, boolean] => ["0.0.0.0/0", request, true]),
  ["0.0.0.0/0", "2001:db8::1", false],
  ...["::192.0.2.10", "64:ff9b::192.0.2.10", "2002:c000:20a::", "::ffff:0:c000:20a"].map(
    (request): [string, string, boolean] => [`${v4}/32`, request, false],
  ),
  ["::c000:20a/128", "::192.0.2.10", true],
  ["::c000:20a/128", v4, false],
  ["::c000:20a/128", mapped[0]!, false],
  ["2001:db8::192.0.2.10/128", "2001:db8::c000:20a", true],
  ["2001:db8::1:443", "2001:db8::1:443", true],
  ["::/128", "::", true],
  ["::/128", "::1", false],
  ["0.0.0.0/32", "0.0.0.0", true],
  ["0.0.0.0/32", "0.0.0.1", false],
  ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true],
  ["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", false],
  ["255.255.255.255/32", "255.255.255.255", true],
  ["255.255.255.255/32", "255.255.255.254", false],
];

const badAddresses: unknown[] = [
  "",
  "bad",
  "192.0.2",
  "3221225994",
  "0xc000020a",
  "192.000.2.10",
  "192.0.2.256",
  "192.0.2.-1",
  "+192.0.2.10",
  "192.0.2.+10",
  "192.0.2.1e1",
  "192.0.2.0xA",
  "192.0.2.10.",
  ".192.0.2.10",
  "::ffff:192.000.2.10",
  "::ffff:192.0.2.256",
  "1:2:3:4:5:6:7",
  "1:2:3:4:5:6:7:8:9",
  "1:2:3:4:5:6:7::8",
  "2001:::1",
  "2001::db8::1",
  "10000::",
  ":2001:db8::1",
  "2001:db8::1:",
  ":::",
  ":",
  "192.0.2.10::",
  "2001:192.0.2.10::1",
  "1:2:3:4:5:192.0.2.10",
  "::1.2.3",
  "2001:db8::1%eth0",
  "2001:db8::1%25eth0",
  "[2001:db8::1]",
  "[2001:db8::1]:443",
  "192.0.2.10:443",
  "https://192.0.2.10/",
  "example.test",
  "192.0.2.10,192.0.2.11",
  "for=192.0.2.10",
  " 192.0.2.10",
  "192.0.2.10 ",
  "192.0. 2.10",
  "192.0.2.10\n",
  "192.0.2.10\r",
  "192.0.2.10\0",
  "\t::1",
  "::\n1",
  "１９２.０.２.１０",
  "١٩٢.٠.٢.١٠",
  "2001：db8::1",
  "2001:ｄｂ８::1",
  null,
  undefined,
  false,
  true,
  3221225994,
  1n,
  {},
  [],
  [v4],
  new String(v4),
  { toString: () => v4 },
];
const badEntries: unknown[] = [
  ...badAddresses,
  ...[
    "/",
    "/-1",
    "/+32",
    "/033",
    "/00",
    "/33",
    "/32x",
    "/ 32",
    "/32/32",
    "/255.255.255.0",
    "/32\n",
  ].map((suffix) => v4 + suffix),
  "2001:db8::1/129",
  "2001:db8::1/0128",
  "2001:db8::1/-1",
  "2001:db8::1/ffff",
  "::ffff:192.0.2.10/95",
  "::ffff:c000:20a/95",
  "0:0:0:0:0:FFFF:C000:020A/95",
  "/32",
  "192.0.2.10//32",
  "192.0.2.10/999999999999999999999999999999999",
];

function dotted(bits: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => Number((bits >> shift) & 255n)).join(".");
}
function expanded(bits: bigint): string {
  return Array.from({ length: 8 }, (_, index) =>
    ((bits >> BigInt(112 - index * 16)) & 0xffffn).toString(16),
  ).join(":");
}

describe("offline full-address allow-list", () => {
  it.each(canonicalCases)("canonicalizes %s to %s idempotently", (input, expected) => {
    const result = { ok: true, entries: [expected] };
    expect(validateAllowList([input])).toEqual(result);
    expect(validateAllowList([expected])).toEqual(result);
  });

  it.each(matchCases)("matches %s against %s as %s", (entry, request, expected) => {
    expect(matchesAllowList([entry], request)).toBe(expected);
  });

  it("normalizes every native/mapped exact spelling in both directions", () => {
    for (const entry of [v4, ...mapped]) {
      for (const suffix of ["", entry === v4 ? "/32" : "/128"]) {
        for (const request of [v4, ...mapped])
          expect(matchesAllowList([entry + suffix], request)).toBe(true);
        for (const request of ["192.0.2.11", "::ffff:192.0.2.11", "::FFFF:c000:20b"]) {
          expect(matchesAllowList([entry + suffix], request)).toBe(false);
        }
      }
    }
  });

  it.each([
    ["::ffff:c000:20a/120", "192.0.2.255", "192.0.3.0"],
    ["::ffff:c000:280/121", "192.0.2.128", "192.0.2.127"],
  ])("matches contained mapped CIDR %s in both representations", (entry, inside, outside) => {
    for (const request of [inside, `::ffff:${inside}`])
      expect(matchesAllowList([entry], request)).toBe(true);
    for (const request of [outside, `::ffff:${outside}`])
      expect(matchesAllowList([entry], request)).toBe(false);
  });

  it("treats mapped /96 as IPv4-only /0 and rejects every shorter prefix before masking", () => {
    for (const entry of mapped) {
      for (const request of ["0.0.0.0", "255.255.255.255", v4, ...mapped]) {
        expect(matchesAllowList([`${entry}/96`], request)).toBe(true);
      }
      expect(matchesAllowList([`${entry}/96`], v6)).toBe(false);
      for (let prefix = 0; prefix < 96; prefix++) {
        expect(validateAllowList([`${entry}/${prefix}`])).toEqual({
          ok: false,
          reason: "invalid-entry",
          index: 0,
        });
        expect(matchesAllowList([`${entry}/${prefix}`], entry)).toBe(false);
      }
    }
  });

  it("checks every bit boundary, including mapped prefixes, without display truncation", () => {
    const address4 = 0xc000020an;
    const address6 = 0x20010db8000100028000000000000010n;
    for (const [width, address, format] of [
      [32, address4, dotted],
      [128, address6, expanded],
    ] as const) {
      for (let prefix = 0; prefix <= width; prefix++) {
        const hostMask = (1n << BigInt(width - prefix)) - 1n;
        const first = address & ~hostMask;
        const last = first | hostMask;
        const entry = `${format(address)}/${prefix}`;
        expect(matchesAllowList([entry], format(first))).toBe(true);
        expect(matchesAllowList([entry], format(last))).toBe(true);
        const canonical = validateAllowList([entry]);
        expect(canonical.ok).toBe(true);
        if (canonical.ok) expect(validateAllowList(canonical.entries)).toEqual(canonical);
        if (prefix > 0)
          expect(matchesAllowList([entry], format(address ^ (1n << BigInt(width - prefix))))).toBe(
            false,
          );
        if (width === 32) {
          const mappedEntry = `::ffff:${dotted(address)}/${prefix + 96}`;
          expect(validateAllowList([mappedEntry])).toEqual(validateAllowList([entry]));
          for (const request of [
            dotted(first),
            dotted(last),
            `::ffff:${dotted(first)}`,
            `::ffff:${dotted(last)}`,
          ]) {
            expect(matchesAllowList([mappedEntry], request)).toBe(true);
          }
          if (prefix > 0)
            expect(
              matchesAllowList([mappedEntry], dotted(address ^ (1n << BigInt(32 - prefix)))),
            ).toBe(false);
        }
      }
    }
  });

  it.each(badAddresses.map((input) => [input]))(
    "rejects malformed/non-string request and entry %#",
    (input) => {
      expect(matchesAllowList(bothFamilies, input)).toBe(false);
      expect(validateAllowList([input])).toEqual({ ok: false, reason: "invalid-entry", index: 0 });
    },
  );

  it.each(badEntries.map((entry) => [entry]))(
    "rejects whole candidate atomically for invalid entry %#",
    (entry) => {
      expect(validateAllowList([v4, entry])).toEqual({
        ok: false,
        reason: "invalid-entry",
        index: 1,
      });
      expect(matchesAllowList([v4, entry], v4)).toBe(false);
      expect(matchesAllowList([entry, v4], v4)).toBe(false);
      expect(matchesAllowList([...bothFamilies, entry], v6)).toBe(false);
    },
  );

  it.each([`${v4}/32`, `${v6}/128`, "::ffff:c000:20a/128"])(
    "rejects CIDR as request %s",
    (input) => {
      expect(validateAllowList([input]).ok).toBe(true);
      expect(matchesAllowList(bothFamilies, input)).toBe(false);
    },
  );

  it.each([undefined, null, "", v4, {}, { 0: v4, length: 1 }, new Set([v4]), 4, false])(
    "rejects invalid list structure %# without coercion",
    (input) => {
      expect(validateAllowList(input)).toEqual({ ok: false, reason: "invalid-list", index: null });
      expect(matchesAllowList(input, v4)).toBe(false);
    },
  );

  it("denies empty lists, validates sparse slots, and does not mutate inputs", () => {
    expect(validateAllowList([])).toEqual({ ok: true, entries: [] });
    expect(matchesAllowList([], v4)).toBe(false);
    expect(validateAllowList(Array(1))).toEqual({ ok: false, reason: "invalid-entry", index: 0 });
    const entries = Object.freeze([v6, v4, mapped[0]!, v4]);
    expect(validateAllowList(entries)).toEqual({
      ok: true,
      entries: [`${v6}/128`, `${v4}/32`, `${v4}/32`, `${v4}/32`],
    });
    for (const request of [v4, v6, ...mapped, "192.0.2.11"]) {
      const result = matchesAllowList(entries, request);
      expect(matchesAllowList([...entries].reverse(), request)).toBe(result);
      expect(matchesAllowList([...entries, ...entries], request)).toBe(result);
    }
    expect(entries).toEqual([v6, v4, mapped[0]!, v4]);
  });

  it("does not invoke input coercion and keeps errors address-free", () => {
    const hostile = {
      toString() {
        throw new Error("must not coerce");
      },
    };
    expect(validateAllowList([hostile])).toEqual({ ok: false, reason: "invalid-entry", index: 0 });
    expect(matchesAllowList(bothFamilies, hostile)).toBe(false);
    const throwing = Object.defineProperty([], "0", {
      get() {
        throw new Error(v4);
      },
    });
    expect(validateAllowList(throwing)).toEqual({ ok: false, reason: "invalid-list", index: null });
    expect(matchesAllowList(throwing, v4)).toBe(false);
    const proxy = Proxy.revocable([], {});
    proxy.revoke();
    expect(validateAllowList(proxy.proxy)).toEqual({
      ok: false,
      reason: "invalid-list",
      index: null,
    });
    expect(matchesAllowList(proxy.proxy, v4)).toBe(false);
  });
});
