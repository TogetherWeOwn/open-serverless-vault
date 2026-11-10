// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference lib="dom" />
import dns from "node:dns";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type Evaluation,
  evaluateReports,
  type Fixture,
  type FixtureItem,
  type ReportServices,
} from "../src/offline/report-evaluation.ts";

// OSV-WEB-009 / OC-5: own synthetic contract, never real-library strength vectors or PSL facts.
const corpus = JSON.parse(
  readFileSync(new URL("./fixtures/report-evaluation.synthetic.json", import.meta.url), "utf8"),
) as {
  input: Fixture;
  expected: Evaluation;
  scores: Record<string, number>;
  resolver: Record<string, string | null>;
  invalidUris: string[];
  invalidDirectoryDomains: string[][];
  invalidInputs: unknown[];
  scoreCategories: string[];
};
function entry<T>(values: readonly T[], index: number): T {
  const value = values[index];
  if (value === undefined) throw new Error("synthetic expectation missing");
  return value;
}
function services(): ReportServices {
  return {
    estimatorId: "zxcvbn-4.4.2-empty-context-v1",
    estimateScore: vi.fn((password: string) => {
      if (!Object.hasOwn(corpus.scores, password)) throw new Error("SYNTHETIC_PROVIDER_DETAIL");
      return corpus.scores[password];
    }),
    domainResolverId: "injected-registrable-domain-v1",
    registrableDomain: vi.fn((host: string) =>
      Object.hasOwn(corpus.resolver, host) ? corpus.resolver[host] : undefined,
    ),
  };
}
function login(id = "a", password: string | null = null, uris: string[] = []): FixtureItem {
  return {
    id,
    name: id,
    ownerSubjectId: "user-a",
    organizationId: null,
    shared: false,
    trash: false,
    archived: false,
    data: { state: "decrypted", type: "login", password, uris, authenticator: "not-stored" },
  };
}
function snapshot(items: FixtureItem[] = [login()]): Fixture {
  return {
    kind: "oc5-synthetic-v1",
    subjectId: "user-a",
    items,
    directory: { domains: ["example.com", "example.co.uk"] },
  };
}
function success(input: unknown, provider = services()) {
  const result = evaluateReports(input, provider);
  if (!result.ok) throw new Error("synthetic evaluation refused");
  return result;
}
const checked = (id = "a") => ({ id, state: "checked", reason: null });
const unavailable = (reason: string, id = "a") => ({ id, state: "could-not-check", reason });
const notApplicable = (reason: string, id = "a") => ({ id, state: "not-applicable", reason });
function websiteResult(
  uris: string[],
  authenticator: "stored" | "not-stored" | "unavailable" = "not-stored",
  provider = services(),
) {
  const item = login("a", null, uris);
  if (item.data.state === "decrypted") item.data.authenticator = authenticator;
  const result = success(snapshot([item]), provider);
  if (result.inactive2FA.status !== "evaluated") throw new Error("synthetic directory unavailable");
  return { unsecured: result.unsecured, inactive: result.inactive2FA };
}
function freeze(value: unknown): void {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
}
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("OC-5 synthetic injected four-report evaluation", () => {
  it("matches the entire twelve-item snapshot and exact nine-item partitions", () => {
    const provider = services();
    const result = success(corpus.input, provider);
    expect(result).toEqual(corpus.expected);
    expect(provider.estimateScore).toHaveBeenCalledTimes(5);
    expect(vi.mocked(provider.estimateScore).mock.calls).toEqual([
      ["same-synthetic-password"],
      ["same-synthetic-password"],
      ["unique-synthetic-password"],
      [" "],
      ["same-synthetic-password"],
    ]);
    expect(vi.mocked(provider.registrableDomain).mock.calls).toEqual([
      ["example.com"],
      ["example.co.uk"],
      ["login.example.com"],
      ["example.com.attacker.test"],
      ["example.com"],
      ["notexample.com"],
      ["example.com"],
    ]);
  });

  it("filters before data inspection, with owner/org/shared/trash precedence", () => {
    const input = structuredClone(corpus.input);
    const provider = services();
    for (const item of input.items.filter((item) => ["g", "h", "i"].includes(item.id))) {
      Object.defineProperty(item, "data", {
        enumerable: true,
        get() {
          throw new Error("EXCLUDED_DATA_READ");
        },
      });
    }
    expect(success(input, provider)).toEqual(corpus.expected);
    const excluded = login("z");
    excluded.ownerSubjectId = "user-b";
    excluded.organizationId = "org-a";
    excluded.shared = true;
    excluded.trash = true;
    Object.defineProperty(excluded, "data", {
      enumerable: true,
      get() {
        throw new Error("EXCLUDED_DATA_READ");
      },
    });
    const result = success(snapshot([excluded]));
    expect(result.excluded).toEqual([{ id: "z", reason: "other-owner" }]);
    expect(result.reused.items).toEqual([]);
    const org = { ...login("org"), organizationId: "org-a", shared: true, trash: true, data: null };
    const shared = { ...login("shared"), shared: true, trash: true, data: 123 };
    expect(success({ ...snapshot([]), items: [org, shared] }).excluded).toEqual([
      { id: "org", reason: "organization" },
      { id: "shared", reason: "shared" },
    ]);
  });

  it("validates all metadata and in-scope data before any service calls", () => {
    const provider = services();
    const input = snapshot([login("a", "same-synthetic-password"), login("b")]);
    (input.items[1] as unknown as Record<string, unknown>).data = {
      state: "decrypted",
      password: 1,
    };
    expect(evaluateReports(input, provider)).toEqual({ ok: false, reason: "invalid-input" });
    expect(provider.estimateScore).not.toHaveBeenCalled();
    expect(provider.registrableDomain).not.toHaveBeenCalled();
  });

  it("refuses sparse arrays before services and ignores excluded data", () => {
    for (const [length, hole] of [
      [1, 0],
      [3, 0],
      [3, 1],
      [3, 2],
    ] as const) {
      const uris = Array<string>(length).fill("https://example.com");
      const domains = Array<string>(length).fill("example.com");
      delete uris[hole];
      delete domains[hole];
      for (const input of [
        snapshot([login("a", "same-synthetic-password"), login("b", null, uris)]),
        { ...snapshot([login("a", "same-synthetic-password")]), directory: { domains } },
      ]) {
        const provider = services();
        expect.soft(evaluateReports(input, provider)).toEqual({
          ok: false,
          reason: "invalid-input",
        });
        expect.soft(provider.estimateScore).not.toHaveBeenCalled();
        expect.soft(provider.registrableDomain).not.toHaveBeenCalled();
      }
      const excluded = { ...login("excluded", null, uris), shared: true };
      const provider = services();
      const result = success({ ...snapshot([excluded]), directory: null }, provider);
      expect(result.excluded).toEqual([{ id: "excluded", reason: "shared" }]);
      expect(result.unsecured).toEqual({ status: "evaluated", items: [], findings: [] });
      expect(provider.estimateScore).not.toHaveBeenCalled();
      expect(provider.registrableDomain).not.toHaveBeenCalled();
    }
  });

  it("refuses indexed invalid arrays despite empty iterators before services", () => {
    const uris = ["x".repeat(2049)];
    const domains = [42];
    const iterator = vi.fn(() => [][Symbol.iterator]());
    Object.defineProperty(uris, Symbol.iterator, { value: iterator });
    Object.defineProperty(domains, Symbol.iterator, { value: iterator });
    for (const input of [
      snapshot([login("a", "same-synthetic-password"), login("b", null, uris)]),
      { ...snapshot([]), directory: { domains } },
      { ...snapshot([login("a", "same-synthetic-password")]), directory: { domains } },
    ]) {
      const provider = services();
      expect.soft(evaluateReports(input, provider)).toEqual({
        ok: false,
        reason: "invalid-input",
      });
      expect.soft(provider.estimateScore).not.toHaveBeenCalled();
      expect.soft(provider.registrableDomain).not.toHaveBeenCalled();
    }
    const excluded = { ...login("excluded", null, uris), shared: true };
    const provider = services();
    const result = success({ ...snapshot([excluded]), directory: null }, provider);
    expect(result.excluded).toEqual([{ id: "excluded", reason: "shared" }]);
    expect(result.unsecured).toEqual({ status: "evaluated", items: [], findings: [] });
    expect(provider.estimateScore).not.toHaveBeenCalled();
    expect(provider.registrableDomain).not.toHaveBeenCalled();
    expect(iterator).not.toHaveBeenCalled();
  });

  it("evaluates validated directory indices without consuming an overridden iterator", () => {
    const domains = ["example.com"];
    const iterator = vi.fn(() => [][Symbol.iterator]());
    Object.defineProperty(domains, Symbol.iterator, { value: iterator });
    const provider = services();
    const result = success(
      { ...snapshot([login("a", null, ["https://example.com"])]), directory: { domains } },
      provider,
    );
    expect(result.inactive2FA).toEqual({
      status: "evaluated",
      items: [checked()],
      findings: [{ id: "a", domains: ["example.com"] }],
    });
    expect(provider.registrableDomain).toHaveBeenCalledTimes(2);
    expect(iterator).not.toHaveBeenCalled();
  });

  it.each([0, 1, 2, 3, 4])("uses integer stub score %i with the exact <3 threshold", (score) => {
    const provider = services();
    provider.estimateScore = vi.fn(() => score);
    const result = success(snapshot([login("a", "synthetic")]), provider);
    expect(result.weak.items).toEqual([checked()]);
    expect(result.weak.findings).toEqual(
      score < 3 ? [{ id: "a", category: corpus.scoreCategories[score] }] : [],
    );
    expect(provider.estimateScore).toHaveBeenCalledExactlyOnceWith("synthetic");
  });

  it.each([NaN, Infinity, -Infinity, -1, 5, 2.5, "2", null, undefined, { score: 2 }, true])(
    "does not coerce malformed estimator output %#",
    (value) => {
      const provider = services();
      provider.estimateScore = () => value;
      const result = success(snapshot([login("a", "synthetic")]), provider);
      expect(result.weak).toEqual({
        status: "evaluated",
        items: [unavailable("estimator-unavailable")],
        findings: [],
      });
      expect(result.reused.items).toEqual([checked()]);
    },
  );

  it("contains estimator exceptions without a fallback or detail leakage", () => {
    const provider = services();
    provider.estimateScore = () => {
      throw new Error("SYNTHETIC_EXCEPTION_SECRET");
    };
    const result = success(snapshot([login("a", "SYNTHETIC_PASSWORD_SECRET")]), provider);
    expect(result.weak.items).toEqual([unavailable("estimator-unavailable")]);
    expect(JSON.stringify(result)).not.toMatch(/SYNTHETIC_/);
  });

  it("distinguishes null, empty and whitespace without empty/null estimator calls", () => {
    const provider = services();
    const result = success(
      snapshot([login("a"), login("b", ""), login("c", " "), login("d", " ")]),
      provider,
    );
    expect(result.reused.items).toEqual([
      notApplicable("no-password"),
      notApplicable("empty-password", "b"),
      checked("c"),
      checked("d"),
    ]);
    expect(result.reused.findings).toEqual([{ itemIds: ["c", "d"] }]);
    expect(result.weak.findings).toEqual([
      { id: "b", category: "empty_password" },
      { id: "c", category: "s1_very_guessable" },
      { id: "d", category: "s1_very_guessable" },
    ]);
    expect(vi.mocked(provider.estimateScore).mock.calls).toEqual([[" "], [" "]]);
  });

  it("groups only exact full strings, never normalization, trimming, case or decoding", () => {
    const values = ["é", "é", "é", "é", " a", "a", "a ", "A", "%61", " ", " "];
    const input = snapshot(values.map((password, i) => login(`item-${i}`, password)));
    const result = success(input);
    expect(result.reused.findings).toEqual([
      { itemIds: ["item-0", "item-2"] },
      { itemIds: ["item-1", "item-3"] },
      { itemIds: ["item-10", "item-9"] },
    ]);
  });

  it("sorts groups/members by UTF-16 name then ID independently of input order", () => {
    const items = [login("z", "one"), login("b", "two"), login("a", "two"), login("y", "one")];
    entry(items, 0).name = "é";
    entry(items, 1).name = "Z";
    entry(items, 2).name = "Z";
    entry(items, 3).name = "😀";
    const result = success(snapshot(items));
    expect(result.reused.findings).toEqual([{ itemIds: ["a", "b"] }, { itemIds: ["z", "y"] }]);
    const reversed = success(snapshot([...items].reverse()));
    expect(reversed.reused.findings).toEqual(result.reused.findings);
    expect(reversed.reused.items.map((item) => item.id)).toEqual(["y", "a", "b", "z"]);
  });

  it("never truncates reuse and bounds estimator input at 100 UTF-16 units", () => {
    const provider = services();
    provider.estimateScore = vi.fn(() => 4);
    const values = [
      "x".repeat(100),
      "x".repeat(101),
      "x".repeat(101),
      `${"x".repeat(100)}y`,
      "😀".repeat(50),
      `${"😀".repeat(50)}x`,
    ];
    const result = success(snapshot(values.map((value, i) => login(`item-${i}`, value))), provider);
    expect(vi.mocked(provider.estimateScore).mock.calls).toEqual([[values[0]], [values[4]]]);
    expect(result.weak.items).toEqual([
      checked("item-0"),
      unavailable("password-too-long", "item-1"),
      unavailable("password-too-long", "item-2"),
      unavailable("password-too-long", "item-3"),
      checked("item-4"),
      unavailable("password-too-long", "item-5"),
    ]);
    expect(result.reused.findings).toEqual([{ itemIds: ["item-1", "item-2"] }]);
  });

  it.each(corpus.invalidInputs)(
    "refuses malformed envelopes %# with only the fixed result",
    (input) => {
      expect(evaluateReports(input, services())).toEqual({ ok: false, reason: "invalid-input" });
    },
  );

  it("rejects structural errors, limits and unpaired surrogates without partial outputs", () => {
    const base = snapshot();
    const item = entry(base.items, 0);
    const data = item.data;
    const changed = (patch: Record<string, unknown>) => ({
      ...base,
      items: [{ ...item, data: { ...data, ...patch } }],
    });
    const invalid: unknown[] = [
      { ...base, subjectId: "Bad" },
      { ...base, subjectId: "x".repeat(65) },
      { ...base, items: [item, item] },
      { ...base, items: Array.from({ length: 257 }, (_, i) => login(`item-${i}`)) },
      { ...base, items: [{ ...item, extra: true }] },
      { ...base, items: [{ ...item, id: "" }] },
      { ...base, items: [{ ...item, name: "x".repeat(257) }] },
      { ...base, items: [{ ...item, name: "\ud800" }] },
      { ...base, items: [{ ...item, ownerSubjectId: "Bad" }] },
      { ...base, items: [{ ...item, organizationId: 1 }] },
      { ...base, items: [{ ...item, shared: 0 }] },
      { ...base, items: [{ ...item, trash: null }] },
      { ...base, items: [{ ...item, archived: "false" }] },
      changed({ password: 7 }),
      changed({ password: "\ud800" }),
      changed({ password: "\udfff" }),
      changed({ type: "card" }),
      changed({ authenticator: "yes" }),
      changed({ extra: true }),
      changed({ uris: Array(17).fill("https://example.com") }),
      changed({ uris: ["x".repeat(2049)] }),
      changed({ uris: ["\ud800"] }),
      changed({ uris: [null] }),
      changed({ state: "encrypted" }),
      { ...base, directory: {} },
      { ...base, directory: { domains: [1] } },
      { ...base, directory: { domains: ["\ud800"] } },
      { ...base, directory: { domains: [], extra: true } },
      { ...base, directory: { domains: Array(4097).fill("example.com") } },
    ];
    for (const key of Object.keys(item)) {
      const incomplete = { ...item } as Record<string, unknown>;
      delete incomplete[key];
      invalid.push({ ...base, items: [incomplete] });
    }
    for (const key of Object.keys(data)) {
      const incomplete = { ...data } as Record<string, unknown>;
      delete incomplete[key];
      invalid.push({ ...base, items: [{ ...item, data: incomplete }] });
    }
    invalid.push({ ...base, items: [{ ...item, data: { state: "unavailable", extra: true } }] });
    for (const input of invalid)
      expect(evaluateReports(input, services())).toEqual({ ok: false, reason: "invalid-input" });
    const provider = services();
    const hostile = Object.defineProperty({}, "kind", {
      get() {
        throw new Error("SYNTHETIC_SECRET");
      },
    });
    expect(evaluateReports(hostile, provider)).toEqual({ ok: false, reason: "invalid-input" });
  });

  it("rejects trailing line terminators in tokens and directory domains", () => {
    const provider = services();
    provider.registrableDomain = (host) => host;
    for (const ending of ["\n", "\r", " ", " "]) {
      for (const key of ["id", "ownerSubjectId", "organizationId"]) {
        const item = { ...login(), [key]: `a${ending}` };
        expect(evaluateReports(snapshot([item]), provider)).toEqual({
          ok: false,
          reason: "invalid-input",
        });
      }
      expect(evaluateReports({ ...snapshot(), subjectId: `a${ending}` }, provider)).toEqual({
        ok: false,
        reason: "invalid-input",
      });
      expect(
        success({ ...snapshot([]), directory: { domains: [`example.com${ending}`] } }, provider)
          .inactive2FA,
      ).toEqual({ status: "unavailable", reason: "directory-invalid" });
    }
  });

  it("accepts exact structural maxima and arbitrarily long scalar passwords", () => {
    const input = snapshot(
      Array.from({ length: 256 }, (_, i) =>
        login(`item-${i}`, "x".repeat(10000), Array(16).fill(`mailto:${"x".repeat(2041)}`)),
      ),
    );
    for (const item of input.items) item.name = "😀".repeat(128);
    const result = success(input);
    expect(result.reused.items).toHaveLength(256);
    expect(entry(result.reused.findings, 0).itemIds).toHaveLength(256);
    expect(result.weak.items.every((item) => item.reason === "password-too-long")).toBe(true);
    const provider = services();
    provider.registrableDomain = (host) => host;
    expect(
      success(
        {
          ...snapshot([]),
          directory: { domains: Array.from({ length: 4096 }, (_, i) => `site-${i}.test`) },
        },
        provider,
      ).inactive2FA,
    ).toEqual({ status: "evaluated", items: [], findings: [] });
  });

  it("requires exact service identities, functions and keys", () => {
    const provider = services();
    const invalid = [
      null,
      {},
      { ...provider, estimatorId: "other" },
      { ...provider, domainResolverId: "other" },
      { ...provider, estimateScore: null },
      { ...provider, registrableDomain: 1 },
      { ...provider, extra: true },
    ];
    for (const value of invalid)
      expect(evaluateReports(snapshot(), value as ReportServices)).toEqual({
        ok: false,
        reason: "invalid-input",
      });
    for (const key of Object.keys(provider)) {
      const incomplete = { ...provider } as Record<string, unknown>;
      delete incomplete[key];
      expect(evaluateReports(snapshot(), incomplete as ReportServices)).toEqual({
        ok: false,
        reason: "invalid-input",
      });
    }
  });

  it("does not reinterpret missing directory as clean zero, including empty snapshots", () => {
    const result = success({ ...snapshot([]), directory: null });
    expect(result.reused).toEqual({ status: "evaluated", items: [], findings: [] });
    expect(result.weak).toEqual(result.reused);
    expect(result.unsecured).toEqual(result.reused);
    expect(result.inactive2FA).toEqual({ status: "unavailable", reason: "directory-not-supplied" });
    const provider = services();
    success(
      { ...snapshot([login("a", null, ["https://example.com"])]), directory: null },
      provider,
    );
    expect(provider.registrableDomain).not.toHaveBeenCalled();
    expect(
      success({
        ...snapshot([login("a", null, ["https://example.com"])]),
        directory: { domains: [] },
      }).inactive2FA,
    ).toEqual({ status: "evaluated", items: [checked()], findings: [] });
  });

  it.each(corpus.invalidDirectoryDomains.map((domains) => [domains]))(
    "keeps invalid directory %# unavailable, other reports intact",
    (domains) => {
      const input = snapshot([login("a", null, ["http://example.com"])]);
      const result = success({ ...input, directory: { domains } });
      expect(result.inactive2FA).toEqual({ status: "unavailable", reason: "directory-invalid" });
      expect(result.unsecured).toEqual(success(input).unsecured);
    },
  );

  it.each(["http://example.com", "HTTP://Example.COM", "http://example.com.:8080/p?q=x#f"])(
    "classifies HTTP without I/O: %s",
    (uri) => {
      expect(websiteResult([uri])).toEqual({
        unsecured: {
          status: "evaluated",
          items: [checked()],
          findings: [{ id: "a", uriIndices: [0] }],
        },
        inactive: {
          status: "evaluated",
          items: [checked()],
          findings: [{ id: "a", domains: ["example.com"] }],
        },
      });
    },
  );

  it.each(corpus.invalidUris)("refuses malformed URI %# without fixups", (uri) => {
    const result = websiteResult([uri]);
    expect(result.unsecured).toEqual({
      status: "evaluated",
      items: [unavailable("invalid-uri")],
      findings: [],
    });
    expect(result.inactive).toEqual(result.unsecured);
  });

  it("uses exact injected registrable domains, not lookalikes or last-two labels", () => {
    expect(websiteResult(["https://accounts.example.co.uk"]).inactive.findings).toEqual([
      { id: "a", domains: ["example.co.uk"] },
    ]);
    for (const uri of ["https://example.com.attacker.test", "https://notexample.com"])
      expect(websiteResult([uri]).inactive).toEqual({
        status: "evaluated",
        items: [checked()],
        findings: [],
      });
    const input = snapshot([login("a", null, ["https://bücher.example"])]);
    input.directory = { domains: ["xn--bcher-kva.example"] };
    expect(success(input).inactive2FA).toEqual({
      status: "evaluated",
      items: [checked()],
      findings: [{ id: "a", domains: ["xn--bcher-kva.example"] }],
    });
  });

  it.each(["http://127.0.0.1", "http://[::1]", "http://localhost"])(
    "does not exempt local HTTP or resolve IP/single-label hosts: %s",
    (uri) => {
      const provider = services();
      const result = websiteResult([uri], "not-stored", provider);
      expect(result.unsecured.findings).toEqual([{ id: "a", uriIndices: [0] }]);
      expect(result.inactive).toEqual({ status: "evaluated", items: [checked()], findings: [] });
      expect(vi.mocked(provider.registrableDomain).mock.calls).toEqual([
        ["example.com"],
        ["example.co.uk"],
      ]);
    },
  );

  it("handles non-web schemes and empty lists only as no-website", () => {
    for (const uris of [
      [],
      ["mailto:person@example.test"],
      ["javascript:alert(1)", "data:text/plain,test", "ftp://example.com"],
    ]) {
      const result = websiteResult(uris);
      expect(result.unsecured).toEqual({
        status: "evaluated",
        items: [notApplicable("no-website")],
        findings: [],
      });
      expect(result.inactive).toEqual(result.unsecured);
    }
  });

  it("uses existential HTTP/match precedence and ascending deduplicated outputs", () => {
    const mixed = websiteResult(["http://example.com", "invalid"]);
    expect(mixed.unsecured.items).toEqual([checked()]);
    expect(mixed.inactive.findings).toEqual([{ id: "a", domains: ["example.com"] }]);
    const unknown = websiteResult(["https://notexample.com", "invalid"]);
    expect(unknown.unsecured.items).toEqual([unavailable("invalid-uri")]);
    expect(unknown.inactive.items).toEqual([unavailable("invalid-uri")]);
    const multiple = websiteResult([
      "http://example.com",
      "http://example.com",
      "https://example.co.uk",
    ]);
    expect(multiple.unsecured.findings).toEqual([{ id: "a", uriIndices: [0, 1] }]);
    expect(multiple.inactive.findings).toEqual([
      { id: "a", domains: ["example.co.uk", "example.com"] },
    ]);
    expect(websiteResult(["https://example.com:443"]).unsecured).toEqual({
      status: "evaluated",
      items: [checked()],
      findings: [],
    });
    expect(
      websiteResult(["https://example.com", "https://unknown.test"]).inactive.findings,
    ).toEqual([{ id: "a", domains: ["example.com"] }]);
  });

  it("short-circuits stored authenticators and gives unavailable authenticator match precedence", () => {
    const provider = services();
    expect(websiteResult(["https://example.com", "invalid"], "stored", provider).inactive).toEqual({
      status: "evaluated",
      items: [checked()],
      findings: [],
    });
    expect(vi.mocked(provider.registrableDomain).mock.calls).toEqual([
      ["example.com"],
      ["example.co.uk"],
    ]);
    expect(
      websiteResult(["https://example.com", "invalid", "https://unknown.test"], "unavailable")
        .inactive,
    ).toEqual({
      status: "evaluated",
      items: [unavailable("authenticator-unavailable")],
      findings: [],
    });
    expect(websiteResult(["https://notexample.com"], "unavailable").inactive.items).toEqual([
      checked(),
    ]);
    expect(websiteResult(["invalid"], "stored").inactive.items).toEqual([
      unavailable("invalid-uri"),
    ]);
  });

  it.each([
    undefined,
    "com",
    "attacker.test",
    "Example.com",
    "example.com.",
    2,
    {},
    "bad_example.com",
    "otherexample.com",
  ])("keeps invalid/unknown resolver output %# unresolved", (output) => {
    const provider = services();
    const resolve = provider.registrableDomain;
    provider.registrableDomain = (host) =>
      host === "unknown.example.com" ? output : resolve(host);
    expect(websiteResult(["https://unknown.example.com"], "not-stored", provider).inactive).toEqual(
      { status: "evaluated", items: [unavailable("domain-unresolved")], findings: [] },
    );
    expect(
      websiteResult(["https://unknown.example.com", "invalid"], "not-stored", provider).inactive
        .items,
    ).toEqual([unavailable("invalid-uri")]);
  });

  it("distinguishes known-null domains and contained resolver exceptions", () => {
    const provider = services();
    const resolve = provider.registrableDomain;
    provider.registrableDomain = (host) => {
      if (host === "unknown.test") throw new Error("SYNTHETIC_RESOLVER_SECRET");
      return resolve(host);
    };
    const unknown = websiteResult(["https://unknown.test"], "not-stored", provider);
    expect(unknown.inactive.items).toEqual([unavailable("domain-unresolved")]);
    expect(JSON.stringify(unknown)).not.toContain("SYNTHETIC_RESOLVER_SECRET");
    expect(websiteResult(["https://co.uk"]).inactive.items).toEqual([checked()]);
    provider.registrableDomain = () => {
      throw new Error("SYNTHETIC_RESOLVER_SECRET");
    };
    expect(success(snapshot(), provider).inactive2FA).toEqual({
      status: "unavailable",
      reason: "directory-invalid",
    });
  });

  it("is deterministic on frozen inputs and returns no input aliases or sensitive values", () => {
    const input = structuredClone(corpus.input);
    for (const item of input.items) item.name = "SYNTHETIC_NAME_SECRET";
    const before = JSON.stringify(input);
    freeze(input);
    const first = success(input);
    expect(success(input)).toEqual(first);
    expect(JSON.stringify(input)).toBe(before);
    expect(JSON.stringify(first)).not.toMatch(
      /SYNTHETIC_NAME_SECRET|same-synthetic-password|unique-synthetic-password|https?:|authenticator/,
    );
    entry(first.reused.findings, 0).itemIds.push("changed");
    entry(first.weak.items, 0).id = "changed";
    expect(JSON.stringify(input)).toBe(before);
    expect(success(input).reused.findings).toEqual([{ itemIds: ["a", "b", "l"] }]);
  });

  it("performs zero network, clock, randomness or console calls during evaluation", () => {
    const calls: string[] = [];
    const deny = (label: string) => () => {
      calls.push(label);
      throw new Error("SYNTHETIC_FORBIDDEN_EFFECT");
    };
    const input = structuredClone(corpus.input);
    const provider = services();
    // Deliberately evaluate only while facilities are denied; restore before assertions.
    let result: Evaluation | undefined;
    try {
      vi.stubGlobal("fetch", deny("fetch"));
      vi.stubGlobal("WebSocket", deny("websocket"));
      vi.stubGlobal("Date", deny("date"));
      for (const key of ["request", "get"] as const) {
        vi.spyOn(http, key).mockImplementation(deny(`http-${key}`) as never);
        vi.spyOn(https, key).mockImplementation(deny(`https-${key}`) as never);
      }
      vi.spyOn(net, "connect").mockImplementation(deny("net") as never);
      vi.spyOn(net, "createConnection").mockImplementation(deny("net-create") as never);
      vi.spyOn(tls, "connect").mockImplementation(deny("tls") as never);
      vi.spyOn(dns, "lookup").mockImplementation(deny("dns") as never);
      vi.spyOn(dns, "resolve").mockImplementation(deny("dns-resolve") as never);
      vi.spyOn(dns.promises, "lookup").mockImplementation(deny("dns-promises") as never);
      vi.spyOn(Math, "random").mockImplementation(deny("random"));
      vi.spyOn(performance, "now").mockImplementation(deny("clock"));
      for (const key of ["log", "error", "warn", "info", "debug", "trace"] as const)
        vi.spyOn(console, key).mockImplementation(deny(`console-${key}`));
      result = evaluateReports(input, provider);
    } finally {
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
    expect(calls).toEqual([]);
    expect(result).toEqual(corpus.expected);
  });

  it("has no production, adapter, runner or I/O imports", () => {
    const source = readFileSync(
      new URL("../src/offline/report-evaluation.ts", import.meta.url),
      "utf8",
    );
    expect(source).not.toMatch(/\bimport\b|\brequire\s*\(|\bfetch\s*\(|\bconsole\./);
  });
});
