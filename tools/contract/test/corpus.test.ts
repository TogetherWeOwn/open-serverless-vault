// SPDX-License-Identifier: AGPL-3.0-or-later
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadCorpus, validateCorpus } from "../src/corpus.ts";

const FEATURES = new Set(["OSV-AUTH-001", "OSV-VAULT-001"]);
const UNKNOWN_FEATURE = ["OSV", "AUTH", "999"].join("-");
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const SRC = { id: "s1", revision: "r1", section: "sec" };

function fixtureFile(over: Record<string, unknown> = {}) {
  return {
    id: "fx1",
    synthetic: true,
    source: SRC,
    notes: "Synthetic example.",
    request: { method: "GET", path: "/api/x" },
    response: { status: 200, match: "exact-json", json: { ok: true } },
    ...over,
  };
}

interface TestRow {
  id: string;
  source: { id: string; revision: string; section: string; row: string };
  method: string;
  path: string;
  features: string[];
  auth: string;
  deny: string;
  fieldClasses: { request: string; response: string };
  fixtureIds: string[];
  gap: string | null;
}
interface TestFixture {
  id: string;
  file: string;
  sha256: string;
  source: { id: string; revision: string; section: string };
  synthetic: boolean;
}
interface TestManifest {
  schemaVersion: number;
  mode: string;
  sources: { id: string; revision: string }[];
  clients: { id: string; version: string }[];
  rows: TestRow[];
  fixtures: TestFixture[];
  successor: string;
}

const FX_FILE = "fx1.json";

function setup() {
  const files = new Map<string, Uint8Array>([[FX_FILE, enc(fixtureFile())]]);
  /** A fresh manifest plus direct handles to its only row and fixture. */
  const build = () => {
    const row: TestRow = {
      id: "row1",
      source: { ...SRC, row: "1" },
      method: "GET",
      path: "/api/x",
      features: ["OSV-AUTH-001"],
      auth: "none",
      deny: "n/a for public route",
      fieldClasses: { request: "none", response: "public" },
      fixtureIds: ["fx1"],
      gap: null,
    };
    const fx: TestFixture = {
      id: "fx1",
      file: FX_FILE,
      sha256: sha(files.get(FX_FILE) ?? new Uint8Array()),
      source: SRC,
      synthetic: true,
    };
    const m: TestManifest = {
      schemaVersion: 1,
      mode: "offline-only",
      sources: [{ id: "s1", revision: "r1" }],
      clients: [{ id: "web", version: "1.0.0" }],
      rows: [row],
      fixtures: [fx],
      successor: "live differential run",
    };
    return { m, row, fx };
  };
  const read = (f: string) => files.get(f) ?? null;
  return { files, build, read };
}

/** Replaces the fixture file and returns a manifest whose checksum matches it. */
function withFixtureBytes(bytes: Uint8Array) {
  const s = setup();
  s.files.set(FX_FILE, bytes);
  const built = s.build();
  built.fx.sha256 = sha(bytes);
  return { ...s, ...built };
}

describe("corpus", () => {
  it("the shipped corpus loads", () => {
    const c = loadCorpus();
    expect(c.manifest.mode).toBe("offline-only");
    expect(c.fixtures.size).toBe(c.manifest.fixtures.length);
  });

  it.each(["file", "parent"])("rejects an outside-target fixture symlink (%s)", (kind) => {
    const root = mkdtempSync(join(tmpdir(), "osv-corpus-"));
    try {
      const dir = join(root, "corpus");
      const outside = join(root, "corpus-outside");
      mkdirSync(dir);
      mkdirSync(outside);
      const { m, fx } = setup().build();
      writeFileSync(join(outside, FX_FILE), enc(fixtureFile()));
      if (kind === "file") {
        symlinkSync(join(outside, FX_FILE), join(dir, FX_FILE));
      } else {
        symlinkSync(outside, join(dir, "linked"), "dir");
        fx.file = `linked/${FX_FILE}`;
      }
      writeFileSync(join(dir, "manifest.json"), JSON.stringify(m));
      expect(() => loadCorpus(dir)).toThrow(/path escapes corpus directory/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("loads ordinary nested in-tree fixtures and reports missing files", () => {
    const root = mkdtempSync(join(tmpdir(), "osv-corpus-"));
    try {
      const { m, fx } = setup().build();
      fx.file = `fixtures/${FX_FILE}`;
      mkdirSync(join(root, "fixtures"));
      writeFileSync(join(root, fx.file), enc(fixtureFile()));
      writeFileSync(join(root, "manifest.json"), JSON.stringify(m));
      expect(loadCorpus(root).fixtures.get("fx1")).toEqual(fixtureFile());
      rmSync(join(root, fx.file));
      expect(() => loadCorpus(root)).toThrow(/fixture file missing fixtures\/fx1.json/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("a well-formed fixture corpus passes", () => {
    const { build, read } = setup();
    expect(validateCorpus(build().m, FEATURES, read)).toEqual([]);
  });

  it("rejects malformed and unknown features", () => {
    const { build, read } = setup();
    const { m, row } = build();
    row.features = ["bogus"];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/malformed feature/);
    row.features = [UNKNOWN_FEATURE];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/unknown feature/);
  });

  it("allows unjoined cross-cutting removed rows only in R2 H.1", () => {
    const { build, read } = setup();
    const { m, row } = build();
    row.features = [];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/features must be/);
    m.sources.push({ id: "R2", revision: "r2" });
    row.source = { id: "R2", revision: "r2", section: "H.1", row: "1" };
    expect(validateCorpus(m, FEATURES, read)).toEqual([]);
    row.features = [UNKNOWN_FEATURE];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/unknown feature/);
  });

  it("rejects duplicate row ids", () => {
    const { build, read } = setup();
    const { m, row } = build();
    m.rows.push({ ...row });
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/duplicate row id row1/);
  });

  it("rejects a checksum mismatch", () => {
    const { build, read } = setup();
    const { m, fx } = build();
    fx.sha256 = "0".repeat(64);
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/sha256 mismatch/);
  });

  it.each([
    ["object with no primitive conversion", { toString: null }],
    ["array containing a valid digest", ["0".repeat(64)]],
    ["number", 123],
    ["null", null],
    ["boolean", true],
    ["missing", undefined],
    ["invalid string", "not-a-checksum"],
  ])("reports a malformed checksum without throwing (%s)", (_label, sha256) => {
    const { build, read } = setup();
    const { m, row, fx } = build();
    row.features = ["bogus"];
    const malformed = { ...m, fixtures: [{ ...fx, sha256 }] };
    const out = validateCorpus(malformed, FEATURES, read);
    expect(out).toContain("fx1: sha256 must be 64 lowercase hex");
    expect(out.join("\n")).toMatch(/malformed feature/);
    expect(out.join("\n")).not.toMatch(/sha256 mismatch/);
  });

  it("rejects unknown fixture references and unused fixtures", () => {
    const { build, read } = setup();
    const { m, row } = build();
    row.fixtureIds = ["nope"];
    const out = validateCorpus(m, FEATURES, read).join("\n");
    expect(out).toMatch(/unknown fixture nope/);
    expect(out).toMatch(/fixture fx1 is not used/);
  });

  it("rejects missing provenance and unknown sources", () => {
    const { build, read } = setup();
    const a = build();
    const { section: _omitted, ...partialSource } = a.row.source;
    const noSection = { ...a.m, rows: [{ ...a.row, source: partialSource }] };
    expect(validateCorpus(noSection, FEATURES, read).join("\n")).toMatch(/missing provenance/);
    const b = build();
    const noSource = { ...b.m, fixtures: [{ ...b.fx, source: undefined }] };
    expect(validateCorpus(noSource, FEATURES, read).join("\n")).toMatch(/missing provenance/);
    const c = build();
    c.row.source.id = "other";
    expect(validateCorpus(c.m, FEATURES, read).join("\n")).toMatch(/unknown source other/);
  });

  it("rejects invalid shapes without throwing", () => {
    const { build, read } = setup();
    expect(validateCorpus(null, FEATURES, read)).not.toEqual([]);
    expect(validateCorpus({ rows: 5, fixtures: "x" }, FEATURES, read)).not.toEqual([]);
    const bad = { ...build().m, certified: true, mode: "live" };
    const out = validateCorpus(bad, FEATURES, read).join("\n");
    expect(out).toMatch(/unknown key certified/);
    expect(out).toMatch(/mode must be/);
  });

  it("requires fixtures xor a concrete gap", () => {
    const { build, read } = setup();
    const both = build();
    both.row.gap = "no fixture because the route is not captured yet";
    expect(validateCorpus(both.m, FEATURES, read).join("\n")).toMatch(/both fixtures and a gap/);
    const neither = build();
    neither.row.fixtureIds = [];
    expect(validateCorpus(neither.m, FEATURES, read).join("\n")).toMatch(
      /needs fixtureIds or a concrete gap/,
    );
    const vague = build();
    vague.row.fixtureIds = [];
    vague.row.gap = "TBD";
    expect(validateCorpus(vague.m, FEATURES, read).join("\n")).toMatch(/concrete explanation/);
  });

  it("rejects traversal and absolute fixture paths without reading them", () => {
    const { build } = setup();
    for (const file of [
      "../manifest.json",
      "/etc/passwd",
      "a/../../b.json",
      "C:/x.json",
      "a\\b.json",
    ]) {
      const { m, fx } = build();
      fx.file = file;
      let reads = 0;
      const out = validateCorpus(m, FEATURES, () => {
        reads++;
        return null;
      }).join("\n");
      expect(out).toMatch(/unsafe fixture path/);
      expect(reads).toBe(0);
    }
  });

  it("rejects fixture files whose content disagrees with the manifest", () => {
    const bad = withFixtureBytes(enc(fixtureFile({ synthetic: false })));
    expect(validateCorpus(bad.m, FEATURES, bad.read).join("\n")).toMatch(/synthetic must be true/);
    const wrongId = withFixtureBytes(enc(fixtureFile({ id: "other" })));
    expect(validateCorpus(wrongId.m, FEATURES, wrongId.read)).toEqual([
      "fx1: file id other does not match",
    ]);
    const broken = withFixtureBytes(new TextEncoder().encode("{nope"));
    expect(validateCorpus(broken.m, FEATURES, broken.read).join("\n")).toMatch(/not valid JSON/);
  });

  it("accepts optional limitations and rejects bad ones", () => {
    const { build, read } = setup();
    const { m } = build();
    expect(validateCorpus({ ...m, limitations: ["offline only"] }, FEATURES, read)).toEqual([]);
    expect(validateCorpus({ ...m, limitations: [1] }, FEATURES, read).join("\n")).toMatch(
      /limitations/,
    );
  });

  it("enforces fixture notes and response.match rules", () => {
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ notes: undefined }, /notes must be/],
      [{ notes: 5 }, /notes must be/],
      [{ response: { status: 200, json: {} } }, /match must be/],
      [{ response: { status: 200, match: "bogus", json: {} } }, /match must be/],
      [{ response: { status: 200, match: "exact-json" } }, /requires json/],
      [{ response: { status: 200, match: "projection", text: "x" } }, /requires json/],
      [{ response: { status: 204, match: "empty" } }, /requires text/],
      [{ response: { status: 204, match: "empty", text: "x" } }, /requires text/],
    ];
    for (const [over, re] of cases) {
      const t = withFixtureBytes(enc(fixtureFile(over)));
      expect(validateCorpus(t.m, FEATURES, t.read).join("\n")).toMatch(re);
    }
    const emptyWithJson = withFixtureBytes(
      enc(
        fixtureFile({
          response: { status: 204, match: "empty", text: "", json: { unexpected: true } },
        }),
      ),
    );
    expect(validateCorpus(emptyWithJson.m, FEATURES, emptyWithJson.read).join("\n")).toMatch(
      /must not carry json/,
    );
    for (const match of ["exact-json", "projection"]) {
      for (const text of ["", "x"]) {
        const t = withFixtureBytes(
          enc(fixtureFile({ response: { status: 200, match, json: {}, text } })),
        );
        expect(validateCorpus(t.m, FEATURES, t.read).join("\n")).toMatch(/must not carry text/);
      }
    }
    const ok = withFixtureBytes(
      enc(fixtureFile({ response: { status: 204, match: "empty", text: "" } })),
    );
    expect(validateCorpus(ok.m, FEATURES, ok.read)).toEqual([]);
  });

  it("ties row-linked fixtures to the row method and path", () => {
    const wrongMethod = withFixtureBytes(
      enc(fixtureFile({ request: { method: "POST", path: "/api/x" } })),
    );
    expect(validateCorpus(wrongMethod.m, FEATURES, wrongMethod.read).join("\n")).toMatch(
      /method POST differs/,
    );

    const wrongPath = withFixtureBytes(
      enc(fixtureFile({ request: { method: "GET", path: "/api/y" } })),
    );
    expect(validateCorpus(wrongPath.m, FEATURES, wrongPath.read).join("\n")).toMatch(
      /does not match row/,
    );

    const swapped = withFixtureBytes(enc(fixtureFile()));
    swapped.row.path = "/api/other";
    expect(validateCorpus(swapped.m, FEATURES, swapped.read).join("\n")).toMatch(
      /does not match row/,
    );

    const templated = withFixtureBytes(
      enc(fixtureFile({ request: { method: "GET", path: "/api/items/abc?x=1" } })),
    );
    templated.row.path = "/api/items/{id}";
    expect(validateCorpus(templated.m, FEATURES, templated.read)).toEqual([]);
    templated.row.path = "/api/items/{id}/extra";
    expect(validateCorpus(templated.m, FEATURES, templated.read).join("\n")).toMatch(
      /does not match row/,
    );

    const query = withFixtureBytes(
      enc(fixtureFile({ request: { method: "GET", path: "/api/sync?excludeDomains=true" } })),
    );
    query.row.path = "/api/sync";
    expect(validateCorpus(query.m, FEATURES, query.read)).toEqual([]);
    query.row.path = "/api/sync?excludeDomains=true";
    expect(validateCorpus(query.m, FEATURES, query.read)).toEqual([]);
  });
});
