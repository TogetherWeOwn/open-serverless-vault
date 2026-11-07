// SPDX-License-Identifier: AGPL-3.0-or-later
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { loadCorpus, validateCorpus } from "../src/corpus.ts";

const FEATURES = new Set(["OSV-AUTH-001", "OSV-VAULT-001"]);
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

function setup() {
  const files: Record<string, Uint8Array> = { "fx1.json": enc(fixtureFile()) };
  const manifest = () => ({
    schemaVersion: 1,
    mode: "offline-only",
    sources: [{ id: "s1", revision: "r1" }],
    clients: [{ id: "web", version: "1.0.0" }],
    rows: [
      {
        id: "row1",
        source: { ...SRC, row: "1" },
        method: "GET",
        path: "/api/x",
        features: ["OSV-AUTH-001"],
        auth: "none",
        deny: "n/a for public route",
        fieldClasses: { request: "none", response: "public" },
        fixtureIds: ["fx1"],
        gap: null as string | null,
      },
    ],
    fixtures: [
      {
        id: "fx1",
        file: "fx1.json",
        sha256: sha(files["fx1.json"]!),
        source: SRC,
        synthetic: true,
      },
    ],
    successor: "live differential run",
  });
  const read = (f: string) => files[f] ?? null;
  return { files, manifest, read };
}

describe("corpus", () => {
  it("the shipped corpus loads", () => {
    const c = loadCorpus();
    expect(c.manifest.mode).toBe("offline-only");
    expect(c.fixtures.size).toBe(c.manifest.fixtures.length);
  });

  it("a well-formed fixture corpus passes", () => {
    const { manifest, read } = setup();
    expect(validateCorpus(manifest(), FEATURES, read)).toEqual([]);
  });

  it("rejects malformed and unknown features", () => {
    const { manifest, read } = setup();
    const m = manifest();
    m.rows[0]!.features = ["bogus"];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/malformed feature/);
    m.rows[0]!.features = ["OSV-AUTH-999"];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/unknown feature OSV-AUTH-999/);
  });

  it("allows unjoined cross-cutting removed rows only in R2 H.1", () => {
    const { manifest, read } = setup();
    const m = manifest();
    m.rows[0]!.features = [];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/features must be/);
    m.sources.push({ id: "R2", revision: "r2" });
    m.rows[0]!.source = { id: "R2", revision: "r2", section: "H.1", row: "1" };
    expect(validateCorpus(m, FEATURES, read)).toEqual([]);
    m.rows[0]!.features = ["OSV-AUTH-999"];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/unknown feature/);
  });

  it("rejects duplicate row ids", () => {
    const { manifest, read } = setup();
    const m = manifest();
    m.rows.push({ ...m.rows[0]! });
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/duplicate row id row1/);
  });

  it("rejects a checksum mismatch", () => {
    const { manifest, read } = setup();
    const m = manifest();
    m.fixtures[0]!.sha256 = "0".repeat(64);
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/sha256 mismatch/);
  });

  it("rejects unknown fixture references and unused fixtures", () => {
    const { manifest, read } = setup();
    const m = manifest();
    m.rows[0]!.fixtureIds = ["nope"];
    const out = validateCorpus(m, FEATURES, read).join("\n");
    expect(out).toMatch(/unknown fixture nope/);
    expect(out).toMatch(/fixture fx1 is not used/);
  });

  it("rejects missing provenance and unknown sources", () => {
    const { manifest, read } = setup();
    const m = manifest() as any;
    delete m.rows[0].source.section;
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/missing provenance/);
    const n = manifest() as any;
    n.fixtures[0].source = undefined;
    expect(validateCorpus(n, FEATURES, read).join("\n")).toMatch(/missing provenance/);
    const u = manifest();
    u.rows[0]!.source.id = "other";
    expect(validateCorpus(u, FEATURES, read).join("\n")).toMatch(/unknown source other/);
  });

  it("rejects invalid shapes without throwing", () => {
    const { read } = setup();
    expect(validateCorpus(null, FEATURES, read)).not.toEqual([]);
    expect(validateCorpus({ rows: 5, fixtures: "x" }, FEATURES, read)).not.toEqual([]);
    const { manifest } = setup();
    const m = manifest() as any;
    m.certified = true;
    m.mode = "live";
    const out = validateCorpus(m, FEATURES, read).join("\n");
    expect(out).toMatch(/unknown key certified/);
    expect(out).toMatch(/mode must be/);
  });

  it("requires fixtures xor a concrete gap", () => {
    const { manifest, read } = setup();
    const both = manifest();
    both.rows[0]!.gap = "no fixture because the route is not captured yet";
    expect(validateCorpus(both, FEATURES, read).join("\n")).toMatch(/both fixtures and a gap/);
    const neither = manifest();
    neither.rows[0]!.fixtureIds = [];
    expect(validateCorpus(neither, FEATURES, read).join("\n")).toMatch(
      /needs fixtureIds or a concrete gap/,
    );
    const vague = manifest();
    vague.rows[0]!.fixtureIds = [];
    vague.rows[0]!.gap = "TBD";
    expect(validateCorpus(vague, FEATURES, read).join("\n")).toMatch(/concrete explanation/);
  });

  it("rejects traversal and absolute fixture paths without reading them", () => {
    const { manifest } = setup();
    for (const file of [
      "../manifest.json",
      "/etc/passwd",
      "a/../../b.json",
      "C:/x.json",
      "a\\b.json",
    ]) {
      const m = manifest();
      m.fixtures[0]!.file = file;
      let reads = 0;
      const out = validateCorpus(m, FEATURES, () => (reads++, null)).join("\n");
      expect(out).toMatch(/unsafe fixture path/);
      expect(reads).toBe(0);
    }
  });

  it("rejects fixture files whose content disagrees with the manifest", () => {
    const { files, manifest } = setup();
    const bad = enc(fixtureFile({ id: "other", synthetic: false }));
    files["fx1.json"] = bad;
    const m = manifest();
    m.fixtures[0]!.sha256 = sha(bad);
    const out = validateCorpus(m, FEATURES, (f) => files[f] ?? null).join("\n");
    expect(out).toMatch(/synthetic must be true/);
    files["fx1.json"] = new TextEncoder().encode("{nope");
    m.fixtures[0]!.sha256 = sha(files["fx1.json"]);
    expect(validateCorpus(m, FEATURES, (f) => files[f] ?? null).join("\n")).toMatch(
      /not valid JSON/,
    );
  });

  it("accepts optional limitations and rejects bad ones", () => {
    const { manifest, read } = setup();
    const m = manifest() as any;
    m.limitations = ["offline only"];
    expect(validateCorpus(m, FEATURES, read)).toEqual([]);
    m.limitations = [1];
    expect(validateCorpus(m, FEATURES, read).join("\n")).toMatch(/limitations/);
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
      const { files, manifest } = setup();
      const bytes = enc(fixtureFile(over));
      files["fx1.json"] = bytes;
      const m = manifest();
      m.fixtures[0]!.sha256 = sha(bytes);
      expect(validateCorpus(m, FEATURES, (f) => files[f] ?? null).join("\n")).toMatch(re);
    }
    const { files, manifest } = setup();
    const ok = enc(fixtureFile({ response: { status: 204, match: "empty", text: "" } }));
    files["fx1.json"] = ok;
    const m = manifest();
    m.fixtures[0]!.sha256 = sha(ok);
    expect(validateCorpus(m, FEATURES, (f) => files[f] ?? null)).toEqual([]);
  });
});
