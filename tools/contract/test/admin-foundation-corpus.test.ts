// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

type Row = {
  rowRef: string;
  store: "legacy" | "v2";
  id: string;
  timestampUtc: string;
  event: string;
  credentialKind: string;
  section: string;
  operationId: string | null;
  target: { kind: string; id: string | null; label: string | null } | null;
  settingKey: string | null;
  change: unknown;
  riskPanel: string;
  ipPrefix: string | null;
  insertedAfterCapture?: boolean;
  backdated?: boolean;
  rawDetailRetained?: boolean;
};

type View = {
  id: string;
  universe: string[];
  filters: Record<string, string>;
  status: number;
  code?: string;
  totalRows?: number;
  expectedMembers?: string[];
  excludedEvenThoughMatching?: string[];
};

const corpus = JSON.parse(
  readFileSync(new URL("../fixtures/admin-foundation/corpus.json", import.meta.url), "utf8"),
) as {
  kind: string;
  schema: string;
  claim: string;
  runtimeParity: string;
  sources: {
    contract: {
      issue: string;
      document: string;
      revisionId: string;
      sections: string[];
      release: string;
    };
    m5Contracts: { issue: string; document: string; revisionId: string; section: string };
  };
  closedEnums: {
    sections: string[];
    legacyEvents: string[];
    v2Events: string[];
    legacySectionByEvent: Record<string, string>;
    legacyDefaultSection: string;
    writableSectionsByKey: Record<string, string>;
    settingLabels: Record<string, string>;
    riskPanel: string[];
    credentialKind: string[];
    forcedFeatureFlag: string;
  };
  actionCardinality: {
    action: string;
    rowsPerChangedKey: number;
    event?: string;
    pending?: boolean;
  }[];
  rows: Row[];
  scenarios: {
    id: string;
    kind: "success" | "failure" | "noop";
    error: { status: number; code: string } | null;
    expectedRows: string[];
  }[];
  views: View[];
  viewErrorCases: { id: string; status: number; code: string }[];
  csv: {
    columns: string[];
    format: {
      bom: boolean;
      delimiter: string;
      recordSeparator: string;
      finalCrlf: boolean;
      quoteAllCells: boolean;
      quoteEscape: string;
      integerColumns: string[];
      textSentinel: string;
    };
    exportView: { viewId: string; file: string };
    textVectors: { name: string; value: string | null }[];
    vectorColumns: string[];
  };
  pending: { id: string; feature: string; reason: string }[];
  futureProjections: {
    id: string;
    status: string;
    variant: string;
    example: unknown;
    note: string;
  }[];
  secretScan: { forbiddenSubstrings: string[]; allowedPrefixes: string[] };
};

type Corpus = typeof corpus;

const rowByRef = new Map(corpus.rows.map((row) => [row.rowRef, row]));

// Pinned §4.1 sort: at descending, then namespaced row id descending in binary
// byte order. Fixture-local check order, not the server reader.
function byViewOrder(a: Row, b: Row): number {
  if (a.timestampUtc !== b.timestampUtc) return a.timestampUtc < b.timestampUtc ? 1 : -1;
  return a.id < b.id ? 1 : a.id > b.id ? -1 : 0;
}

// Pinned §4.1 filters: exact equality, ANDed; start inclusive, end exclusive;
// from is an exact operation UUID. Unknown keys are rejected by the API, not
// applied here — error views are asserted separately.
function matches(row: Row, filters: Record<string, string>): boolean {
  if (filters.section !== undefined && row.section !== filters.section) return false;
  if (filters.event !== undefined && row.event !== filters.event) return false;
  if (filters.targetEmail !== undefined) return false;
  if (filters.organisationId !== undefined) return false;
  if (filters.start !== undefined && row.timestampUtc < filters.start) return false;
  if (filters.end !== undefined && row.timestampUtc >= filters.end) return false;
  if (filters.from !== undefined && row.operationId !== filters.from) return false;
  return true;
}

// Pinned §5 control range: C0 U+0000..001F plus DEL and C1 U+007F..009F.
// Expressed as a code-point predicate to keep the boundary explicit.
function isControlChar(ch: string): boolean {
  const cp = ch.codePointAt(0) ?? 0;
  return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);
}

// Pinned §5 text-cell encoder, in contract order: escape backslash, escape
// C0/C1 controls as \\uXXXX uppercase, prepend the sentinel, double quotes.
function encodeCell(value: string | null): string {
  if (value === null) return '""';
  const backslashEscaped = value.replace(/\\/g, "\\\\");
  let out = "";
  for (const ch of backslashEscaped) {
    out += isControlChar(ch)
      ? `\\u${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`
      : ch;
  }
  return `"${corpus.csv.format.textSentinel}${out.replace(/"/g, '""')}"`;
}

function decodeCell(cell: string): string | null {
  if (cell === '""') return null;
  const match = /^"(.*)"$/.exec(cell);
  const captured = match?.[1];
  if (captured === undefined) throw new Error(`unquoted cell ${JSON.stringify(cell)}`);
  let inner = captured.replace(/""/g, '"');
  if (!inner.startsWith(corpus.csv.format.textSentinel)) {
    throw new Error(`missing text sentinel in ${JSON.stringify(cell)}`);
  }
  inner = inner.slice(1);
  inner = inner.replace(/\\(u[0-9A-F]{4}|\\)/g, (_m, seq: string) =>
    seq === "\\" ? "\\" : String.fromCharCode(Number.parseInt(seq.slice(1), 16)),
  );
  return inner;
}

function splitRecords(csv: string): string[] {
  const body = csv.startsWith("\uFEFF") ? csv.slice(1) : csv;
  const normalized = body.replace(/\r\n/g, "\n").replace(/\n$/, "");
  return normalized.split("\n");
}

// Walks doubled-quote escapes; returns cells still in their raw quoted form so
// decodeCell can verify sentinels and escapes.
function splitCells(record: string): string[] {
  const cells: string[] = [];
  let i = 0;
  while (i < record.length) {
    if (record[i] !== '"') throw new Error("expected a quoted cell");
    let inner = "";
    let j = i + 1;
    for (;;) {
      const ch = record[j];
      if (ch === undefined) throw new Error("unterminated cell");
      if (ch === '"') {
        if (record[j + 1] === '"') {
          inner += '""';
          j += 2;
          continue;
        }
        j += 1;
        break;
      }
      inner += ch;
      j += 1;
    }
    cells.push(`"${inner}"`);
    if (j === record.length) break;
    if (record[j] !== ",") throw new Error("expected a comma separator");
    i = j + 1;
  }
  return cells;
}

// Pinned §5 logical value for the `change` column: the change object
// serialised as JSON text, or null when the row carries no change.
function changeCell(row: Row): string | null {
  return row.change === null ? null : JSON.stringify(row.change);
}

// Secret-scan detectors shared by the positive sweep and its negative
// controls: exact CIDRs (IPv4 or IPv6, including scheme-like forms) and
// generic secret-shaped tokens.
const exactCidrPattern =
  /(?<![\w:])(\d{1,3}\.){3}\d{1,3}\/\d{1,2}|[0-9a-fA-F:]+:\/\/|\b[0-9a-fA-F]{0,4}:[0-9a-fA-F:]+\/\d{1,3}/g;
const secretShapedPattern = /(?:secret|csrf|token)[-_][0-9a-z]{6,}|bearer\s+\S|akia[0-9a-z]{6,}/gi;

// Literal-only exemptions for the secret-shaped detector: "secret_changed" is
// the redacted projection kind declared in the fixture — a contract label, not
// secret material. The set is a fixed reviewed literal owned by this code, not
// harvested from scanned input, and matches complete detector results only:
// "secret_changed123" or any appended content still fails. Exact CIDRs get no
// such exemption — only the declared allowed prefixes are permitted.
const GENERIC_SCAN_EXEMPTIONS = new Set(["secret_changed"]);

// Applies every applicable absence check to every promised artifact: the
// corpus JSON minus the denylist declaration itself (so rows, scenarios,
// views, view error cases, pending reasons, provenance, CSV expectations
// and projections are all covered) plus the fixture README. Members of the
// forbidden list are still reported by their own substring check; other
// detectors skip them only to avoid duplicate reporting.
function findScanViolations(scanCorpus: Corpus, readmeText: string): string[] {
  const scannedCorpus = {
    ...scanCorpus,
    secretScan: { ...scanCorpus.secretScan, forbiddenSubstrings: [] },
  };
  const artifacts: [string, string][] = [
    ["corpus.json", JSON.stringify(scannedCorpus)],
    ["README.md", readmeText],
  ];
  const violations: string[] = [];
  for (const [name, artifact] of artifacts) {
    for (const forbidden of scanCorpus.secretScan.forbiddenSubstrings) {
      if (artifact.includes(forbidden)) {
        violations.push(`${name}: forbidden substring ${JSON.stringify(forbidden)}`);
      }
    }
    for (const match of artifact.match(exactCidrPattern) ?? []) {
      if (!scanCorpus.secretScan.allowedPrefixes.includes(match)) {
        violations.push(`${name}: exact CIDR ${match}`);
      }
    }
    for (const match of artifact.match(secretShapedPattern) ?? []) {
      if (
        !GENERIC_SCAN_EXEMPTIONS.has(match) &&
        !scanCorpus.secretScan.forbiddenSubstrings.includes(match)
      ) {
        violations.push(`${name}: secret-shaped value ${match}`);
      }
    }
  }
  return violations;
}

describe("admin-foundation offline corpus (TWO-4814 rev 633b6df1; m5-contracts B.4 OC-B1)", () => {
  it("pins the released contract revision and stays an expectations-only claim", () => {
    expect(corpus.kind).toBe("offline-contract-corpus");
    expect(corpus.schema).toBe("admin-foundation.corpus.v1");
    expect(corpus.claim).toBe("synthetic-expectations-only");
    expect(corpus.runtimeParity).toBe("pending");
    expect(corpus.sources.contract).toEqual({
      issue: "TWO-4814",
      document: "admin-foundation-contract",
      revisionId: "633b6df1-fba6-407f-b418-433d253c3028",
      sections: ["3", "4", "5", "6.5"],
      release: "native Security approval pins this exact revision and subset",
    });
    expect(corpus.sources.m5Contracts).toEqual({
      issue: "TWO-4389",
      document: "m5-contracts",
      revisionId: "f28fc2de-001a-41c0-9e39-6aa7a1335ae1",
      section: "B.4 OC-B1",
    });
  });

  it("keeps every row inside the closed envelope registries", () => {
    const allEvents = [...corpus.closedEnums.legacyEvents, ...corpus.closedEnums.v2Events];
    const ids = new Set<string>();
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    for (const row of corpus.rows) {
      expect(ids.has(row.id)).toBe(false);
      ids.add(row.id);
      expect(row.id.startsWith(`${row.store === "v2" ? "v2" : "legacy"}:`)).toBe(true);
      expect(row.timestampUtc).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
      expect(allEvents).toContain(row.event);
      expect(corpus.closedEnums.sections).toContain(row.section);
      expect(corpus.closedEnums.credentialKind).toContain(row.credentialKind);
      expect(corpus.closedEnums.riskPanel).toContain(row.riskPanel);
      if (row.operationId !== null) expect(row.operationId).toMatch(uuid);
      if (row.ipPrefix !== null) {
        expect(corpus.secretScan.allowedPrefixes).toContain(row.ipPrefix);
      }
    }
    expect(corpus.closedEnums.legacySectionByEvent).toEqual({ recover_armed: "admin-recovery" });
    expect(corpus.closedEnums.legacyDefaultSection).toBe("admin-auth");
  });

  it("normalises legacy rows without detail, and requires the v2 event shapes", () => {
    for (const row of corpus.rows) {
      if (row.store === "legacy") {
        expect(row.credentialKind).toBe("legacy_unknown");
        expect(row.operationId).toBeNull();
        expect(row.target).toBeNull();
        expect(row.settingKey).toBeNull();
        expect(row.change).toBeNull();
        expect(row.riskPanel).toBe("not_required");
        expect(row.rawDetailRetained).toBe(false);
        const expectedSection =
          corpus.closedEnums.legacySectionByEvent[row.event] ??
          corpus.closedEnums.legacyDefaultSection;
        expect(row.section).toBe(expectedSection);
      } else if (row.event === "audit_export") {
        expect(row.target).toEqual({ kind: "audit_view", id: null, label: "Audit log" });
        expect(row.change).toBeNull();
        expect(row.settingKey).toBeNull();
        expect(row.section).toBe("audit");
        expect(row.insertedAfterCapture).toBe(true);
      } else {
        const change = row.change as {
          v: number;
          key: string;
          before: { override: unknown; source: string; effective: unknown };
          after: { override: unknown; source: string; effective: unknown };
        };
        expect(change.v).toBe(1);
        expect(change.key).toBe(row.settingKey);
        expect(row.target).toEqual({
          kind: "setting",
          id: row.settingKey,
          label: corpus.closedEnums.settingLabels[row.settingKey as string],
        });
        expect(row.section).toBe(
          corpus.closedEnums.writableSectionsByKey[row.settingKey as string],
        );
        for (const side of [change.before, change.after]) {
          expect(["deploy", "admin", "default"]).toContain(side.source);
          if (side.source === "default") expect(side.override).toBeNull();
        }
      }
    }
  });

  it("covers every released action cardinality class and marks AD-21 pending", () => {
    const rowsPerKey = corpus.actionCardinality.map((a) => a.rowsPerChangedKey);
    expect(rowsPerKey.filter((n) => n === 0).length).toBeGreaterThanOrEqual(5);
    expect(corpus.actionCardinality.some((a) => a.event === "audit_export")).toBe(true);
    expect(corpus.actionCardinality.filter((a) => a.pending)).toHaveLength(1);
    expect(corpus.actionCardinality.find((a) => a.pending)?.action).toContain("AD-21");
    for (const event of corpus.closedEnums.v2Events) {
      expect(corpus.actionCardinality.some((a) => a.event === event)).toBe(true);
    }
  });

  it("keeps scenario expectations consistent with the row universe", () => {
    for (const scenario of corpus.scenarios) {
      for (const ref of scenario.expectedRows) {
        expect(rowByRef.has(ref), `${scenario.id} -> ${ref}`).toBe(true);
        expect(rowByRef.get(ref)?.store).toBe("v2");
      }
      if (scenario.kind === "success") {
        expect(scenario.expectedRows.length).toBeGreaterThan(0);
        expect(scenario.error).toBeNull();
      } else if (scenario.kind === "noop") {
        expect(scenario.expectedRows).toEqual([]);
        expect(scenario.error).toBeNull();
      } else {
        expect(scenario.expectedRows).toEqual([]);
        expect(scenario.error).not.toBeNull();
        expect([400, 401, 409, 422, 503]).toContain(scenario.error?.status);
      }
    }
  });

  it("recomputes every successful view from filters plus the pinned sort", () => {
    const knownFilters = new Set([
      "section",
      "event",
      "targetEmail",
      "organisationId",
      "start",
      "end",
      "from",
    ]);
    for (const view of corpus.views) {
      const universe = view.universe.map((ref) => {
        const row = rowByRef.get(ref);
        if (!row) throw new Error(`${view.id} references missing ${ref}`);
        return row;
      });
      const unknownKeys = Object.keys(view.filters).filter((k) => !knownFilters.has(k));
      if (view.status === 200) {
        expect(unknownKeys, view.id).toEqual([]);
        const expected = universe.filter((row) => matches(row, view.filters)).sort(byViewOrder);
        expect(
          expected.map((row) => row.rowRef),
          view.id,
        ).toEqual(view.expectedMembers);
        if (view.totalRows !== undefined) {
          expect(view.totalRows, view.id).toBe(expected.length);
        }
      } else {
        expect(view.code, view.id).toBeTruthy();
        expect(view.expectedMembers).toBeUndefined();
      }
    }
  });

  it("keeps frozen views closed to later and backdated inserts", () => {
    const frozen = corpus.views.find((view) => view.id === "v-frozen-exclusion");
    const later = corpus.views.find((view) => view.id === "v-later");
    if (!frozen || !later) throw new Error("missing frozen-view pair");
    for (const ref of frozen.excludedEvenThoughMatching ?? []) {
      const row = rowByRef.get(ref);
      if (!row) throw new Error(`missing excluded row ${ref}`);
      expect(matches(row, frozen.filters), ref).toBe(true);
      expect(frozen.universe).not.toContain(ref);
      expect(frozen.expectedMembers).not.toContain(ref);
    }
    expect(later.universe).toEqual(expect.arrayContaining(frozen.excludedEvenThoughMatching ?? []));
    for (const ref of later.universe) {
      expect(
        frozen.universe.includes(ref) || (frozen.excludedEvenThoughMatching ?? []).includes(ref),
      ).toBe(true);
    }
    const backdated = rowByRef.get("NL");
    expect(backdated?.backdated).toBe(true);
    expect(backdated?.insertedAfterCapture).toBe(true);
    const tied = later.universe
      .map((ref) => rowByRef.get(ref))
      .filter((row): row is Row => !!row && row.timestampUtc === backdated?.timestampUtc);
    expect(tied.length).toBeGreaterThan(1);
  });

  it("lists every view/page/export failure shape from the released contract", () => {
    const expected = [
      ["e-cross-session", 404, "not_found"],
      ["e-unknown-view", 404, "not_found"],
      ["e-expired-view", 410, "view_expired"],
      ["e-revoked-session", 401, "session_expired"],
      ["e-capacity", 429, "view_capacity"],
      ["e-oversize", 413, "narrow_filters"],
      ["e-missing-member", 409, "view_invalidated"],
      ["e-bad-page", 400, "malformed"],
      ["e-after-past-total", 400, "malformed"],
    ];
    expect(corpus.viewErrorCases.map((e) => [e.id, e.status, e.code])).toEqual(expected);
    const vEmpty = corpus.views.find((view) => view.id === "v-empty-log");
    expect(vEmpty?.status).toBe(503);
    expect(vEmpty?.code).toBe("audit_unavailable");
    expect(vEmpty?.universe).toEqual([]);
  });

  it("fixes the CSV wire contract and covers every text column", () => {
    expect(corpus.csv.columns).toEqual([
      "ordinal",
      "id",
      "timestamp_utc",
      "credential_kind",
      "event",
      "section",
      "target_kind",
      "target_id",
      "target_label",
      "ip_prefix",
      "setting_key",
      "change",
      "risk_panel",
      "operation_id",
    ]);
    expect(corpus.csv.format).toMatchObject({
      bom: true,
      delimiter: ",",
      recordSeparator: "\r\n",
      finalCrlf: true,
      quoteAllCells: true,
      integerColumns: ["ordinal"],
      textSentinel: "'",
    });
    expect([...corpus.csv.vectorColumns].sort()).toEqual(
      corpus.csv.columns.filter((c) => c !== "ordinal").sort(),
    );
    const names = corpus.csv.textVectors.map((v) => v.name);
    expect(names).toEqual([
      "eq-formula",
      "plus-formula",
      "minus-formula",
      "at-formula",
      "leading-spaces",
      "nonascii-space",
      "tab-formula",
      "cr-formula",
      "lf-formula",
      "c1-formula",
      "embedded-quote",
      "comma",
      "backslash",
      "literal-escape-text",
      "apostrophe",
      "empty",
      "null",
      "nonascii-email",
      "multicodepoint",
    ]);
    const controlVector = corpus.csv.textVectors.find((v) => v.name === "c1-formula");
    expect(controlVector?.value).toBe("\u0085=1+1");
    const multi = corpus.csv.textVectors.find((v) => v.name === "multicodepoint")?.value ?? "";
    expect([...multi].length).toBeLessThan(multi.length);
    expect(multi).toContain("́");
    expect(multi).toContain("🏽‍💻");
  });

  it("round-trips every text vector through the pinned encoder and decoder", () => {
    for (const vector of corpus.csv.textVectors) {
      const encoded = encodeCell(vector.value);
      expect(encoded.startsWith('"')).toBe(true);
      expect(encoded.endsWith('"')).toBe(true);
      const inner = encoded.slice(1, -1);
      if (vector.value !== null) {
        expect(inner.startsWith(corpus.csv.format.textSentinel)).toBe(true);
        const unescaped = inner.replace(/\\u[0-9A-F]{4}/g, "");
        expect([...unescaped].some(isControlChar)).toBe(false);
      } else {
        expect(encoded).toBe('""');
      }
      expect(decodeCell(encoded)).toBe(vector.value);
    }
    const emptyDecoded = decodeCell(encodeCell(""));
    expect(emptyDecoded).toBe("");
    expect(decodeCell(encodeCell(null))).toBeNull();
  });

  it("reproduces the v-all export byte-level logical rows reversibly", () => {
    const view = corpus.views.find((v) => v.id === corpus.csv.exportView.viewId);
    if (!view?.expectedMembers) throw new Error("missing export view");
    const records: string[] = [corpus.csv.columns.map((name) => `"${name}"`).join(",")];
    view.expectedMembers.forEach((ref, index) => {
      const row = rowByRef.get(ref);
      if (!row) throw new Error(`missing ${ref}`);
      const cells = [
        `"${index + 1}"`,
        encodeCell(row.id),
        encodeCell(row.timestampUtc),
        encodeCell(row.credentialKind),
        encodeCell(row.event),
        encodeCell(row.section),
        encodeCell(row.target?.kind ?? null),
        encodeCell(row.target?.id ?? null),
        encodeCell(row.target?.label ?? null),
        encodeCell(row.ipPrefix),
        encodeCell(row.settingKey),
        encodeCell(changeCell(row)),
        encodeCell(row.riskPanel),
        encodeCell(row.operationId),
      ];
      for (const cell of cells) {
        expect(cell.startsWith('"') && cell.endsWith('"')).toBe(true);
      }
      records.push(cells.join(","));
    });
    const bytes = `\uFEFF${records.join("\r\n")}\r\n`;
    expect(bytes.endsWith("\r\n")).toBe(true);
    const parsed = splitRecords(bytes);
    expect(parsed[0]).toBe(records[0]);
    expect(parsed).toHaveLength(view.expectedMembers.length + 1);
    for (let i = 1; i < parsed.length; i += 1) {
      const record = parsed[i];
      if (record === undefined) throw new Error(`missing record ${i}`);
      const cells = splitCells(record);
      expect(cells).toHaveLength(corpus.csv.columns.length);
      const memberRef = view.expectedMembers[i - 1];
      if (memberRef === undefined) throw new Error(`missing member ${i}`);
      const expected = rowByRef.get(memberRef);
      if (!expected) throw new Error("missing expected row");
      // Full logical-row equality across every column, in pinned order.
      const logical: (string | null)[] = [
        String(i),
        expected.id,
        expected.timestampUtc,
        expected.credentialKind,
        expected.event,
        expected.section,
        expected.target?.kind ?? null,
        expected.target?.id ?? null,
        expected.target?.label ?? null,
        expected.ipPrefix,
        expected.settingKey,
        changeCell(expected),
        expected.riskPanel,
        expected.operationId,
      ];
      for (let c = 0; c < corpus.csv.columns.length; c += 1) {
        const cell = cells[c];
        const columnName = corpus.csv.columns[c];
        if (cell === undefined || columnName === undefined) {
          throw new Error(`missing cell ${c}`);
        }
        const decoded = c === 0 ? cell.replace(/^"|"$/g, "") : decodeCell(cell);
        expect(decoded, `${memberRef}:${columnName}`).toBe(logical[c] ?? null);
      }
      const changeColumn = corpus.csv.columns.indexOf("change");
      const changeCellRaw = cells[changeColumn];
      if (changeCellRaw === undefined) throw new Error("missing change cell");
      const changeText = decodeCell(changeCellRaw);
      if (expected.change === null) {
        expect(changeText).toBeNull();
      } else {
        expect(JSON.parse(changeText ?? "null")).toEqual(expected.change);
      }
    }
  });

  it("exercises every text vector in every declared vector column", () => {
    const view = corpus.views.find((v) => v.id === corpus.csv.exportView.viewId);
    const firstRef = view?.expectedMembers?.[0];
    const baseRow = firstRef === undefined ? undefined : rowByRef.get(firstRef);
    if (!baseRow) throw new Error("missing export row");
    // Logical cell values in pinned text-column order (ordinal excluded).
    const baseCells: (string | null)[] = [
      baseRow.id,
      baseRow.timestampUtc,
      baseRow.credentialKind,
      baseRow.event,
      baseRow.section,
      baseRow.target?.kind ?? null,
      baseRow.target?.id ?? null,
      baseRow.target?.label ?? null,
      baseRow.ipPrefix,
      baseRow.settingKey,
      changeCell(baseRow),
      baseRow.riskPanel,
      baseRow.operationId,
    ];
    expect(corpus.csv.vectorColumns).toHaveLength(baseCells.length);
    for (const vector of corpus.csv.textVectors) {
      for (const columnName of corpus.csv.vectorColumns) {
        const columnIndex = corpus.csv.columns.indexOf(columnName);
        // Every declared vector column is a real non-ordinal column position.
        expect(columnIndex, columnName).toBeGreaterThan(0);
        const cellIndex = columnIndex - 1;
        const candidate = baseCells.map((cellValue, i) =>
          encodeCell(i === cellIndex ? vector.value : cellValue),
        );
        const parsed = splitCells(candidate.join(","));
        expect(parsed).toHaveLength(corpus.csv.columns.length - 1);
        for (let i = 0; i < parsed.length; i += 1) {
          const cell = parsed[i];
          if (cell === undefined) throw new Error("missing parsed cell");
          const expectedCell = (i === cellIndex ? vector.value : baseCells[i]) ?? null;
          expect(decodeCell(cell), `${vector.name}@${columnName}:${i}`).toBe(expectedCell);
        }
      }
    }
  });

  it("keeps pending features marked and future projections redacted", () => {
    for (const entry of corpus.pending) {
      expect(entry.id.startsWith("pend-")).toBe(true);
      expect(entry.feature.length).toBeGreaterThan(0);
      expect(entry.reason.length).toBeGreaterThan(0);
    }
    const ids = corpus.pending.map((p) => p.id);
    for (const required of [
      "pend-signups-save",
      "pend-ad10-sso",
      "pend-ip-allowlist",
      "pend-access",
      "pend-ad21",
      "pend-live-export",
      "pend-view-route",
    ]) {
      expect(ids).toContain(required);
    }
    for (const projection of corpus.futureProjections) {
      expect(projection.status).toBe("future-not-admitted");
      const json = JSON.stringify(projection);
      for (const prefix of corpus.secretScan.allowedPrefixes) {
        expect(json).not.toContain(prefix);
      }
      expect(json).not.toMatch(/\d+\.\d+\.\d+\.\d+\/\d+|[0-9a-f:]:\//);
    }
    const counts = corpus.futureProjections.find((p) => p.variant === "redacted_counts");
    expect(counts?.example).toEqual({ v: 1, kind: "redacted_counts", added: 2, removed: 1 });
  });

  it("scans the entire corpus and directory for secrets, exact CIDRs and credential material", () => {
    // Every file in fixtures/admin-foundation/ is in scope, and every
    // detector applies to every artifact: rows, scenarios, views, view error
    // cases, pending reasons, provenance, CSV expectations and projections
    // plus the fixture README. Only the denylist declaration itself and
    // exact declared literals are exempt.
    const readme = readFileSync(
      new URL("../fixtures/admin-foundation/README.md", import.meta.url),
      "utf8",
    );
    expect(findScanViolations(corpus, readme)).toEqual([]);
    for (const row of corpus.rows) {
      const detail = (row as unknown as Record<string, unknown>).detail;
      expect(detail).toBeUndefined();
    }
  });

  it("rejects planted secrets and unlisted CIDRs in every scanned surface", () => {
    // Negative controls for the absence sweep: each planted value must be
    // rejected on its own fresh corpus copy, proving no scanned surface
    // silently skips a detector and no planted exemption token can
    // self-declare a pass.
    const readme = readFileSync(
      new URL("../fixtures/admin-foundation/README.md", import.meta.url),
      "utf8",
    );
    const freshCorpus = () => JSON.parse(JSON.stringify(corpus)) as Corpus;

    // Clean baseline: the unmodified corpus and README scan clean.
    expect(findScanViolations(corpus, readme)).toEqual([]);

    // Planted token in a view error-case field is flagged.
    const errorCorpus = freshCorpus();
    const firstError = errorCorpus.viewErrorCases[0];
    if (!firstError) throw new Error("missing error case");
    (firstError as unknown as Record<string, unknown>).reason = "token-synthetic12345";
    expect(findScanViolations(errorCorpus, readme)).not.toEqual([]);

    // Planted token in a pending reason is flagged, independently of the
    // error-case control.
    const pendingCorpus = freshCorpus();
    const firstPending = pendingCorpus.pending[0];
    if (!firstPending) throw new Error("missing pending entry");
    firstPending.reason = "csrf-token-synthetic99";
    expect(findScanViolations(pendingCorpus, readme)).not.toEqual([]);

    // A projection note cannot self-declare an exemption: planting a
    // secret-shaped token under futureProjections is still flagged.
    const projectionCorpus = freshCorpus();
    const firstProjection = projectionCorpus.futureProjections[0];
    if (!firstProjection) throw new Error("missing future projection");
    firstProjection.note = "token-synthetic12345";
    expect(findScanViolations(projectionCorpus, readme)).not.toEqual([]);

    // The benign marker is exact-match only: appended suffix content is
    // flagged.
    const markerCorpus = freshCorpus();
    const markerProjection = markerCorpus.futureProjections[0];
    if (!markerProjection) throw new Error("missing future projection");
    markerProjection.note = "secret_changed123";
    expect(findScanViolations(markerCorpus, readme)).not.toEqual([]);

    // README controls: unlisted CIDR and secret-shaped token are flagged.
    expect(findScanViolations(corpus, `${readme}\n203.0.113.7/32\n`)).not.toEqual([]);
    expect(findScanViolations(corpus, `${readme}\ncsrf-token-deadbeef\n`)).not.toEqual([]);
  });
});
