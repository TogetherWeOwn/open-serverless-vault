// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { check, findCitations, MATRIX_PATH, render, VIEW_PATH, validateMatrix } from "./parity.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const real = JSON.parse(readFileSync(join(ROOT, MATRIX_PATH), "utf8"));
// IDs are assembled at runtime so this file does not itself cite them.
const id = (...parts) => parts.join("-");

const tmp = [];
after(() => {
  for (const d of tmp) rmSync(d, { recursive: true, force: true });
});

/**
 * A throwaway repo root holding the real matrix and its generated view. Every
 * `test_coverage` path in the (possibly mutated) document gets a stub test
 * file citing its row, so rows that already carry coverage in the real matrix
 * stay satisfied and each test only sees the errors it plants. IDs stay
 * runtime-assembled: nothing here cites a feature literally.
 */
function fixture(mutate) {
  const dir = mkdtempSync(join(tmpdir(), "parity-"));
  tmp.push(dir);
  const doc = structuredClone(real);
  mutate?.(doc);
  mkdirSync(join(dir, "parity"));
  writeFileSync(join(dir, MATRIX_PATH), JSON.stringify(doc, null, 2));
  writeFileSync(join(dir, VIEW_PATH), render(doc));
  const stubs = new Map();
  for (const f of doc.features) {
    for (const t of f.test_coverage ?? []) {
      if (typeof t?.path !== "string") continue;
      if (!stubs.has(t.path)) stubs.set(t.path, []);
      stubs.get(t.path).push(f.id);
    }
  }
  for (const [path, ids] of stubs) {
    const abs = join(dir, path);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, `${ids.map((v) => `// ${v}`).join("\n")}\n`);
  }
  return dir;
}

describe("matrix in the repo", () => {
  it("passes every check", () => {
    assert.deepEqual(check(ROOT), []);
  });

  it("keeps local-only helper tracking outside the 177 baseline rows", () => {
    const base = real.features.filter((f) => f.parity_measure === "baseline-1.37.4");
    assert.equal(base.length, 177);
    assert.equal(new Set(real.features.map((f) => f.id)).size, real.features.length);
    const local = real.features.filter((f) => f.parity_measure === "local-only");
    assert.deepEqual(
      local.map((f) => f.id),
      [id("OSV", "AUTH", "029"), id("OSV", "CONFIG", "014")],
    );
    for (const feature of local) assert.equal(feature.evidence, "U");
    assert.deepEqual(validateMatrix(real), []);
    for (const features of [real.features, [...real.features].reverse()]) {
      const view = render({ ...real, features });
      assert.match(view, /`baseline-1\.37\.4` 177[,.]/);
      assert.match(view, /`local-only` 2[,.]/);
    }
  });

  it("records the admin-authentication deviation", () => {
    const admin = id("OSV", "ADMIN", "001");
    assert.ok(real.deviations.some((d) => d.decision === "intended" && d.features.includes(admin)));
  });
});

describe("feature-ID citations in tests", () => {
  it("fails when a test cites an unknown ID", () => {
    const dir = fixture();
    mkdirSync(join(dir, "test"), { recursive: true });
    writeFileSync(
      join(dir, "test", "a.test.ts"),
      `it("${id("OSV", "CONFIG", "999")}", () => {});\n`,
    );
    const errors = check(dir);
    assert.equal(errors.length, 1);
    assert.equal(
      errors[0],
      `test/a.test.ts:1: cites unknown feature ID ${id("OSV", "CONFIG", "999")}`,
    );
  });

  it("fails on an unknown domain prefix", () => {
    const dir = fixture();
    writeFileSync(join(dir, "x.spec.js"), `// ${id("OSV", "NOPE", "001")}\n`);
    assert.ok(
      check(dir)
        .join("\n")
        .includes(`unknown feature ID ${id("OSV", "NOPE", "001")}`),
    );
  });

  it("fails on an ID with the wrong number of digits or a lowercase domain", () => {
    const dir = fixture();
    mkdirSync(join(dir, "test"), { recursive: true });
    const bad = [
      id("OSV", "CONFIG", "0001"),
      id("OSV", "CONFIG", "01"),
      id("OSV", "Config", "001"),
    ];
    writeFileSync(join(dir, "test", "a.test.ts"), bad.map((b) => `// ${b}\n`).join(""));
    assert.deepEqual(
      check(dir),
      bad.map((b, i) => `test/a.test.ts:${i + 1}: cites unknown feature ID ${b}`),
    );
  });

  it("accepts known feature and deviation IDs", () => {
    const dir = fixture();
    const stubbed = findCitations(dir).length;
    mkdirSync(join(dir, "contracts"), { recursive: true });
    writeFileSync(
      join(dir, "contracts", "config.json"),
      JSON.stringify({ covers: [id("OSV", "CONFIG", "001"), id("OSV", "DELTA", "001")] }),
    );
    assert.deepEqual(check(dir), []);
    assert.equal(findCitations(dir).length, stubbed + 2);
  });

  it("ignores files outside tests and node_modules", () => {
    const dir = fixture();
    writeFileSync(join(dir, "notes.md"), id("OSV", "CONFIG", "999"));
    mkdirSync(join(dir, "node_modules", "test"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "test", "x.test.js"), id("OSV", "CONFIG", "999"));
    assert.deepEqual(check(dir), []);
  });

  it("requires a test_coverage path to cite its row", () => {
    const fid = id("OSV", "CONFIG", "003");
    const dir = fixture((doc) => {
      const row = doc.features.find((f) => f.id === fid);
      row.test_coverage = [{ kind: "integration", path: "test/alive.test.ts" }];
    });
    mkdirSync(join(dir, "test"), { recursive: true });
    writeFileSync(join(dir, "test", "alive.test.ts"), "// no citation\n");
    assert.match(
      check(dir).join("\n"),
      /test_coverage path test\/alive\.test\.ts is not a test file/,
    );
    writeFileSync(join(dir, "test", "alive.test.ts"), `// ${fid}\n`);
    assert.deepEqual(check(dir), []);
  });
});

describe("generated view", () => {
  it("fails when hand-edited", () => {
    const dir = fixture();
    writeFileSync(join(dir, VIEW_PATH), `${render(real)}\nedited\n`);
    assert.match(check(dir).join("\n"), /out of date or hand-edited/);
  });

  it("fails when the matrix changed without regenerating", () => {
    const dir = fixture();
    const doc = structuredClone(real);
    doc.features[0].status = "In development";
    doc.features[0].implementation_owner = "Software Engineer 1";
    writeFileSync(join(dir, MATRIX_PATH), JSON.stringify(doc));
    assert.match(check(dir).join("\n"), /out of date/);
  });
});

describe("schema validation", () => {
  const errorsFor = (mutate) => {
    const doc = structuredClone(real);
    mutate(doc);
    return validateMatrix(doc).join("\n");
  };

  it("reports malformed lists instead of throwing", () => {
    assert.match(
      errorsFor((d) => d.features.push(null)),
      /features must be a list of objects/,
    );
    assert.match(
      errorsFor((d) => (d.domains = "OSV-CONFIG")),
      /domains must be a list of objects/,
    );
    assert.match(
      errorsFor((d) => (d.deviations = [null])),
      /deviations must be a list of objects/,
    );
  });

  it("requires deviations and unique domain prefixes", () => {
    assert.match(
      errorsFor((d) => delete d.deviations),
      /deviations must be a list of objects/,
    );
    assert.match(
      errorsFor((d) => d.domains.push(structuredClone(d.domains[0]))),
      /duplicate domain prefix/,
    );
  });

  it("enforces the machine-checkable status gates", () => {
    const at =
      (status, test_coverage, security_review = "Not started") =>
      (d) => {
        Object.assign(d.features[0], {
          status,
          test_coverage,
          security_review,
          implementation_owner: "someone",
        });
      };
    const unit = { kind: "unit", path: "test/a.test.ts" };
    const contract = { kind: "contract", path: "test/b.test.ts" };
    const client = { kind: "client", path: "test/c.test.ts" };
    assert.match(errorsFor(at("Unit-tested", [])), /needs a unit test/);
    assert.equal(errorsFor(at("Unit-tested", [unit])), "");
    assert.match(errorsFor(at("Integration-tested", [unit])), /needs an integration or contract/);
    assert.equal(errorsFor(at("Integration-tested", [contract])), "");
    assert.match(errorsFor(at("Client-verified", [contract])), /needs a client test/);
    assert.match(
      errorsFor(at("Accepted", [unit, contract, client])),
      /Accepted needs security_review Passed/,
    );
    assert.equal(errorsFor(at("Accepted", [unit, contract, client], "Passed")), "");
  });

  it("rejects duplicate IDs", () => {
    assert.match(
      errorsFor((d) => d.features.push(structuredClone(d.features[0]))),
      /duplicate ID/,
    );
  });

  it("rejects an unknown status and a Blocked row without a blocker", () => {
    assert.match(
      errorsFor((d) => (d.features[0].status = "Done")),
      /unknown status "Done"/,
    );
    assert.match(
      errorsFor((d) => (d.features[0].status = "Blocked")),
      /needs a blocker/,
    );
  });

  it("requires an owner once work has started", () => {
    assert.match(
      errorsFor((d) => (d.features[0].status = "Implemented")),
      /needs an owner/,
    );
  });

  it("rejects unknown depends_on, ux_ref and deviation features", () => {
    assert.match(
      errorsFor((d) => d.features[0].depends_on.push(id("OSV", "VAULT", "999"))),
      /depends_on OSV-VAULT-\d+ is unknown/,
    );
    assert.match(
      errorsFor((d) => d.features[0].ux_ref.push("XX-01")),
      /ux_ref/,
    );
    assert.match(
      errorsFor((d) => d.deviations[0].features.push(id("OSV", "ADMIN", "999"))),
      /feature OSV-ADMIN-\d+ is unknown/,
    );
  });

  it("rejects a bad parity_measure", () => {
    assert.match(
      errorsFor((d) => (d.features[0].parity_measure = "latest")),
      /parity_measure must be/,
    );
  });

  it("accepts a current-release-parity row", () => {
    assert.equal(
      errorsFor((d) => {
        // Next free CONFIG number, so adding real CRP rows never breaks this.
        const used = new Set(d.features.map((f) => f.id));
        let n = 1;
        while (used.has(id("OSV", "CONFIG", String(n).padStart(3, "0")))) n += 1;
        d.features.push({
          ...structuredClone(d.features.at(-1)),
          id: id("OSV", "CONFIG", String(n).padStart(3, "0")),
          domain: "OSV-CONFIG",
          parity_measure: "crp-1.38.0",
        });
      }),
      "",
    );
  });
});
