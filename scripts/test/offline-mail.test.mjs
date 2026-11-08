// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import ts from "typescript";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const src = join(root, "apps/server/src");
const mail = join(src, "mail");
const modules = new Set(["./catalogue", "./mailer", "./values", "./transports"]);
const forbidden = new Set([
  "fetch",
  "WebSocket",
  "EventSource",
  "XMLHttpRequest",
  "connect",
  "require",
  "env",
  "process",
  "globalThis",
  "self",
  "eval",
  "Function",
  "crypto",
  "DB",
  "BLOBS",
  "JOBS",
  "D1Database",
  "Queue",
  "waitUntil",
  "console",
]);

function offlineViolations(text) {
  const source = ts.createSourceFile("mail.ts", text, ts.ScriptTarget.Latest, true);
  const violations = [];
  function visit(node) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      if (!ts.isStringLiteral(node.moduleSpecifier) || !modules.has(node.moduleSpecifier.text)) {
        violations.push("import");
      }
    }
    if (node.kind === ts.SyntaxKind.ImportKeyword || ts.isImportEqualsDeclaration(node)) {
      violations.push("dynamic-import");
    }
    if (ts.isIdentifier(node) && forbidden.has(node.text)) violations.push(node.text);
    if (ts.isElementAccessExpression(node)) {
      if (
        !ts.isStringLiteral(node.argumentExpression) &&
        !ts.isIdentifier(node.argumentExpression)
      ) {
        violations.push("computed-capability");
      } else if (
        ts.isStringLiteral(node.argumentExpression) &&
        forbidden.has(node.argumentExpression.text)
      ) {
        violations.push(node.argumentExpression.text);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return violations;
}

function files(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? files(path) : [path];
  });
}

describe("offline mail source boundary", () => {
  it("contains only the reviewed modules, no network, binding, crypto or diagnostic access", () => {
    assert.deepEqual(readdirSync(mail).sort(), [
      "catalogue.ts",
      "mailer.ts",
      "transports.ts",
      "values.ts",
    ]);
    for (const file of files(mail)) {
      assert.deepEqual(offlineViolations(readFileSync(file, "utf8")), [], relative(root, file));
    }
  });

  it("is not imported or registered anywhere in the runtime source", () => {
    for (const file of files(src).filter((file) => !file.startsWith(`${mail}/`))) {
      const text = readFileSync(file, "utf8");
      // Also catches type-only registration and direct module aliases. The existing
      // arch lint independently enforces self-contained relative source boundaries.
      assert.doesNotMatch(text, /["'`](?:[^"'`]*\/)?mail(?:\/[^"'`]*)?["'`]/, relative(root, file));
      assert.doesNotMatch(
        text,
        /\bcreate(?:Mailer|NoneTransport|LogTransport)\b/,
        relative(root, file),
      );
    }
  });

  it("the source guard rejects network, database, queue and indirect wiring canaries", () => {
    for (const text of [
      'fetch("https://example.invalid")',
      'import { connect } from "cloudflare:sockets"',
      'import { read } from "../db/read"',
      'import("./values")',
      "const { JOBS } = env; JOBS.send({})",
      'globalThis["fetch"]("https://example.invalid")',
      'const f = self["f" + "etch"];',
      "console.log(message)",
    ]) {
      assert.notDeepEqual(offlineViolations(text), [], text);
    }
    assert.deepEqual(
      offlineViolations('import { mailValue } from "./values"; const value = "DB fetch JOBS";'),
      [],
    );
  });
});
