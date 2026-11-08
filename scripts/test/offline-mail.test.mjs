// SPDX-License-Identifier: AGPL-3.0-or-later
// OSV-EMAIL-002: offline catalogue source-boundary guards, not full catalogue parity.
// OSV-EMAIL-003: guards against activating inert prerequisites, not runtime no-mail coverage.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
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
    if (
      ts.isElementAccessExpression(node) &&
      ts.isStringLiteral(node.argumentExpression) &&
      forbidden.has(node.argumentExpression.text)
    ) {
      violations.push(node.argumentExpression.text);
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
      const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
      function visit(node) {
        if (
          (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
          node.moduleSpecifier
        ) {
          assert.ok(
            !ts.isStringLiteral(node.moduleSpecifier) ||
              !/(?:^|\/)mail(?:\/|$)/.test(node.moduleSpecifier.text),
            relative(root, file),
          );
        }
        if (
          ts.isCallExpression(node) &&
          (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
            (ts.isIdentifier(node.expression) && node.expression.text === "require"))
        ) {
          const argument = node.arguments[0];
          assert.ok(
            !argument ||
              !ts.isStringLiteral(argument) ||
              !/(?:^|\/)mail(?:\/|$)/.test(argument.text),
            relative(root, file),
          );
        }
        if (ts.isIdentifier(node))
          assert.doesNotMatch(
            node.text,
            /^create(?:Mailer|NoneTransport|LogTransport)$/,
            relative(root, file),
          );
        ts.forEachChild(node, visit);
      }
      visit(source);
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
