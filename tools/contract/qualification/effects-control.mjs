// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { denyEffects } from "./effects.mjs";

const require = createRequire(import.meta.url);
const attempts = denyEffects();
const controls = [
  ["fetch", () => fetch("https://synthetic.invalid")],
  ["XMLHttpRequest", () => new XMLHttpRequest()],
  ["WebSocket", () => new WebSocket("wss://synthetic.invalid")],
  ["localStorage.access", () => localStorage.setItem("synthetic", "value")],
  ["indexedDB.access", () => indexedDB.open("synthetic")],
  ["node:http.get", () => require("node:http").get("https://synthetic.invalid")],
  ["node:dns.lookup", () => require("node:dns").lookup("synthetic.invalid")],
  ["node:child_process.spawn", () => require("node:child_process").spawn("synthetic")],
  ["node:fs.writeFileSync", () => require("node:fs").writeFileSync("synthetic-marker", "no")],
  ["console.log", () => console.log("synthetic")],
];
for (const [, control] of controls) {
  try {
    control();
  } catch {
    // A caught effect must still be in the ledger.
  }
}
assert.deepEqual(
  attempts,
  controls.map(([name]) => name),
);
process.stdout.write(`${JSON.stringify({ status: "PASS", faultInjection: true, attempts })}\n`);
