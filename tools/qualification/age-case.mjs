// SPDX-License-Identifier: AGPL-3.0-or-later
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { inflateSync } from "node:zlib";

export const MAX_EXPANDED = 128 * 1024 * 1024;
export const MAX_BUFFER = 16 * 1024 * 1024;
const EMPTY_HASH = createHash("sha256").digest("hex");
const KEYS = new Set(["expect", "compressed", "payload", "identity", "passphrase", "armored", "file key", "comment"]);
const EXPECTATIONS = new Set(["success", "no match", "HMAC failure", "header failure", "payload failure", "armor failure"]);

export function parseVector(raw) {
  const separator = raw.indexOf(Buffer.from("\n\n"));
  if (separator < 0) throw new Error("corpus: missing metadata separator");
  const meta = {};
  for (const line of raw.subarray(0, separator).toString("utf8").split("\n")) {
    const at = line.indexOf(": ");
    if (at < 0) throw new Error("corpus: invalid metadata line");
    const key = line.slice(0, at);
    (meta[key] ??= []).push(line.slice(at + 2));
  }
  if (!EXPECTATIONS.has(meta.expect?.[0]) || meta.expect.length !== 1) throw new Error("corpus: invalid expectation");
  const unknown = Object.keys(meta).filter((k) => !KEYS.has(k));
  return { meta, unknown, body: raw.subarray(separator + 2) };
}

export function sourceStream(body, chunkSize) {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset === body.length) return controller.close();
      const end = Math.min(body.length, offset + chunkSize);
      controller.enqueue(body.subarray(offset, end));
      offset = end;
    },
  });
}

// The public API cannot reliably distinguish header parsing from recipient errors.
// These two corpus classes are explicitly aliased, not silently called equivalent.
const errorClass = (expected) => ["header failure", "no match"].includes(expected) ? "header-or-recipient-rejection" : expected;

export function evaluate(expected, mode, observation) {
  const success = observation.actual === "success";
  const outcomeMatches = expected === "success" ? success : !success;
  const classMatches = mode === "buffer" || errorClass(expected) === errorClass(observation.actual);
  const hashMatches = observation.expectedReleasedSha256 == null || observation.releasedSha256 === observation.expectedReleasedSha256;
  return outcomeMatches && classMatches && hashMatches ? "PASS" : "FAIL";
}

export async function executeVector(path, mode, api) {
  const { meta, unknown, body: compressed } = parseVector(readFileSync(path));
  const row = { expected: meta.expect[0], mode, corpusPayloadSha256: meta.payload?.[0] ?? null, status: "ERROR" };
  if (unknown.length) return { ...row, status: "SKIP", reason: `unknown metadata keys: ${unknown.join(",")}` };
  if (meta.compressed && (meta.compressed.length !== 1 || meta.compressed[0] !== "zlib")) return { ...row, status: "SKIP", reason: "unsupported compression" };
  let body;
  try {
    body = meta.compressed ? inflateSync(compressed, { maxOutputLength: MAX_EXPANDED }) : compressed;
  } catch (error) {
    if (error.code === "ERR_BUFFER_TOO_LARGE") return { ...row, status: "SKIP", reason: `expanded input exceeds ${MAX_EXPANDED}-byte tooling bound` };
    throw error;
  }
  if (body.length > MAX_EXPANDED) return { ...row, status: "SKIP", reason: "expanded input exceeds tooling bound" };
  row.inputBytes = body.length;
  if (mode === "buffer" && body.length > MAX_BUFFER) return { ...row, status: "SKIP", reason: `buffer input exceeds ${MAX_BUFFER}-byte tooling bound; streaming tested separately` };
  if (mode === "bytewise" && body.length > 1024) return { ...row, status: "SKIP", reason: "one-byte slow path exceeds explicit 1024-byte bound; normal streaming tested separately" };
  const hash = createHash("sha256");
  let releasedBytes = 0;
  let phase = "armor";
  let error = null;
  let actual = "success";
  try {
    if (meta.armored?.[0] === "yes") body = Buffer.from(api.armor.decode(body.toString("utf8")));
    phase = "header";
    const d = new api.Decrypter();
    for (const identity of meta.identity ?? []) d.addIdentity(identity);
    for (const passphrase of meta.passphrase ?? []) d.addPassphrase(passphrase);
    if (mode === "buffer") {
      const plaintext = await d.decrypt(body);
      releasedBytes += plaintext.length;
      hash.update(plaintext);
    } else {
      const stream = await d.decrypt(sourceStream(body, mode === "bytewise" ? 1 : 65536));
      phase = "payload";
      const reader = stream.getReader();
      try {
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          releasedBytes += chunk.value.length;
          hash.update(chunk.value);
        }
      } finally {
        reader.releaseLock();
      }
    }
  } catch (e) {
    error = { name: e.name, message: e.message, phase };
    actual = phase === "armor" ? "armor failure" : phase === "payload" ? "payload failure" : e.message === "invalid header HMAC" ? "HMAC failure" : "header-or-recipient-rejection";
    // Buffered decrypt has no partial plaintext return: a rejected promise releases zero.
  }
  const releasedSha256 = hash.digest("hex");
  const expectedReleasedSha256 = mode === "buffer" && row.expected !== "success" ? EMPTY_HASH : row.corpusPayloadSha256 ?? (row.expected === "success" ? null : EMPTY_HASH);
  const observation = { actual, error, releasedBytes, releasedSha256, expectedReleasedSha256 };
  return { ...row, ...observation, status: evaluate(row.expected, mode, observation) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const api = await import("age-encryption");
    console.log(JSON.stringify(await executeVector(process.argv[2], process.argv[3], api)));
  } catch (e) {
    console.log(JSON.stringify({ status: "ERROR", reason: `${e.name}: ${e.message}` }));
    process.exitCode = 1;
  }
}
