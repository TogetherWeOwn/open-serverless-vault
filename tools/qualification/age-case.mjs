// SPDX-License-Identifier: AGPL-3.0-or-later
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { inflateSync } from "node:zlib";
import { pinnedNonceOrigin } from "./nonce-origin.mjs";

export const MAX_EXPANDED = 128 * 1024 * 1024;
export const MAX_BUFFER = 16 * 1024 * 1024;
const EMPTY_HASH = createHash("sha256").digest("hex");
const KEYS = new Set([
  "expect",
  "compressed",
  "payload",
  "identity",
  "passphrase",
  "armored",
  "file key",
  "comment",
]);
const EXPECTATIONS = new Set([
  "success",
  "no match",
  "HMAC failure",
  "header failure",
  "payload failure",
  "armor failure",
]);

export function parseVector(raw) {
  const separator = raw.indexOf(Buffer.from("\n\n"));
  if (separator < 0) throw new Error("corpus: missing metadata separator");
  const meta = Object.create(null);
  for (const line of raw.subarray(0, separator).toString("utf8").split("\n")) {
    const at = line.indexOf(": ");
    if (at < 0) throw new Error("corpus: invalid metadata line");
    const key = line.slice(0, at);
    meta[key] ??= [];
    meta[key].push(line.slice(at + 2));
  }
  if (!EXPECTATIONS.has(meta.expect?.[0]) || meta.expect.length !== 1)
    throw new Error("corpus: invalid expectation");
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
const errorClass = (expected) =>
  ["header failure", "no match"].includes(expected) ? "header-or-recipient-rejection" : expected;

export function evaluate(expected, mode, observation) {
  if (!["buffer", "stream", "bytewise"].includes(mode)) throw new TypeError("unknown tooling mode");
  const success = observation.actual === "success";
  const outcomeMatches = expected === "success" ? success : !success;
  const classMatches = errorClass(expected) === errorClass(observation.actual);
  const hashMatches =
    observation.expectedReleasedSha256 == null ||
    observation.releasedSha256 === observation.expectedReleasedSha256;
  return outcomeMatches && classMatches && hashMatches ? "PASS" : "FAIL";
}

// Reviewed rejection messages in the exact published age artifact and noble/ciphers.
// Programming errors and new/unreviewed error shapes must reach the ERROR receipt path.
function rejectionClass(error, phase) {
  if (error?.constructor !== Error) throw error;
  const message = error.message;
  if (
    phase === "armor" &&
    ["invalid header", "invalid footer", "invalid line length", "invalid base64"].includes(message)
  )
    return "armor failure";
  if (message === "invalid header HMAC") return "HMAC failure";
  if (
    [
      "invalid tag",
      "final chunk is empty",
      "ciphertext is too small",
      "ciphertext size is invalid",
    ].includes(message) ||
    message.startsWith('"ciphertext" expected length bigger than tagLength=')
  )
    return "payload failure";
  if (
    [
      "invalid stanza",
      "invalid header",
      "invalid non-ASCII byte in header",
      "no identity matched any of the file's recipients",
      "invalid X25519 stanza",
      "invalid mlkem768x25519 stanza",
      "invalid scrypt stanza",
      "scrypt recipient is not the only one in the header",
      "scrypt work factor is too high",
    ].includes(message) ||
    message.startsWith("invalid version ")
  )
    return "header-or-recipient-rejection";
  throw error;
}

export function diagnostic(error, phase, seen = new Set()) {
  if (seen.has(error)) return { name: "CircularCause", message: "cyclic cause", phase };
  if (seen.size >= 8) return { name: "CauseLimit", message: "cause depth exceeds 8", phase };
  seen.add(error);
  const result = {
    name: error?.name ?? typeof error,
    message: error?.message ?? String(error),
    phase,
  };
  if (typeof error?.stack === "string") result.stack = error.stack;
  if (error?.code !== undefined) result.code = String(error.code);
  if (error?.cause !== undefined) result.cause = diagnostic(error.cause, phase, seen);
  return result;
}

export function childReceipt(child) {
  let result;
  try {
    result = JSON.parse(child.stdout);
    if (!result || !["PASS", "FAIL", "ERROR", "SKIP"].includes(result.status))
      throw new Error("invalid receipt status");
  } catch (error) {
    result = {
      status: "ERROR",
      reason: "missing or invalid child receipt",
      receiptError: diagnostic(error, "child-receipt"),
      stdout: child.stdout,
    };
  }
  return {
    ...result,
    status: child.error || child.signal || child.status !== 0 ? "ERROR" : result.status,
    childReason: result.reason ?? null,
    processError: child.error ? diagnostic(child.error, "child-process") : null,
    signal: child.signal,
    exitCode: child.status,
    stderr: child.stderr,
  };
}

export async function executeVector(path, mode, api, nonceOrigin = null) {
  const row = { expected: null, mode, inputSha256: null, status: "ERROR" };
  const hash = createHash("sha256");
  let releasedBytes = 0;
  let phase = "input";
  try {
    const raw = readFileSync(path);
    row.inputSha256 = createHash("sha256").update(raw).digest("hex");
    phase = "metadata";
    const { meta, unknown, body: compressed } = parseVector(raw);
    row.expected = meta.expect[0];
    row.corpusPayloadSha256 = meta.payload?.[0] ?? null;
    if (unknown.length)
      return { ...row, status: "SKIP", reason: `unknown metadata keys: ${unknown.join(",")}` };
    if (meta.compressed && (meta.compressed.length !== 1 || meta.compressed[0] !== "zlib"))
      return { ...row, status: "SKIP", reason: "unsupported compression" };
    phase = "decompression";
    let body;
    try {
      body = meta.compressed
        ? inflateSync(compressed, { maxOutputLength: MAX_EXPANDED })
        : compressed;
    } catch (error) {
      if (error.code === "ERR_BUFFER_TOO_LARGE")
        return {
          ...row,
          status: "SKIP",
          reason: `expanded input exceeds ${MAX_EXPANDED}-byte tooling bound`,
        };
      throw error;
    }
    if (body.length > MAX_EXPANDED)
      return { ...row, status: "SKIP", reason: "expanded input exceeds tooling bound" };
    row.inputBytes = body.length;
    if (mode === "buffer" && body.length > MAX_BUFFER)
      return {
        ...row,
        status: "SKIP",
        reason: `buffer input exceeds ${MAX_BUFFER}-byte tooling bound; streaming tested separately`,
      };
    if (mode === "bytewise" && body.length > 1024)
      return {
        ...row,
        status: "SKIP",
        reason:
          "one-byte slow path exceeds explicit 1024-byte bound; normal streaming tested separately",
      };
    phase = "api";
    if (typeof api.Decrypter !== "function") throw new TypeError("missing Decrypter API");
    const d = new api.Decrypter();
    if (typeof d.decrypt !== "function") throw new TypeError("missing decrypt API");
    phase = "identity";
    for (const identity of meta.identity ?? []) d.addIdentity(identity);
    for (const passphrase of meta.passphrase ?? []) d.addPassphrase(passphrase);
    if (meta.armored?.[0] === "yes" && typeof api.armor?.decode !== "function")
      throw new TypeError("missing armor API");
    let error = null;
    let actual = "success";
    phase = "armor";
    try {
      if (meta.armored?.[0] === "yes") body = Buffer.from(api.armor.decode(body.toString("utf8")));
      phase = "header";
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
      error = diagnostic(e, phase);
      const origin = nonceOrigin?.(e, phase, releasedBytes, d);
      if (origin) {
        error.origin = origin;
        actual = "header-or-recipient-rejection";
      } else actual = rejectionClass(e, phase);
      // Buffered decrypt has no partial plaintext return: a rejected promise releases zero.
    }
    const expectedReleasedSha256 =
      mode === "buffer" && row.expected !== "success"
        ? EMPTY_HASH
        : (row.corpusPayloadSha256 ?? (row.expected === "success" ? null : EMPTY_HASH));
    const observation = {
      actual,
      error,
      releasedBytes,
      releasedSha256: hash.copy().digest("hex"),
      expectedReleasedSha256,
    };
    return { ...row, ...observation, status: evaluate(row.expected, mode, observation) };
  } catch (e) {
    const error = diagnostic(e, phase);
    return {
      ...row,
      status: "ERROR",
      actual: null,
      error,
      reason: `unclassified runtime error: ${error.name}: ${error.message}`,
      releasedBytes,
      releasedSha256: hash.copy().digest("hex"),
    };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const api = await import("age-encryption");
    const nonceOrigin = await pinnedNonceOrigin(api);
    console.log(
      JSON.stringify(await executeVector(process.argv[2], process.argv[3], api, nonceOrigin)),
    );
  } catch (e) {
    const error = diagnostic(e, "module");
    console.log(
      JSON.stringify({ status: "ERROR", error, reason: `${error.name}: ${error.message}` }),
    );
    process.exitCode = 1;
  }
}
