// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const MEMBERS = {
  "index.js": "ffc1d5630b4646063c1e099bdac8b333859333c40a09450a86b973bea453022d",
  "io.js": "40cf1a2c32666f048be575ecaea2b548791c95191d5588ebce9f7bc1e36eaaab",
};
export const NONCE_MESSAGE = "stream ended before reading 16 bytes";

// This source-position attribution applies ONLY to the authenticated 0.3.1 artifact.
// Its sole read(rest, 16) is index.js:188; io.js:91 throws on an incomplete nonce.
// The parent also checks every installed member against the authenticated archive.
export async function pinnedNonceOrigin(api) {
  const pins = JSON.parse(readFileSync(new URL("pins.json", import.meta.url), "utf8"));
  const candidate = pins.artifacts.find((artifact) => artifact.name === "age-encryption");
  assert.equal(candidate.version, "0.3.1");
  assert.equal(
    candidate.sha256,
    "5a318d61f29bafc02810feef65dcf9d82b17a44d9c777eed658d2abea5f74bc5",
    "nonce attribution requires the unchanged authenticated artifact pin",
  );
  assert.equal(pins.candidateSource, "38b8b10cb22409de0eaa8a617a01f16dc2e3f9f4");
  const entry = new URL(import.meta.resolve("age-encryption"));
  for (const [member, expected] of Object.entries(MEMBERS)) {
    const bytes = readFileSync(new URL(member, entry));
    assert.equal(createHash("sha256").update(bytes).digest("hex"), expected, member);
  }
  const pinned = await import("age-encryption");
  assert.equal(api.Decrypter, pinned.Decrypter, "nonce attribution requires the pinned API");
  const io = new URL("io.js", entry).href;
  const index = new URL("index.js", entry).href;
  return (error, phase, releasedBytes, decrypter) => {
    if (
      error?.constructor !== Error ||
      error.name !== "Error" ||
      error.message !== NONCE_MESSAGE ||
      error.cause !== undefined ||
      error.code !== undefined ||
      phase !== "header" ||
      releasedBytes !== 0 ||
      Object.getPrototypeOf(decrypter) !== pinned.Decrypter.prototype
    )
      return null;
    const frames = typeof error.stack === "string" ? error.stack.split("\n").slice(1) : [];
    const at = (frame, prefix) => {
      if (!frame?.startsWith(prefix)) return false;
      return /^\d+\)$/.test(frame.slice(prefix.length));
    };
    if (
      !at(frames[0], `    at read (${io}:91:`) ||
      !at(frames[1], `    at async Decrypter.decrypt (${index}:188:`)
    )
      return null;
    return {
      stage: "nonce-setup",
      candidate: "age-encryption@0.3.1",
      artifactSha256: "5a318d61f29bafc02810feef65dcf9d82b17a44d9c777eed658d2abea5f74bc5",
      members: MEMBERS,
      frames: frames.slice(0, 2),
      basis: "exact error, pinned source bytes and unique nonce-read call site; zero release",
    };
  };
}
