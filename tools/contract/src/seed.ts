// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic accounts for a server under test (the oracle, or OSV once registration lands).
 *
 * Every value is an opaque, deterministic placeholder derived from a fixed label with
 * SHA-256. Nothing here is real key material and nothing is ever encrypted or decrypted:
 * the server only stores these strings. The "auth hash" is likewise a fixed random-looking
 * string the server stores and compares. Never point this at a real vault.
 */
import { createHash } from "node:crypto";
import { send } from "./http.ts";

export const SYNTHETIC_USERS = [
  { email: "alice@example.test", name: "Alice Synthetic" },
  { email: "bob@example.test", name: "Bob Synthetic" },
] as const;

export type SyntheticEmail = (typeof SYNTHETIC_USERS)[number]["email"];

/** `n` placeholder bytes, base64, derived from a label. */
function bytes(label: string, n: number): string {
  let out = Buffer.alloc(0);
  for (let i = 0; out.length < n; i++) {
    const block = createHash("sha256").update(`osv-contract-synthetic:${label}:${i}`).digest();
    out = Buffer.concat([out, block]);
  }
  return out.subarray(0, n).toString("base64");
}

/** A string shaped like a type-2 cipher string. Its parts are placeholder bytes. */
function placeholderCipherString(label: string, len: number): string {
  return `2.${bytes(`${label}:iv`, 16)}|${bytes(`${label}:ct`, len)}|${bytes(`${label}:mac`, 32)}`;
}

export function syntheticAccount(email: SyntheticEmail) {
  const kdf = { kdfType: 0, iterations: 600000, memory: null, parallelism: null };
  return {
    email,
    authHash: bytes(`${email}:auth-hash`, 32),
    kdf,
    wrappedUserKey: placeholderCipherString(`${email}:user-key`, 64),
    publicKey: bytes(`${email}:public-key`, 294),
    encryptedPrivateKey: placeholderCipherString(`${email}:private-key`, 1232),
  };
}

export type SeedOutcome = "created" | "exists";

/** Registers one synthetic user through the two-step registration flow (R2 §A.2). */
export async function seedUser(
  base: string,
  user: (typeof SYNTHETIC_USERS)[number],
): Promise<SeedOutcome> {
  const acct = syntheticAccount(user.email);
  const start = await send(base, {
    method: "POST",
    path: "/identity/accounts/register/send-verification-email",
    headers: { accept: "application/json" },
    json: { email: user.email, name: user.name },
  });
  if (start.status !== 200 || typeof start.json !== "string") {
    throw new Error(
      `send-verification-email for ${user.email}: HTTP ${start.status} ${start.text.slice(0, 200)}`,
    );
  }
  const finish = await send(base, {
    method: "POST",
    path: "/identity/accounts/register/finish",
    json: {
      email: user.email,
      emailVerificationToken: start.json,
      masterPasswordAuthentication: {
        kdf: acct.kdf,
        salt: user.email,
        masterPasswordAuthenticationHash: acct.authHash,
      },
      masterPasswordUnlock: {
        kdf: acct.kdf,
        salt: user.email,
        masterKeyWrappedUserKey: acct.wrappedUserKey,
      },
      userAsymmetricKeys: {
        publicKey: acct.publicKey,
        encryptedPrivateKey: acct.encryptedPrivateKey,
      },
    },
  });
  // The start step answers 200 for an existing user too (no enumeration); finish refuses.
  if (finish.status === 400 && /already exists/i.test(finish.text)) return "exists";
  if (finish.status !== 200) {
    throw new Error(
      `register/finish for ${user.email}: HTTP ${finish.status} ${finish.text.slice(0, 200)}`,
    );
  }
  return "created";
}

/** Password-grant login with a synthetic device. Returns the parsed token response. */
export async function login(base: string, email: SyntheticEmail): Promise<Record<string, unknown>> {
  const acct = syntheticAccount(email);
  const form = new URLSearchParams({
    grant_type: "password",
    username: email,
    password: acct.authHash,
    scope: "api offline_access",
    client_id: "cli",
    deviceType: "8",
    deviceIdentifier: "00000000-0000-4000-8000-00000000c11e",
    deviceName: "contract-runner",
  });
  const res = await fetch(`${base}/identity/connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form,
    signal: AbortSignal.timeout(10_000),
  });
  const text = await res.text();
  if (res.status !== 200)
    throw new Error(`login ${email}: HTTP ${res.status} ${text.slice(0, 200)}`);
  return JSON.parse(text) as Record<string, unknown>;
}
