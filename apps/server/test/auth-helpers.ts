// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Shared fixtures for the authentication-framework tests (M1-8).
 *
 * Harness-minted RSA keys and access tokens plus minimal D1 seed rows.
 * Synthetic data only: keys are generated per test run, every id and stamp
 * is a fixed test string. Never real credentials.
 */
import { base64urlEncode } from "../src/crypto/jwt";
import { FIXTURE_BASE_US } from "./migrations/fixtures";
import { applyMigrations, emptyDatabase, getTestDb, MIGRATION_FILES } from "./migrations/harness";

export const TEST_NOW_US = FIXTURE_BASE_US;
/** Whole seconds: the fixture base is epoch microseconds. */
export const TEST_NOW_SEC = Math.floor(FIXTURE_BASE_US / 1_000_000);
export const TEST_ORIGIN = "https://vault.example.test";
export const TEST_ROUTE = "get_profile";
/** 8 `[a-z0-9]` chars, per the wrap-root format. */
export const TEST_WRAP_KID = "testwrap";

export function testWrapRootValue(): string {
  return `${TEST_WRAP_KID}.${base64urlEncode(crypto.getRandomValues(new Uint8Array(32)))}`;
}

/** 16 lowercase hex chars, per the `server_keys.kid` column rule. */
export function randomKid(): string {
  return [...crypto.getRandomValues(new Uint8Array(8))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface TestSigningKey {
  kid: string;
  privateKey: CryptoKey;
  /** Minimal RSA public JWK JSON (`kty`, `n`, `e`). */
  publicJwk: string;
}

/** A fresh RS256 signing pair per test run. */
export async function mintTestSigningKey(): Promise<TestSigningKey> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  return {
    kid: randomKid(),
    privateKey: pair.privateKey,
    publicJwk: JSON.stringify({ kty: "RSA", n: jwk.n, e: jwk.e }),
  };
}

/**
 * Mint an access token with the full §4.1 claim set. `claims` overrides
 * replace defaults (an explicit `undefined` value drops the claim);
 * `header` overrides replace the pinned default header.
 */
export async function mintAccessToken(args: {
  privateKey: CryptoKey;
  kid: string;
  origin?: string;
  nowSec?: number;
  sub?: string;
  device?: string;
  sstamp?: string;
  claims?: Record<string, unknown>;
  header?: Record<string, unknown>;
}): Promise<string> {
  const origin = args.origin ?? TEST_ORIGIN;
  const nowSec = args.nowSec ?? TEST_NOW_SEC;
  const encoder = new TextEncoder();
  const payload = {
    nbf: nowSec - 60,
    exp: nowSec + 3600,
    iss: `${origin}|login`,
    aud: "osv-access",
    sub: args.sub ?? "user-1",
    premium: true,
    name: "Test User",
    email: "user@example.test",
    email_verified: true,
    sstamp: args.sstamp ?? "stamp-1",
    device: args.device ?? "device-1",
    devicetype: "CLI",
    client_id: "test-cli",
    scope: ["api"],
    amr: ["Application"],
    iat: nowSec,
    jti: randomKid(),
    ...args.claims,
  };
  const header = { alg: "RS256", kid: args.kid, typ: "JWT", ...args.header };
  const head = base64urlEncode(encoder.encode(JSON.stringify(header)));
  const body = base64urlEncode(encoder.encode(JSON.stringify(payload)));
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      args.privateKey,
      encoder.encode(`${head}.${body}`),
    ),
  );
  return `${head}.${body}.${base64urlEncode(signature)}`;
}

/** Empty the test database and re-apply the migration chain. */
export async function resetAuthDb(): Promise<D1Database> {
  const db = getTestDb();
  await emptyDatabase(db);
  await applyMigrations(db, MIGRATION_FILES);
  return db;
}

export async function seedUser(
  db: D1Database,
  user: {
    userId: string;
    email?: string;
    enabled?: boolean;
    stamp?: string | null;
    emailVerified?: boolean;
    name?: string | null;
    nowUs?: number;
  },
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO users (id, email, enabled, status, security_stamp, email_verified, name, revision_ms, created_at, updated_at) VALUES (?1, ?2, ?3, 'enabled', ?4, ?5, ?6, 0, ?7, ?7);",
    )
    .bind(
      user.userId,
      user.email ?? "user@example.test",
      user.enabled === false ? 0 : 1,
      user.stamp === undefined ? "stamp-1" : user.stamp,
      user.emailVerified === false ? 0 : 1,
      user.name === undefined ? "Test User" : user.name,
      user.nowUs ?? TEST_NOW_US,
    )
    .run();
}

export async function seedDevice(
  db: D1Database,
  device: { userId: string; identifier: string; nowUs?: number },
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO devices (user_id, identifier, created_at, updated_at) VALUES (?1, ?2, ?3, ?3);",
    )
    .bind(device.userId, device.identifier, device.nowUs ?? TEST_NOW_US)
    .run();
}

export async function seedServerKey(
  db: D1Database,
  row: {
    kid: string;
    publicJwk: string;
    wrapKid?: string;
    createdAt?: number;
    retiredAt?: number | null;
    revokedAt?: number | null;
  },
): Promise<void> {
  const wrapKid = row.wrapKid ?? TEST_WRAP_KID;
  await db
    .prepare(
      "INSERT INTO server_keys (kid, alg, public_jwk, private_wrapped, wrap_kid, created_at, retired_at, revoked_at) VALUES (?1, 'RS256', ?2, ?3, ?4, ?5, ?6, ?7);",
    )
    .bind(
      row.kid,
      row.publicJwk,
      `v1.${wrapKid}.QUFBQQ`,
      wrapKid,
      row.createdAt ?? TEST_NOW_US,
      row.retiredAt ?? null,
      row.revokedAt ?? null,
    )
    .run();
}

export async function seedStampException(
  db: D1Database,
  row: { userId: string; oldStamp: string; routes: string[]; expiresAt: number },
): Promise<void> {
  await db
    .prepare(
      "INSERT INTO user_stamp_exceptions (user_id, old_stamp, routes, expires_at) VALUES (?1, ?2, ?3, ?4);",
    )
    .bind(row.userId, row.oldStamp, JSON.stringify(row.routes), row.expiresAt)
    .run();
}

/** The standard valid session: user `user-1`, device `device-1`, stamp `stamp-1`. */
export async function seedValidSession(db: D1Database): Promise<void> {
  await seedUser(db, { userId: "user-1" });
  await seedDevice(db, { userId: "user-1", identifier: "device-1" });
}

/**
 * Flip the lowest bit of the last base64url character. When the input length
 * leaves unused low bits (length % 4 is 2 or 3) the result decodes — under a
 * lenient decoder — to the same bytes, but is a different, non-canonical
 * string. Lengths that are a multiple of 4 carry no spare bits.
 */
export function nonCanonicalBase64url(canonical: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = canonical[canonical.length - 1] ?? "";
  const value = alphabet.indexOf(last);
  if (value < 0) throw new Error("test helper: not base64url");
  const flipped = alphabet[value ^ 1] ?? "";
  return canonical.slice(0, -1) + flipped;
}

/**
 * Lenient base64url decode: no canonical-form check. Test helper only —
 * proves a non-canonical variant carries the same bytes the strict decoder
 * must refuse.
 */
export function lenientBase64urlDecode(input: string): Uint8Array {
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** A handle that explodes on any statement: proves a path performs no D1 I/O. */
export function throwingDb(): D1Database {
  const fail = (): never => {
    throw new Error("D1 touched before signature checks passed");
  };
  return { prepare: fail, batch: fail, exec: fail } as unknown as D1Database;
}

/** Wrap a real handle and count top-level statements (`prepare`/`batch`/`exec`). */
export function countingDb(db: D1Database): { db: D1Database; calls: () => number } {
  let count = 0;
  const proxied = new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare" || prop === "batch" || prop === "exec") {
        return (...args: unknown[]) => {
          count += 1;
          const method = Reflect.get(target, prop) as (...a: unknown[]) => unknown;
          // Apply on the target: Miniflare handles reach internal slots
          // through `this`, which the proxy cannot provide.
          return method.apply(target, args);
        };
      }
      const value = Reflect.get(target, prop);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: proxied, calls: () => count };
}
