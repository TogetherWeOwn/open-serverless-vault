// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Server key set: wrap roots, the `server_keys` signing set and the
 * verification cache (ADR-008 §§8.2–8.4.1).
 *
 * This is the one module that touches server-secret cryptography: HKDF
 * sub-key derivation under the `JWT_KEY_WRAP` root and AES-256-GCM wrap /
 * unwrap of signing-key private halves. No user, org, cipher, attachment
 * or Send key material ever passes through here — the reviewed exception
 * for the no-decrypt-path rule is recorded in
 * `scripts/arch-allowlist.json`. Only `auth/` (verifier, and the M2 grant
 * issuers later) imports this module.
 */
import { base64urlDecode, base64urlEncode, importRsaPublicKey } from "../crypto/jwt";
import {
  dbFromEnv,
  readServerKeyPrivate,
  readServerKeySet,
  type StoredServerKey,
} from "../db/read";
import { insertServerKey, rollServerKey, type ServerKeyInsert } from "../db/write-server-keys";
import type { Env } from "../env";

/** Pinned signing algorithm: the verifier pins this and ignores header `alg`. */
export const SERVER_KEY_ALG = "RS256";
/** HKDF info label for the JWT wrap sub-key (ADR-008 §8.3). */
export const WRAP_LABEL = "jwt-key-wrap:aead:v1";
/** Ciphertext envelope version (`v1.<kid>.<base64url(...)>`). */
export const WRAP_VERSION = "v1";
/** Longest JWT lifetime (7,200 s) + 30 s leeway + 300 s margin (ADR-008 F4). */
export const JWT_VERIFY_GRACE_SEC = 7200 + 30 + 300;
/** Mixed-version settle window after a secret change (ADR-008 §8.2). */
export const KEY_SETTLE_WINDOW_SEC = 600;
/** Maximum age of the per-isolate verify set (ADR-008 §8.4.1 F2). */
export const VERIFY_SET_CACHE_TTL_MS = 60_000;
/** Minimum gap between unknown-`kid` early refreshes on one isolate. */
export const UNKNOWN_KID_REFRESH_GAP_MS = 60_000;
/**
 * Retry backoff after a *failed* early refresh. A failure must not consume
 * the 60 s budget (valid tokens for a rotated key would 401 until the TTL
 * lapses), but immediate retry would turn every unknown `kid` into a D1
 * read for the whole outage, so failures keep most of the budget.
 */
export const EARLY_REFRESH_RETRY_MS = 5_000;
/** RSA-2048 per the signing-key inventory row. */
const SIGNING_KEY_BITS = 2048;
/** `Retry-After` for signing paths inside the settle window. */
const SETTLE_RETRY_AFTER_SEC = 30;

/**
 * The single bridge from the Worker env to the D1 primary for `auth/`.
 * Forwards to the one site that reads the binding (`db/read.dbFromEnv`)
 * so `http/` never names it.
 */
export function resolveDatabase(env: Env): D1Database {
  return dbFromEnv(env);
}

/** A parsed `JWT_KEY_WRAP`-style root: `<kid>.<key>`. */
export interface WrapRoot {
  kid: string;
  key: Uint8Array;
}

/** The configured root is missing, malformed or a published sample. */
export class WrapConfigError extends Error {
  override name = "WrapConfigError";
}

/** A stored ciphertext cannot be opened under the current root. */
export class KeyUnwrapError extends Error {
  override name = "KeyUnwrapError";
}

const WRAP_ROOT_RE = /^([a-z0-9]{8})\.([A-Za-z0-9_-]{43})$/;
/**
 * Deliberately malformed example values from deploy docs (ADR-008 F3):
 * accepting one could never produce a working install, so refuse them by
 * name even if a future sample ever matched the shape.
 */
const PUBLISHED_SAMPLES = new Set(["generate-with-README-command"]);

/**
 * Parse and validate a wrap root. Refuses anything that is not exactly
 * `<8-char kid>.<43-char base64url>` and any published sample value.
 */
export function parseWrapRoot(value: string | undefined): WrapRoot {
  if (typeof value !== "string" || PUBLISHED_SAMPLES.has(value)) {
    throw new WrapConfigError("malformed wrap root");
  }
  const [, kid, encoded] = WRAP_ROOT_RE.exec(value) ?? [];
  if (typeof kid !== "string" || typeof encoded !== "string") {
    throw new WrapConfigError("malformed wrap root");
  }
  let key: Uint8Array;
  try {
    key = base64urlDecode(encoded);
  } catch {
    throw new WrapConfigError("malformed wrap root");
  }
  if (key.length !== 32) throw new WrapConfigError("malformed wrap root");
  return { kid, key };
}

const ZERO_SALT = new Uint8Array(32);
/** Derived once per isolate for each (root `kid`, label) pair. */
const subkeyCache = new Map<string, Promise<CryptoKey>>();

/** HKDF-SHA256 sub-key (32 zero-byte salt, info = label). */
export function deriveWrapSubkey(root: WrapRoot, label: string): Promise<CryptoKey> {
  const cacheKey = `${root.kid}\0${label}`;
  let cached = subkeyCache.get(cacheKey);
  if (!cached) {
    cached = (async () => {
      const ikm = await crypto.subtle.importKey("raw", root.key, "HKDF", false, ["deriveKey"]);
      return crypto.subtle.deriveKey(
        {
          name: "HKDF",
          salt: ZERO_SALT,
          info: new TextEncoder().encode(label),
          hash: "SHA-256",
        },
        ikm,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
    })();
    subkeyCache.set(cacheKey, cached);
  }
  return cached;
}

/** Test hook: drop every derived sub-key (rotation tests). */
export function clearSubkeyCache(): void {
  subkeyCache.clear();
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** AAD = label ‖ 0x00 ‖ each context field length-prefixed (ADR-008 §8.3). */
export function buildWrapAad(label: string, context: string[]): Uint8Array {
  const encoder = new TextEncoder();
  const parts: Uint8Array[] = [encoder.encode(label), new Uint8Array([0])];
  for (const field of context) {
    const fieldBytes = encoder.encode(field);
    // Lengths are 16-bit: refuse to wrap an ambiguous prefix rather than
    // silently truncate it. Signing `kid`s are 16 chars, so this never
    // fires today; it pins the invariant for future AAD fields.
    if (fieldBytes.length > 0xffff) throw new Error("wrap aad field too large");
    const len = new Uint8Array(2);
    new DataView(len.buffer).setUint16(0, fieldBytes.length);
    parts.push(len, fieldBytes);
  }
  return concat(parts);
}

/**
 * Wrap a PKCS#8 signing-key private half: AES-256-GCM under the wrap
 * sub-key, random 96-bit nonce, AAD bound to the signing-key `kid`.
 */
export async function wrapServerPrivateKey(
  root: WrapRoot,
  signingKid: string,
  pkcs8: Uint8Array,
): Promise<string> {
  const subkey = await deriveWrapSubkey(root, WRAP_LABEL);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: buildWrapAad(WRAP_LABEL, [signingKid]),
      },
      subkey,
      pkcs8,
    ),
  );
  return `${WRAP_VERSION}.${root.kid}.${base64urlEncode(concat([nonce, sealed]))}`;
}

/**
 * Open a `server_keys.private_wrapped` ciphertext. Fails closed: any shape,
 * `kid` or authentication failure is a `KeyUnwrapError`, never a skip.
 */
export async function unwrapServerPrivateKey(
  root: WrapRoot,
  signingKid: string,
  ciphertext: string,
): Promise<Uint8Array> {
  const parts = ciphertext.split(".");
  if (parts.length !== 3 || parts[0] !== WRAP_VERSION || parts[1] !== root.kid) {
    throw new KeyUnwrapError("wrap mismatch");
  }
  let payload: Uint8Array;
  try {
    payload = base64urlDecode(parts[2] ?? "");
  } catch {
    throw new KeyUnwrapError("bad wrap encoding");
  }
  // 12-byte nonce plus at least the 16-byte GCM tag.
  if (payload.length < 12 + 16) throw new KeyUnwrapError("bad wrap encoding");
  const subkey = await deriveWrapSubkey(root, WRAP_LABEL);
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: payload.slice(0, 12),
        additionalData: buildWrapAad(WRAP_LABEL, [signingKid]),
      },
      subkey,
      payload.slice(12),
    );
    return new Uint8Array(plain);
  } catch {
    throw new KeyUnwrapError("unwrap failed");
  }
}

/** 16 lowercase hex characters (8 random bytes), per the `kid` column rule. */
export function newSigningKid(): string {
  return [...crypto.getRandomValues(new Uint8Array(8))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

interface FreshSigningKey {
  insert: ServerKeyInsert;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

/** Generate an RS256 signing pair and wrap its private half under the root. */
async function buildFreshSigningKey(root: WrapRoot, nowUs: number): Promise<FreshSigningKey> {
  const kid = newSigningKid();
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: SIGNING_KEY_BITS,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer,
  );
  const insert: ServerKeyInsert = {
    kid,
    alg: SERVER_KEY_ALG,
    publicJwk: JSON.stringify({ kty: publicJwk.kty, n: publicJwk.n, e: publicJwk.e }),
    privateWrapped: await wrapServerPrivateKey(root, kid, pkcs8),
    wrapKid: root.kid,
    createdAt: nowUs,
  };
  const [publicKey, privateKey] = await Promise.all([
    importRsaPublicKey(publicJwk),
    crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
      "sign",
    ]),
  ]);
  return { insert, publicKey, privateKey };
}

/** A usable signing key: both halves as `CryptoKey`s. */
export interface ActiveSigningKey {
  kid: string;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

export type ActiveKeyOutcome =
  | { status: "ok"; key: ActiveSigningKey }
  | { status: "settle"; retryAfterSec: typeof SETTLE_RETRY_AFTER_SEC };

function findActive(rows: StoredServerKey[]): StoredServerKey | null {
  return (
    rows.find((r) => r.alg === SERVER_KEY_ALG && r.retiredAt === null && r.revokedAt === null) ??
    null
  );
}

type ActiveUse = ActiveKeyOutcome | { status: "retry" };

/**
 * Try the active row under the current root: re-read its wrapped half (it
 * may have changed since the set read) and open it. Anything unexpected —
 * row gone, `wrap_kid` changed under us, lost roll race — is a `retry`,
 * and the caller re-reads; only the settle window and success escape.
 */
async function useActiveKey(
  database: D1Database,
  root: WrapRoot,
  active: StoredServerKey,
  nowUs: number,
): Promise<ActiveUse> {
  if (active.wrapKid !== root.kid) return rollIfSettled(database, root, active, nowUs);
  // Re-read the wrapped half: the row may have changed since the set read.
  let stored: { privateWrapped: string; wrapKid: string } | null;
  try {
    stored = await readServerKeyPrivate(database, active.kid);
  } catch {
    return { status: "retry" };
  }
  if (stored === null || stored.wrapKid !== root.kid) return { status: "retry" };
  let pkcs8: Uint8Array;
  try {
    pkcs8 = await unwrapServerPrivateKey(root, active.kid, stored.privateWrapped);
  } catch (error) {
    if (error instanceof KeyUnwrapError) return rollIfSettled(database, root, active, nowUs);
    throw error;
  }
  const [publicKey, privateKey] = await Promise.all([
    importRsaPublicKey(JSON.parse(active.publicJwk)),
    crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
      "sign",
    ]),
  ]);
  return { status: "ok", key: { kid: active.kid, publicKey, privateKey } };
}

/**
 * The roll rule (ADR-008 §8.4.1): inside `now − created_at < window` do not
 * roll — signing callers back off with 503 while verification continues
 * from the public halves. After the window, one guarded retire-plus-insert
 * batch; a lost race re-reads instead of retrying blindly.
 */
async function rollIfSettled(
  database: D1Database,
  root: WrapRoot,
  active: StoredServerKey,
  nowUs: number,
): Promise<ActiveUse> {
  if (nowUs - active.createdAt < KEY_SETTLE_WINDOW_SEC * 1_000_000) {
    return { status: "settle", retryAfterSec: SETTLE_RETRY_AFTER_SEC };
  }
  const fresh = await buildFreshSigningKey(root, nowUs);
  const outcome = await rollServerKey(database, active.kid, fresh.insert, nowUs);
  if (outcome === "lost-race") return { status: "retry" };
  return {
    status: "ok",
    key: { kid: fresh.insert.kid, publicKey: fresh.publicKey, privateKey: fresh.privateKey },
  };
}

/**
 * Ensure a usable signing key under the configured wrap root: generate
 * lazily on first need (losing racers re-read the winner), roll after the
 * settle window when the active key no longer opens. Throws
 * `WrapConfigError` for a misconfigured root (500-class, never a 401).
 * Signing paths only — verification never needs the private half.
 */
export async function ensureActiveKey(
  database: D1Database,
  wrapRootValue: string | undefined,
  nowUs: number,
): Promise<ActiveKeyOutcome> {
  const root = parseWrapRoot(wrapRootValue);
  for (let attempt = 0; attempt < 3; attempt++) {
    const active = findActive(await readServerKeySet(database));
    if (active === null) {
      const fresh = await buildFreshSigningKey(root, nowUs);
      const won = await insertServerKey(database, fresh.insert);
      if (won !== null) {
        return {
          status: "ok",
          key: { kid: fresh.insert.kid, publicKey: fresh.publicKey, privateKey: fresh.privateKey },
        };
      }
      continue;
    }
    const use = await useActiveKey(database, root, active, nowUs);
    if (use.status !== "retry") return use;
  }
  // State churned under every attempt: back off rather than spin.
  return { status: "settle", retryAfterSec: SETTLE_RETRY_AFTER_SEC };
}

interface VerifySet {
  keys: Map<string, CryptoKey>;
  fetchedAtMs: number;
  lastEarlyRefreshMs: number;
}

let VERIFY_SET: VerifySet | null = null;

/**
 * The one in-flight `server_keys` read, shared by the TTL reload and the
 * unknown-`kid` early refresh. Concurrent requests join the same promise
 * instead of each starting their own D1 read, and committing only this
 * shared result means loads can never finish out of order.
 */
let verifyLoad: Promise<{ keys: Map<string, CryptoKey>; fetchedAtMs: number }> | null = null;

function sharedLoadVerifySet(
  database: D1Database,
  nowMs: number,
): Promise<{ keys: Map<string, CryptoKey>; fetchedAtMs: number }> {
  const inflight = verifyLoad;
  if (inflight) return inflight;
  const load = loadVerifySet(database, nowMs).then((keys) => ({ keys, fetchedAtMs: nowMs }));
  verifyLoad = load;
  // Free the slot once settled; callers already hold the promise, so a
  // later refresh can start a new load without stranding them.
  const current = load;
  const release = (): void => {
    if (verifyLoad === current) verifyLoad = null;
  };
  void load.then(release, release);
  return load;
}

/** Test hook: drop the cached verify set. */
export function clearVerifySetCache(): void {
  VERIFY_SET = null;
  verifyLoad = null;
}

function verifyCutoffUs(nowMs: number): number {
  return nowMs * 1000 - JWT_VERIFY_GRACE_SEC * 1_000_000;
}

/**
 * Bit length of an RSA modulus JWK parameter (`n`, base64url big-endian).
 * Null when the parameter is missing or not valid base64url.
 */
function rsaModulusBits(jwk: JsonWebKey): number | null {
  if (typeof jwk.n !== "string") return null;
  let raw: Uint8Array;
  try {
    raw = base64urlDecode(jwk.n);
  } catch {
    return null;
  }
  let leading = 0;
  while (leading < raw.length && raw[leading] === 0) leading++;
  if (leading === raw.length) return 0;
  const first = raw[leading] ?? 0;
  return (raw.length - leading) * 8 - (Math.clz32(first) - 24);
}

/**
 * Keys that still verify: never revoked, and retired no earlier than the
 * grace. Malformed rows are skipped, never fatal — a bad row cannot take
 * down verification for the healthy keys.
 */
async function loadVerifySet(database: D1Database, nowMs: number): Promise<Map<string, CryptoKey>> {
  const cutoff = verifyCutoffUs(nowMs);
  const keys = new Map<string, CryptoKey>();
  for (const row of await readServerKeySet(database)) {
    if (row.alg !== SERVER_KEY_ALG) continue;
    if (row.revokedAt !== null) continue;
    if (row.retiredAt !== null && row.retiredAt <= cutoff) continue;
    let jwk: JsonWebKey;
    try {
      jwk = JSON.parse(row.publicJwk) as JsonWebKey;
    } catch {
      continue;
    }
    // Defence in depth: rows are written only by the server, but the verify
    // set must only ever hold RSA keys with a modulus of at least 2,048
    // bits. Anything else is skipped, never imported.
    if (jwk.kty !== "RSA") continue;
    if ((rsaModulusBits(jwk) ?? 0) < 2048) continue;
    try {
      keys.set(row.kid, await importRsaPublicKey(jwk));
    } catch {}
  }
  return keys;
}

/**
 * The per-isolate verify set, at most 60 s old. Steady-state admission
 * verifies from this cache and performs no D1 read for forged tokens.
 */
export async function getVerifyKeys(
  database: D1Database,
  nowMs: number,
): Promise<Map<string, CryptoKey>> {
  const cached = VERIFY_SET;
  if (cached && nowMs - cached.fetchedAtMs < VERIFY_SET_CACHE_TTL_MS) return cached.keys;
  // Join the in-flight load when one exists: N concurrent TTL reloads cost
  // one D1 read. The early-refresh slot is preserved (never re-anchored
  // here): a TTL reload must not consume the unknown-`kid` budget, so a
  // rotation that lands right after a reload is still picked up. Re-read
  // the slot after the await so a concurrent early refresh's claim survives.
  const loaded = await sharedLoadVerifySet(database, nowMs);
  const latest = VERIFY_SET;
  VERIFY_SET = {
    keys: loaded.keys,
    fetchedAtMs: loaded.fetchedAtMs,
    lastEarlyRefreshMs: latest?.lastEarlyRefreshMs ?? cached?.lastEarlyRefreshMs ?? 0,
  };
  return loaded.keys;
}

/**
 * Unknown-`kid` early refresh: at most one per isolate every 60 s, so
 * random `kid`s cannot turn the CPU-only admission step into D1 load.
 * A failed load keeps only a 5 s retry backoff instead of the 60 s claim,
 * so valid tokens for a rotated key recover promptly after a transient
 * D1 error without hammering D1 for a sustained outage. Concurrent
 * callers still join the one shared load either way.
 * Returns the key when the (possibly refreshed) set holds it.
 */
export async function refreshVerifyKeysForUnknownKid(
  database: D1Database,
  kid: string,
  nowMs: number,
): Promise<CryptoKey | null> {
  const cached = VERIFY_SET;
  if (
    cached &&
    nowMs - cached.lastEarlyRefreshMs < UNKNOWN_KID_REFRESH_GAP_MS &&
    nowMs - cached.fetchedAtMs < VERIFY_SET_CACHE_TTL_MS
  ) {
    return cached.keys.get(kid) ?? null;
  }
  // Claim the 60 s slot *before* awaiting so concurrent unknown `kid`s join
  // the single shared load instead of each starting their own D1 read. On a
  // cold isolate there is no row to mutate, so plant a placeholder carrying
  // the claim; its `fetchedAtMs` of 0 keeps it stale, so joiners still fall
  // through to the shared load below.
  const previousEarlyRefreshMs = cached?.lastEarlyRefreshMs ?? 0;
  if (cached) {
    cached.lastEarlyRefreshMs = nowMs;
  } else {
    VERIFY_SET = { keys: new Map(), fetchedAtMs: 0, lastEarlyRefreshMs: nowMs };
  }
  let loaded: { keys: Map<string, CryptoKey>; fetchedAtMs: number };
  try {
    loaded = await sharedLoadVerifySet(database, nowMs);
  } catch (error) {
    const latest = VERIFY_SET;
    if (latest) {
      latest.lastEarlyRefreshMs = Math.max(
        previousEarlyRefreshMs,
        nowMs - UNKNOWN_KID_REFRESH_GAP_MS + EARLY_REFRESH_RETRY_MS,
      );
    }
    throw error;
  }
  VERIFY_SET = { keys: loaded.keys, fetchedAtMs: loaded.fetchedAtMs, lastEarlyRefreshMs: nowMs };
  return loaded.keys.get(kid) ?? null;
}
