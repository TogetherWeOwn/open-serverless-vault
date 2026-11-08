// SPDX-License-Identifier: AGPL-3.0-or-later
/** Offline Access assertion policy. No runtime caller or reusable authority is exported. */
import { base64urlDecode, importRsaPublicKey, parseJwt, verifyRs256 } from "../crypto/jwt";

export type AccessVerificationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason:
        | "assertion_rejected"
        | "config_invalid"
        | "trust_unavailable"
        | "clock_invalid";
    };

const MAX_SECOND = 253402300799;
const MAX_LIFETIME = 86400;
const SKEW = 60;
const VISIBLE_ASCII = /^[\x21-\x7e]+$/;
const IDENTIFIER = /^[A-Za-z0-9_-]{1,64}$/;
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function second(value: unknown): value is number {
  return (
    typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= MAX_SECOND
  );
}

function boundedText(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length <= max && VISIBLE_ASCII.test(value);
}

function issuer(value: unknown): value is string {
  if (!boundedText(value, 512) || !value.startsWith("https://")) return false;
  const host = value.slice(8);
  if (
    host.length > 253 ||
    !host.split(".").every((label) => DNS_LABEL.test(label)) ||
    /^\d+\.\d+\.\d+\.\d+$/.test(host)
  ) {
    return false;
  }
  // URL canonicalisation catches alternate IPv4 spellings and noncanonical origins.
  return new URL(value).origin === value;
}

/** Snapshot own data properties only; hostile accessors never become policy callbacks. */
function record(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const result: Record<string, unknown> = Object.create(null);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string") return null;
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) return null;
    result[key] = descriptor.value;
  }
  return result;
}

function exact(value: Record<string, unknown>, names: readonly string[]): boolean {
  return (
    Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name))
  );
}

interface TrustedKey {
  readonly kid: string;
  readonly jwk: JsonWebKey;
  readonly bytes: number;
}

interface TrustedBundle {
  readonly issuer: string;
  readonly keys: readonly TrustedKey[];
}

function bundle(raw: unknown, now: number): TrustedBundle | null {
  if (typeof raw !== "string" || raw.length > 32768) return null;
  if (new TextEncoder().encode(raw).length > 32768) return null;
  const envelope = record(JSON.parse(raw));
  if (
    !envelope ||
    !exact(envelope, ["version", "revision", "issuer", "issuedAt", "expiresAt", "keys"]) ||
    envelope.version !== 1 ||
    typeof envelope.revision !== "string" ||
    !IDENTIFIER.test(envelope.revision) ||
    !issuer(envelope.issuer) ||
    !second(envelope.issuedAt) ||
    !second(envelope.expiresAt) ||
    envelope.issuedAt >= envelope.expiresAt ||
    envelope.expiresAt - envelope.issuedAt > MAX_LIFETIME ||
    now < envelope.issuedAt ||
    now >= envelope.expiresAt ||
    !Array.isArray(envelope.keys) ||
    envelope.keys.length < 1 ||
    envelope.keys.length > 4
  ) {
    return null;
  }
  const kids = new Set<string>();
  const materials = new Set<string>();
  const keys: TrustedKey[] = [];
  for (const candidate of envelope.keys) {
    const key = record(candidate);
    if (
      !key ||
      !exact(key, ["kid", "kty", "alg", "use", "key_ops", "n", "e"]) ||
      !boundedText(key.kid, 128) ||
      key.kty !== "RSA" ||
      key.alg !== "RS256" ||
      key.use !== "sig" ||
      !Array.isArray(key.key_ops) ||
      key.key_ops.length !== 1 ||
      key.key_ops[0] !== "verify" ||
      typeof key.n !== "string" ||
      key.e !== "AQAB"
    ) {
      return null;
    }
    const modulus = base64urlDecode(key.n);
    const exponent = base64urlDecode(key.e);
    const first = modulus[0];
    if (!first || !exponent[0]) return null;
    const bits = (modulus.length - 1) * 8 + (32 - Math.clz32(first));
    if (bits < 2048 || bits > 4096 || kids.has(key.kid) || materials.has(key.n)) return null;
    kids.add(key.kid);
    materials.add(key.n);
    keys.push({
      kid: key.kid,
      jwk: { kty: "RSA", alg: "RS256", use: "sig", key_ops: ["verify"], n: key.n, e: key.e },
      bytes: modulus.length,
    });
  }
  return { issuer: envelope.issuer, keys };
}

function audience(value: unknown, expected: string): boolean {
  if (typeof value === "string") return value === expected;
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= 16 &&
    value.every((item) => boundedText(item, 256)) &&
    new Set(value).size === value.length &&
    value.includes(expected)
  );
}

export async function verifyAccessAssertion(input: {
  readonly assertion: unknown;
  readonly config: unknown;
  readonly trustBundle: unknown;
  readonly nowSec: unknown;
}): Promise<AccessVerificationResult> {
  let now: unknown;
  try {
    now = input.nowSec;
    if (!second(now)) return { ok: false, reason: "clock_invalid" };
  } catch {
    return { ok: false, reason: "clock_invalid" };
  }

  let config: Record<string, unknown> | null;
  try {
    config = record(input.config);
    if (
      !config ||
      !exact(config, ["issuer", "audience"]) ||
      !issuer(config.issuer) ||
      !boundedText(config.audience, 256)
    ) {
      return { ok: false, reason: "config_invalid" };
    }
  } catch {
    return { ok: false, reason: "config_invalid" };
  }

  try {
    const trust = bundle(input.trustBundle, now);
    if (!trust) return { ok: false, reason: "trust_unavailable" };
    // Validate and import the complete set before issuer binding or token selection.
    const prepared = [];
    for (const key of trust.keys) {
      prepared.push({ ...key, publicKey: await importRsaPublicKey(key.jwk) });
    }
    if (trust.issuer !== config.issuer) return { ok: false, reason: "config_invalid" };

    try {
      const token = input.assertion;
      if (typeof token !== "string" || token.length === 0 || token.length > 8192) {
        return { ok: false, reason: "assertion_rejected" };
      }
      const parts = token.split(".");
      if (parts.length !== 3) return { ok: false, reason: "assertion_rejected" };
      // parseJwt deliberately has a nonfatal decoder; Access requires fatal UTF-8 first.
      for (const segment of parts.slice(0, 2)) {
        new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
          base64urlDecode(segment),
        );
      }
      const parsed = parseJwt(token);
      const { header, payload } = parsed;
      if (
        header.alg !== "RS256" ||
        !boundedText(header.kid, 128) ||
        (Object.hasOwn(header, "typ") && header.typ !== "JWT") ||
        ["crit", "b64", "jwk", "jku", "x5u", "x5c"].some((name) => Object.hasOwn(header, name))
      ) {
        return { ok: false, reason: "assertion_rejected" };
      }
      const key = prepared.find((candidate) => candidate.kid === header.kid);
      if (
        !key ||
        parsed.signature.length !== key.bytes ||
        !(await verifyRs256(key.publicKey, parsed.signingInput, parsed.signature))
      ) {
        return { ok: false, reason: "assertion_rejected" };
      }
      const { iat, exp, nbf } = payload;
      if (
        payload.iss !== config.issuer ||
        !audience(payload.aud, config.audience as string) ||
        !second(iat) ||
        !second(exp) ||
        iat >= exp ||
        exp - iat > MAX_LIFETIME ||
        iat > now + SKEW ||
        now >= exp + SKEW ||
        (Object.hasOwn(payload, "nbf") && (!second(nbf) || nbf >= exp || nbf > now + SKEW))
      ) {
        return { ok: false, reason: "assertion_rejected" };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: "assertion_rejected" };
    }
  } catch {
    return { ok: false, reason: "trust_unavailable" };
  }
}
