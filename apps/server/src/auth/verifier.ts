// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Access-token verification (A3 §4.1): one token kind per route.
 *
 * Order inside the CPU-only step (R6 §6.1 step 3): strict JWT parse, pinned
 * header checks, full claim checks, then the key lookup (at most a bounded
 * verify-set refresh), then the signature — all before any session D1
 * read. A forged, expired or cross-kind token with a warm verify cache
 * therefore causes zero D1 reads. The only D1 read on the accept path is
 * the rule-1 check on the primary: user exists and enabled, device row
 * present, stamp matches or a valid stamp-exception row matches. Any
 * failure is a 401 with no detail (E7).
 */
import { parseJwt, verifyRs256 } from "../crypto/jwt";
import { readRule1Context, readStampException } from "../db/read";
import { getVerifyKeys, refreshVerifyKeysForUnknownKid } from "./keys";

/** Token-kind audience for user access tokens (A3 §4.1 "Claims added by OSV"). */
export const ACCESS_TOKEN_AUDIENCE = "osv-access";
/** `iss` is `<request origin>|login` (A3 §4.1 token-kinds table). */
export const ISSUER_LOGIN_SUFFIX = "|login";
/**
 * Server-key `kid` shape, per the `server_keys` column rule (16 lowercase
 * hex chars). Malformed `kid`s are rejected with the other header checks —
 * CPU-only, before any key lookup — so hostile strings (`../`, quotes,
 * NUL) can never reach a D1 read.
 */
const SERVER_KID_RE = /^[0-9a-f]{16}$/;
/** `exp`/`nbf` leeway in seconds (parity, A3 §4.1). */
export const CLAIM_LEEWAY_SEC = 30;

/** Authenticated request context for downstream handlers. */
export interface AuthContext {
  userId: string;
  deviceId: string;
  email: string;
  name: string | null;
  /** The presented (and accepted) security stamp. */
  stamp: string;
  scope: string[];
  clientId: string;
}

export interface VerifyAccessTokenOptions {
  database: D1Database;
  token: string;
  /** Request origin, e.g. `https://vault.example.com`. */
  origin: string;
  nowSec: number;
  /** Exact route name for the stamp-exception match. */
  route: string;
}

export type VerifyAccessTokenResult = { ok: true; context: AuthContext } | { ok: false };

function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function finiteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function stringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((el) => typeof el === "string");
}

interface CheckedClaims {
  sub: string;
  device: string;
  sstamp: string;
  name: string;
  email: string;
  clientId: string;
  scope: string[];
}

/**
 * Header pinning plus the full claim type/shape contract. Returns the
 * fields the rule-1 check needs, or null. Pure CPU: no I/O of any kind.
 */
function checkHeaderAndClaims(
  token: string,
  origin: string,
  nowSec: number,
): (CheckedClaims & { kid: string; signingInput: string; signature: Uint8Array }) | null {
  let parsed: ReturnType<typeof parseJwt>;
  try {
    parsed = parseJwt(token);
  } catch {
    return null;
  }
  const { header, payload } = parsed;
  // Pinned RS256: the header `alg` is checked, never negotiated. `jwk`/`jku`
  // embedding is rejected outright (AN-JWT-02).
  if (header.alg !== "RS256") return null;
  if (typeof header.kid !== "string" || !SERVER_KID_RE.test(header.kid)) return null;
  if ("jwk" in header || "jku" in header) return null;
  if (header.typ !== undefined && header.typ !== "JWT") return null;

  if (!finiteNumber(payload.nbf) || !finiteNumber(payload.exp)) return null;
  if (payload.iss !== `${origin}${ISSUER_LOGIN_SUFFIX}`) return null;
  if (payload.aud !== ACCESS_TOKEN_AUDIENCE) return null;
  if (!nonEmptyString(payload.sub)) return null;
  if (payload.premium !== true) return null;
  if (!nonEmptyString(payload.name)) return null;
  if (!nonEmptyString(payload.email)) return null;
  if (typeof payload.email_verified !== "boolean") return null;
  if (!nonEmptyString(payload.sstamp)) return null;
  if (!nonEmptyString(payload.device)) return null;
  if (!nonEmptyString(payload.devicetype)) return null;
  if (!nonEmptyString(payload.client_id)) return null;
  if (!stringArray(payload.scope)) return null;
  if (!Array.isArray(payload.amr) || payload.amr.length !== 1 || payload.amr[0] !== "Application") {
    return null;
  }
  if (!finiteNumber(payload.iat)) return null;
  if (!nonEmptyString(payload.jti)) return null;

  if (nowSec > payload.exp + CLAIM_LEEWAY_SEC) return null;
  if (nowSec < payload.nbf - CLAIM_LEEWAY_SEC) return null;

  return {
    kid: header.kid,
    signingInput: parsed.signingInput,
    signature: parsed.signature,
    sub: payload.sub,
    device: payload.device,
    sstamp: payload.sstamp,
    name: payload.name,
    email: payload.email,
    clientId: payload.client_id,
    scope: payload.scope,
  };
}

/**
 * Verify one access token for one route. Every rejection — syntax, header,
 * claims, unknown key, bad signature, rule-1 — is `{ ok: false }`; the
 * caller answers a detail-free 401.
 */
export async function verifyAccessToken(
  options: VerifyAccessTokenOptions,
): Promise<VerifyAccessTokenResult> {
  const { database, token, origin, nowSec, route } = options;
  const checked = checkHeaderAndClaims(token, origin, nowSec);
  if (!checked) return { ok: false };

  const nowMs = nowSec * 1000;
  const cached = await getVerifyKeys(database, nowMs);
  const publicKey =
    cached.get(checked.kid) ?? (await refreshVerifyKeysForUnknownKid(database, checked.kid, nowMs));
  if (!publicKey) return { ok: false };
  if (!(await verifyRs256(publicKey, checked.signingInput, checked.signature))) {
    return { ok: false };
  }

  // Rule 1 on the D1 primary: no read replicas, no cache.
  const rule1 = await readRule1Context(database, checked.sub, checked.device);
  if (rule1 === null || !rule1.enabled || !rule1.deviceFound) return { ok: false };
  if (rule1.stamp !== checked.sstamp) {
    const excused = await readStampException(
      database,
      checked.sub,
      checked.sstamp,
      nowMs * 1000,
      route,
    );
    if (!excused) return { ok: false };
  }
  return {
    ok: true,
    context: {
      userId: checked.sub,
      deviceId: checked.device,
      email: checked.email,
      name: checked.name,
      stamp: checked.sstamp,
      scope: checked.scope,
      clientId: checked.clientId,
    },
  };
}
