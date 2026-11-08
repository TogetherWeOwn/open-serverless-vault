// SPDX-License-Identifier: AGPL-3.0-or-later
import { PRODUCT } from "../../../../apps/server/src/product.ts";

export const OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL = "OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL";

type MockHibpRequest = { ok: true; request: Request } | { ok: false; reason: "request-refused" };

/** Inert tooling input only; the successful Request must never be a report payload. */
export function buildMockHibpRequest(input: unknown): MockHibpRequest {
  try {
    if (input === null || typeof input !== "object" || Array.isArray(input))
      return { ok: false, reason: "request-refused" };
    const keys = Reflect.ownKeys(input);
    if (keys.length !== 2 || !keys.includes("username") || !keys.includes("syntheticKey"))
      return { ok: false, reason: "request-refused" };
    const { username, syntheticKey } = input as Record<string, unknown>;
    if (
      syntheticKey !== OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL ||
      typeof username !== "string" ||
      username.length === 0 ||
      username.length > 1024 ||
      username === "." ||
      username === ".." ||
      [...username].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)
    )
      return { ok: false, reason: "request-refused" };

    // encodeURIComponent also rejects lone surrogates; do not normalize or decode first.
    const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(username)}?truncateResponse=false`;
    return {
      ok: true,
      request: new Request(url, {
        method: "GET",
        headers: {
          "hibp-api-key": OC4_SYNTHETIC_KEY_NOT_A_CREDENTIAL,
          "user-agent": `${PRODUCT.name} offline-contract`,
        },
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
      }),
    };
  } catch {
    // Never retain input, Request, URL or exception/cause in a diagnostic.
    return { ok: false, reason: "request-refused" };
  }
}
