// SPDX-License-Identifier: AGPL-3.0-or-later
/** Separate admin admission and bounded JSON decoding, without SQL or new proofs. */
import type { Env } from "../env";
import type { AdminConfigWriteAuthorization, AdminWriteContext } from "../services/admin-config";
import { type AdminSite, admitAdminConfigRequest } from "./admin-flows";
import { adminHeaders } from "./admin-guard";

// biome-ignore lint/suspicious/noExplicitAny: Hono context type varies by route.
type Ctx = any;
const MAX_BODY_BYTES = 16 * 1024;

function json(c: Ctx, value: unknown, status: number): Response {
  return c.json(value, status, { ...adminHeaders(), "X-Content-Type-Options": "nosniff" });
}

/** Bound actual stream bytes, including chunked requests or a false length header. */
async function readBody(request: Request): Promise<{ value: unknown } | { status: 400 | 413 }> {
  const reader = request.body?.getReader();
  if (!reader) return { status: 400 };
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel();
        return { status: 413 };
      }
      chunks.push(chunk.value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    // Workers does not expose fatal decoding. Reject any replacement/normalization
    // by requiring the decoded text to round-trip to the exact request bytes.
    const text = new TextDecoder().decode(bytes);
    const encoded = new TextEncoder().encode(text);
    if (encoded.length !== bytes.length || encoded.some((byte, index) => byte !== bytes[index]))
      return { status: 400 };
    return { value: JSON.parse(text) };
  } catch {
    return { status: 400 };
  } finally {
    reader.releaseLock();
  }
}

/** Keep the admitted identity private; every capture owns fresh session bytes. */
export function createConfigWriteAuthorization(
  context: AdminWriteContext,
): AdminConfigWriteAuthorization {
  const sessionIdHash = new Uint8Array(context.sessionIdHash);
  const ipPrefix = context.ipPrefix;
  return Object.freeze({
    admissionContext: Object.freeze({ ...context, sessionIdHash: new Uint8Array(sessionIdHash) }),
    captureCommitContext: () => ({
      sessionIdHash: new Uint8Array(sessionIdHash),
      ipPrefix,
      nowUs: Date.now() * 1000,
    }),
  });
}

export async function admitConfigSection(
  c: Ctx,
  env: Env,
  site: AdminSite | null,
  write: boolean,
): Promise<
  | Response
  | {
      context: AdminWriteContext;
      authorization: AdminConfigWriteAuthorization;
      section: string;
      input: unknown;
    }
> {
  try {
    const admission = await admitAdminConfigRequest(c, env, site, write);
    if (!admission.ok) return admission.response;
    let input: unknown;
    if (write) {
      const body = await readBody(c.req.raw);
      if ("status" in body)
        return json(c, { error: body.status === 413 ? "body_limit" : "bad_request" }, body.status);
      input = body.value;
    }
    const context: AdminWriteContext = {
      sessionIdHash: admission.sessionIdHash,
      nowUs: Date.now() * 1000,
      ipPrefix: admission.ipPrefix,
    };
    return {
      section: c.req.param("section"),
      input,
      context,
      authorization: createConfigWriteAuthorization(context),
    };
  } catch {
    return json(c, { error: "store_unavailable" }, 503);
  }
}
