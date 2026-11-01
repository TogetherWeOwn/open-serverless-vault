// SPDX-License-Identifier: AGPL-3.0-or-later
import type { Captured, CaseRequest } from "./types.ts";

const TIMEOUT_MS = 10_000;

/** Sends one request and captures the response without following redirects. */
export async function send(base: string, req: CaseRequest): Promise<Captured> {
  const headers: Record<string, string> = { ...req.headers };
  const init: RequestInit = {
    method: req.method,
    redirect: "manual",
    signal: AbortSignal.timeout(TIMEOUT_MS),
  };
  if (req.json !== undefined) {
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(req.json);
  }
  const url = req.fromOrigin ? new URL(base).origin + req.path : base + req.path;
  const res = await fetch(url, { ...init, headers });
  return capture(res);
}

export async function capture(res: Response): Promise<Captured> {
  const headers: Record<string, string> = {};
  res.headers.forEach((value, name) => {
    headers[name.toLowerCase()] = value;
  });
  const text = await res.text();
  let json: unknown;
  if (text.length > 0 && /json/i.test(headers["content-type"] ?? "")) {
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
  }
  return { status: res.status, headers, text, json };
}

/** Polls `url` until it answers 2xx (or anything at all, with `anyStatus`) or the deadline passes. */
export async function waitFor(url: string, timeoutMs = 60_000, anyStatus = false): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2_000) });
      await res.body?.cancel();
      if (res.ok || anyStatus) return;
      last = `HTTP ${res.status}`;
    } catch (err) {
      last = String(err);
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${url} did not come up within ${timeoutMs} ms (${last})`);
}
