// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Response normalizer for the differential run. It removes what legitimately differs
 * between two servers answering the same request (clock values, header order and
 * spacing) and keeps everything a client could depend on, including timestamp *format*.
 */
import type { Captured, Compare } from "./types.ts";

/** RFC 3339 UTC with exactly six fractional digits and `Z` (the baseline's format). */
export const RFC3339_MICRO_Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const ISO_LIKE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/;

/** Headers compared on every case unless the case says otherwise. */
export const DEFAULT_HEADERS = [
  "content-type",
  "x-content-type-options",
  "referrer-policy",
  "x-robots-tag",
  "x-frame-options",
  "cross-origin-resource-policy",
];

/** Replaces a clock value by a token that still records its format. */
export function normalizeScalar(value: unknown): unknown {
  if (typeof value !== "string") return value;
  if (RFC3339_MICRO_Z.test(value)) return "<timestamp:rfc3339-micro-z>";
  if (ISO_LIKE.test(value)) return "<timestamp:other-format>";
  return value;
}

function typeToken(value: unknown): string {
  if (value === null) return "<type:null>";
  if (Array.isArray(value)) return "<type:array>";
  return `<type:${typeof value}>`;
}

/**
 * Normalizes a JSON value: object keys sorted, timestamps tokenized, and the values at
 * `typeOnly` paths replaced by their JSON type. The root path is `""`.
 */
export function normalizeJson(
  value: unknown,
  typeOnly: readonly string[] = [],
  path = "",
): unknown {
  if (typeOnly.includes(path)) return typeToken(value);
  if (Array.isArray(value)) {
    return value.map((v, i) => normalizeJson(v, typeOnly, join(path, String(i))));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = normalizeJson((value as Record<string, unknown>)[key], typeOnly, join(path, key));
    }
    return out;
  }
  return normalizeScalar(value);
}

export function join(path: string, key: string): string {
  return path === "" ? key : `${path}.${key}`;
}

/** Normalizes one header value so formatting-only differences disappear. */
export function normalizeHeader(name: string, value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const v = value.trim();
  switch (name) {
    case "content-type":
      return v.toLowerCase().replace(/\s*;\s*/g, ";");
    case "cache-control":
    case "vary":
    case "access-control-allow-methods":
    case "access-control-allow-headers":
      return v
        .toLowerCase()
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .sort()
        .join(", ");
    case "x-robots-tag":
    case "x-frame-options":
    case "referrer-policy":
    case "cross-origin-resource-policy":
    case "x-content-type-options":
      return v.toLowerCase().replace(/\s*,\s*/g, ", ");
    case "expires":
    case "date":
    case "last-modified":
      return "<http-date>";
    default:
      return v;
  }
}

export interface Normalized {
  status: number;
  headers: Record<string, string | undefined>;
  body: unknown;
}

/** Applies a case's comparison rules to one captured response. */
export function normalize(res: Captured, compare: Compare): Normalized {
  const names = [...new Set([...DEFAULT_HEADERS, ...(compare.headers ?? [])])].sort();
  const headers: Record<string, string | undefined> = {};
  for (const name of names) headers[name] = normalizeHeader(name, res.headers[name]);
  let body: unknown;
  switch (compare.body) {
    case "json":
      body =
        res.json === undefined
          ? { "<non-json-body>": res.text }
          : normalizeJson(res.json, compare.typeOnly);
      break;
    case "text":
      body = res.text.trim();
      break;
    case "none":
      body = "<not compared>";
      break;
  }
  return { status: res.status, headers, body };
}
