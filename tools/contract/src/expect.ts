// SPDX-License-Identifier: AGPL-3.0-or-later
/** Small check builders. Each check has a stable name so a `DV-n` row can cite it. */
import { isDeepStrictEqual } from "node:util";
import type { Captured, Check } from "./types.ts";

const show = (v: unknown) => JSON.stringify(v);

/** Reads a dotted path (`a.b.0.c`) from a JSON value. The root path is `""`. */
export function at(value: unknown, path: string): unknown {
  if (path === "") return value;
  let cur: unknown = value;
  for (const key of path.split(".")) {
    if (cur === null || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}

export function has(value: unknown, path: string): boolean {
  const parts = path.split(".");
  const last = parts.pop() as string;
  const parent = at(value, parts.join("."));
  return parent !== null && typeof parent === "object" && Object.hasOwn(parent, last);
}

export const status = (want: number): Check => ({
  name: "status",
  test: (r) => (r.status === want ? undefined : `status ${r.status}, want ${want}`),
});

export const header = (name: string, want: string | RegExp): Check => ({
  name: `header:${name}`,
  test: (r) => {
    const got = r.headers[name];
    const ok = typeof want === "string" ? got === want : got !== undefined && want.test(got);
    return ok ? undefined : `header ${name} = ${show(got)}, want ${String(want)}`;
  },
});

export const noHeader = (name: string): Check => ({
  name: `header:${name}`,
  test: (r) =>
    r.headers[name] === undefined ? undefined : `header ${name} present: ${show(r.headers[name])}`,
});

export const jsonContentType: Check = header("content-type", /^application\/json\b/);

export const htmlContentType: Check = header("content-type", /^text\/html\b/);

export const isJson: Check = {
  name: "json",
  test: (r) =>
    r.json === undefined ? `body is not JSON: ${show(r.text.slice(0, 120))}` : undefined,
};

export const equals = (path: string, want: unknown): Check => ({
  name: `body.${path}`.replace(/\.$/, ""),
  test: (r) => {
    if (path !== "" && !has(r.json, path)) return `${path} is absent, want ${show(want)}`;
    const got = at(r.json, path);
    return isDeepStrictEqual(got, want)
      ? undefined
      : `${path || "body"} = ${show(got)}, want ${show(want)}`;
  },
});

export const absent = (path: string): Check => ({
  name: `body.${path}`,
  test: (r) => (has(r.json, path) ? `${path} is present, want absent` : undefined),
});

export const matches = (path: string, re: RegExp): Check => ({
  name: `body.${path}`.replace(/\.$/, ""),
  test: (r) => {
    const got = at(r.json, path);
    return typeof got === "string" && re.test(got)
      ? undefined
      : `${path || "body"} = ${show(got)}, want a string matching ${re}`;
  },
});

export const oneOf = (path: string, types: ("string" | "null")[]): Check => ({
  name: `body.${path}`,
  test: (r) => {
    if (!has(r.json, path)) return `${path} is absent`;
    const got = at(r.json, path);
    const t = got === null ? "null" : typeof got;
    return (types as string[]).includes(t)
      ? undefined
      : `${path} has type ${t}, want ${types.join("|")}`;
  },
});

export const emptyBody: Check = {
  name: "body",
  test: (r) => (r.text.length === 0 ? undefined : `body has ${r.text.length} bytes, want none`),
};

export const custom = (name: string, test: (r: Captured) => string | undefined): Check => ({
  name,
  test,
});
