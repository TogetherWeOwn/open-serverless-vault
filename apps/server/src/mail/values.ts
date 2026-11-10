// SPDX-License-Identifier: AGPL-3.0-or-later
/** Offline value classes. No issuance, lifetime policy or delivery authority. */
export type ValueKind =
  | "displayName"
  | "email"
  | "host"
  | "url"
  | "date"
  | "count"
  | "code"
  | "hint"
  | "device"
  | "action";

declare const mailValueBrand: unique symbol;
export type MailValue<K extends ValueKind> = Readonly<{
  kind: K;
  value: K extends "count" ? number : string;
  [mailValueBrand]: K;
}>;

function control(value: string): boolean {
  return [...value].some((character) => {
    const code = character.charCodeAt(0);
    return (code < 32 && ![9, 10, 13].includes(code)) || code === 127;
  });
}
const SINGLE_LINE = /[\r\n\u2028\u2029]/;

export function domainUrl(value: string): URL {
  try {
    const url = new URL(value);
    if (
      typeof value === "string" &&
      value.length <= 2048 &&
      !control(value) &&
      !SINGLE_LINE.test(value) &&
      url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash
    ) {
      return url;
    }
  } catch {
    // The URL parser's errors can contain the input; never forward them.
  }
  throw new Error("invalid-mail-input");
}

export function validValue(kind: ValueKind, value: unknown): boolean {
  if (kind === "count") return Number.isSafeInteger(value) && (value as number) > 0;
  if (typeof value !== "string" || value.length > 8192 || control(value)) return false;
  if (kind === "displayName" || kind === "hint") return true;
  if (!value || SINGLE_LINE.test(value)) return false;
  if (kind === "email") return /^[^\s<>@,;"\\]+@[^\s<>@,;"\\]+\.[^\s<>@,;"\\]+$/.test(value);
  if (kind === "code") return /^[0-9]{1,128}$/.test(value);
  if (kind === "device") return value === "browser" || value === "phone";
  // Catalogue example only; not a protected-action registry. EM-OI-12 remains pending.
  if (kind === "action") return value === "turn off your second step";
  if (kind === "date") {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) return false;
    const date = new Date(value);
    return Number.isFinite(date.getTime()) && date.toISOString() === value;
  }
  if (kind === "host") {
    const url = domainUrl(`https://${value}`);
    return url.host === value && url.pathname === "/";
  }
  if (kind === "url") {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password;
  }
  return false;
}

/** Deliberate conversion at the caller boundary, never a cast from a secret type. */
export function mailValue<K extends Exclude<ValueKind, "url">>(
  kind: K,
  value: K extends "count" ? number : string,
): MailValue<K> {
  try {
    if (validValue(kind, value)) return Object.freeze({ kind, value }) as MailValue<K>;
  } catch {
    // Do not propagate parsing errors, inputs or causes.
  }
  throw new Error("invalid-mail-input");
}

/** Encodes caller-supplied opaque placeholders; never generates a token or code. */
export function mailLink(
  domain: string,
  pathSegments: readonly string[],
  query: Readonly<Record<string, string>> = {},
): MailValue<"url"> {
  try {
    const url = domainUrl(domain);
    if (
      pathSegments.length === 0 ||
      pathSegments.some((part) => !part || part === "." || part === "..")
    ) {
      throw new Error();
    }
    url.pathname = `${url.pathname.replace(/\/$/, "")}/${pathSegments.map(encodeURIComponent).join("/")}`;
    for (const [key, value] of Object.entries(query)) url.searchParams.set(key, value);
    const value = url.href;
    if (validValue("url", value)) return Object.freeze({ kind: "url", value }) as MailValue<"url">;
  } catch {
    // Static failure only, including malformed Unicode and URL parser failures.
  }
  throw new Error("invalid-mail-input");
}
