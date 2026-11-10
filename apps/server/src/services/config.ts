// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Startup configuration for the client first-contact routes (R2 §F).
 *
 * Precedence is defaults < `config_overrides` rows < Worker vars: an absent
 * var falls back to a stored override, then the code default. Only `undefined`
 * means an absent source. `DOMAIN` has no default — unset or invalid fails
 * closed, never a guessed origin. Strict parsing everywhere: unknown values
 * are rejected, never coerced.
 *
 * `loadServerConfig` is the only entry the request path uses. It caches per
 * isolate keyed on the effective raw strings, so the unknown-flag warning
 * fires on (re)computation, not on every request. `validateConfig` runs the
 * same load but throws on unknown flags, for the admin panel's reuse: an
 * unknown flag logs a warning at startup and blocks saving.
 */
import { readConfigOverrides } from "../db/config";
import type { Env } from "../env";

/** Reported in `/api/config.version`: the client's feature-gating version. */
export const CONFIG_VERSION = "2026.6.0";

/** Always-on client flag (R2 §F F-CONFIG-01/02). */
export const FORCED_FEATURE_FLAG = "pm-19148-innovation-archive";

/**
 * Operator-settable client flags (R1 OD-5; names from the 1.37.4 allow-list).
 * Anything else in `EXPERIMENTAL_CLIENT_FEATURE_FLAGS` is dropped with a
 * warning at load and rejected by `validateConfig`.
 */
export const FEATURE_FLAG_ALLOW_LIST: readonly string[] = [
  "pm-5594-safari-account-switching",
  "pm-32413-multi-client-password-management",
  "ssh-agent-v2",
  "pm-30529-webauthn-related-origins",
  "pm-32009-new-item-types",
  "pm-34171-card-scanner",
  "enable-basic-auth-response",
  "undetermined-cipher-scenario-logic",
  "windows-native-credential-sync",
];

/** A config value failed validation. Handlers map this to a 500 (fail closed). */
export class ConfigError extends Error {
  override name = "ConfigError";
}

/** The effective startup configuration after precedence and validation. */
export interface ServerConfig {
  /** Full configured base (`https://host` plus path prefix, no trailing slash). */
  domain: string;
  /** Bare origin (`scheme://host[:port]`) for facet lists and CORS comparison. */
  origin: string;
  /** Path prefix taken from `DOMAIN` (`""` at the root, else one segment). */
  basePath: string;
  signupsAllowed: boolean;
  suppressOnboarding: boolean;
  /** Allow-listed flags plus the forced flag, sorted, deduplicated. */
  featureFlags: string[];
  serverVersion: string;
  gitHash: string;
}

export const VAR_NAMES = [
  "DOMAIN",
  "SIGNUPS_ALLOWED",
  "CLIENT_SUPPRESS_ONBOARDING",
  "EXPERIMENTAL_CLIENT_FEATURE_FLAGS",
  "SERVER_VERSION",
  "GIT_HASH",
] as const;

type VarName = (typeof VAR_NAMES)[number];

function configError(varName: string, reason: string): ConfigError {
  return new ConfigError(`invalid ${varName}: ${reason}`);
}

/**
 * Parse and validate `DOMAIN` (R2 §F, OQ-F-07): an absolute `http(s)` origin
 * with optionally one path segment. Returns the serving base and the path
 * prefix the Worker strips before routing. No default — callers fail closed.
 */
export function parseDomainVar(raw: unknown): { domain: string; origin: string; basePath: string } {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw configError("DOMAIN", "unset; configure an absolute http(s) origin");
  }
  const text = raw.trim();
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw configError("DOMAIN", "not a parseable absolute URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw configError("DOMAIN", "scheme must be http or https");
  }
  if (url.username !== "" || url.password !== "") {
    throw configError("DOMAIN", "must not carry credentials");
  }
  if (url.search !== "" || url.hash !== "") {
    throw configError("DOMAIN", "must not carry a query or fragment");
  }
  const path = url.pathname;
  if (path === "" || path === "/") {
    return { domain: url.origin, origin: url.origin, basePath: "" };
  }
  if (!/^\/[^/]+$/.test(path)) {
    throw configError("DOMAIN", "path prefix must be a single segment without a trailing slash");
  }
  return { domain: `${url.origin}${path}`, origin: url.origin, basePath: path };
}

/** Strict boolean: exactly `"true"` / `"false"`, else the default or an error. */
function parseBoolVar(raw: unknown, name: VarName, fallback: boolean): boolean {
  if (raw === undefined || raw === null || raw === "") return fallback;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw configError(name, `must be "true" or "false", got ${JSON.stringify(raw)}`);
}

/** Split a comma list, trim each entry, drop empties (R2 §F F-CONFIG-02). */
function splitFlagList(raw: unknown): string[] {
  if (raw === undefined || raw === null || raw === "") return [];
  if (typeof raw !== "string")
    throw configError("EXPERIMENTAL_CLIENT_FEATURE_FLAGS", "not a string");
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

/** Filter operator flags through the allow-list; returns the dropped names. */
export function filterFeatureFlags(flags: readonly string[]): {
  kept: string[];
  unknown: string[];
} {
  const allowed = new Set(FEATURE_FLAG_ALLOW_LIST);
  const kept: string[] = [];
  const unknown: string[] = [];
  for (const raw of flags) {
    const flag = raw.trim();
    if (flag === "") continue;
    if (allowed.has(flag)) {
      if (!kept.includes(flag)) kept.push(flag);
    } else if (!unknown.includes(flag)) {
      unknown.push(flag);
    }
  }
  return { kept, unknown };
}

/** Effective raw strings: defaults < `config_overrides` rows < Worker vars. */
function effectiveVars(env: Env, overrides: ReadonlyMap<string, string>): Record<VarName, unknown> {
  const vars: Record<VarName, unknown> = {
    DOMAIN: undefined,
    SIGNUPS_ALLOWED: undefined,
    CLIENT_SUPPRESS_ONBOARDING: undefined,
    EXPERIMENTAL_CLIENT_FEATURE_FLAGS: undefined,
    SERVER_VERSION: undefined,
    GIT_HASH: undefined,
  };
  for (const name of VAR_NAMES) {
    const fromEnv = env[name];
    vars[name] = fromEnv !== undefined ? fromEnv : overrides.get(name);
  }
  return vars;
}

/** Warn-once key: the isolate cache below recomputes only when this changes. */
function varsSignature(vars: Record<VarName, unknown>): string {
  return JSON.stringify(VAR_NAMES.map((name) => vars[name] ?? null));
}

let cached: { signature: string; config: ServerConfig; unknownFlags: string[] } | null = null;

/** Test hook: drop the isolate cache so the next load recomputes. */
export function clearConfigCache(): void {
  cached = null;
}

/**
 * Load, merge and validate the startup config: reads `config_overrides`,
 * then merges defaults < overrides < Worker vars and validates. Throws
 * `ConfigError` on any invalid value. Unknown *keys* are ignored; unknown
 * *flags* warn here and throw in `validateConfig`. Throws when `DB` is
 * missing: overrides are unreadable, so no config.
 */
export async function loadServerConfig(
  env: Env,
  database: D1Database | undefined,
): Promise<ServerConfig> {
  return loadInner(env, database, false);
}

/**
 * Same load, but unknown feature flags throw instead of warning: the admin
 * panel reuses this before persisting (R2 §F: warn at startup, block saving).
 */
export async function validateConfig(
  env: Env,
  database: D1Database | undefined,
): Promise<ServerConfig> {
  return loadInner(env, database, true);
}

async function loadInner(
  env: Env,
  database: D1Database | undefined,
  strictFlags: boolean,
): Promise<ServerConfig> {
  if (database === undefined || database === null) {
    throw new ConfigError("config store unavailable: D1 binding is missing");
  }
  const overrides = await readConfigOverrides(database);
  const vars = effectiveVars(env, overrides);
  if (!strictFlags && cached !== null && cached.signature === varsSignature(vars)) {
    return cached.config;
  }
  const { config, unknownFlags: unknown } = parseEffectiveConfig(vars, strictFlags);
  if (unknown.length > 0) {
    console.warn(
      `config: ignoring unknown EXPERIMENTAL_CLIENT_FEATURE_FLAGS: ${unknown.join(", ")}`,
    );
  }
  if (!strictFlags) {
    cached = { signature: varsSignature(vars), config, unknownFlags: unknown };
  }
  return config;
}

/** Pure candidate seam: startup and admin saves share presence, precedence and parsing. */
export function resolveConfigCandidate(
  env: Env,
  overrides: ReadonlyMap<string, string>,
  strictFlags = true,
): { config: ServerConfig; sources: Record<VarName, "deploy" | "admin" | "default"> } {
  const values = effectiveVars(env, overrides);
  const { config } = parseEffectiveConfig(values, strictFlags);
  const sources = Object.fromEntries(
    VAR_NAMES.map((name) => [
      name,
      env[name] !== undefined ? "deploy" : overrides.has(name) ? "admin" : "default",
    ]),
  ) as Record<VarName, "deploy" | "admin" | "default">;
  return { config, sources };
}

function parseEffectiveConfig(
  vars: Record<VarName, unknown>,
  strictFlags: boolean,
): { config: ServerConfig; unknownFlags: string[] } {
  const { domain, origin, basePath } = parseDomainVar(vars.DOMAIN);
  const signupsAllowed = parseBoolVar(vars.SIGNUPS_ALLOWED, "SIGNUPS_ALLOWED", false);
  const suppressOnboarding = parseBoolVar(
    vars.CLIENT_SUPPRESS_ONBOARDING,
    "CLIENT_SUPPRESS_ONBOARDING",
    false,
  );
  const { kept, unknown } = filterFeatureFlags(
    splitFlagList(vars.EXPERIMENTAL_CLIENT_FEATURE_FLAGS),
  );
  if (strictFlags && unknown.length > 0) {
    throw configError("EXPERIMENTAL_CLIENT_FEATURE_FLAGS", `unknown flags: ${unknown.join(", ")}`);
  }
  const featureFlags = [...new Set([...kept, FORCED_FEATURE_FLAG])].sort();
  const serverVersion = typeof vars.SERVER_VERSION === "string" ? vars.SERVER_VERSION : "";
  const gitHash = typeof vars.GIT_HASH === "string" ? vars.GIT_HASH : "";
  const config: ServerConfig = {
    domain,
    origin,
    basePath,
    signupsAllowed,
    suppressOnboarding,
    featureFlags,
    serverVersion,
    gitHash,
  };
  return { config, unknownFlags: unknown };
}
