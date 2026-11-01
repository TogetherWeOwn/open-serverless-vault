// SPDX-License-Identifier: AGPL-3.0-or-later
import { header } from "../expect.ts";
import type { Check, ContractCase } from "../types.ts";
import { configCases } from "./config.ts";
import { errorCases } from "./errors.ts";
import { metaCases } from "./meta.ts";
import { webCases } from "./web.ts";

/**
 * R2 §A.5 "Global response headers": every response carries these. The values of CSP and
 * Permissions-Policy are our own policy, so only their presence is checked.
 */
export const GLOBAL_HEADER_CHECKS: Check[] = [
  header("x-content-type-options", "nosniff"),
  header("referrer-policy", "same-origin"),
  header("x-robots-tag", /^noindex,\s*nofollow$/),
  header("x-frame-options", /^sameorigin$/i),
  header("cross-origin-resource-policy", "same-origin"),
  header("content-security-policy", /\S/),
  header("permissions-policy", /\S/),
];

function withGlobalHeaders(c: ContractCase): ContractCase {
  const own = new Set(c.checks.map((k) => k.name));
  return { ...c, checks: [...c.checks, ...GLOBAL_HEADER_CHECKS.filter((k) => !own.has(k.name))] };
}

/** Every contract case, in report order. */
export const CASES: ContractCase[] = [...configCases, ...metaCases, ...webCases, ...errorCases].map(
  withGlobalHeaders,
);
