// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 B5 enforcement: Workflow steps persist their return values (and the
 * instance params) as instance state, so steps return ids, keys, hashes,
 * counts and cursors only — never payloads or rows. This validator is the
 * runtime half: per-Workflow schemas tighten it further when the bodies
 * land. The CI half is a grep test over `src/workflows/` (no D1 reads, no
 * step callbacks returning row objects).
 */

export class StepOutputError extends Error {
  override name = "StepOutputError";
}

const MAX_STEP_STRING_LENGTH = 4096;
const MAX_STEP_DEPTH = 8;
const MAX_STEP_BREADTH = 1000;

/**
 * Credential-shaped field fragments that must never appear in persisted
 * step output. Each property name is lowercased and rejected when it equals
 * a known sensitive name or merely contains a sensitive fragment, so
 * `passwordHash` and `deviceTokenHash` fail too. Bare `key`, `hash`, `id`,
 * `count` and `cursor` stay allowed: those are exactly what steps are for.
 */
const SENSITIVE_STEP_FIELDS: ReadonlySet<string> = new Set([
  "email",
  "password",
  "verifier",
  "totp",
  "recovery",
  "apikey",
  "token",
  "private",
  "secret",
  "seed",
]);

function isSensitiveField(field: string): boolean {
  const lowered = field.toLowerCase();
  for (const sensitive of SENSITIVE_STEP_FIELDS) {
    if (lowered.includes(sensitive)) {
      return true;
    }
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Throw unless `value` is JSON-shaped scalars (ids, keys, hashes, counts,
 * cursors) with no credential-shaped fields. Call on every step return
 * value and on the Workflow params.
 */
export function assertStepOutput(step: string, value: unknown): void {
  checkValue(step, "$", value, 0);
}

function checkValue(step: string, path: string, value: unknown, depth: number): void {
  if (depth > MAX_STEP_DEPTH) {
    throw new StepOutputError(`${step}: value at ${path} exceeds max depth`);
  }
  if (value === null || typeof value === "boolean") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new StepOutputError(`${step}: non-finite number at ${path}`);
    }
    return;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STEP_STRING_LENGTH) {
      throw new StepOutputError(`${step}: string at ${path} exceeds max length`);
    }
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > MAX_STEP_BREADTH) {
      throw new StepOutputError(`${step}: array at ${path} exceeds max breadth`);
    }
    value.forEach((entry, index) => {
      checkValue(step, `${path}[${index}]`, entry, depth + 1);
    });
    return;
  }
  if (isPlainObject(value)) {
    const entries = Object.entries(value);
    if (entries.length > MAX_STEP_BREADTH) {
      throw new StepOutputError(`${step}: object at ${path} exceeds max breadth`);
    }
    for (const [field, entry] of entries) {
      if (isSensitiveField(field)) {
        throw new StepOutputError(`${step}: sensitive field "${field}" at ${path}`);
      }
      checkValue(step, `${path}.${field}`, entry, depth + 1);
    }
    return;
  }
  throw new StepOutputError(`${step}: non-JSON value at ${path}`);
}
