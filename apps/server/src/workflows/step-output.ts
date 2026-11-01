// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * R6 B5 enforcement: Workflow steps persist their return values (and the
 * instance params) as instance state, so steps return ids, keys, hashes,
 * counts and cursors only — never payloads or rows.
 *
 * Two layers:
 * - Allow-list schemas (`StepOutputSchema`): every Workflow step declares the
 *   exact fields it returns and each field's kind. Unknown fields are
 *   rejected. This is the runtime half; per-Workflow schemas tighten it
 *   further when the bodies land.
 * - Denylist + shape backstop: credential-shaped field names and
 *   EncString-shaped values are rejected at any depth, whatever the field
 *   name — including in un-schematized values.
 *
 * The CI half is a grep test over `src/workflows/` (no D1 reads, no step
 * callbacks returning row objects).
 */
import { isManagedKey } from "../storage/keys";

export class StepOutputError extends Error {
  override name = "StepOutputError";
}

const MAX_STEP_STRING_LENGTH = 4096;
const MAX_STEP_DEPTH = 8;
const MAX_STEP_BREADTH = 1000;

/** Opaque cursor cap: cursors are pointers, never payloads. */
const MAX_CURSOR_LENGTH = 256;
/** Hash cap: hex/base64url digests, never row dumps. */
const MAX_HASH_LENGTH = 256;
/** Minimum hash length: rejects empty/trivial strings smuggled as hashes. */
const MIN_HASH_LENGTH = 4;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH_RE = /^[A-Za-z0-9+/=_-]{4,256}$/;
/**
 * EncString shape (`2.iv|ct|mac`, `0....|...`, RSA `4.<base64>` with no pipe):
 * a protected payload that must never persist as Workflow instance state.
 * Rejected at any depth, whatever the field name.
 */
const ENCSTRING_RE = /^\d\.(?:[A-Za-z0-9+/=_-]*\||[A-Za-z0-9+/=_-]{16,}$)/;

/**
 * Short fragments matched against whole camelCase/underscore tokens rather
 * than raw substrings, so ordinary words keep working: `cutoffTimestamp` and
 * `snapshotPath` pass, while `securityStamp` (`security` + `stamp`) and a
 * bare `otp` field still fail.
 */
const TOKEN_MATCHED_STEP_FIELDS: ReadonlySet<string> = new Set([
  "stamp",
  "salt",
  "kdf",
  "pbkdf",
  "jwt",
  "otp",
  "mfa",
]);

/** Split a field name into lowercase tokens on acronym, case, digit and separator edges. */
function splitFieldTokens(field: string): string[] {
  return field
    .split(
      /(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])|[^A-Za-z0-9]+/,
    )
    .map((token) => token.toLowerCase())
    .filter((token) => token.length > 0);
}

/**
 * Credential-shaped field fragments that must never appear in persisted
 * step output. Longer fragments reject on substring so `passwordHash` and
 * `deviceTokenHash` fail too; short fragments from
 * {@link TOKEN_MATCHED_STEP_FIELDS} match whole tokens only. Bare `key`,
 * `hash`, `id`, `count` and `cursor` stay allowed in un-schematized values:
 * those are exactly what steps are for — but under a schema even those must
 * be declared with an explicit kind.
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
  "stamp",
  "hint",
  "salt",
  "kdf",
  "pbkdf",
  "credential",
  "jwt",
  "cookie",
  "otp",
  "mfa",
  "twofactor",
]);

function isSensitiveField(field: string): boolean {
  const lowered = field.toLowerCase();
  const tokens = splitFieldTokens(field);
  for (const sensitive of SENSITIVE_STEP_FIELDS) {
    if (TOKEN_MATCHED_STEP_FIELDS.has(sensitive)) {
      if (tokens.some((token) => token === sensitive || token === `${sensitive}s`)) {
        return true;
      }
    } else if (lowered.includes(sensitive)) {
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

/** Scalar kinds a declared step field may hold. */
export type StepScalarKind = "id" | "hash" | "count" | "cursor" | "objectKey" | "boolean";

/**
 * Recursive field schema: a scalar kind, an array of a schema, or an object
 * with its own declared fields. `optional` permits the field to be absent
 * (or explicitly null); anything present must still match `kind`/`arrayOf`/
 * `object`.
 */
export type StepFieldSchema =
  | StepScalarKind
  | { readonly kind: StepScalarKind; readonly optional?: boolean }
  | { readonly arrayOf: StepFieldSchema; readonly optional?: boolean }
  | {
      readonly object: Readonly<Record<string, StepFieldSchema>>;
      readonly optional?: boolean;
    };

/** Top-level schema: the exact fields one step may return. Unknown fields fail. */
export type StepOutputSchema = Readonly<Record<string, StepFieldSchema>>;

function isOptionalSchema(schema: StepFieldSchema): boolean {
  return typeof schema === "object" && "optional" in schema && schema.optional === true;
}

function describeSchema(schema: StepFieldSchema): string {
  if (typeof schema === "string") {
    return schema;
  }
  if ("kind" in schema) {
    return schema.kind;
  }
  if ("arrayOf" in schema) {
    return `array<${describeSchema(schema.arrayOf)}>`;
  }
  return "object";
}

function checkScalar(step: string, path: string, value: unknown, kind: StepScalarKind): void {
  switch (kind) {
    case "id": {
      if (typeof value !== "string" || !UUID_RE.test(value)) {
        throw new StepOutputError(`${step}: value at ${path} is not a UUID id`);
      }
      return;
    }
    case "hash": {
      if (
        typeof value !== "string" ||
        value.length < MIN_HASH_LENGTH ||
        value.length > MAX_HASH_LENGTH ||
        !HASH_RE.test(value)
      ) {
        throw new StepOutputError(`${step}: value at ${path} is not a bounded hash`);
      }
      return;
    }
    case "count": {
      if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
        throw new StepOutputError(`${step}: value at ${path} is not a non-negative count`);
      }
      return;
    }
    case "cursor": {
      if (typeof value !== "string" || value.length === 0 || value.length > MAX_CURSOR_LENGTH) {
        throw new StepOutputError(`${step}: value at ${path} is not a bounded cursor`);
      }
      return;
    }
    case "objectKey": {
      if (typeof value !== "string" || !isManagedKey(value)) {
        throw new StepOutputError(`${step}: value at ${path} is not a managed object key`);
      }
      return;
    }
    case "boolean": {
      if (typeof value !== "boolean") {
        throw new StepOutputError(`${step}: value at ${path} is not a boolean`);
      }
      return;
    }
  }
}

function checkWithSchema(
  step: string,
  path: string,
  value: unknown,
  schema: StepFieldSchema,
  depth: number,
): void {
  if (depth > MAX_STEP_DEPTH) {
    throw new StepOutputError(`${step}: value at ${path} exceeds max depth`);
  }
  if (value === null || value === undefined) {
    if (isOptionalSchema(schema)) {
      return;
    }
    throw new StepOutputError(`${step}: missing required value at ${path}`);
  }
  const normalized: Exclude<StepFieldSchema, StepScalarKind> =
    typeof schema === "string" ? { kind: schema } : schema;
  if ("kind" in normalized) {
    if (typeof value === "string" && ENCSTRING_RE.test(value)) {
      throw new StepOutputError(`${step}: EncString-shaped value at ${path}`);
    }
    checkScalar(step, path, value, normalized.kind);
    return;
  }
  if ("arrayOf" in normalized) {
    if (!Array.isArray(value)) {
      throw new StepOutputError(
        `${step}: value at ${path} must be an array<${describeSchema(normalized.arrayOf)}>`,
      );
    }
    if (value.length > MAX_STEP_BREADTH) {
      throw new StepOutputError(`${step}: array at ${path} exceeds max breadth`);
    }
    value.forEach((entry, index) => {
      checkWithSchema(step, `${path}[${index}]`, entry, normalized.arrayOf, depth + 1);
    });
    return;
  }
  // Object schema: unknown fields are rejected, sensitive names fail closed,
  // and every string leaf is EncString-screened via checkValueWithSchema.
  if (!isPlainObject(value)) {
    throw new StepOutputError(`${step}: value at ${path} must be an object`);
  }
  checkObjectWithSchema(step, path, value, normalized.object, depth);
}

function checkObjectWithSchema(
  step: string,
  path: string,
  value: Record<string, unknown>,
  schema: Readonly<Record<string, StepFieldSchema>>,
  depth: number,
): void {
  const entries = Object.entries(value);
  if (entries.length > MAX_STEP_BREADTH) {
    throw new StepOutputError(`${step}: object at ${path} exceeds max breadth`);
  }
  for (const [field, entry] of entries) {
    if (isSensitiveField(field)) {
      throw new StepOutputError(`${step}: sensitive field "${field}" at ${path}`);
    }
    // Own-property lookup: an inherited name (`constructor`, `toString`)
    // must fail as an unknown field, not resolve to `Object.prototype`.
    const fieldSchema = Object.hasOwn(schema, field)
      ? schema[field as keyof typeof schema]
      : undefined;
    if (fieldSchema === undefined) {
      throw new StepOutputError(`${step}: unknown field "${field}" at ${path}`);
    }
    const fieldPath = `${path}.${field}`;
    if (typeof entry === "string") {
      if (entry.length > MAX_STEP_STRING_LENGTH) {
        throw new StepOutputError(`${step}: string at ${fieldPath} exceeds max length`);
      }
      if (ENCSTRING_RE.test(entry)) {
        throw new StepOutputError(`${step}: EncString-shaped value at ${fieldPath}`);
      }
    }
    checkWithSchema(step, fieldPath, entry, fieldSchema, depth + 1);
  }
  // Required-field presence: every non-optional declared field must exist.
  for (const [field, fieldSchema] of Object.entries(schema)) {
    if (!isOptionalSchema(fieldSchema) && !Object.hasOwn(value, field)) {
      throw new StepOutputError(`${step}: missing required field "${field}" at ${path}`);
    }
  }
}

/**
 * Throw unless `value` matches the per-step allow-list `schema`.
 *
 * When `schema` is omitted the validator falls back to the denylist backstop
 * (sensitive names, EncString shapes, JSON scalars with length/depth caps) so
 * transitional callers without a declared schema still cannot persist rows
 * or payloads. Workflow steps must pass a schema: unknown fields are rejected
 * only when the schema declares the exact shape.
 */
export function assertStepOutput(step: string, value: unknown, schema?: StepOutputSchema): void {
  if (schema !== undefined) {
    if (!isPlainObject(value)) {
      throw new StepOutputError(`${step}: schematized step output must be an object`);
    }
    checkObjectWithSchema(step, "$", value, schema, 0);
    return;
  }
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
    if (ENCSTRING_RE.test(value)) {
      throw new StepOutputError(`${step}: EncString-shaped value at ${path}`);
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
