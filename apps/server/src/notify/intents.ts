// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline producer contract (ADR-004 §4.2–4.3, R2 §F). Not a wire envelope,
 * dispatcher or authorization decision. Callers supply policy-selected userIds
 * (A2 AZ-R19); validation cannot establish their right to receive an org event.
 */

/** Emission sites from R2 §F; the detailed auth-request row overrides its summary. */
export const EVENT_TO_TYPE = {
  "cipher.create": 1,
  "cipher.update": 0,
  "cipher.share.update": 0,
  "cipher.share.create": 1,
  "cipher.collections.update": 0,
  "cipher.collections-admin.update": 0,
  "attachment.save": 0,
  "attachment.delete": 0,
  "cipher.trash": 0,
  "cipher.restore": 0,
  "cipher.archive": 0,
  "cipher.unarchive": 0,
  "cipher.delete": 2,
  "cipher.bulk-delete": 4,
  "cipher.bulk-restore": 4,
  "cipher.bulk-move": 4,
  "cipher.bulk-share": 4,
  "cipher.bulk-archive": 4,
  "vault.import.personal": 5,
  "vault.purge.personal": 5,
  "vault.purge.organization": 5,
  "folder.create": 7,
  "folder.update": 8,
  "folder.delete": 3,
  "send.create": 12,
  "send.file-data.create": 12,
  "send.update": 13,
  "send.password.remove": 13,
  "send.access": 13,
  "send.delete": 14,
  "settings.domains.update": 10,
  "member.confirm": 6,
  "member.delete": 6,
  "account.recovery": 11,
  "account.password.change": 11,
  "account.kdf.change": 11,
  "account.key.rotate": 11,
  "account.security-stamp.change": 11,
  "account.email.change": 11,
  "admin.user.deauthorize": 11,
  "admin.user.disable": 11,
  "auth-request.create": 15,
  "auth-request.approve": 16,
  // R2 §F deliberately silent inner operations; B auth-request table: deny deletes.
  "cipher.key-rotation.inner": null,
  "cipher.organization-import.inner": null,
  "cipher.bulk-share.inner": null,
  "cipher.bulk-move.inner": null,
  "auth-request.deny": null,
} as const;

export type NotificationEvent = keyof typeof EVENT_TO_TYPE;
export type UpdateType = Exclude<(typeof EVENT_TO_TYPE)[NotificationEvent], null>;

type CipherPayload = {
  Id: string;
  UserId: string | null;
  OrganizationId: string | null;
  CollectionIds: string[] | null;
  RevisionDate: string;
};
type ItemPayload = { Id: string; UserId: string; RevisionDate: string };
type UserPayload = { UserId: string; Date: string };
type AuthRequestPayload = { Id: string; UserId: string };

type Payloads = {
  0: CipherPayload;
  1: CipherPayload;
  2: CipherPayload;
  3: ItemPayload;
  4: UserPayload;
  5: UserPayload;
  6: UserPayload;
  7: ItemPayload;
  8: ItemPayload;
  10: UserPayload;
  11: UserPayload;
  12: ItemPayload;
  13: ItemPayload;
  14: ItemPayload;
  15: AuthRequestPayload;
  16: AuthRequestPayload;
};

/** Provenance only, never credentials or evidence of authentication. Null is explicit. */
export interface NotificationOrigin {
  senderUserId: string | null;
  deviceIdentifier: string | null;
  sessionId: string | null;
}

type IntentFor<E extends NotificationEvent> = (typeof EVENT_TO_TYPE)[E] extends UpdateType
  ? {
      event: E;
      type: (typeof EVENT_TO_TYPE)[E];
      userIds: string[];
      payload: Payloads[(typeof EVENT_TO_TYPE)[E] & UpdateType];
      contextId: string | null;
      origin: NotificationOrigin;
    }
  : never;

/** Already-resolved recipient form of ADR-004's userIds | affectedQuery contract. */
export type NotificationIntent = { [E in NotificationEvent]: IntentFor<E> }[NotificationEvent];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UTC_DATE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/;

function record(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function keys(value: Record<string, unknown>, expected: string[]): boolean {
  const own = Reflect.ownKeys(value);
  return own.length === expected.length && own.every((key) => expected.includes(key as string));
}

function uuid(value: unknown): value is string {
  return typeof value === "string" && UUID.test(value);
}

function nullableUuid(value: unknown): boolean {
  return value === null || uuid(value);
}

function deviceIdentifier(value: unknown): value is string {
  // R2 specifies an opaque string, not a server UUID or a token.
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    [...value].every((character) => {
      const code = character.codePointAt(0) ?? 0;
      return code > 31 && code !== 127;
    })
  );
}

function ids(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    Array.from(value).every(uuid) &&
    new Set(value).size === value.length
  );
}

function date(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const match = UTC_DATE.exec(value);
  if (!match) return false;
  const milliseconds = `${match[1]}.${(match[2] ?? "").padEnd(3, "0").slice(0, 3)}Z`;
  const parsed = new Date(milliseconds);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString() === milliseconds;
}

/**
 * Validates JSON data without coercion, field stripping, IO or secret-bearing errors.
 * It checks metadata shape and owner routing, NOT A2 visibility or session validity.
 * Empty recipients are valid: a policy-selected set can legitimately be empty.
 */
export function isNotificationIntent(value: unknown): value is NotificationIntent {
  if (
    !record(value) ||
    !keys(value, ["event", "type", "userIds", "payload", "contextId", "origin"])
  ) {
    return false;
  }
  if (typeof value.event !== "string" || !Object.hasOwn(EVENT_TO_TYPE, value.event)) return false;
  const type = EVENT_TO_TYPE[value.event as NotificationEvent];
  if (type === null || value.type !== type || !ids(value.userIds)) return false;
  const origin = value.origin;
  if (!record(origin) || !keys(origin, ["senderUserId", "deviceIdentifier", "sessionId"])) {
    return false;
  }
  if (!nullableUuid(origin.senderUserId) || !nullableUuid(origin.sessionId)) return false;
  if (origin.deviceIdentifier !== null && !deviceIdentifier(origin.deviceIdentifier)) return false;

  const deviceContext =
    type <= 3 ||
    type === 7 ||
    type === 8 ||
    type === 15 ||
    type === 16 ||
    value.event === "account.password.change" ||
    value.event === "account.kdf.change" ||
    value.event === "account.key.rotate";
  if (value.contextId !== (deviceContext ? origin.deviceIdentifier : null)) return false;

  const payload = value.payload;
  if (!record(payload)) return false;
  if (type === 0 || type === 1 || type === 2) {
    if (!keys(payload, ["Id", "UserId", "OrganizationId", "CollectionIds", "RevisionDate"])) {
      return false;
    }
    if (!uuid(payload.Id) || !date(payload.RevisionDate)) return false;
    if (!nullableUuid(payload.UserId) || !nullableUuid(payload.OrganizationId)) return false;
    if (payload.OrganizationId === null) {
      if (!uuid(payload.UserId) || payload.CollectionIds !== null) return false;
    } else if (
      payload.UserId !== null ||
      (payload.CollectionIds !== null && !ids(payload.CollectionIds))
    ) {
      return false;
    }
  } else if (type === 3 || type === 7 || type === 8 || type === 12 || type === 13 || type === 14) {
    if (!keys(payload, ["Id", "UserId", "RevisionDate"])) return false;
    if (!uuid(payload.Id) || !uuid(payload.UserId) || !date(payload.RevisionDate)) return false;
  } else if (type === 15 || type === 16) {
    if (!keys(payload, ["Id", "UserId"]) || !uuid(payload.Id) || !uuid(payload.UserId)) {
      return false;
    }
  } else {
    if (!keys(payload, ["UserId", "Date"]) || !uuid(payload.UserId) || !date(payload.Date)) {
      return false;
    }
  }
  // Org cipher recipients MUST come from A2 AZ-R19; no membership logic lives here.
  return payload.UserId === null || value.userIds.every((id) => id === payload.UserId);
}
