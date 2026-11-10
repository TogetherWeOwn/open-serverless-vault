// SPDX-License-Identifier: AGPL-3.0-or-later
/** Offline relay contracts only; no credential, URL, fetch, storage or job bindings. */
export const PUSH_MODE = "off" as const;

export type PushResult = "off" | "invalid" | "rejected" | "failed" | "accepted";
export interface PushStatus {
  mode: "off" | "fixture";
  rejected: boolean;
  lastResult: PushResult;
}
export interface RelayRequest {
  method: "POST";
  path: "/push/register" | "/push/delete" | "/push/send";
  body: Record<string, unknown>;
}

/** Tests supply this capability. There is intentionally no production implementation. */
export interface FixtureTransport {
  exchange(request: RelayRequest): Promise<{ status: number }>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const isId = (value: unknown): value is string => typeof value === "string" && UUID.test(value);
const isDate = (value: unknown): value is string =>
  typeof value === "string" &&
  DATE.test(value) &&
  Number.isFinite(Date.parse(value)) &&
  new Date(value).toISOString().slice(0, 19) === value.slice(0, 19);

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function keys(value: Record<string, unknown>, allowed: string[]): boolean {
  return (
    Object.keys(value).length === allowed.length &&
    allowed.every((key) => Object.hasOwn(value, key))
  );
}

/** R5 register shape; validation is a deliberately narrow synthetic-fixture subset. */
export function registrationContract(input: unknown): RelayRequest | null {
  if (
    !record(input) ||
    !keys(input, ["deviceId", "pushToken", "userId", "type", "identifier", "installationId"])
  )
    return null;
  if (
    !isId(input.deviceId) ||
    !isId(input.userId) ||
    !isId(input.identifier) ||
    !isId(input.installationId)
  )
    return null;
  // Only the Android/iOS fixture types. No browser, org tags or arbitrary token data.
  if (input.type !== 0 && input.type !== 1) return null;
  if (typeof input.pushToken !== "string" || !/^[A-Za-z0-9_:-]{1,4096}$/.test(input.pushToken))
    return null;
  return {
    method: "POST",
    path: "/push/register",
    body: {
      deviceId: input.deviceId,
      pushToken: input.pushToken,
      userId: input.userId,
      type: input.type,
      identifier: input.identifier,
      installationId: input.installationId,
    },
  };
}

/** R5's recommended body form, NOT proof of live relay compatibility (ADR conflict). */
export function deletionContract(input: unknown): RelayRequest | null {
  if (!record(input) || !keys(input, ["id"]) || !isId(input.id)) return null;
  return { method: "POST", path: "/push/delete", body: { id: input.id } };
}

/** R2 §F camelCase relay payloads; org notifications and multi-user sends excluded. */
export function sendContract(input: unknown): RelayRequest | null {
  if (
    !record(input) ||
    !keys(input, ["userIds", "organizationId", "deviceId", "identifier", "type", "payload"])
  )
    return null;
  if (!Array.isArray(input.userIds) || input.userIds.length !== 1 || !isId(input.userIds[0]))
    return null;
  const userId = input.userIds[0];
  if (
    input.organizationId !== null ||
    (input.deviceId !== null && !isId(input.deviceId)) ||
    (input.identifier !== null && !isId(input.identifier)) ||
    !record(input.payload)
  )
    return null;
  const source = input.payload;
  if (source.userId !== userId) return null;
  let payload: Record<string, unknown>;
  switch (input.type) {
    case 0:
    case 1:
    case 2:
      if (
        !keys(source, ["id", "userId", "organizationId", "collectionIds", "revisionDate"]) ||
        !isId(source.id) ||
        source.organizationId !== null ||
        source.collectionIds !== null ||
        !isDate(source.revisionDate)
      )
        return null;
      payload = {
        id: source.id,
        userId,
        organizationId: null,
        collectionIds: null,
        revisionDate: source.revisionDate,
      };
      break;
    case 3:
    case 7:
    case 8:
    case 12:
    case 13:
    case 14:
      if (
        !keys(source, ["id", "userId", "revisionDate"]) ||
        !isId(source.id) ||
        !isDate(source.revisionDate)
      )
        return null;
      payload = { id: source.id, userId, revisionDate: source.revisionDate };
      break;
    case 4:
    case 5:
    case 6:
    case 10:
    case 11:
      if (!keys(source, ["userId", "date"]) || !isDate(source.date)) return null;
      payload = { userId, date: source.date };
      break;
    case 15:
    case 16:
      if (!keys(source, ["id", "userId"]) || !isId(source.id)) return null;
      payload = { id: source.id, userId };
      break;
    default:
      return null;
  }
  return {
    method: "POST",
    path: "/push/send",
    body: {
      userId,
      organizationId: null,
      deviceId: input.deviceId,
      identifier: input.identifier,
      type: input.type,
      payload,
      clientType: null,
      installationId: null,
    },
  };
}

export interface PushAdapter {
  register(input: unknown): Promise<PushResult>;
  unregister(input: unknown): Promise<PushResult>;
  send(input: unknown): Promise<PushResult>;
  status(): PushStatus;
}

/** The only deployment adapter. Does not inspect input, credentials or transport. */
export function createPushAdapter(): PushAdapter {
  return {
    register: async () => "off",
    unregister: async () => "off",
    send: async () => "off",
    status: () => ({ mode: PUSH_MODE, rejected: false, lastResult: "off" }),
  };
}

/** Offline harness, not a PUSH_MODE. Callers must inject a synthetic transport. */
export function createFixturePushAdapter(transport: FixtureTransport): PushAdapter {
  let rejected = false;
  let lastResult: PushResult = "off";
  async function invoke(
    map: (input: unknown) => RelayRequest | null,
    input: unknown,
  ): Promise<PushResult> {
    if (rejected) return "rejected";
    try {
      const request = map(input);
      if (request === null) {
        lastResult = "invalid";
        return lastResult;
      }
      const response = await transport.exchange(request);
      if (response.status === 401 || response.status === 403) rejected = true;
      // An in-flight success may not clear a rejection from another request.
      lastResult = rejected
        ? "rejected"
        : response.status >= 200 && response.status < 300
          ? "accepted"
          : "failed";
    } catch {
      // Neither thrown messages nor response bodies reach logs or status.
      lastResult = rejected ? "rejected" : "failed";
    }
    return lastResult;
  }
  return {
    register: (input) => invoke(registrationContract, input),
    unregister: (input) => invoke(deletionContract, input),
    send: (input) => invoke(sendContract, input),
    status: () => ({ mode: "fixture", rejected, lastResult }),
  };
}
