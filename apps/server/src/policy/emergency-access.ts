// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * S1 v1.1 offline decision model. Inputs are trusted snapshot facts, NOT HTTP
 * bodies or authentication proofs. No routes, storage, scheduler, mail, keys or
 * effect execution live here. A plan is not permission to release a key.
 * Consumers must re-check guards atomically against their current snapshot.
 */
export type EaStatus = 0 | 1 | 2 | 3 | 4;
export type EaType = 0 | 1;
export type EaTransition =
  | "T01"
  | "T02"
  | "T03"
  | "T04"
  | "T05"
  | "T06"
  | "T07"
  | "T08"
  | "T09"
  | "T10"
  | "T11"
  | "T12"
  | "T13"
  | "T14"
  | "T15"
  | "T16"
  | "T17"
  | "T18"
  | "T19"
  | "T20"
  | "T21"
  | "T22"
  | "T23"
  | "T24"
  | "T25"
  | "T26";

/** Key-free projection: timer consumers need not select any secret column. */
export interface EaTimerRow {
  readonly id: string;
  readonly grantorId: string;
  readonly granteeId: string | null;
  readonly status: EaStatus;
  readonly waitTimeDays: unknown;
  readonly recoveryInitiatedAt: number | null;
  readonly lastNotificationAt: number | null;
}

/** Presence/epoch facts only; never the wrapped key or credential epoch itself. */
export interface EaGrant extends EaTimerRow {
  readonly email: string | null;
  readonly type: EaType;
  readonly hasKey: boolean;
  readonly hasCredentialEpoch: boolean;
}

export interface EaContext {
  readonly enabled: boolean;
  readonly now: number;
  readonly callerId: string;
  readonly callerEmail: string;
  readonly grantorEmail: string;
  readonly grantorDisabled: boolean;
  readonly mailEnabled: boolean;
}

/**
 * Evidence supplied by future authenticated adapters after syntax/token checks.
 * Undefined evidence fails closed. These are semantic facts, not wire fields.
 */
export interface EaFacts {
  readonly type?: unknown;
  readonly waitTimeDays?: unknown;
  readonly email?: string;
  readonly granteeId?: string | null;
  readonly accountExists?: boolean;
  readonly invitationsAllowed?: boolean;
  readonly domainAllowed?: boolean;
  readonly tokenValid?: boolean;
  readonly tokenGrantId?: string;
  readonly tokenEmail?: string;
  readonly tokenGrantorMatches?: boolean;
  readonly replacementKey?: boolean;
  readonly keySyntaxValid?: boolean;
  readonly granteeHasPublicKey?: boolean;
  readonly grantorHasMasterPassword?: boolean;
  readonly credentialEpochMatches?: boolean;
  readonly passwordPayloadValid?: boolean;
  readonly newStyle?: boolean;
  readonly kdfAndSaltMatch?: boolean;
  readonly read?: "trusted" | "granted" | "get";
  readonly deletedUserId?: string;
  readonly deletedEmail?: string;
  readonly rotationKeys?: readonly { readonly id: string; readonly syntaxValid: boolean }[];
}

export type EaIntent =
  | {
      readonly kind: "mail";
      readonly template:
        | "invite"
        | "accepted"
        | "confirmed"
        | "initiated"
        | "approved"
        | "rejected"
        | "timed-out"
        | "reminder"
        | "password-reset";
      readonly recipient: string;
    }
  | { readonly kind: "revision"; readonly userId: string }
  | {
      readonly kind: "skip";
      readonly grantId: string;
      readonly reason: "invalid-wait" | "invalid-clock";
    }
  | { readonly kind: "access-eligible"; readonly access: "view" | "takeover" | "policies" }
  | {
      readonly kind: "credential-epoch";
      readonly action: "record" | "advance";
      readonly userId: string;
    }
  | { readonly kind: "takeover-atomic-effects"; readonly userId: string }
  | { readonly kind: "replace-wrapped-keys"; readonly grantIds: readonly string[] }
  | { readonly kind: "create-stub"; readonly email: string };

export type EaResult =
  | {
      readonly kind: "plan";
      readonly grants: readonly EaGrant[];
      readonly intents: readonly EaIntent[];
    }
  | { readonly kind: "denied"; readonly status: 400 | 404; readonly message: string }
  | { readonly kind: "unresolved"; readonly question: "OQ-EA-11" | "OQ-EA-15" }
  | { readonly kind: "unused" };

export const EA_INVALID = "Emergency access not valid.";
export const EA_WAIT_BOUNDS = "Emergency access wait time is out-of-bounds!";
export const EA_DAY = 24 * 60 * 60 * 1000;

export function normalizeEaEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function validEaWait(wait: unknown): wait is number {
  return typeof wait === "number" && Number.isInteger(wait) && wait >= 1 && wait <= 90;
}

function validClock(value: number | null): value is number {
  return value !== null && Number.isSafeInteger(value);
}

/** Total checked addition, including corrupt timestamp fixtures. Null never means due. */
export function eaDeadline(row: EaTimerRow, reminder = false): number | null {
  if (!validEaWait(row.waitTimeDays) || !validClock(row.recoveryInitiatedAt)) return null;
  const deadline = row.recoveryInitiatedAt + (row.waitTimeDays - (reminder ? 1 : 0)) * EA_DAY;
  return Number.isSafeInteger(deadline) ? deadline : null;
}

export function eaReleasable(
  row: EaTimerRow,
  context: Pick<EaContext, "enabled" | "grantorDisabled" | "now">,
): boolean {
  if (
    !context.enabled ||
    context.grantorDisabled ||
    !validEaWait(row.waitTimeDays) ||
    !validClock(context.now)
  )
    return false;
  if (row.status === 4) return true;
  const deadline = eaDeadline(row);
  return row.status === 3 && deadline !== null && deadline <= context.now;
}

export function eaReminderDue(row: EaTimerRow, now: number): boolean {
  const deadline = eaDeadline(row, true);
  return (
    row.status === 3 &&
    validClock(now) &&
    deadline !== null &&
    now >= deadline &&
    validClock(row.lastNotificationAt) &&
    now - row.lastNotificationAt >= EA_DAY
  );
}

function deny(message = EA_INVALID, status: 400 | 404 = 400): EaResult {
  return { kind: "denied", status, message };
}

function waitDenial(wait: unknown): EaResult | null {
  if (validEaWait(wait)) return null;
  return typeof wait === "number" && Number.isInteger(wait)
    ? deny(EA_WAIT_BOUNDS)
    : { kind: "unresolved", question: "OQ-EA-11" };
}

function parseType(type: unknown): EaType | null {
  if (type === 0 || type === "0" || type === "View") return 0;
  if (type === 1 || type === "1" || type === "Takeover") return 1;
  return null;
}

/**
 * T01–T26 metadata reducer (T08 is intentionally unused). `grantId` for T01
 * is allocated by the caller; all token validity, account and syntax facts
 * come from trusted adapters. On rejection no snapshot or intent is returned.
 */
export function planEaTransition(
  transition: EaTransition,
  grants: readonly EaGrant[],
  grantId: string,
  context: EaContext,
  facts: EaFacts = {},
): EaResult {
  if (transition === "T08") return { kind: "unused" };
  // T16 represents an unserved surface, independent of feature enablement.
  if (transition === "T16") return deny("Not Found", 404);
  if (!context.enabled) {
    if (transition === "T22" && facts.read !== "get")
      return { kind: "plan", grants: [], intents: [] };
    return deny("Emergency access is not enabled.");
  }
  if (!validClock(context.now)) return deny();
  const row = grants.find((item) => item.id === grantId);
  const intents: EaIntent[] = [];
  const mail = (
    template: Extract<EaIntent, { kind: "mail" }>["template"],
    recipient: string | null,
  ) => {
    if (context.mailEnabled && recipient !== null)
      intents.push({ kind: "mail", template, recipient });
  };
  const revision = (userId: string | null) => {
    if (userId !== null) intents.push({ kind: "revision", userId });
  };
  const plan = (next: readonly EaGrant[] = grants): EaResult => ({
    kind: "plan",
    grants: next,
    intents,
  });
  const replace = (next: EaGrant): EaResult =>
    plan(grants.map((item) => (item.id === next.id ? next : item)));

  if (transition === "T01") {
    if (row || !facts.email || facts.domainAllowed !== true) return deny();
    const type = parseType(facts.type);
    if (type === null) return deny("Invalid emergency access type.");
    const badWait = waitDenial(facts.waitTimeDays);
    if (badWait) return badWait;
    const email = normalizeEaEmail(facts.email);
    if (email === normalizeEaEmail(context.callerEmail) || facts.granteeId === context.callerId)
      return deny();
    if (facts.accountExists === true && !facts.granteeId) return deny();
    if (
      grants.some(
        (item) =>
          item.grantorId === context.callerId &&
          ((facts.granteeId != null && item.granteeId === facts.granteeId) ||
            (item.email !== null && normalizeEaEmail(item.email) === email)),
      )
    )
      return deny();
    if (
      facts.accountExists !== true &&
      (facts.accountExists !== false || facts.invitationsAllowed !== true)
    )
      return deny("Grantee user does not exist");
    // Stub creation and invite signing are not executed by this model.
    if (facts.accountExists === false) intents.push({ kind: "create-stub", email: facts.email });
    const auto = !context.mailEnabled && facts.accountExists === true;
    const created: EaGrant = {
      id: grantId,
      grantorId: context.callerId,
      granteeId: facts.granteeId ?? null,
      email: auto ? null : facts.email,
      status: auto ? 1 : 0,
      type,
      waitTimeDays: facts.waitTimeDays,
      hasKey: false,
      hasCredentialEpoch: false,
      recoveryInitiatedAt: null,
      lastNotificationAt: null,
    };
    mail("invite", facts.email);
    revision(context.callerId);
    return plan([...grants, created]);
  }

  if (transition === "T22") {
    if (facts.read === "get") return row?.grantorId === context.callerId ? plan([row]) : deny();
    if (facts.read !== "trusted" && facts.read !== "granted") return deny();
    return plan(
      grants.filter((item) =>
        facts.read === "trusted"
          ? item.grantorId === context.callerId
          : item.granteeId === context.callerId,
      ),
    );
  }

  if (transition === "T23" || transition === "T24") {
    if (facts.deletedUserId !== context.callerId) return deny();
    return plan(
      grants.filter((item) =>
        transition === "T23"
          ? item.grantorId !== context.callerId
          : item.granteeId !== context.callerId &&
            !(
              item.granteeId === null &&
              item.email !== null &&
              facts.deletedEmail !== undefined &&
              normalizeEaEmail(item.email) === normalizeEaEmail(facts.deletedEmail)
            ),
      ),
    );
  }
  if (transition === "T25") {
    const required = grants.filter(
      (item) => item.grantorId === context.callerId && item.status >= 2,
    );
    const keys = facts.rotationKeys;
    if (
      !keys ||
      keys.length !== required.length ||
      new Set(keys.map((key) => key.id)).size !== keys.length ||
      keys.some((key) => !key.syntaxValid || !required.some((item) => item.id === key.id))
    )
      return deny();
    intents.push(
      { kind: "replace-wrapped-keys", grantIds: required.map((item) => item.id) },
      { kind: "credential-epoch", action: "advance", userId: context.callerId },
    );
    return plan();
  }
  if (transition === "T26") {
    intents.push({ kind: "credential-epoch", action: "advance", userId: context.callerId });
    return plan();
  }
  if (!row) return deny();

  const system = transition === "T03" || transition === "T13" || transition === "T14";
  const grantee = ["T09", "T15", "T17", "T18", "T19", "T21"].includes(transition);
  if (transition === "T04" || transition === "T05") {
    const email = normalizeEaEmail(context.callerEmail);
    if (
      facts.tokenValid !== true ||
      facts.tokenGrantId !== row.id ||
      facts.tokenEmail === undefined ||
      normalizeEaEmail(facts.tokenEmail) !== email ||
      !(
        row.granteeId === context.callerId ||
        (row.granteeId === null && row.email !== null && normalizeEaEmail(row.email) === email)
      )
    )
      return deny();
  } else if (!system && (grantee ? row.granteeId : row.grantorId) !== context.callerId)
    return deny();

  switch (transition) {
    case "T02":
      if (row.status !== 0) return deny("Emergency contact already accepted or confirmed.");
      if (!context.mailEnabled && row.granteeId !== null) {
        revision(row.grantorId);
        return replace({ ...row, status: 1, email: null });
      }
      mail("invite", row.email ?? row.granteeId);
      return plan();
    case "T03":
      if (row.status !== 0 || context.mailEnabled || !row.granteeId || facts.accountExists !== true)
        return deny();
      revision(row.grantorId);
      return replace({ ...row, status: 1, email: null });
    case "T04":
      if (row.status !== 0) return deny();
      if (!context.mailEnabled) revision(row.grantorId);
      return replace({
        ...row,
        granteeId: context.callerId,
        status: context.mailEnabled ? 0 : 1,
        email: context.mailEnabled ? row.email : null,
      });
    case "T05":
      if (row.status !== 0) return deny("Emergency contact already accepted.");
      if (facts.tokenGrantorMatches !== true) return deny();
      mail("accepted", row.grantorId);
      revision(row.grantorId);
      return replace({ ...row, status: 1, email: null, granteeId: context.callerId });
    case "T06": {
      const type = parseType(facts.type);
      if (type === null) return deny("Invalid emergency access type.");
      const badWait = waitDenial(facts.waitTimeDays);
      if (badWait) return badWait;
      if (facts.replacementKey && (row.status < 2 || facts.keySyntaxValid !== true)) return deny();
      if (row.status >= 3 && type !== row.type) return { kind: "unresolved", question: "OQ-EA-15" };
      if (facts.replacementKey) intents.push({ kind: "replace-wrapped-keys", grantIds: [row.id] });
      revision(row.grantorId);
      return replace({ ...row, type, waitTimeDays: facts.waitTimeDays });
    }
    case "T07":
      if (
        row.status !== 1 ||
        !row.granteeId ||
        facts.granteeHasPublicKey !== true ||
        facts.keySyntaxValid !== true
      )
        return deny();
      mail("confirmed", row.granteeId);
      revision(row.grantorId);
      return replace({ ...row, status: 2, hasKey: true });
    case "T09":
      if (row.status !== 2) return deny();
      mail("initiated", row.grantorId);
      revision(row.grantorId);
      return replace({
        ...row,
        status: 3,
        recoveryInitiatedAt: context.now,
        lastNotificationAt: context.now,
      });
    case "T10":
      if (row.status !== 3) return deny();
      mail("approved", row.granteeId);
      revision(row.grantorId);
      return replace({ ...row, status: 4 });
    case "T11":
    case "T12":
      if (row.status !== (transition === "T11" ? 3 : 4)) return deny();
      mail("rejected", row.granteeId);
      revision(row.grantorId);
      return replace({
        ...row,
        status: 2,
        recoveryInitiatedAt: null,
        lastNotificationAt: null,
        hasCredentialEpoch: false,
      });
    case "T13":
      if (row.status !== 3 || !eaReleasable(row, context)) return deny();
      mail("timed-out", row.grantorId);
      mail("approved", row.granteeId);
      revision(row.granteeId);
      return replace({ ...row, status: 4 });
    case "T14":
      if (!eaReminderDue(row, context.now)) return deny();
      mail("reminder", row.grantorId);
      return replace({ ...row, lastNotificationAt: context.now });
    case "T15":
    case "T17":
    case "T18":
    case "T19": {
      if (!eaReleasable(row, context) || row.type !== (transition === "T15" ? 0 : 1)) return deny();
      if (transition !== "T15" && facts.grantorHasMasterPassword !== true) return deny();
      if (
        transition === "T19" &&
        (!row.hasCredentialEpoch ||
          facts.credentialEpochMatches !== true ||
          facts.passwordPayloadValid !== true ||
          !(
            facts.newStyle === false ||
            (facts.newStyle === true && facts.kdfAndSaltMatch === true)
          ))
      )
        return deny();
      // Inline T13 is a metadata plan only. No ciphertext enters this branch.
      if (row.status === 3) {
        mail("timed-out", row.grantorId);
        mail("approved", row.granteeId);
        revision(row.granteeId);
      }
      let next: EaGrant = { ...row, status: 4 };
      if (transition === "T17") {
        next = { ...next, hasCredentialEpoch: true };
        intents.push({ kind: "credential-epoch", action: "record", userId: row.grantorId });
      }
      if (transition === "T19") {
        next = { ...next, hasCredentialEpoch: false };
        intents.push(
          { kind: "takeover-atomic-effects", userId: row.grantorId },
          { kind: "credential-epoch", action: "advance", userId: row.grantorId },
        );
        mail("password-reset", row.grantorId);
        revision(row.grantorId);
      } else
        intents.push({
          kind: "access-eligible",
          access: transition === "T15" ? "view" : transition === "T17" ? "takeover" : "policies",
        });
      return replace(next);
    }
    case "T20":
    case "T21":
      revision(row.grantorId);
      revision(row.granteeId);
      return plan(grants.filter((item) => item.id !== row.id));
    default:
      return deny();
  }
}

/** Per-row independent timer planning; no effect runs, and no key is selected. */
export function planEaTimers(
  rows: readonly EaTimerRow[],
  transition: "T13" | "T14",
  context: Pick<EaContext, "enabled" | "now" | "mailEnabled">,
  disabledGrantorIds: ReadonlySet<string>,
): { readonly rows: readonly EaTimerRow[]; readonly intents: readonly EaIntent[] } {
  if (!context.enabled) return { rows, intents: [] };
  const intents: EaIntent[] = [];
  const next = rows.map((row): EaTimerRow => {
    if (row.status !== 3) return row;
    if (!validEaWait(row.waitTimeDays)) {
      intents.push({ kind: "skip", grantId: row.id, reason: "invalid-wait" });
      return row;
    }
    if (
      eaDeadline(row) === null ||
      !validClock(context.now) ||
      (transition === "T14" && !validClock(row.lastNotificationAt))
    ) {
      intents.push({ kind: "skip", grantId: row.id, reason: "invalid-clock" });
      return row;
    }
    const due =
      transition === "T13"
        ? eaReleasable(row, { ...context, grantorDisabled: disabledGrantorIds.has(row.grantorId) })
        : eaReminderDue(row, context.now);
    if (!due) return row;
    if (context.mailEnabled) {
      intents.push({
        kind: "mail",
        template: transition === "T13" ? "timed-out" : "reminder",
        recipient: row.grantorId,
      });
      if (transition === "T13" && row.granteeId !== null)
        intents.push({ kind: "mail", template: "approved", recipient: row.granteeId });
    }
    if (transition === "T13" && row.granteeId !== null)
      intents.push({ kind: "revision", userId: row.granteeId });
    return transition === "T13"
      ? { ...row, status: 4 }
      : { ...row, lastNotificationAt: context.now };
  });
  return { rows: next, intents };
}

export type EaInvariant = "I1" | "I2" | "I3" | "I4" | "I5" | "I6" | "I7" | "I8";

/** Metadata assertions only: I2/I6 require absence of secret fields in observable projections. */
export function eaInvariantViolations(
  grants: readonly EaGrant[],
  userEmails: ReadonlyMap<string, string>,
): EaInvariant[] {
  const violations = new Set<EaInvariant>();
  const pairs = new Set<string>();
  for (const row of grants) {
    if (row.hasKey !== row.status >= 2 || (row.hasCredentialEpoch && row.status !== 4))
      violations.add("I1");
    if (
      (row.status >= 1 && (!row.granteeId || row.email !== null)) ||
      (row.status === 0 && !row.granteeId && row.email === null)
    )
      violations.add("I3");
    const ownEmail = userEmails.get(row.grantorId);
    if (
      row.grantorId === row.granteeId ||
      (ownEmail !== undefined &&
        row.email !== null &&
        normalizeEaEmail(ownEmail) === normalizeEaEmail(row.email))
    )
      violations.add("I4");
    const knownEmail = row.granteeId === null ? undefined : userEmails.get(row.granteeId);
    const identities = [
      row.granteeId === null ? null : JSON.stringify([row.grantorId, "id", row.granteeId]),
      row.email === null
        ? null
        : JSON.stringify([row.grantorId, "email", normalizeEaEmail(row.email)]),
      knownEmail === undefined
        ? null
        : JSON.stringify([row.grantorId, "email", normalizeEaEmail(knownEmail)]),
    ];
    for (const pair of new Set(identities)) {
      if (pair === null) continue;
      if (pairs.has(pair)) violations.add("I5");
      pairs.add(pair);
    }
    if (!validEaWait(row.waitTimeDays)) violations.add("I8");
  }
  return [...violations];
}

/** Assert I2/I6 for this key-free boundary; no byte values enter the diagnostic. */
export function eaHasSecretField(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  return Object.entries(value).some(
    ([key, child]) =>
      [
        "keyEncrypted",
        "key",
        "credentialEpoch",
        "newMasterPasswordHash",
        "unlockData",
        "authenticationData",
        "token",
        "privateKey",
        "masterKey",
        "userKey",
      ].includes(key) || eaHasSecretField(child),
  );
}

/** I7 assertion for a feature-off decision, including the list exception. */
export function eaFrozen(before: readonly EaGrant[], result: EaResult): boolean {
  return (
    result.kind !== "plan" ||
    (result.intents.length === 0 &&
      (result.grants.length === 0 || JSON.stringify(result.grants) === JSON.stringify(before)))
  );
}

/** Offline I1–I8 assertion. Supply a complete synthetic id→email directory for I5. */
export function assertEaInvariants(
  before: readonly EaGrant[],
  result: EaResult,
  userEmails: ReadonlyMap<string, string>,
  enabled: boolean,
): void {
  const violations = result.kind === "plan" ? eaInvariantViolations(result.grants, userEmails) : [];
  if (eaHasSecretField(result)) violations.push("I2", "I6");
  if (!enabled && !eaFrozen(before, result)) violations.push("I7");
  if (violations.length > 0) throw new Error(`EA invariant: ${[...new Set(violations)].join(",")}`);
}
