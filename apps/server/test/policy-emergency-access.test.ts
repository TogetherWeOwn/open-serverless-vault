// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Synthetic tests for the offline emergency-access decision model. The model is
 * metadata only (a `hasKey` boolean, never key bytes) and returns effect
 * INTENTS; nothing here delivers mail, writes audit rows, does crypto or
 * performs a takeover. Time comes from the supplied `now` (epoch ms).
 */
import { describe, expect, it } from "vitest";
import {
  assertEaInvariants,
  EA_DAY,
  EA_INVALID,
  EA_WAIT_BOUNDS,
  type EaContext,
  type EaFacts,
  type EaGrant,
  type EaResult,
  type EaTimerRow,
  type EaTransition,
  eaDeadline,
  eaFrozen,
  eaHasSecretField,
  eaInvariantViolations,
  normalizeEaEmail,
  planEaTimers,
  planEaTransition,
} from "../src/policy/emergency-access";

const A = "grantor-a";
const B = "grantee-b";
const C = "stranger-c";
const NOW = 1_800_000_000_000;
const MIN = 60_000;

function grant(over: Partial<EaGrant> = {}): EaGrant {
  return {
    id: "g1",
    grantorId: A,
    granteeId: B,
    email: null,
    status: 2,
    type: 1,
    waitTimeDays: 7,
    hasKey: true,
    hasCredentialEpoch: false,
    recoveryInitiatedAt: null,
    lastNotificationAt: null,
    ...over,
  };
}
function waiting(over: Partial<EaGrant> = {}): EaGrant {
  return grant({ status: 3, recoveryInitiatedAt: NOW, lastNotificationAt: NOW, ...over });
}
function ctx(over: Partial<EaContext> = {}): EaContext {
  return {
    enabled: true,
    now: NOW,
    callerId: A,
    callerEmail: "a@x.test",
    grantorEmail: "a@x.test",
    grantorDisabled: false,
    mailEnabled: true,
    ...over,
  };
}
function run(t: EaTransition, rows: EaGrant[], c: EaContext, f: EaFacts = {}, id = "g1"): EaResult {
  return planEaTransition(t, rows, id, c, f);
}
/** Drops undefined values so facts satisfy exactOptionalPropertyTypes. */
function facts(f: Record<string, unknown>): EaFacts {
  return Object.fromEntries(Object.entries(f).filter(([, v]) => v !== undefined)) as EaFacts;
}
function plan(r: EaResult) {
  if (r.kind !== "plan") throw new Error(`expected plan, got ${JSON.stringify(r)}`);
  return r;
}
function only(r: EaResult): EaGrant {
  const p = plan(r);
  expect(p.grants).toHaveLength(1);
  return p.grants[0] as EaGrant;
}
const denied = (r: EaResult) =>
  expect(r).toEqual({ kind: "denied", status: 400, message: EA_INVALID });
const denyShape: EaResult = { kind: "denied", status: 400, message: EA_INVALID };
const asCaller = (id: string, email = "x@x.test") => ctx({ callerId: id, callerEmail: email });

const t01Facts: EaFacts = {
  email: "Bob@X.test",
  type: 0,
  waitTimeDays: 7,
  domainAllowed: true,
  accountExists: true,
  granteeId: B,
};

describe("OSV-EA-001 T01 create", () => {
  it("creates an invited grant with a normalized-unique email and mail intent", () => {
    const g = only(run("T01", [], ctx(), t01Facts, "new"));
    expect(g).toMatchObject({
      id: "new",
      grantorId: A,
      status: 0,
      type: 0,
      hasKey: false,
      email: "Bob@X.test",
    });
    const p = plan(run("T01", [], ctx(), t01Facts, "new"));
    expect(p.intents).toContainEqual({ kind: "mail", template: "invite", recipient: "Bob@X.test" });
    expect(p.intents).toContainEqual({ kind: "revision", userId: A });
    expect(eaInvariantViolations(p.grants, new Map([[A, "a@x.test"]]))).toEqual([]);
  });

  it("auto-accepts when mail is off and the account exists", () => {
    const g = only(run("T01", [], ctx({ mailEnabled: false }), t01Facts, "new"));
    expect(g).toMatchObject({ status: 1, email: null, granteeId: B });
    denied(run("T01", [], ctx({ mailEnabled: false }), { ...t01Facts, granteeId: null }, "new"));
  });

  it("rejects duplicates by normalized email or grantee id", () => {
    const existing = grant({
      id: "old",
      granteeId: null,
      email: " BOB@x.test",
      status: 0,
      hasKey: false,
    });
    denied(run("T01", [existing], ctx(), t01Facts, "new"));
    denied(run("T01", [grant({ id: "old" })], ctx(), t01Facts, "new"));
    // another grantor's identical grantee is not a duplicate
    expect(run("T01", [grant({ id: "old", grantorId: C })], ctx(), t01Facts, "new").kind).toBe(
      "plan",
    );
  });

  it("requires a resolved identity for known accounts with or without mail", () => {
    for (const mailEnabled of [true, false]) {
      for (const rows of [[], [grant({ id: "old" })]]) {
        for (const granteeId of [null, undefined, ""]) {
          denied(run("T01", rows, ctx({ mailEnabled }), facts({ ...t01Facts, granteeId }), "new"));
        }
      }
    }
  });

  it("preserves identity invariants for distinct known and unknown grantees", () => {
    const rows = [grant({ id: "old" })];
    const directory = new Map([
      [A, "a@x.test"],
      [B, "bob@x.test"],
      [C, "c@x.test"],
    ]);
    for (const mailEnabled of [true, false]) {
      const context = ctx({ mailEnabled });
      denied(run("T01", rows, context, t01Facts, "new"));
      const known = run(
        "T01",
        rows,
        context,
        { ...t01Facts, email: "C@X.test", granteeId: C },
        "new",
      );
      expect(plan(known).grants).toHaveLength(2);
      expect(plan(known).intents.some((intent) => intent.kind === "create-stub")).toBe(false);
      expect(plan(known).grants[1]).toMatchObject({
        granteeId: C,
        status: mailEnabled ? 0 : 1,
        email: mailEnabled ? "C@X.test" : null,
      });
      assertEaInvariants(rows, known, directory, true);
      const unknown = run(
        "T01",
        rows,
        context,
        {
          ...t01Facts,
          email: "new@x.test",
          accountExists: false,
          granteeId: null,
          invitationsAllowed: true,
        },
        "new",
      );
      expect(plan(unknown).grants[1]).toMatchObject({ status: 0, granteeId: null });
      expect(plan(unknown).intents).toContainEqual({ kind: "create-stub", email: "new@x.test" });
      assertEaInvariants(rows, unknown, directory, true);
    }
  });

  it("rejects self by email or id, unknown domain, missing email, reused grant id", () => {
    denied(run("T01", [], ctx(), { ...t01Facts, email: " A@X.test " }, "new"));
    denied(run("T01", [], ctx(), { ...t01Facts, email: "z@x.test", granteeId: A }, "new"));
    denied(run("T01", [], ctx(), { ...t01Facts, domainAllowed: false }, "new"));
    denied(run("T01", [], ctx(), facts({ ...t01Facts, domainAllowed: undefined }), "new"));
    denied(run("T01", [], ctx(), { ...t01Facts, email: "" }, "new"));
    denied(run("T01", [grant()], ctx(), t01Facts, "g1"));
  });

  it("rejects missing account lookup evidence without returning a snapshot or intents", () => {
    const rows = [grant({ id: "old", granteeId: C })];
    const before = rows.map((row) => ({ ...row }));
    for (const mailEnabled of [true, false]) {
      for (const invitationsAllowed of [true, false, undefined]) {
        for (const granteeId of [B, null]) {
          const result = run(
            "T01",
            rows,
            ctx({ mailEnabled }),
            facts({ ...t01Facts, accountExists: undefined, invitationsAllowed, granteeId }),
            "new",
          );
          expect(result).toEqual({
            kind: "denied",
            status: 400,
            message: "Grantee user does not exist",
          });
          expect(result).not.toHaveProperty("grants");
          expect(result).not.toHaveProperty("intents");
          expect(rows).toEqual(before);
        }
      }
    }
  });

  it("switches on invitations for unknown accounts", () => {
    const f = { ...t01Facts, accountExists: false, granteeId: null };
    expect(run("T01", [], ctx(), { ...f, invitationsAllowed: false }, "new")).toEqual({
      kind: "denied",
      status: 400,
      message: "Grantee user does not exist",
    });
    const p = plan(run("T01", [], ctx(), { ...f, invitationsAllowed: true }, "new"));
    expect(p.intents).toContainEqual({ kind: "create-stub", email: "Bob@X.test" });
    expect(p.grants[0]).toMatchObject({ status: 0, granteeId: null });
  });

  it("validates the type and wait bounds", () => {
    for (const waitTimeDays of [0, -1, 91, 1000]) {
      expect(run("T01", [], ctx(), { ...t01Facts, waitTimeDays }, "new")).toEqual({
        kind: "denied",
        status: 400,
        message: EA_WAIT_BOUNDS,
      });
    }
    for (const waitTimeDays of [1, 90]) {
      expect(only(run("T01", [], ctx(), { ...t01Facts, waitTimeDays }, "new")).waitTimeDays).toBe(
        waitTimeDays,
      );
    }
    for (const waitTimeDays of [1.5, "7", null, Number.NaN]) {
      expect(run("T01", [], ctx(), { ...t01Facts, waitTimeDays }, "new")).toEqual({
        kind: "unresolved",
        question: "OQ-EA-11",
      });
    }
    expect(run("T01", [], ctx(), { ...t01Facts, type: 2 }, "new")).toMatchObject({
      kind: "denied",
      status: 400,
    });
    expect(only(run("T01", [], ctx(), { ...t01Facts, type: "Takeover" }, "new")).type).toBe(1);
  });
});

describe("OSV-EA-002 / OSV-AUTH-001 T02 to T05 invitation flow", () => {
  const invited = grant({ status: 0, hasKey: false, granteeId: B, email: "b@x.test" });

  it("T02 resends the invite for the grantor only, while pending", () => {
    expect(plan(run("T02", [invited], ctx())).intents).toEqual([
      { kind: "mail", template: "invite", recipient: "b@x.test" },
    ]);
    denied(run("T02", [invited], asCaller(B)));
    expect(run("T02", [grant()], ctx())).toMatchObject({
      kind: "denied",
      message: "Emergency contact already accepted or confirmed.",
    });
  });

  it("T02 with mail off accepts directly", () => {
    expect(only(run("T02", [invited], ctx({ mailEnabled: false })))).toMatchObject({
      status: 1,
      email: null,
    });
  });

  it("T03 system accept needs mail off, a grantee id and an existing account", () => {
    const c = ctx({ mailEnabled: false, callerId: "system" });
    expect(only(run("T03", [invited], c, { accountExists: true }))).toMatchObject({
      status: 1,
      email: null,
    });
    denied(run("T03", [invited], c, {}));
    denied(run("T03", [invited], ctx({ callerId: "system" }), { accountExists: true }));
    denied(run("T03", [{ ...invited, granteeId: null }], c, { accountExists: true }));
  });

  const tok = { tokenValid: true, tokenGrantId: "g1", tokenEmail: "B@x.test" };
  const asB = asCaller(B, "b@X.test");

  it("T04 binds the token to grant, email and caller", () => {
    const g = only(run("T04", [invited], asB, tok));
    expect(g).toMatchObject({ granteeId: B, status: 0 });
    expect(only(run("T04", [invited], { ...asB, mailEnabled: false }, tok))).toMatchObject({
      status: 1,
      email: null,
    });
    denied(run("T04", [invited], asB, { ...tok, tokenValid: false }));
    denied(run("T04", [invited], asB, facts({ ...tok, tokenValid: undefined })));
    denied(run("T04", [invited], asB, { ...tok, tokenGrantId: "other" }));
    denied(run("T04", [invited], asB, { ...tok, tokenEmail: "c@x.test" }));
    denied(run("T04", [invited], asB, facts({ ...tok, tokenEmail: undefined })));
    denied(run("T04", [invited], asCaller(C, "c@x.test"), { ...tok, tokenEmail: "c@x.test" }));
    denied(run("T04", [grant()], asB, tok));
  });

  it("T04/T05 reject a conflicting bound identity without effects", () => {
    const directory = new Map([
      [A, "a@x.test"],
      [B, "b@x.test"],
      [C, "c@x.test"],
    ]);
    for (const transition of ["T04", "T05"] as const) {
      for (const mailEnabled of [true, false]) {
        for (const status of [0, 1, 2, 3, 4] as const) {
          const row = Object.freeze(
            grant({ status, email: status === 0 ? " C@X.TEST " : null, hasKey: status >= 2 }),
          );
          const rows = Object.freeze([row]);
          const context = Object.freeze(ctx({ callerId: C, callerEmail: "c@x.test", mailEnabled }));
          const evidence = Object.freeze({
            tokenValid: true,
            tokenGrantId: row.id,
            tokenEmail: " C@X.test ",
            tokenGrantorMatches: true,
          });
          const before = JSON.stringify({ rows, context, evidence });
          expect(eaInvariantViolations(rows, directory)).toEqual([]);
          const result = planEaTransition(transition, rows, row.id, context, evidence);
          denied(result);
          expect(result).not.toHaveProperty("grants");
          expect(result).not.toHaveProperty("intents");
          expect(eaHasSecretField(result)).toBe(false);
          expect(JSON.stringify({ rows, context, evidence })).toBe(before);
          expect(eaInvariantViolations(rows, directory)).toEqual([]);
        }
      }
    }
  });

  it("T04/T05 bind unbound email matches and preserve same-ID behavior in both mail modes", () => {
    const directory = new Map([
      [A, "a@x.test"],
      [B, "b@x.test"],
    ]);
    for (const transition of ["T04", "T05"] as const) {
      for (const mailEnabled of [true, false]) {
        for (const binding of [
          { granteeId: null, email: " B@X.TEST " },
          { granteeId: B, email: "historical@x.test" },
          { granteeId: B, email: null },
        ]) {
          const row = Object.freeze({ ...invited, ...binding });
          const rows = Object.freeze([row]);
          const context = Object.freeze({ ...asB, mailEnabled });
          const evidence = Object.freeze({ ...tok, tokenGrantorMatches: true });
          const before = JSON.stringify({ rows, context, evidence });
          expect(eaInvariantViolations(rows, directory)).toEqual([]);
          const result = planEaTransition(transition, rows, row.id, context, evidence);
          const accepted = transition === "T05" || !mailEnabled;
          expect(plan(result).grants).toEqual([
            { ...row, granteeId: B, status: accepted ? 1 : 0, email: accepted ? null : row.email },
          ]);
          expect(plan(result).intents).toEqual([
            ...(transition === "T05" && mailEnabled
              ? [{ kind: "mail", template: "accepted", recipient: A }]
              : []),
            ...(accepted ? [{ kind: "revision", userId: A }] : []),
          ]);
          assertEaInvariants(rows, result, directory, true);
          expect(JSON.stringify({ rows, context, evidence })).toBe(before);
        }
      }
    }
  });

  it("T04/T05 retain token, pending-email and check-order denials in both mail modes", () => {
    for (const transition of ["T04", "T05"] as const) {
      for (const mailEnabled of [true, false]) {
        for (const granteeId of [null, B]) {
          const row = { ...invited, granteeId };
          const context = { ...asB, mailEnabled };
          const valid = { ...tok, tokenGrantorMatches: true };
          for (const evidence of [
            { ...valid, tokenValid: false },
            facts({ ...valid, tokenValid: undefined }),
            { ...valid, tokenGrantId: "other" },
            { ...valid, tokenEmail: "c@x.test" },
            facts({ ...valid, tokenEmail: undefined }),
          ]) {
            denied(run(transition, [row], context, evidence));
          }
          denied(run(transition, [row], { ...context, callerEmail: "new@x.test" }, valid));
          if (transition === "T05") {
            denied(run(transition, [row], context, { ...valid, tokenGrantorMatches: false }));
          }
        }
        denied(
          run(
            transition,
            [{ ...invited, granteeId: null, email: "c@x.test" }],
            { ...asB, mailEnabled },
            { ...tok, tokenGrantorMatches: true },
          ),
        );
        const accepted = { ...invited, status: 1 as const, email: null };
        expect(run(transition, [accepted], { ...asB, mailEnabled }, tok)).toEqual({
          kind: "denied",
          status: 400,
          message: transition === "T05" ? "Emergency contact already accepted." : EA_INVALID,
        });
      }
    }
  });

  it("T05 accepts with a grantor-matching token and notifies the grantor", () => {
    const r = plan(run("T05", [invited], asB, { ...tok, tokenGrantorMatches: true }));
    expect(r.grants[0]).toMatchObject({ status: 1, granteeId: B, email: null });
    expect(r.intents).toContainEqual({ kind: "mail", template: "accepted", recipient: A });
    denied(run("T05", [invited], asB, tok));
    denied(run("T05", [invited], asB, { ...tok, tokenValid: false, tokenGrantorMatches: true }));
    expect(run("T05", [grant()], asB, { ...tok, tokenGrantorMatches: true })).toMatchObject({
      kind: "denied",
    });
  });
});

describe("OSV-EA-003 T06 update", () => {
  const upd = { type: 1, waitTimeDays: 30 };

  it("checks the actor before payload and state errors", () => {
    denied(run("T06", [grant()], asCaller(C), { type: 9, waitTimeDays: 500 }));
    denied(run("T06", [grant()], asCaller(B), { type: 9, waitTimeDays: 500 }));
    denied(run("T06", [], ctx(), upd));
  });

  it("enforces the wait range and flags non-integers as unresolved", () => {
    for (const w of [0, 91, -5]) {
      expect(run("T06", [grant()], ctx(), { type: 1, waitTimeDays: w })).toEqual({
        kind: "denied",
        status: 400,
        message: EA_WAIT_BOUNDS,
      });
    }
    expect(run("T06", [grant()], ctx(), { type: 1, waitTimeDays: 2.5 })).toEqual({
      kind: "unresolved",
      question: "OQ-EA-11",
    });
    expect(only(run("T06", [grant()], ctx(), { type: 0, waitTimeDays: 90 }))).toMatchObject({
      type: 0,
      waitTimeDays: 90,
    });
  });

  it("leaves a type change on an active recovery unresolved", () => {
    expect(run("T06", [waiting()], ctx(), { type: 0, waitTimeDays: 7 })).toEqual({
      kind: "unresolved",
      question: "OQ-EA-15",
    });
    expect(run("T06", [grant({ status: 4 })], ctx(), { type: 0, waitTimeDays: 7 })).toEqual({
      kind: "unresolved",
      question: "OQ-EA-15",
    });
    expect(only(run("T06", [waiting()], ctx(), { type: 1, waitTimeDays: 9 })).waitTimeDays).toBe(9);
    expect(only(run("T06", [grant()], ctx(), { type: 0, waitTimeDays: 7 })).type).toBe(0);
  });

  it("rejects replacement without an authorized actor, confirmation and syntax evidence", () => {
    const replacement = { ...upd, replacementKey: true, keySyntaxValid: true };
    for (const status of [0, 1] as const) {
      denied(run("T06", [grant({ status, hasKey: false })], ctx(), replacement));
    }
    for (const callerId of [B, C]) {
      denied(run("T06", [grant()], asCaller(callerId), replacement));
    }
    for (const keySyntaxValid of [false, undefined]) {
      denied(run("T06", [grant()], ctx(), facts({ ...replacement, keySyntaxValid })));
    }
    expect(run("T06", [waiting()], ctx(), { ...replacement, type: 0 })).toEqual({
      kind: "unresolved",
      question: "OQ-EA-15",
    });
  });

  it("distinguishes replacement from metadata-only updates without carrying key bytes", () => {
    const directory = new Map([
      [A, "a@x.test"],
      [B, "bob@x.test"],
      [C, "c@x.test"],
    ]);
    const replacementIntent = { kind: "replace-wrapped-keys", grantIds: ["g1"] };
    for (const status of [2, 3, 4] as const) {
      const rows = [grant({ status }), grant({ id: "other", granteeId: C })];
      const withReplacement = plan(
        run("T06", rows, ctx(), { ...upd, replacementKey: true, keySyntaxValid: true }),
      );
      expect(withReplacement.intents).toEqual([replacementIntent, { kind: "revision", userId: A }]);
      assertEaInvariants(rows, withReplacement, directory, true);
      for (const replacementKey of [false, undefined]) {
        const metadataOnly = plan(run("T06", rows, ctx(), facts({ ...upd, replacementKey })));
        expect(metadataOnly.grants).toEqual(withReplacement.grants);
        expect(metadataOnly.intents).toEqual([{ kind: "revision", userId: A }]);
        assertEaInvariants(rows, metadataOnly, directory, true);
      }
    }
  });

  it("updating the wait keeps the recovery start; deadline follows the new wait", () => {
    const g90 = only(
      run("T06", [waiting({ waitTimeDays: 90 })], ctx(), { type: 1, waitTimeDays: 1 }),
    );
    expect(g90.recoveryInitiatedAt).toBe(NOW);
    expect(eaDeadline(g90)).toBe(NOW + EA_DAY);
    const g1 = only(
      run("T06", [waiting({ waitTimeDays: 1 })], ctx(), { type: 1, waitTimeDays: 90 }),
    );
    expect(g1.recoveryInitiatedAt).toBe(NOW);
    expect(eaDeadline(g1)).toBe(NOW + 90 * EA_DAY);
  });
});

describe("T07 to T12 confirm and recovery lifecycle", () => {
  it("T07 confirms an accepted grant with a public key and key syntax", () => {
    const accepted = grant({ status: 1, hasKey: false });
    const f = { granteeHasPublicKey: true, keySyntaxValid: true };
    const r = plan(run("T07", [accepted], ctx(), f));
    expect(r.grants[0]).toMatchObject({ status: 2, hasKey: true });
    expect(r.intents).toContainEqual({ kind: "mail", template: "confirmed", recipient: B });
    denied(run("T07", [accepted], ctx(), { ...f, granteeHasPublicKey: false }));
    denied(run("T07", [accepted], ctx(), { ...f, keySyntaxValid: false }));
    denied(run("T07", [accepted], asCaller(B), f));
    denied(run("T07", [grant()], ctx(), f));
  });

  it("T09 starts recovery and stamps both timestamps", () => {
    const r = plan(run("T09", [grant()], asCaller(B)));
    expect(r.grants[0]).toMatchObject({
      status: 3,
      recoveryInitiatedAt: NOW,
      lastNotificationAt: NOW,
    });
    expect(r.intents).toContainEqual({ kind: "mail", template: "initiated", recipient: A });
    denied(run("T09", [grant()], ctx()));
    denied(run("T09", [grant()], asCaller(C)));
    denied(run("T09", [waiting()], asCaller(B)));
  });

  it("T10 approves a waiting recovery as the grantor only", () => {
    const r = plan(run("T10", [waiting()], ctx()));
    expect(r.grants[0]?.status).toBe(4);
    expect(r.intents).toContainEqual({ kind: "mail", template: "approved", recipient: B });
    denied(run("T10", [waiting()], asCaller(B)));
    denied(run("T10", [grant()], ctx()));
  });

  it("T11 and T12 reset timestamps and credential epoch but keep the key flag", () => {
    const g4 = waiting({ status: 4, hasCredentialEpoch: true });
    for (const [t, row] of [
      ["T11", waiting()],
      ["T12", g4],
    ] as const) {
      const g = only(run(t, [row], ctx()));
      expect(g).toMatchObject({
        status: 2,
        recoveryInitiatedAt: null,
        lastNotificationAt: null,
        hasCredentialEpoch: false,
        hasKey: true,
      });
      expect(eaInvariantViolations([g], new Map())).toEqual([]);
    }
    denied(run("T11", [g4], ctx()));
    denied(run("T12", [waiting()], ctx()));
    denied(run("T11", [waiting()], asCaller(B)));
  });
});

describe("T13 timeout and T14 reminder", () => {
  it.each([1, 7, 90])("wait %i days: one minute early denies, exact deadline releases", (w) => {
    const row = waiting({ waitTimeDays: w });
    const sys = (now: number) => ctx({ now, callerId: "system" });
    denied(run("T13", [row], sys(NOW + w * EA_DAY - MIN)));
    const r = plan(run("T13", [row], sys(NOW + w * EA_DAY)));
    expect(r.grants[0]?.status).toBe(4);
    expect(r.intents).toContainEqual({ kind: "revision", userId: B });
    expect(r.intents).toContainEqual({ kind: "mail", template: "timed-out", recipient: A });
  });

  it("is idempotent and fails closed when disabled", () => {
    const c = ctx({ now: NOW + 8 * EA_DAY });
    const once = only(run("T13", [waiting()], c));
    denied(run("T13", [once], c));
    expect(run("T13", [waiting()], { ...c, grantorDisabled: true }).kind).toBe("denied");
    expect(run("T13", [waiting()], { ...c, enabled: false }).kind).toBe("denied");
  });

  it("T14 reminds from one day before the deadline with at least a day of spacing", () => {
    const at = (now: number) => ctx({ now });
    const row = waiting({ waitTimeDays: 7 });
    denied(run("T14", [row], at(NOW + 6 * EA_DAY - 1)));
    const g = only(run("T14", [row], at(NOW + 6 * EA_DAY)));
    expect(g.lastNotificationAt).toBe(NOW + 6 * EA_DAY);
    denied(run("T14", [g], at(NOW + 7 * EA_DAY - 1)));
    expect(run("T14", [g], at(NOW + 7 * EA_DAY)).kind).toBe("plan");
    // wait of 1 day: reminder window opens at the start but spacing still applies
    const one = waiting({ waitTimeDays: 1 });
    denied(run("T14", [one], at(NOW + EA_DAY - 1)));
    expect(only(run("T14", [one], at(NOW + EA_DAY))).lastNotificationAt).toBe(NOW + EA_DAY);
    denied(run("T14", [waiting({ status: 2 })], at(NOW + 90 * EA_DAY)));
  });
});

describe("T15 to T19 lazy release", () => {
  const due = ctx({ now: NOW + 7 * EA_DAY, callerId: B });
  const pw = { grantorHasMasterPassword: true };

  it("T15 views through the release predicate, running inline timeout when needed", () => {
    const r = plan(run("T15", [waiting({ type: 0 })], due));
    expect(r.grants[0]?.status).toBe(4);
    expect(r.intents).toContainEqual({ kind: "access-eligible", access: "view" });
    expect(r.intents).toContainEqual({ kind: "mail", template: "timed-out", recipient: A });
    const approved = plan(run("T15", [grant({ status: 4, type: 0 })], asCaller(B)));
    expect(approved.intents).toEqual([{ kind: "access-eligible", access: "view" }]);
  });

  it("denies wrong actor, wrong type, early access and a disabled grantor", () => {
    const view = waiting({ type: 0 });
    denied(run("T15", [view], { ...due, callerId: A }));
    denied(run("T15", [view], { ...due, callerId: C }));
    denied(run("T15", [waiting({ type: 1 })], due));
    denied(run("T17", [view], due, pw));
    denied(run("T15", [view], { ...due, now: NOW + 7 * EA_DAY - 1 }));
    denied(run("T15", [view], { ...due, grantorDisabled: true }));
    denied(run("T15", [grant({ type: 0 })], due));
  });

  it("T17 records the credential epoch and needs a grantor master password", () => {
    const r = plan(run("T17", [waiting()], due, pw));
    expect(r.grants[0]).toMatchObject({ status: 4, hasCredentialEpoch: true });
    expect(r.intents).toContainEqual({ kind: "credential-epoch", action: "record", userId: A });
    expect(r.intents).toContainEqual({ kind: "access-eligible", access: "takeover" });
    denied(run("T17", [waiting()], due));
    denied(run("T17", [waiting()], { ...due, grantorDisabled: true }, pw));
  });

  it("T18 offers policies access under the same predicate", () => {
    const r = plan(run("T18", [grant({ status: 4 })], asCaller(B), pw));
    expect(r.intents).toContainEqual({ kind: "access-eligible", access: "policies" });
    denied(run("T18", [grant({ status: 4 })], asCaller(B)));
    denied(run("T18", [grant({ status: 4 })], asCaller(C), pw));
  });

  describe("T19 takeover", () => {
    const ready = grant({ status: 4, hasCredentialEpoch: true });
    const f: EaFacts = {
      ...pw,
      credentialEpochMatches: true,
      passwordPayloadValid: true,
      newStyle: false,
    };

    it("applies atomic takeover intents and clears the epoch", () => {
      const r = plan(run("T19", [ready], asCaller(B), f));
      expect(r.grants[0]).toMatchObject({ status: 4, hasCredentialEpoch: false });
      expect(r.intents).toContainEqual({ kind: "takeover-atomic-effects", userId: A });
      expect(r.intents).toContainEqual({ kind: "credential-epoch", action: "advance", userId: A });
      expect(r.intents).toContainEqual({ kind: "mail", template: "password-reset", recipient: A });
    });

    it("accepts both styles; the new style needs the KDF and salt facts", () => {
      expect(
        run("T19", [ready], asCaller(B), { ...f, newStyle: true, kdfAndSaltMatch: true }).kind,
      ).toBe("plan");
      denied(run("T19", [ready], asCaller(B), { ...f, newStyle: true, kdfAndSaltMatch: false }));
      denied(run("T19", [ready], asCaller(B), { ...f, newStyle: true }));
    });

    it("denies a missing style discriminator even when other facts hold", () => {
      const { newStyle: _omitted, ...noStyle } = f;
      denied(run("T19", [ready], asCaller(B), noStyle));
      denied(run("T19", [ready], asCaller(B), { ...noStyle, kdfAndSaltMatch: true }));
    });

    it("rejects stale or missing epoch facts and bad payloads", () => {
      denied(run("T19", [ready], asCaller(B), { ...f, credentialEpochMatches: false }));
      denied(run("T19", [ready], asCaller(B), { ...f, passwordPayloadValid: false }));
      denied(run("T19", [grant({ status: 4 })], asCaller(B), f));
      denied(run("T19", [ready], asCaller(A), f));
    });

    it("a second takeover needs a fresh T17", () => {
      const after = only(run("T19", [ready], asCaller(B), f));
      denied(run("T19", [after], asCaller(B), f));
      const fresh = only(run("T17", [after], asCaller(B), pw));
      expect(run("T19", [fresh], asCaller(B), f).kind).toBe("plan");
    });
  });
});

describe("T16, T20 to T22 and deletion cascades", () => {
  it("T16 returns the parity 404", () => {
    expect(run("T16", [grant()], ctx())).toEqual({
      kind: "denied",
      status: 404,
      message: "Not Found",
    });
    expect(run("T16", [], ctx(), {}, "absent")).toEqual({
      kind: "denied",
      status: 404,
      message: "Not Found",
    });
    expect(run("T16", [grant()], asCaller(C))).toMatchObject({ status: 404 });
    for (const c of [ctx({ enabled: false }), ctx({ enabled: false, callerId: C })]) {
      for (const rows of [[grant()], []]) {
        expect(run("T16", rows, c, {}, "absent")).toEqual({
          kind: "denied",
          status: 404,
          message: "Not Found",
        });
        expect(run("T16", rows, c)).toEqual({ kind: "denied", status: 404, message: "Not Found" });
      }
    }
  });

  it("T08 is unused", () => {
    expect(run("T08", [grant()], ctx())).toEqual({ kind: "unused" });
  });

  it("T20 lets the grantor and T21 the grantee remove a grant", () => {
    const keep = grant({ id: "g2", granteeId: C });
    const r = plan(run("T20", [grant(), keep], ctx()));
    expect(r.grants).toEqual([keep]);
    expect(r.intents).toEqual([
      { kind: "revision", userId: A },
      { kind: "revision", userId: B },
    ]);
    denied(run("T20", [grant()], asCaller(B)));
    expect(plan(run("T21", [grant(), keep], asCaller(B))).grants).toEqual([keep]);
    denied(run("T21", [grant()], ctx()));
  });

  const rows = [
    grant({ id: "own" }),
    grant({ id: "as-grantee", grantorId: C, granteeId: A }),
    grant({
      id: "pending",
      grantorId: C,
      granteeId: null,
      email: " A@X.TEST ",
      status: 0,
      hasKey: false,
    }),
    grant({ id: "other", grantorId: C, granteeId: B }),
  ];

  it("T23 removes grants owned by the deleted user", () => {
    expect(plan(run("T23", rows, ctx(), { deletedUserId: A })).grants.map((g) => g.id)).toEqual([
      "as-grantee",
      "pending",
      "other",
    ]);
    denied(run("T23", rows, ctx(), { deletedUserId: C }));
    denied(run("T23", rows, ctx(), {}));
  });

  it("T24 removes grants to the user and pending ones by normalized email", () => {
    const r = plan(run("T24", rows, ctx(), { deletedUserId: A, deletedEmail: "a@x.test" }));
    expect(r.grants.map((g) => g.id)).toEqual(["own", "other"]);
    expect(plan(run("T24", rows, ctx(), { deletedUserId: A })).grants.map((g) => g.id)).toEqual([
      "own",
      "pending",
      "other",
    ]);
    denied(run("T24", rows, asCaller(C), { deletedUserId: A }));
  });

  it("OSV-AUTH-012 T24 uses historical email only for unbound invitations", () => {
    const bound = grant({
      id: "bound-invite",
      grantorId: C,
      granteeId: B,
      email: " A@X.TEST ",
      status: 0,
      hasKey: false,
    });
    const unbound = grant({
      id: "unbound-invite",
      grantorId: C,
      granteeId: null,
      email: " A@X.TEST ",
      status: 0,
      hasKey: false,
    });
    const unrelated = grant({ id: "unrelated", grantorId: B, granteeId: C });
    const input = Object.freeze([bound, unbound, unrelated].map((g) => Object.freeze(g)));
    const before = structuredClone(input);
    const context = Object.freeze(ctx());
    const evidence = Object.freeze({ deletedUserId: A, deletedEmail: "a@x.test" });
    const r = plan(planEaTransition("T24", input, "unused", context, evidence));

    expect(r.grants).toEqual([bound, unrelated]);
    expect(r.intents).toEqual([]);
    expect(eaHasSecretField(r)).toBe(false);
    expect(
      eaInvariantViolations(
        r.grants,
        new Map([
          [A, "a@x.test"],
          [B, "new-b@x.test"],
          [C, "c@x.test"],
        ]),
      ),
    ).toEqual([]);
    expect(input).toEqual(before);
    expect(context).toEqual(ctx());
    expect(evidence).toEqual({ deletedUserId: A, deletedEmail: "a@x.test" });
  });

  it("OSV-AUTH-012 T24 removes matching identities regardless of state or email", () => {
    for (const status of [0, 1, 2, 3, 4] as const) {
      for (const email of [null, "different@x.test"]) {
        const target = grant({
          grantorId: C,
          granteeId: A,
          status,
          email,
          hasKey: status >= 2,
        });
        for (const deletedEmail of [undefined, "a@x.test", "another@x.test"]) {
          const r = plan(run("T24", [target], ctx(), facts({ deletedUserId: A, deletedEmail })));
          expect(r.grants).toEqual([]);
          expect(r.intents).toEqual([]);
        }
      }
    }
  });

  it("OSV-AUTH-012 T24 preserves unbound invitations without a matching email", () => {
    const input = [grant({ granteeId: null, email: "other@x.test", status: 0, hasKey: false })];
    for (const deletedEmail of [undefined, "a@x.test"]) {
      const r = plan(run("T24", input, ctx(), facts({ deletedUserId: A, deletedEmail })));
      expect(r.grants).toEqual(input);
      expect(r.intents).toEqual([]);
    }
  });

  it("T22 lists by role and gets only for the grantor", () => {
    const list = (read: "trusted" | "granted", c: EaContext) =>
      plan(run("T22", rows, c, { read })).grants.map((g) => g.id);
    expect(list("trusted", ctx())).toEqual(["own"]);
    expect(list("granted", ctx())).toEqual(["as-grantee"]);
    expect(list("trusted", asCaller(C))).toEqual(["as-grantee", "pending", "other"]);
    expect(only(run("T22", rows, ctx(), { read: "get" }, "own"))).toEqual(rows[0]);
    denied(run("T22", rows, asCaller(B), { read: "get" }, "own"));
    denied(run("T22", rows, ctx(), { read: "get" }, "missing"));
    denied(run("T22", rows, ctx(), {}));
  });

  it("T22 with the feature off returns an empty list and denies get", () => {
    const off = ctx({ enabled: false });
    expect(run("T22", rows, off, { read: "trusted" })).toEqual({
      kind: "plan",
      grants: [],
      intents: [],
    });
    expect(run("T22", rows, off, { read: "granted" })).toEqual({
      kind: "plan",
      grants: [],
      intents: [],
    });
    expect(run("T22", rows, off, { read: "get" }).kind).toBe("denied");
  });
});

describe("T25 rotation and T26", () => {
  const rows = [
    grant({ id: "k1", status: 2 }),
    grant({ id: "k2", status: 4 }),
    grant({ id: "pending", status: 0, hasKey: false }),
    grant({ id: "foreign", grantorId: C }),
  ];
  const key = (id: string, syntaxValid = true) => ({ id, syntaxValid });

  it("replaces exactly the owned confirmed-or-later keys, all or nothing", () => {
    const r = plan(run("T25", rows, ctx(), { rotationKeys: [key("k2"), key("k1")] }));
    expect(r.intents).toEqual([
      { kind: "replace-wrapped-keys", grantIds: ["k1", "k2"] },
      { kind: "credential-epoch", action: "advance", userId: A },
    ]);
    expect(r.grants).toEqual(rows);
  });

  it("rejects missing, duplicate, foreign, pending and malformed keys", () => {
    denied(run("T25", rows, ctx()));
    for (const rotationKeys of [
      [],
      [key("k1")],
      [key("k1"), key("k1")],
      [key("k1"), key("k2"), key("foreign")],
      [key("k1"), key("pending")],
      [key("k1"), key("k2", false)],
      [key("k1"), key("k2"), key("k3")],
    ]) {
      denied(run("T25", rows, ctx(), { rotationKeys }));
    }
  });

  it("T26 only advances the credential epoch", () => {
    expect(plan(run("T26", rows, ctx())).intents).toEqual([
      { kind: "credential-epoch", action: "advance", userId: A },
    ]);
  });
});

describe("planEaTimers", () => {
  const tctx = { enabled: true, now: NOW + 7 * EA_DAY, mailEnabled: true };
  const row = (over: Partial<EaTimerRow> = {}): EaTimerRow => ({
    id: "t",
    grantorId: A,
    granteeId: B,
    status: 3,
    waitTimeDays: 7,
    recoveryInitiatedAt: NOW,
    lastNotificationAt: NOW,
    ...over,
  });

  it("releases due rows and leaves broken rows unchanged without stopping healthy ones", () => {
    const broken = [
      row({ id: "w0", waitTimeDays: 0 }),
      row({ id: "w15", waitTimeDays: 1.5 }),
      row({ id: "ws", waitTimeDays: "7" }),
      row({ id: "tn", recoveryInitiatedAt: null }),
      row({ id: "tb", recoveryInitiatedAt: Number.MAX_SAFE_INTEGER }),
      row({ id: "tf", recoveryInitiatedAt: 1.5 }),
    ];
    const good = row({ id: "ok" });
    const out = planEaTimers([...broken, good], "T13", tctx, new Set());
    expect(out.rows.slice(0, broken.length)).toEqual(broken);
    expect(out.rows[broken.length]?.status).toBe(4);
    expect(out.intents.filter((i) => i.kind === "skip")).toHaveLength(broken.length);
    expect(out.intents).toContainEqual({ kind: "revision", userId: B });
    expect(out.intents).toContainEqual({ kind: "mail", template: "timed-out", recipient: A });
  });

  it("skips disabled grantors, not-yet-due rows and non-waiting rows", () => {
    const rows = [
      row({ id: "d" }),
      row({ id: "early", recoveryInitiatedAt: NOW + 1 }),
      row({ id: "s2", status: 2 }),
    ];
    const out = planEaTimers(rows, "T13", tctx, new Set([A]));
    expect(out.rows).toEqual(rows);
    expect(out.intents).toEqual([]);
    expect(planEaTimers(rows.slice(1), "T13", tctx, new Set()).rows).toEqual(rows.slice(1));
  });

  it("T14 reminders update the last notification time and skip a bad one", () => {
    const rows = [
      row({ id: "bad", lastNotificationAt: null }),
      row({ id: "ok", lastNotificationAt: NOW }),
    ];
    const out = planEaTimers(rows, "T14", tctx, new Set());
    expect(out.rows[0]).toEqual(rows[0]);
    expect(out.rows[1]?.lastNotificationAt).toBe(tctx.now);
    expect(out.intents).toContainEqual({ kind: "skip", grantId: "bad", reason: "invalid-clock" });
    expect(out.intents).toContainEqual({ kind: "mail", template: "reminder", recipient: A });
  });

  it("does nothing when the feature is off and omits mail when mail is off", () => {
    const rows = [row()];
    expect(planEaTimers(rows, "T13", { ...tctx, enabled: false }, new Set())).toEqual({
      rows,
      intents: [],
    });
    const out = planEaTimers(rows, "T13", { ...tctx, mailEnabled: false }, new Set());
    expect(out.intents).toEqual([{ kind: "revision", userId: B }]);
  });

  it.each([1, 90])("wait %i: exact deadline versus one minute early", (w) => {
    const r = row({ waitTimeDays: w });
    expect(
      planEaTimers([r], "T13", { ...tctx, now: NOW + w * EA_DAY - MIN }, new Set()).rows[0]?.status,
    ).toBe(3);
    expect(
      planEaTimers([r], "T13", { ...tctx, now: NOW + w * EA_DAY }, new Set()).rows[0]?.status,
    ).toBe(4);
  });
});

describe("OSV-EA-008: invariants and secret-free observations", () => {
  const emails = new Map([[A, "a@x.test"]]);

  it("I1 key flag follows status and the epoch only exists when approved", () => {
    expect(eaInvariantViolations([grant({ hasKey: false })], emails)).toContain("I1");
    expect(
      eaInvariantViolations([grant({ status: 1, hasKey: true, email: null })], emails),
    ).toContain("I1");
    expect(eaInvariantViolations([grant({ hasCredentialEpoch: true })], emails)).toContain("I1");
    expect(eaInvariantViolations([grant({ status: 4, hasCredentialEpoch: true })], emails)).toEqual(
      [],
    );
  });

  it("I3 identity shape, I4 no self, I5 uniqueness, I8 wait bounds", () => {
    expect(
      eaInvariantViolations([grant({ status: 1, hasKey: false, granteeId: null })], emails),
    ).toContain("I3");
    expect(
      eaInvariantViolations(
        [grant({ status: 0, hasKey: false, granteeId: null, email: null })],
        emails,
      ),
    ).toContain("I3");
    expect(eaInvariantViolations([grant({ granteeId: A })], emails)).toContain("I4");
    expect(
      eaInvariantViolations(
        [grant({ status: 0, hasKey: false, granteeId: null, email: " A@X.test" })],
        emails,
      ),
    ).toContain("I4");
    const p = grant({ id: "p", status: 0, hasKey: false, granteeId: null, email: "b@x.test" });
    expect(eaInvariantViolations([p, { ...p, id: "q", email: "B@X.test " }], emails)).toContain(
      "I5",
    );
    expect(eaInvariantViolations([grant(), grant({ id: "g2" })], emails)).toContain("I5");
    for (const waitTimeDays of [0, 91, 1.5, "7", null]) {
      expect(eaInvariantViolations([grant({ waitTimeDays })], emails)).toContain("I8");
    }
    expect(eaInvariantViolations([grant()], emails)).toEqual([]);
  });

  it("I2 and I6 secret-field detector finds nested secret names only", () => {
    expect(eaHasSecretField(grant())).toBe(false);
    expect(eaHasSecretField({ a: [{ b: 1 }] })).toBe(false);
    expect(eaHasSecretField(null)).toBe(false);
    expect(eaHasSecretField({ grants: { x: { keyEncrypted: "synthetic" } } })).toBe(true);
    expect(eaHasSecretField({ credentialEpoch: 1 })).toBe(true);
    expect(eaHasSecretField({ newMasterPasswordHash: "synthetic" })).toBe(true);
  });

  it("I7 feature-off decisions are frozen", () => {
    const before = [grant()];
    expect(eaFrozen(before, { kind: "plan", grants: [], intents: [] })).toBe(true);
    expect(eaFrozen(before, { kind: "plan", grants: before, intents: [] })).toBe(true);
    expect(eaFrozen(before, { kind: "plan", grants: [grant({ status: 4 })], intents: [] })).toBe(
      false,
    );
    expect(
      eaFrozen(before, {
        kind: "plan",
        grants: before,
        intents: [{ kind: "revision", userId: A }],
      }),
    ).toBe(false);
    expect(eaFrozen(before, { kind: "denied", status: 400, message: "x" })).toBe(true);
  });

  it("assertEaInvariants passes clean results and throws only the invariant codes", () => {
    const dir = new Map([
      [A, "a@x.test"],
      [B, "b@x.test"],
      ["grantee-d", "d@x.test"],
    ]);
    const ok = run("T09", [grant()], asCaller(B));
    expect(() => assertEaInvariants([grant()], ok, dir, true)).not.toThrow();
    expect(() => assertEaInvariants([grant()], denyShape, dir, true)).not.toThrow();
    const noKey: EaResult = { kind: "plan", grants: [grant({ hasKey: false })], intents: [] };
    expect(() => assertEaInvariants([], noKey, dir, true)).toThrow("EA invariant: I1");
    const leaky = {
      kind: "plan",
      grants: [{ ...grant(), keyEncrypted: "synthetic" }],
      intents: [],
    } as unknown as EaResult;
    expect(() => assertEaInvariants([], leaky, dir, true)).toThrow("EA invariant: I2,I6");
    const changed: EaResult = { kind: "plan", grants: [grant({ status: 4 })], intents: [] };
    expect(() => assertEaInvariants([grant()], changed, dir, false)).toThrow("EA invariant: I7");
    expect(() => assertEaInvariants([grant()], changed, dir, true)).not.toThrow();
  });

  it("I5 catches a pending email that aliases a known grantee id", () => {
    const dir = new Map([
      [A, "a@x.test"],
      [B, "b@x.test"],
      ["grantee-d", "d@x.test"],
    ]);
    const byId = grant({ id: "by-id" });
    const byEmail = grant({
      id: "by-email",
      status: 0,
      hasKey: false,
      granteeId: null,
      email: " B@X.test",
    });
    const result: EaResult = { kind: "plan", grants: [byId, byEmail], intents: [] };
    expect(eaInvariantViolations([byId, byEmail], dir)).toEqual(["I5"]);
    expect(() => assertEaInvariants([], result, dir, true)).toThrow("EA invariant: I5");
    const other = grant({ id: "d", granteeId: "grantee-d" });
    expect(() =>
      assertEaInvariants([], { kind: "plan", grants: [byId, other], intents: [] }, dir, true),
    ).not.toThrow();
  });

  it("every transition is frozen when the feature is off", () => {
    const before = [waiting()];
    for (let n = 1; n <= 26; n++) {
      const t = `T${String(n).padStart(2, "0")}` as EaTransition;
      for (const read of ["trusted", "granted", "get"] as const) {
        const r = run(t, before, ctx({ enabled: false }), {
          read,
          deletedUserId: A,
          rotationKeys: [],
        });
        expect(eaFrozen(before, r), t).toBe(true);
      }
    }
  });
});

describe("deterministic fuzz", () => {
  const transitions = Array.from(
    { length: 26 },
    (_, i) => `T${String(i + 1).padStart(2, "0")}` as EaTransition,
  );
  let seed = 12345;
  const next = (n: number) => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return seed % n;
  };
  const pick = <T>(xs: readonly T[]): T => xs[next(xs.length)] as T;
  const waits: unknown[] = [
    0,
    1,
    7,
    90,
    91,
    -1,
    1.5,
    NaN,
    Infinity,
    "7",
    "",
    null,
    undefined,
    {},
    [],
    2 ** 53,
  ];
  const strings = ["", " ", "a@x.test", "A@X.TEST ", "b@x.test", "\u0000", "x".repeat(1000), "g1"];

  it("never throws, and rejections carry no snapshot or intents", () => {
    for (let i = 0; i < 2000; i++) {
      const rows = [
        grant({
          status: pick([0, 1, 2, 3, 4] as const),
          type: pick([0, 1] as const),
          waitTimeDays: pick(waits),
          recoveryInitiatedAt: pick([null, NOW, NOW - 90 * EA_DAY, 1.5, Number.MAX_SAFE_INTEGER]),
          lastNotificationAt: pick([null, NOW, 0, 2 ** 60]),
          granteeId: pick([B, null]),
          email: pick([null, ...strings]),
        }),
      ];
      const fuzzFacts = facts({
        type: pick([0, 1, 2, "0", "View", "Takeover", null, "x"]),
        waitTimeDays: pick(waits),
        email: pick(strings),
        domainAllowed: pick([true, false, undefined]),
        accountExists: pick([true, false, undefined]),
        invitationsAllowed: pick([true, false, undefined]),
        granteeId: pick([B, C, A, null, undefined]),
        tokenValid: pick([true, false, undefined]),
        tokenGrantId: pick(["g1", "x"]),
        tokenEmail: pick(strings),
        read: pick(["trusted", "granted", "get", undefined]),
        rotationKeys: pick([undefined, [], [{ id: "g1", syntaxValid: true }]]),
      });
      const c = ctx({
        callerId: pick([A, B, C]),
        now: pick([NOW, NOW + 100 * EA_DAY, Number.NaN, 1.5]),
        enabled: pick([true, false]),
      });
      const t = pick(transitions);
      const r = run(t, rows, c, fuzzFacts);
      expect(["plan", "denied", "unresolved", "unused"]).toContain(r.kind);
      if (r.kind !== "plan") expect(Object.keys(r)).not.toContain("intents");
      else expect(eaHasSecretField(r)).toBe(false);
      if (r.kind === "denied") expect([400, 404]).toContain(r.status);
    }
  });

  it("a stranger is denied on every grant-scoped transition, even with hostile payloads", () => {
    const scoped: EaTransition[] = [
      "T02",
      "T06",
      "T07",
      "T09",
      "T10",
      "T11",
      "T12",
      "T15",
      "T17",
      "T18",
      "T19",
      "T20",
      "T21",
    ];
    for (let i = 0; i < 500; i++) {
      const row = grant({
        status: pick([0, 1, 2, 3, 4] as const),
        waitTimeDays: pick(waits),
        type: pick([0, 1] as const),
      });
      const facts: EaFacts = {
        type: pick([0, 1, 9, "x"]),
        waitTimeDays: pick(waits),
        granteeHasPublicKey: true,
        keySyntaxValid: true,
        grantorHasMasterPassword: true,
        credentialEpochMatches: true,
        passwordPayloadValid: true,
      };
      for (const t of scoped) denied(run(t, [row], asCaller(C), facts));
    }
  });

  it("normalization is idempotent", () => {
    for (const s of strings)
      expect(normalizeEaEmail(normalizeEaEmail(s))).toBe(normalizeEaEmail(s));
  });
});
