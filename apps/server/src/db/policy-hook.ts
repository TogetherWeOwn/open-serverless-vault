// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Typed `policy` predicate hook (R6 §2.4 pattern 1, A2).
 *
 * Org-scoped builders take a `policy` hook and embed the fragment it returns
 * as a write guard, so the decision and the guard come from one definition
 * (A2 AZ-D2/AZ-R6). The predicates themselves land with A2 in M2+; until
 * then there is nothing that can supply them, so org-scoped builders
 * **refuse to build** when the hook is missing instead of emitting an
 * unguarded batch. M1 has no org-scoped route, so nothing in M1 passes a
 * hook — the refusal path is the whole M1 behaviour, and it is tested.
 */

/** One compiled permission predicate: SQL fragment plus its binds. */
export interface PolicyPredicate {
  sql: string;
  params: unknown[];
}

/** The org action the guard is built for. Refined by A2 (M2+). */
export interface OrgGuardAction {
  /** Stable action name, e.g. `"collection.manage"`. */
  action: string;
  /** Acting user (`users.id`). */
  actorUserId: string;
  /** Target resource, if the action names one. */
  resource?: { kind: string; id: string };
}

/**
 * Hook the `policy` module implements in M2: compiles an org action to the
 * SQL permission predicate the batch embeds as a guard. The fragment must be
 * self-contained (its own `?1`-based binds) and read only facts on the D1
 * primary.
 */
export type PolicyPredicateHook = (action: OrgGuardAction) => PolicyPredicate;

/** Thrown when an org-scoped batch is built without A2's predicates. */
export class PolicyPredicatesUnavailableError extends Error {
  readonly action: OrgGuardAction;

  constructor(action: OrgGuardAction) {
    super(
      `db/write: refusing to build org-scoped batch for ${JSON.stringify(action.action)}: ` +
        "no policy predicate hook (A2 predicates land in M2+)",
    );
    this.name = "PolicyPredicatesUnavailableError";
    this.action = action;
  }
}

/**
 * Returns the hook or throws {@link PolicyPredicatesUnavailableError}.
 * Every org-scoped builder routes its `policy` argument through here so the
 * refusal cannot be skipped by a new builder.
 */
export function requirePolicyHook(
  policy: PolicyPredicateHook | null | undefined,
  action: OrgGuardAction,
): PolicyPredicateHook {
  if (policy == null) {
    throw new PolicyPredicatesUnavailableError(action);
  }
  return policy;
}
