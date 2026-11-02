// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * `db/` — guarded statements and batches (A1 §1.3).
 *
 * This module exposes only guarded batch builders: an authenticated batch
 * cannot be built without a stamp guard (R6 §2.4 pattern 7), and an
 * org-scoped one without a `policy` predicate (pattern 1). Revision bumps
 * (ADR-003 §3.1) are added by the builder, not by callers. No `BEGIN`, no
 * read replicas in v1.
 */

export {
  type AuthenticatedBatchInput,
  type BuiltBatch,
  buildAuthenticatedBatch,
  buildConditionalFlipBatch,
  buildCredentialGrantBatch,
  buildOrgScopedBatch,
  buildPersonalBatch,
  buildRefreshGrantBatch,
  buildRevocationBatch,
  type ConditionalFlipInput,
  type CredentialGrantInput,
  type FlipPairSpec,
  guardedUserUpdatePart,
  type OrgScopedBatchInput,
  type PersonalBatchInput,
  type PersonalTarget,
  personalOwnerAbortGuardPart,
  policyAbortGuardPart,
  type RefreshGrantInput,
  type RevocationInput,
} from "./batches";
export { readConfigOverrides } from "./config";
export {
  type BatchPart,
  compareAndSwapGuardPart,
  type StampContext,
  stampAbortGuardPart,
  stampExistsSql,
  stampParams,
  stampPredicateSql,
} from "./guards";
export {
  AUTHORIZATION_GUARD_STATUS,
  type GuardFailureContext,
  type GuardFailureStatus,
  type GuardReread,
  mapGuardFailureToStatus,
  resolveGuardFailure,
} from "./mapper";
export {
  type OrgGuardAction,
  type PolicyPredicate,
  type PolicyPredicateHook,
  PolicyPredicatesUnavailableError,
  requirePolicyHook,
} from "./policy-hook";
export {
  dbFromEnv,
  type Rule1Context,
  readRule1Context,
  readServerKeyPrivate,
  readServerKeySet,
  readStampException,
  type StoredServerKey,
} from "./read";
export { type BumpTargets, revisionBumpPart, shiftPlaceholders } from "./revision";
export {
  insertServerKey,
  isUniqueViolation,
  rollServerKey,
  type ServerKeyInsert,
} from "./write-server-keys";
