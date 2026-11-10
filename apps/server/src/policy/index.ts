// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The single central policy module (A1 §1.3).
 *
 * Personal-vault rules live here: owner-equals-caller decisions (A2 §4.8),
 * their compiled batch predicates, and the deny-shape table (§3.9, AZ-D14).
 * Offline org predicates have no mounted consumers or production fact tables.
 * Its import contract is enforced by the architecture lint
 * (`scripts/check-arch.mjs`): `policy/` may import `db/read` only — no
 * writes, no KV or cache reads, no JWT role-claim reads. The personal rules
 * below need not even that: they are pure.
 */

export {
  type CollectionTriple,
  compileOrgPredicate,
  decideOrg,
  decideOrgBulk,
  effectiveOrgRole,
  effectiveOrgTriple,
  ORG_ACTIONS,
  ORG_DENY_MAP_STATE,
  ORG_PREDICATES,
  type OrgAction,
  type OrgDecision,
  type OrgFacts,
  type OrgOptions,
  type OrgPredicate,
  type OrgPrincipal,
  type OrgRole,
  type OrgTarget,
  renderOrgDeny,
  testOrgPredicate,
} from "./org";
export {
  decideAccountSelf,
  decidePersonalOwner,
  PERSONAL_RESOURCES,
  type PersonalDenyKind,
  type PersonalDenyShape,
  type PersonalResource,
  personalOwnerParams,
  personalOwnerSql,
  renderPersonalDeny,
} from "./personal";
