// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The single central policy module (A1 §1.3).
 *
 * Personal-vault rules live here: owner-equals-caller decisions (A2 §4.8),
 * their compiled batch predicates, and the deny-shape table (§3.9, AZ-D14).
 * Org predicates land with the M4 org work; until then nothing here
 * supplies them. Its import contract is enforced by the architecture lint
 * (`scripts/check-arch.mjs`): `policy/` may import `db/read` only — no
 * writes, no KV or cache reads, no JWT role-claim reads. The personal rules
 * below need not even that: they are pure.
 */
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
