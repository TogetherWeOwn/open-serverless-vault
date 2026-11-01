// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * The single central policy module (A1 §1.3).
 *
 * STUB: the authorization model and its SQL permission predicates land with
 * the M2+ authorization work. Until then this module exports no runtime
 * behaviour. Its import contract is already enforced by the architecture
 * lint (`scripts/check-arch.mjs`): `policy/` may import `db/read` only —
 * no writes, no KV or cache reads, no JWT role-claim reads.
 */
export {};
