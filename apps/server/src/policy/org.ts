// SPDX-License-Identifier: AGPL-3.0-or-later
/** Offline org policy. The fact-table SQL contract is not a production schema. */
import {
  all,
  any,
  column as c,
  compile,
  type Expression,
  eq,
  evaluate,
  exists,
  type Facts,
  not,
  type Row,
  value as v,
} from "./org-expression";
import { renderPersonalDeny } from "./personal";

export type OrgFacts = Facts;
export type OrgRole = 0 | 1 | 2 | 3 | 4;
export type OrgPrincipal =
  | { kind: "User"; userId: string }
  | {
      kind:
        | "Anonymous"
        | "OrgApiKey"
        | "SendAccess"
        | "Download"
        | "InviteHolder"
        | "AnonInviteHolder"
        | "Admin"
        | "System";
    };
export interface OrgTarget {
  kind: "organization" | "collection" | "cipher";
  id: string;
  organizationId: string;
}
export interface OrgOptions {
  groupsEnabled: boolean;
}
export interface CollectionTriple {
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}
export const ORG_PREDICATES = [
  "confirmed",
  "full",
  "owner",
  "admin",
  "readable",
  "writable",
  "collection_editable",
  "sync_visible",
  "org_view",
  "can_write_collection",
  "can_manage_collection",
] as const;
export type OrgPredicate = (typeof ORG_PREDICATES)[number];

/** Only the offline, resource-level actions implemented here; no runtime route map. */
export const ORG_ACTIONS = {
  "org.read": { kind: "organization", predicate: "owner" },
  "org.update": { kind: "organization", predicate: "owner" },
  "org.vault.purge": { kind: "organization", predicate: "owner" },
  "org.export": { kind: "organization", predicate: "admin" },
  "org.vault.list": { kind: "organization", predicate: "full" },
  "collection.read": { kind: "collection", predicate: "readable" },
  "collection.link": { kind: "collection", predicate: "can_write_collection" },
  "collection.read_details": { kind: "collection", predicate: "can_manage_collection" },
  "collection.read_users": { kind: "collection", predicate: "can_manage_collection" },
  "collection.update": { kind: "collection", predicate: "can_manage_collection" },
  "collection.delete": { kind: "collection", predicate: "can_manage_collection" },
  "cipher.read": { kind: "cipher", predicate: "readable" },
  "cipher.sync": { kind: "cipher", predicate: "sync_visible" },
  "cipher.partial": { kind: "cipher", predicate: "readable" },
  "cipher.archive": { kind: "cipher", predicate: "readable" },
  "cipher.update": { kind: "cipher", predicate: "writable" },
  "cipher.delete.soft": { kind: "cipher", predicate: "writable" },
  "cipher.delete.hard": { kind: "cipher", predicate: "writable" },
  "cipher.restore": { kind: "cipher", predicate: "writable" },
  "cipher.collections.set": { kind: "cipher", predicate: "collection_editable" },
} as const satisfies Record<string, { kind: OrgTarget["kind"]; predicate: OrgPredicate }>;
export type OrgAction = keyof typeof ORG_ACTIONS;

const field = (name: string, literal: string | number): Expression => eq(c(name), v(literal));
const same = (left: string, right: string): Expression => eq(c(left), c(right));
const FALSE = any();

/** One relational definition, interpreted over facts or compiled for a batch guard. */
function definition(
  userId: string,
  predicate: OrgPredicate | "read_only" | "hide_passwords" | "manage",
  target: OrgTarget,
  options: OrgOptions,
): Expression {
  const org = target.organizationId;
  const role = (...roles: OrgRole[]) => any(...roles.map((role) => field("m.type", role)));
  const member = (term: Expression) =>
    exists(
      "memberships",
      "m",
      all(
        field("m.user_id", userId),
        field("m.organization_id", org),
        field("m.status", 2),
        role(0, 1, 2, 3, 4),
        not(
          exists(
            "memberships",
            "duplicate",
            all(
              field("duplicate.user_id", userId),
              field("duplicate.organization_id", org),
              not(same("duplicate.id", "m.id")),
            ),
          ),
        ),
        term,
      ),
    );
  const group = (term: Expression) =>
    options.groupsEnabled
      ? exists(
          "group_members",
          "gm",
          all(
            same("gm.membership_id", "m.id"),
            field("gm.organization_id", org),
            exists(
              "groups",
              "g",
              all(same("g.id", "gm.group_id"), field("g.organization_id", org), term),
            ),
          ),
        )
      : FALSE;
  const accessAll = any(
    field("m.access_all", 1),
    all(
      role(4),
      field("m.create_new_collections", 1),
      field("m.edit_any_collection", 1),
      field("m.delete_any_collection", 1),
    ),
    group(field("g.access_all", 1)),
  );
  const full = any(role(0, 1), accessAll);
  const direct = (term: Expression) =>
    exists(
      "collection_users",
      "du",
      all(
        same("du.membership_id", "m.id"),
        same("du.collection_id", "k.id"),
        field("du.organization_id", org),
        term,
      ),
    );
  const grouped = (term: Expression) =>
    group(
      exists(
        "collection_groups",
        "gg",
        all(
          same("gg.group_id", "g.id"),
          same("gg.collection_id", "k.id"),
          field("gg.organization_id", org),
          term,
        ),
      ),
    );
  const grant = (flag?: "read_only" | "hide_passwords" | "manage", desired = 1): Expression => {
    if (!flag) return any(direct(all()), grouped(all()));
    // Direct assignment wins. Group restriction bits combine with AND, manage with OR.
    const groupFlag =
      flag === "manage"
        ? grouped(field(`gg.${flag}`, desired))
        : all(grouped(all()), not(grouped(field(`gg.${flag}`, desired === 1 ? 0 : 1))));
    return any(direct(field(`du.${flag}`, desired)), all(not(direct(all())), groupFlag));
  };
  const collection = (term: Expression) =>
    exists(
      "collections",
      "k",
      all(
        field("k.organization_id", org),
        target.kind === "collection"
          ? field("k.id", target.id)
          : exists(
              "cipher_collections",
              "ck",
              all(
                field("ck.cipher_id", target.id),
                same("ck.collection_id", "k.id"),
                field("ck.organization_id", org),
              ),
            ),
        term,
      ),
    );
  const reached = collection(grant());
  // A permissive restriction bit is present when any reached collection has it cleared.
  const permissive = (flag: "read_only" | "hide_passwords") =>
    collection(all(grant(), not(grant(flag))));
  const managed = collection(grant("manage"));
  const readable = any(full, reached);
  const writable = any(full, permissive("read_only"), managed);
  let condition: Expression;
  switch (predicate) {
    case "confirmed":
      condition = all();
      break;
    case "owner":
      condition = role(0);
      break;
    case "admin":
      condition = role(0, 1);
      break;
    case "full":
    case "org_view":
      condition = full;
      break;
    case "readable":
      condition = readable;
      break;
    case "writable":
    case "can_write_collection":
      condition = writable;
      break;
    case "collection_editable":
      condition = any(full, managed, all(permissive("read_only"), permissive("hide_passwords")));
      break;
    case "sync_visible":
      condition = any(accessAll, reached);
      break;
    case "can_manage_collection":
      condition = any(role(0, 1), all(role(3, 4), any(full, managed)));
      break;
    case "read_only":
      condition = all(not(full), reached, not(permissive("read_only")));
      break;
    case "hide_passwords":
      condition = all(not(full), reached, not(permissive("hide_passwords")));
      break;
    case "manage":
      condition = any(full, managed);
      break;
  }
  const resource =
    target.kind === "organization"
      ? all(eq(v(target.id), v(org)))
      : exists(
          target.kind === "cipher" ? "ciphers" : "collections",
          "resource",
          all(field("resource.id", target.id), field("resource.organization_id", org)),
        );
  return all(resource, member(condition));
}

export function testOrgPredicate(
  userId: string,
  predicate: OrgPredicate,
  target: OrgTarget,
  facts: OrgFacts,
  options: OrgOptions,
): boolean {
  return userId.length > 0 && evaluate(definition(userId, predicate, target, options), facts);
}

export function compileOrgPredicate(
  userId: string,
  predicate: OrgPredicate,
  target: OrgTarget,
  options: OrgOptions,
  firstSlot = 1,
): { sql: string; params: (string | number | null)[] } {
  return compile(
    userId.length > 0 ? definition(userId, predicate, target, options) : FALSE,
    firstSlot,
  );
}

export function effectiveOrgRole(
  userId: string,
  organizationId: string,
  facts: OrgFacts,
): OrgRole | null {
  if (!userId) return null;
  const rows = facts.memberships.filter(
    (row) => row.user_id === userId && row.organization_id === organizationId,
  );
  // Duplicate membership facts are malformed, not an opportunity to select a stronger role.
  if (rows.length !== 1) return null;
  const row = rows[0];
  return row?.status === 2 && [0, 1, 2, 3, 4].includes(row.type as number)
    ? (row.type as OrgRole)
    : null;
}

export function effectiveOrgTriple(
  userId: string,
  target: OrgTarget,
  facts: OrgFacts,
  options: OrgOptions,
): CollectionTriple | null {
  if (
    target.kind === "organization" ||
    !testOrgPredicate(userId, "readable", target, facts, options)
  )
    return null;
  return {
    readOnly: evaluate(definition(userId, "read_only", target, options), facts),
    hidePasswords: evaluate(definition(userId, "hide_passwords", target, options), facts),
    manage: evaluate(definition(userId, "manage", target, options), facts),
  };
}

export type OrgDenyKind = "unauthenticated" | "not_found" | "forbidden" | "scope_mismatch";
export type OrgDecision =
  | { outcome: "deny"; kind: OrgDenyKind }
  | {
      outcome: "allow";
      action: OrgAction;
      target: OrgTarget;
      role: OrgRole;
      triple: CollectionTriple | null;
      predicates: readonly OrgPredicate[];
    };

/** No authentication, re-authentication, mutations, serializers or key handling here. */
export function decideOrg(
  principal: OrgPrincipal,
  action: OrgAction,
  target: OrgTarget,
  facts: OrgFacts,
  options: OrgOptions,
  requestOrganizationIds: readonly string[] = [],
): OrgDecision {
  if (principal.kind === "Anonymous") return { outcome: "deny", kind: "unauthenticated" };
  if (new Set(requestOrganizationIds).size > 1) return { outcome: "deny", kind: "scope_mismatch" };
  if (principal.kind !== "User" || !principal.userId) return { outcome: "deny", kind: "not_found" };
  const rule = Object.hasOwn(ORG_ACTIONS, action) ? ORG_ACTIONS[action] : undefined;
  if (!rule || rule.kind !== target.kind) return { outcome: "deny", kind: "not_found" };
  if (requestOrganizationIds.some((id) => id !== target.organizationId))
    return { outcome: "deny", kind: "not_found" };
  const role = effectiveOrgRole(principal.userId, target.organizationId, facts);
  if (role === null || !testOrgPredicate(principal.userId, "confirmed", target, facts, options))
    return { outcome: "deny", kind: "not_found" };
  if (!testOrgPredicate(principal.userId, rule.predicate, target, facts, options)) {
    const visible =
      target.kind === "organization" ||
      testOrgPredicate(principal.userId, "readable", target, facts, options);
    return {
      outcome: "deny",
      kind: visible && action !== "org.vault.list" ? "forbidden" : "not_found",
    };
  }
  return {
    outcome: "allow",
    action,
    target: { ...target },
    role,
    triple: effectiveOrgTriple(principal.userId, target, facts, options),
    predicates: [rule.predicate],
  };
}

/** Working deny table only: the route-facing decision remains pending. */
export const ORG_DENY_MAP_STATE = "pending D-1" as const;
export function renderOrgDeny(kind: OrgDenyKind, forbiddenStatus: 400 | 404) {
  const table = {
    unauthenticated: { status: 401, body: "Unauthorized." },
    not_found: renderPersonalDeny("cipher", "not_found", forbiddenStatus),
    forbidden: renderPersonalDeny("cipher", "forbidden", forbiddenStatus),
    scope_mismatch: { status: 400, body: "Organization mismatch" },
  } as const;
  return table[kind];
}

/** Bulk fixtures reuse the single decision, without executing any writes. */
export function decideOrgBulk(
  principal: OrgPrincipal,
  action: OrgAction,
  targets: readonly OrgTarget[],
  facts: OrgFacts,
  options: OrgOptions,
): { allowed: boolean; decisions: OrgDecision[] } {
  const decisions = targets.map((target) => decideOrg(principal, action, target, facts, options));
  return { allowed: decisions.every((decision) => decision.outcome === "allow"), decisions };
}

/** Presence-only fact rows; values must never contain vault or key material. */
export type OrgFactRow = Row;
