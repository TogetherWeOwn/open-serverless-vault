// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Deterministic synthetic actor generator and hand-coded expectation matrix for
 * the offline org policy. OFFLINE FIXTURES ONLY: these are not a live-reference
 * pass and say nothing about reference-instance behaviour. All data is synthetic.
 *
 * The expectations below are written by hand per actor category. They must never
 * be computed with the policy functions under test.
 */
import type {
  OrgAction,
  OrgFactRow,
  OrgFacts,
  OrgPrincipal,
  OrgTarget,
} from "../../src/policy/org";

export const ORG = "o";
export const COLLECTION = "k";
export const CIPHER = "c";
export const FOREIGN_ORG = "o2";
export const FOREIGN_COLLECTION = "k2";
export const FOREIGN_CIPHER = "c2";

export const ACTOR_NAMES = [
  "Owner",
  "Admin",
  "ManagerFull",
  "ManagerManageK",
  "ManagerNoManage",
  "CustomAll3",
  "CustomOneFlag",
  "UserReadWrite",
  "UserReadOnly",
  "UserHidePasswords",
  "AdminInvited",
  "AdminAccepted",
  "AdminRevoked",
  "UserInvited",
  "UserAccepted",
  "UserRevoked",
  "ForeignOrgAdmin",
  "UnrelatedUser",
  "Anonymous",
  "OrgApiKey",
  "SendAccess",
  "EmergencyGrantee",
  "AdminPanel",
  "Download",
  "InviteHolder",
  "AnonInviteHolder",
] as const;
export type OrgActorName = (typeof ACTOR_NAMES)[number];

export type GrantSource = "direct" | "group";
export interface Variant {
  groupsEnabled: boolean;
  grantSource: GrantSource;
}
export const VARIANTS: readonly Variant[] = [
  { groupsEnabled: true, grantSource: "direct" },
  { groupsEnabled: false, grantSource: "direct" },
  { groupsEnabled: true, grantSource: "group" },
  { groupsEnabled: false, grantSource: "group" },
];

export interface Grant {
  readOnly: 0 | 1;
  hidePasswords: 0 | 1;
  manage: 0 | 1;
}
export interface OrgActor {
  name: OrgActorName;
  principal: OrgPrincipal;
  /** Null for non-user principals. */
  userId: string | null;
  membership: null | {
    id: string;
    organizationId: string;
    status: -1 | 0 | 1 | 2;
    type: 0 | 1 | 2 | 3 | 4;
    accessAll: 0 | 1;
    createNew: 0 | 1;
    editAny: 0 | 1;
    deleteAny: 0 | 1;
    /** Access-all granted through the group rather than the membership (group source). */
    groupAccessAll: boolean;
    grant: Grant | null;
  };
}

const RW: Grant = { readOnly: 0, hidePasswords: 0, manage: 0 };
type M = NonNullable<OrgActor["membership"]>;
function member(key: string, status: M["status"], type: M["type"], extra: Partial<M> = {}): M {
  return {
    id: `m:${key}`,
    organizationId: ORG,
    status,
    type,
    accessAll: 0,
    createNew: 0,
    editAny: 0,
    deleteAny: 0,
    groupAccessAll: false,
    grant: null,
    ...extra,
  };
}

/** Always returns the same 26 actors in ACTOR_NAMES order. */
export function buildActors(): OrgActor[] {
  const user = (name: OrgActorName, m: M | null): OrgActor => ({
    name,
    principal: { kind: "User", userId: `u:${name}` },
    userId: `u:${name}`,
    membership: m,
  });
  const other = (
    name: OrgActorName,
    kind: Exclude<OrgPrincipal["kind"], "User" | "System">,
  ): OrgActor => ({
    name,
    principal: { kind } as OrgPrincipal,
    userId: null,
    membership: null,
  });
  const byName: Record<OrgActorName, OrgActor> = {
    Owner: user("Owner", member("Owner", 2, 0)),
    Admin: user("Admin", member("Admin", 2, 1)),
    ManagerFull: user(
      "ManagerFull",
      member("ManagerFull", 2, 3, { accessAll: 1, groupAccessAll: true }),
    ),
    ManagerManageK: user(
      "ManagerManageK",
      member("ManagerManageK", 2, 3, { grant: { readOnly: 1, hidePasswords: 1, manage: 1 } }),
    ),
    ManagerNoManage: user("ManagerNoManage", member("ManagerNoManage", 2, 3, { grant: RW })),
    CustomAll3: user(
      "CustomAll3",
      member("CustomAll3", 2, 4, { createNew: 1, editAny: 1, deleteAny: 1 }),
    ),
    CustomOneFlag: user("CustomOneFlag", member("CustomOneFlag", 2, 4, { editAny: 1, grant: RW })),
    UserReadWrite: user("UserReadWrite", member("UserReadWrite", 2, 2, { grant: RW })),
    UserReadOnly: user(
      "UserReadOnly",
      member("UserReadOnly", 2, 2, { grant: { readOnly: 1, hidePasswords: 0, manage: 0 } }),
    ),
    UserHidePasswords: user(
      "UserHidePasswords",
      member("UserHidePasswords", 2, 2, { grant: { readOnly: 0, hidePasswords: 1, manage: 0 } }),
    ),
    AdminInvited: user("AdminInvited", member("AdminInvited", 0, 1)),
    AdminAccepted: user("AdminAccepted", member("AdminAccepted", 1, 1)),
    AdminRevoked: user("AdminRevoked", member("AdminRevoked", -1, 1)),
    UserInvited: user("UserInvited", member("UserInvited", 0, 2, { grant: RW })),
    UserAccepted: user("UserAccepted", member("UserAccepted", 1, 2, { grant: RW })),
    UserRevoked: user("UserRevoked", member("UserRevoked", -1, 2, { grant: RW })),
    ForeignOrgAdmin: user("ForeignOrgAdmin", {
      ...member("ForeignOrgAdmin", 2, 1),
      organizationId: FOREIGN_ORG,
    }),
    UnrelatedUser: user("UnrelatedUser", null),
    Anonymous: other("Anonymous", "Anonymous"),
    OrgApiKey: other("OrgApiKey", "OrgApiKey"),
    SendAccess: other("SendAccess", "SendAccess"),
    EmergencyGrantee: user("EmergencyGrantee", null),
    AdminPanel: other("AdminPanel", "Admin"),
    Download: other("Download", "Download"),
    InviteHolder: other("InviteHolder", "InviteHolder"),
    AnonInviteHolder: other("AnonInviteHolder", "AnonInviteHolder"),
  };
  return ACTOR_NAMES.map((name) => byName[name]);
}

/** Fact tables in the shape the policy interprets (and the parent mirrors into SQL). */
export function buildFacts(
  grantSource: GrantSource,
  actors: readonly OrgActor[] = buildActors(),
): OrgFacts {
  const memberships: OrgFactRow[] = [];
  const groups: OrgFactRow[] = [];
  const groupMembers: OrgFactRow[] = [];
  const collectionUsers: OrgFactRow[] = [];
  const collectionGroups: OrgFactRow[] = [];
  for (const actor of actors) {
    const m = actor.membership;
    if (!m || !actor.userId) continue;
    const viaGroup = grantSource === "group" && m.organizationId === ORG;
    memberships.push({
      id: m.id,
      user_id: actor.userId,
      organization_id: m.organizationId,
      status: m.status,
      type: m.type,
      access_all: viaGroup ? 0 : m.accessAll,
      create_new_collections: m.createNew,
      edit_any_collection: m.editAny,
      delete_any_collection: m.deleteAny,
    });
    if (!viaGroup || (!m.grant && !m.groupAccessAll)) {
      if (m.grant) {
        collectionUsers.push({
          membership_id: m.id,
          collection_id: COLLECTION,
          organization_id: ORG,
          read_only: m.grant.readOnly,
          hide_passwords: m.grant.hidePasswords,
          manage: m.grant.manage,
        });
      }
      continue;
    }
    const groupId = `g:${m.id}`;
    groups.push({ id: groupId, organization_id: ORG, access_all: m.groupAccessAll ? 1 : 0 });
    groupMembers.push({ membership_id: m.id, group_id: groupId, organization_id: ORG });
    if (m.grant) {
      collectionGroups.push({
        group_id: groupId,
        collection_id: COLLECTION,
        organization_id: ORG,
        read_only: m.grant.readOnly,
        hide_passwords: m.grant.hidePasswords,
        manage: m.grant.manage,
      });
    }
  }
  return {
    memberships,
    groups,
    group_members: groupMembers,
    collection_users: collectionUsers,
    collection_groups: collectionGroups,
    collections: [
      { id: COLLECTION, organization_id: ORG },
      { id: FOREIGN_COLLECTION, organization_id: FOREIGN_ORG },
    ],
    ciphers: [
      { id: CIPHER, organization_id: ORG },
      { id: FOREIGN_CIPHER, organization_id: FOREIGN_ORG },
    ],
    cipher_collections: [
      { cipher_id: CIPHER, collection_id: COLLECTION, organization_id: ORG },
      {
        cipher_id: FOREIGN_CIPHER,
        collection_id: FOREIGN_COLLECTION,
        organization_id: FOREIGN_ORG,
      },
    ],
  };
}

export const KIND_ORDER = ["organization", "collection", "cipher"] as const;
export function targetFor(kind: OrgTarget["kind"], foreign = false): OrgTarget {
  const ids = foreign
    ? { organization: FOREIGN_ORG, collection: FOREIGN_COLLECTION, cipher: FOREIGN_CIPHER }
    : { organization: ORG, collection: COLLECTION, cipher: CIPHER };
  return { kind, id: ids[kind], organizationId: foreign ? FOREIGN_ORG : ORG };
}

// --- Hand-coded expectations, by actor category (direct grants, groups enabled). ---
const OWNER: OrgActorName[] = ["Owner"];
const ADMINS: OrgActorName[] = ["Owner", "Admin"];
/** Full by role or by access-all / all three custom flags. */
const FULL: OrgActorName[] = ["Owner", "Admin", "ManagerFull", "CustomAll3"];
/** Confirmed members holding a grant on k, without full access. */
const GRANTED_ALL: OrgActorName[] = [
  "ManagerManageK",
  "ManagerNoManage",
  "CustomOneFlag",
  "UserReadWrite",
  "UserReadOnly",
  "UserHidePasswords",
];
const READABLE: OrgActorName[] = [...FULL, ...GRANTED_ALL];
/** Write: read_only cleared on a reached collection, or manage. Excludes User readonly. */
const WRITABLE: OrgActorName[] = [
  ...FULL,
  "ManagerManageK",
  "ManagerNoManage",
  "CustomOneFlag",
  "UserReadWrite",
  "UserHidePasswords",
];
/** Managers: owner/admin, or manager/custom with full or manage. */
const MANAGE_COLLECTION: OrgActorName[] = [...FULL, "ManagerManageK"];
/** Owner and Admin carry no access-all and no grant, so sync does not list the cipher. */
const SYNC: OrgActorName[] = ["ManagerFull", "CustomAll3", ...GRANTED_ALL];
/** Full, manage, or a reached collection that clears both restriction bits. */
const COLLECTIONS_SET: OrgActorName[] = [
  ...FULL,
  "ManagerManageK",
  "ManagerNoManage",
  "CustomOneFlag",
  "UserReadWrite",
];

const BASE: Record<OrgAction, readonly OrgActorName[]> = {
  "org.read": OWNER,
  "org.update": OWNER,
  "org.vault.purge": OWNER,
  "org.export": ADMINS,
  "org.vault.list": FULL,
  "collection.read": READABLE,
  "collection.link": WRITABLE,
  "collection.read_details": MANAGE_COLLECTION,
  "collection.read_users": MANAGE_COLLECTION,
  "collection.update": MANAGE_COLLECTION,
  "collection.delete": MANAGE_COLLECTION,
  "cipher.read": READABLE,
  "cipher.sync": SYNC,
  "cipher.partial": READABLE,
  "cipher.archive": READABLE,
  "cipher.update": WRITABLE,
  "cipher.delete.soft": WRITABLE,
  "cipher.delete.hard": WRITABLE,
  "cipher.restore": WRITABLE,
  "cipher.collections.set": COLLECTIONS_SET,
};

/** Actors whose access does not depend on a group or direct grant. */
const GRANT_INDEPENDENT: readonly OrgActorName[] = ["Owner", "Admin", "CustomAll3"];

/** Allow set for targets inside organization `o`. */
export function expectedAllow(variant: Variant): Record<OrgAction, readonly OrgActorName[]> {
  // With groups disabled, group-sourced grants and group access-all vanish.
  const dropGrants = variant.grantSource === "group" && !variant.groupsEnabled;
  const out = {} as Record<OrgAction, readonly OrgActorName[]>;
  for (const action of Object.keys(BASE) as OrgAction[]) {
    out[action] = dropGrants
      ? BASE[action].filter((n) => GRANT_INDEPENDENT.includes(n))
      : BASE[action];
  }
  return out;
}

/** Allow set for targets inside the foreign org `o2`: only its own admin. Sync is denied (no access-all, no grant). */
export const EXPECTED_FOREIGN_ALLOW: Record<OrgAction, readonly OrgActorName[]> = (() => {
  const admin: OrgActorName[] = ["ForeignOrgAdmin"];
  const none: OrgActorName[] = [];
  return {
    "org.read": none,
    "org.update": none,
    "org.vault.purge": none,
    "org.export": admin,
    "org.vault.list": admin,
    "collection.read": admin,
    "collection.link": admin,
    "collection.read_details": admin,
    "collection.read_users": admin,
    "collection.update": admin,
    "collection.delete": admin,
    "cipher.read": admin,
    "cipher.sync": none,
    "cipher.partial": admin,
    "cipher.archive": admin,
    "cipher.update": admin,
    "cipher.delete.soft": admin,
    "cipher.delete.hard": admin,
    "cipher.restore": admin,
    "cipher.collections.set": admin,
  };
})();

/** Hand-coded effective triples on collection k / cipher c (when readable). */
export const EXPECTED_TRIPLE: Partial<
  Record<OrgActorName, { readOnly: boolean; hidePasswords: boolean; manage: boolean }>
> = {
  Owner: { readOnly: false, hidePasswords: false, manage: true },
  Admin: { readOnly: false, hidePasswords: false, manage: true },
  ManagerFull: { readOnly: false, hidePasswords: false, manage: true },
  CustomAll3: { readOnly: false, hidePasswords: false, manage: true },
  ManagerManageK: { readOnly: true, hidePasswords: true, manage: true },
  ManagerNoManage: { readOnly: false, hidePasswords: false, manage: false },
  CustomOneFlag: { readOnly: false, hidePasswords: false, manage: false },
  UserReadWrite: { readOnly: false, hidePasswords: false, manage: false },
  UserReadOnly: { readOnly: true, hidePasswords: false, manage: false },
  UserHidePasswords: { readOnly: false, hidePasswords: true, manage: false },
};
