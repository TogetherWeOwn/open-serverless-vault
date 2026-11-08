// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Contract IDs trace source-only policy prerequisites against synthetic facts.
 * No route, lifecycle, wire-response or live-reference parity is qualified here.
 * Shared SQL/bind/equivalence fixtures exercise OSV-ORG-011 / OSV-ORG-013;
 * the stale-fact guard also exercises OSV-ORG-008. Deny shapes remain provisional.
 */
import { describe, expect, it } from "vitest";
import {
  compileOrgPredicate,
  decideOrg,
  decideOrgBulk,
  effectiveOrgRole,
  effectiveOrgTriple,
  ORG_DENY_MAP_STATE,
  ORG_PREDICATES,
  type OrgFacts,
  type OrgTarget,
  renderOrgDeny,
  testOrgPredicate,
} from "../../src/policy/index";
import { seedFactDatabase } from "./fact-db";

const OPTIONS = { groupsEnabled: true };
const TARGET: OrgTarget = { kind: "cipher", id: "c", organizationId: "o" };
const COLLECTION: OrgTarget = { kind: "collection", id: "k", organizationId: "o" };
const USER = { kind: "User", userId: "u" } as const;

function fixture(): OrgFacts {
  return {
    memberships: [
      {
        id: "m",
        user_id: "u",
        organization_id: "o",
        status: 2,
        type: 2,
        access_all: 0,
        create_new_collections: 0,
        edit_any_collection: 0,
        delete_any_collection: 0,
      },
    ],
    groups: [{ id: "g", organization_id: "o", access_all: 0 }],
    group_members: [{ membership_id: "m", group_id: "g", organization_id: "o" }],
    collection_users: [],
    collection_groups: [
      {
        group_id: "g",
        collection_id: "k",
        organization_id: "o",
        read_only: 0,
        hide_passwords: 0,
        manage: 0,
      },
    ],
    collections: [
      { id: "k", organization_id: "o" },
      { id: "k2", organization_id: "o" },
    ],
    ciphers: [
      { id: "c", organization_id: "o" },
      { id: "c2", organization_id: "o2" },
    ],
    cipher_collections: [{ cipher_id: "c", collection_id: "k", organization_id: "o" }],
  };
}
const replaceRow = (
  facts: OrgFacts,
  table: keyof OrgFacts,
  change: Record<string, string | number>,
) => ({
  ...facts,
  [table]: facts[table].map((row) => ({ ...row, ...change })),
});

async function sqlTruth(
  db: D1Database,
  predicate: (typeof ORG_PREDICATES)[number],
  facts: OrgFacts,
  target = TARGET,
) {
  const guard = compileOrgPredicate("u", predicate, target, OPTIONS);
  expect(guard.params.length).toBeLessThanOrEqual(20);
  expect(guard.sql.length).toBeLessThan(100_000);
  const result = await db
    .prepare(`SELECT (${guard.sql}) AS allowed`)
    .bind(...guard.params)
    .first<{ allowed: number }>();
  expect(Boolean(result?.allowed), predicate).toBe(
    testOrgPredicate("u", predicate, target, facts, OPTIONS),
  );
}

describe("offline org predicates (not live-reference qualification)", () => {
  // OSV-ORG-011 / OSV-ORG-012: direct/group grants and the groups-enabled switch.
  it("computes collection triples, direct precedence and group unions", () => {
    const base = fixture();
    expect(effectiveOrgTriple("u", TARGET, base, OPTIONS)).toEqual({
      readOnly: false,
      hidePasswords: false,
      manage: false,
    });
    const restricted = {
      ...base,
      collection_users: [
        {
          membership_id: "m",
          collection_id: "k",
          organization_id: "o",
          read_only: 1,
          hide_passwords: 1,
          manage: 0,
        },
      ],
    };
    expect(effectiveOrgTriple("u", TARGET, restricted, OPTIONS)).toEqual({
      readOnly: true,
      hidePasswords: true,
      manage: false,
    });
    const union = {
      ...base,
      groups: [...base.groups, { id: "g2", organization_id: "o", access_all: 0 }],
      group_members: [
        ...base.group_members,
        { membership_id: "m", group_id: "g2", organization_id: "o" },
      ],
      collection_groups: [
        {
          group_id: "g",
          collection_id: "k",
          organization_id: "o",
          read_only: 1,
          hide_passwords: 0,
          manage: 0,
        },
        {
          group_id: "g2",
          collection_id: "k",
          organization_id: "o",
          read_only: 0,
          hide_passwords: 1,
          manage: 1,
        },
      ],
    };
    expect(effectiveOrgTriple("u", TARGET, union, OPTIONS)).toEqual({
      readOnly: false,
      hidePasswords: false,
      manage: true,
    });
    expect(effectiveOrgTriple("u", TARGET, union, { groupsEnabled: false })).toBeNull();
  });

  // OSV-ORG-011 / OSV-VAULT-028: provisional overlap rule, not a live-answer verdict.
  it("combines reached collections and distinguishes edit from password visibility", () => {
    const base = fixture();
    const facts = {
      ...base,
      collection_groups: [],
      collection_users: [
        {
          membership_id: "m",
          collection_id: "k",
          organization_id: "o",
          read_only: 1,
          hide_passwords: 0,
          manage: 0,
        },
        {
          membership_id: "m",
          collection_id: "k2",
          organization_id: "o",
          read_only: 0,
          hide_passwords: 1,
          manage: 0,
        },
      ],
      cipher_collections: [
        ...base.cipher_collections,
        { cipher_id: "c", collection_id: "k2", organization_id: "o" },
      ],
    };
    expect(effectiveOrgTriple("u", TARGET, facts, OPTIONS)).toEqual({
      readOnly: false,
      hidePasswords: false,
      manage: false,
    });
    expect(testOrgPredicate("u", "collection_editable", TARGET, facts, OPTIONS)).toBe(true);
    expect(testOrgPredicate("u", "collection_editable", COLLECTION, facts, OPTIONS)).toBe(false);
  });

  // OSV-ORG-006 / OSV-ORG-010 / OSV-ORG-011: role and manage-bit prerequisites.
  it("GHSA-h4hq / GHSA-jjxg: User manage is not collection management", () => {
    const facts = replaceRow(fixture(), "collection_groups", {
      read_only: 1,
      hide_passwords: 1,
      manage: 1,
    });
    expect(testOrgPredicate("u", "writable", TARGET, facts, OPTIONS)).toBe(true);
    expect(testOrgPredicate("u", "can_manage_collection", COLLECTION, facts, OPTIONS)).toBe(false);
    const manager = replaceRow(facts, "memberships", { type: 3 });
    expect(testOrgPredicate("u", "can_manage_collection", COLLECTION, manager, OPTIONS)).toBe(true);
  });

  // OSV-ORG-009 / OSV-ORG-014 / OSV-VAULT-020: distinct offline role predicates.
  it("GHSA-937x / GHSA-rqf8 / GHSA-h265: Owner, admin and full predicates stay distinct", () => {
    const admin = replaceRow(fixture(), "memberships", { type: 1 });
    const noGrants = { ...admin, group_members: [] };
    expect(effectiveOrgTriple("u", TARGET, noGrants, OPTIONS)).toEqual({
      readOnly: false,
      hidePasswords: false,
      manage: true,
    });
    expect(testOrgPredicate("u", "sync_visible", TARGET, noGrants, OPTIONS)).toBe(false);
    expect(
      decideOrg(
        USER,
        "org.vault.purge",
        { kind: "organization", id: "o", organizationId: "o" },
        admin,
        OPTIONS,
      ),
    ).toEqual({ outcome: "deny", kind: "forbidden" });
    expect(
      decideOrg(
        USER,
        "org.vault.list",
        { kind: "organization", id: "o", organizationId: "o" },
        fixture(),
        OPTIONS,
      ),
    ).toEqual({ outcome: "deny", kind: "not_found" });
  });

  // OSV-ORG-008: non-confirmed state denies even with retained grants.
  it("GHSA-69q9 / GHSA-64mc: state dominates every role and retained grant", async () => {
    for (const status of [-1, 0, 1]) {
      const facts = replaceRow(fixture(), "memberships", { status, type: 0, access_all: 1 });
      expect(effectiveOrgRole("u", "o", facts)).toBeNull();
      expect(effectiveOrgTriple("u", TARGET, facts, OPTIONS)).toBeNull();
      const db = await seedFactDatabase(facts);
      for (const predicate of ORG_PREDICATES) {
        expect(testOrgPredicate("u", predicate, TARGET, facts, OPTIONS)).toBe(false);
        await sqlTruth(db, predicate, facts);
      }
    }
  });

  // OSV-ORG-011 / OSV-ORG-012 / OSV-ORG-013: relation-level organization isolation.
  it("GHSA-xwf8 / GHSA-569v / GHSA-g65h: every relation carries its own org scope", async () => {
    for (const table of [
      "groups",
      "group_members",
      "collection_groups",
      "collections",
      "cipher_collections",
      "ciphers",
    ] as const) {
      const facts = replaceRow(fixture(), table, { organization_id: "o2" });
      expect(effectiveOrgTriple("u", TARGET, facts, OPTIONS), table).toBeNull();
      const db = await seedFactDatabase(facts);
      for (const predicate of ORG_PREDICATES) await sqlTruth(db, predicate, facts);
    }
    const base = fixture();
    const direct = {
      ...base,
      collection_groups: [],
      collection_users: [
        {
          membership_id: "m",
          collection_id: "k",
          organization_id: "o2",
          read_only: 0,
          hide_passwords: 0,
          manage: 1,
        },
      ],
    };
    expect(effectiveOrgTriple("u", TARGET, direct, OPTIONS)).toBeNull();
    const db = await seedFactDatabase(direct);
    for (const predicate of ORG_PREDICATES) await sqlTruth(db, predicate, direct);
  });

  // OSV-ORG-009 / OSV-ORG-013: conflicting and foreign resource scopes.
  it("GHSA-j4h8 / GHSA-jq2g: contradictory and foreign request scopes never allow", () => {
    expect(decideOrg(USER, "cipher.read", TARGET, fixture(), OPTIONS, ["o", "o2"])).toEqual({
      outcome: "deny",
      kind: "scope_mismatch",
    });
    expect(decideOrg(USER, "cipher.read", TARGET, fixture(), OPTIONS, ["o2"])).toEqual({
      outcome: "deny",
      kind: "not_found",
    });
    expect(
      decideOrg(USER, "cipher.read", { ...TARGET, organizationId: "o2" }, fixture(), OPTIONS),
    ).toEqual({ outcome: "deny", kind: "not_found" });
    expect(decideOrg(USER, "cipher.read", { ...TARGET, id: "absent" }, fixture(), OPTIONS)).toEqual(
      decideOrg(USER, "cipher.read", { ...TARGET, id: "c2" }, fixture(), OPTIONS),
    );
  });

  // OSV-ORG-010 / OSV-ORG-011 / OSV-ORG-013: permission prerequisites, no mutations.
  it("GHSA-7ccc / GHSA-455c / GHSA-w9f8 / GHSA-r32r: read, write, link and bulk use single decisions", () => {
    const facts = replaceRow(fixture(), "collection_groups", { read_only: 1 });
    expect(decideOrg(USER, "cipher.read", TARGET, facts, OPTIONS).outcome).toBe("allow");
    expect(decideOrg(USER, "cipher.update", TARGET, facts, OPTIONS)).toEqual({
      outcome: "deny",
      kind: "forbidden",
    });
    expect(decideOrg(USER, "collection.link", COLLECTION, facts, OPTIONS)).toEqual({
      outcome: "deny",
      kind: "forbidden",
    });
    const targets = [TARGET, { ...TARGET, id: "c2" }];
    const bulk = decideOrgBulk(USER, "cipher.read", targets, facts, OPTIONS);
    expect(bulk.allowed).toBe(false);
    expect(bulk.decisions).toEqual(
      targets.map((target) => decideOrg(USER, "cipher.read", target, facts, OPTIONS)),
    );
  });

  it("reuses the personal deny renderer while retaining the pending decision marker", () => {
    expect(ORG_DENY_MAP_STATE).toBe("pending D-1");
    for (const status of [400, 404] as const) {
      expect(renderOrgDeny("forbidden", status).status).toBe(status);
      expect(renderOrgDeny("not_found", status)).toEqual({
        status: 404,
        body: "Resource not found.",
      });
      for (const kind of ["unauthenticated", "not_found", "forbidden", "scope_mismatch"] as const)
        expect(renderOrgDeny(kind, status).status).not.toBe(403);
    }
  });

  it("keeps user-controlled literals in binds and supports existing batch slots", async () => {
    const facts = fixture();
    const db = await seedFactDatabase(facts);
    const guard = compileOrgPredicate("u", "writable", TARGET, OPTIONS, 2);
    const result = await db
      .prepare(`SELECT ?1 AS stamp, (${guard.sql}) AS allowed`)
      .bind("captured-stamp", ...guard.params)
      .first<{ stamp: string; allowed: number }>();
    expect(result).toEqual({ stamp: "captured-stamp", allowed: 1 });
    const injected = compileOrgPredicate("u' OR 1=1 --", "readable", TARGET, OPTIONS);
    expect(injected.sql).not.toContain("OR 1=1");
    expect(injected.params).toContain("u' OR 1=1 --");
    expect(() => compileOrgPredicate("u", "readable", TARGET, OPTIONS, 0)).toThrow();
    const empty = compileOrgPredicate("", "readable", TARGET, OPTIONS);
    expect(await db.prepare(`SELECT (${empty.sql}) AS allowed`).first()).toEqual({ allowed: 0 });
  });

  it("guards writes against facts changed after the earlier point decision", async () => {
    const facts = fixture();
    expect(decideOrg(USER, "cipher.update", TARGET, facts, OPTIONS).outcome).toBe("allow");
    const db = await seedFactDatabase(facts);
    const guard = compileOrgPredicate("u", "writable", TARGET, OPTIONS);
    await db.prepare("UPDATE offline_memberships SET status = -1 WHERE id = 'm'").run();
    await db.batch([
      db
        .prepare(`UPDATE offline_ciphers SET id = 'changed' WHERE id = 'c' AND (${guard.sql})`)
        .bind(...guard.params),
    ]);
    expect(await db.prepare("SELECT id FROM offline_ciphers WHERE id = 'c'").first()).toEqual({
      id: "c",
    });
  });
});

for (const seed of [7, 19, 41, 103]) {
  it(`point/SQL set equivalence over deterministic synthetic facts, seed ${seed}`, async () => {
    let state = seed;
    const next = () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state;
    };
    const base = fixture();
    const facts: OrgFacts = {
      ...base,
      memberships: Array.from({ length: 8 }, (_, index) => ({
        id: `m${index}`,
        user_id: `u${index}`,
        organization_id: "o",
        type: next() % 5,
        status: [-1, 0, 1, 2][next() % 4] ?? -1,
        access_all: next() % 2,
        create_new_collections: next() % 2,
        edit_any_collection: next() % 2,
        delete_any_collection: next() % 2,
      })),
      collection_users: Array.from({ length: 8 }, (_, index) => ({
        membership_id: `m${index}`,
        collection_id: "k",
        organization_id: index % 3 ? "o" : "o2",
        read_only: next() % 2,
        hide_passwords: next() % 2,
        manage: next() % 2,
      })),
      group_members: Array.from({ length: 8 }, (_, index) => ({
        membership_id: `m${index}`,
        group_id: "g",
        organization_id: index % 2 ? "o" : "o2",
      })),
    };
    const db = await seedFactDatabase(facts);
    for (const groupsEnabled of [false, true]) {
      for (const predicate of ORG_PREDICATES) {
        const point: string[] = [];
        const sql: string[] = [];
        for (let index = 0; index < 8; index++) {
          const userId = `u${index}`;
          if (testOrgPredicate(userId, predicate, TARGET, facts, { groupsEnabled }))
            point.push(userId);
          const guard = compileOrgPredicate(userId, predicate, TARGET, { groupsEnabled });
          const row = await db
            .prepare(`SELECT 1 AS allowed WHERE ${guard.sql}`)
            .bind(...guard.params)
            .first();
          if (row) sql.push(userId);
        }
        expect(sql, `${predicate}/${groupsEnabled}`).toEqual(point);
      }
    }
  });
}
