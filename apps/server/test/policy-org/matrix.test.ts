// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Offline org policy matrix: 26 synthetic actors x every ORG_ACTIONS entry x
 * groups on/off x direct/group grant source. Offline fixtures only; this is
 * not a live-reference pass. Expectations are hand-coded in ./actors.
 * Contract IDs below trace source-only policy prerequisites, not implemented
 * routes, lifecycle operations, wire responses or completed parity features.
 * Matrix action families: org.read/update -> OSV-ORG-001; org.vault.purge ->
 * OSV-ORG-014; org.export -> OSV-IMPEX-003; org.vault.list and cipher.* ->
 * OSV-ORG-013; collection.* -> OSV-ORG-010 / OSV-ORG-011; cipher.sync ->
 * OSV-VAULT-020. All families exercise OSV-ORG-006 roles, OSV-ORG-008 state,
 * OSV-ORG-009 isolation and OSV-ORG-011 / OSV-ORG-012 direct/group grants.
 */
import { describe, expect, it } from "vitest";
import { compileOrgPredicate, decideOrg, ORG_ACTIONS, type OrgAction } from "../../src/policy/org";
import {
  ACTOR_NAMES,
  buildActors,
  buildFacts,
  CIPHER,
  COLLECTION,
  EXPECTED_FOREIGN_ALLOW,
  EXPECTED_TRIPLE,
  expectedAllow,
  FOREIGN_CIPHER,
  FOREIGN_COLLECTION,
  FOREIGN_ORG,
  ORG,
  targetFor,
  VARIANTS,
} from "./actors";
import { seedFactDatabase } from "./fact-db";

const ACTIONS = Object.keys(ORG_ACTIONS) as OrgAction[];
const actors = buildActors();
function actorNamed(name: string) {
  const actor = actors.find((candidate) => candidate.name === name);
  if (!actor) throw new Error(`Missing actor fixture: ${name}`);
  return actor;
}

describe("actor generator", () => {
  it("is deterministic and has the 26 distinct actors", () => {
    expect(actors).toHaveLength(26);
    expect(new Set(ACTOR_NAMES).size).toBe(26);
    expect(actors.map((a) => a.name)).toEqual([...ACTOR_NAMES]);
    expect(buildActors()).toEqual(actors);
    expect(buildFacts("direct")).toEqual(buildFacts("direct"));
  });
  it("fact rows carry the documented columns", () => {
    const facts = buildFacts("group");
    const first = facts.memberships[0];
    if (!first) throw new Error("Missing membership fixture");
    expect(Object.keys(first).sort()).toEqual([
      "access_all",
      "create_new_collections",
      "delete_any_collection",
      "edit_any_collection",
      "id",
      "organization_id",
      "status",
      "type",
      "user_id",
    ]);
    expect(facts.groups.length).toBeGreaterThan(0);
    expect(facts.collection_groups.length).toBeGreaterThan(0);
    expect(buildFacts("direct").collection_groups).toEqual([]);
    expect(buildFacts("group").collection_users).toEqual([]);
  });
});

describe("matrix completeness", () => {
  it("expectations cover exactly the ORG_ACTIONS entries with known actors", () => {
    for (const variant of VARIANTS) {
      const expected = expectedAllow(variant);
      expect(Object.keys(expected).sort()).toEqual([...ACTIONS].sort());
      for (const names of Object.values(expected))
        for (const n of names) expect(ACTOR_NAMES).toContain(n);
    }
    expect(Object.keys(EXPECTED_FOREIGN_ALLOW).sort()).toEqual([...ACTIONS].sort());
  });
});

describe.each(VARIANTS)("groupsEnabled=$groupsEnabled grantSource=$grantSource", (variant) => {
  const facts = buildFacts(variant.grantSource);
  const options = { groupsEnabled: variant.groupsEnabled };
  const expected = expectedAllow(variant);

  it.each(ACTIONS)("%s allow set matches", (action) => {
    const kind = ORG_ACTIONS[action].kind;
    const got = actors
      .filter(
        (a) => decideOrg(a.principal, action, targetFor(kind), facts, options).outcome === "allow",
      )
      .map((a) => a.name);
    expect(new Set(got)).toEqual(new Set(expected[action]));
    expect(got).toHaveLength(expected[action].length);
  });

  it.each(ACTIONS)(
    "%s SQL allow set independently matches the actor expectations",
    async (action) => {
      const db = await seedFactDatabase(facts);
      const rule = ORG_ACTIONS[action];
      const got: string[] = [];
      for (const actor of actors) {
        if (actor.principal.kind !== "User") continue;
        const guard = compileOrgPredicate(
          actor.principal.userId,
          rule.predicate,
          targetFor(rule.kind),
          options,
        );
        const row = await db
          .prepare(`SELECT 1 AS allowed WHERE ${guard.sql}`)
          .bind(...guard.params)
          .first();
        if (row) got.push(actor.name);
      }
      expect(new Set(got)).toEqual(new Set(expected[action]));
    },
  );

  it.each(ACTIONS)("%s on the foreign org allows only its own admin", (action) => {
    const kind = ORG_ACTIONS[action].kind;
    const got = actors
      .filter(
        (a) =>
          decideOrg(a.principal, action, targetFor(kind, true), facts, options).outcome === "allow",
      )
      .map((a) => a.name);
    expect(got).toEqual([...EXPECTED_FOREIGN_ALLOW[action]]);
  });

  it("alternative principals always deny; Anonymous is unauthenticated", () => {
    const alternatives = actors.filter((a) => a.userId === null);
    expect(alternatives).toHaveLength(7);
    for (const a of alternatives) {
      for (const action of ACTIONS) {
        const d = decideOrg(
          a.principal,
          action,
          targetFor(ORG_ACTIONS[action].kind),
          facts,
          options,
        );
        expect(d.outcome).toBe("deny");
        if (d.outcome === "deny")
          expect(d.kind).toBe(a.name === "Anonymous" ? "unauthenticated" : "not_found");
      }
    }
  });

  it("non-confirmed members and non-members never pass, whatever their role", () => {
    const denied = [
      "AdminInvited",
      "AdminAccepted",
      "AdminRevoked",
      "UserInvited",
      "UserAccepted",
      "UserRevoked",
      "UnrelatedUser",
      "EmergencyGrantee",
    ];
    for (const a of actors.filter((x) => denied.includes(x.name))) {
      for (const action of ACTIONS) {
        const d = decideOrg(
          a.principal,
          action,
          targetFor(ORG_ACTIONS[action].kind),
          facts,
          options,
        );
        expect(d).toEqual({ outcome: "deny", kind: "not_found" });
      }
    }
  });

  it("a resource id from another org never resolves, even for the owner", () => {
    const owner = actorNamed("Owner");
    for (const [kind, id] of [
      ["collection", FOREIGN_COLLECTION],
      ["cipher", FOREIGN_CIPHER],
    ] as const) {
      for (const action of ACTIONS.filter((x) => ORG_ACTIONS[x].kind === kind)) {
        const d = decideOrg(
          owner.principal,
          action,
          { kind, id, organizationId: ORG },
          facts,
          options,
        );
        expect(d.outcome).toBe("deny");
      }
    }
  });

  it("conflicting request organisation ids are a scope mismatch", () => {
    const owner = actorNamed("Owner");
    expect(
      decideOrg(owner.principal, "org.read", targetFor("organization"), facts, options, [
        ORG,
        FOREIGN_ORG,
      ]),
    ).toEqual({ outcome: "deny", kind: "scope_mismatch" });
  });

  it("allowed collection decisions carry the hand-coded triple", () => {
    for (const a of actors) {
      const d = decideOrg(a.principal, "collection.read", targetFor("collection"), facts, options);
      if (d.outcome !== "allow") continue;
      expect(d.triple).toEqual(EXPECTED_TRIPLE[a.name]);
      const c = decideOrg(a.principal, "cipher.read", targetFor("cipher"), facts, options);
      expect(c.outcome === "allow" && c.triple).toEqual(EXPECTED_TRIPLE[a.name]);
    }
  });
});

describe("named regressions (offline)", () => {
  const facts = buildFacts("direct");
  const options = { groupsEnabled: true };
  const by = actorNamed;

  // OSV-VAULT-020 / OSV-ORG-011: offline sync visibility versus point-read permission.
  it("owner and admin without any grant are denied cipher.sync but may read the cipher", () => {
    for (const n of ["Owner", "Admin"]) {
      expect(
        decideOrg(by(n).principal, "cipher.sync", targetFor("cipher"), facts, options).outcome,
      ).toBe("deny");
      expect(
        decideOrg(by(n).principal, "cipher.read", targetFor("cipher"), facts, options).outcome,
      ).toBe("allow");
    }
  });
  // OSV-ORG-006 / OSV-ORG-010 / OSV-ORG-011: offline role/collection-management flags.
  it("custom role with one flag does not manage collections; with all three it does", () => {
    expect(
      decideOrg(
        by("CustomOneFlag").principal,
        "collection.update",
        targetFor("collection"),
        facts,
        options,
      ).outcome,
    ).toBe("deny");
    expect(
      decideOrg(
        by("CustomAll3").principal,
        "collection.update",
        targetFor("collection"),
        facts,
        options,
      ).outcome,
    ).toBe("allow");
  });
  // OSV-ORG-011 / OSV-ORG-013: offline write-bit prerequisite only.
  it("read-only member cannot write the cipher but a hide-passwords member can", () => {
    expect(
      decideOrg(by("UserReadOnly").principal, "cipher.update", targetFor("cipher"), facts, options)
        .outcome,
    ).toBe("deny");
    expect(
      decideOrg(
        by("UserHidePasswords").principal,
        "cipher.update",
        targetFor("cipher"),
        facts,
        options,
      ).outcome,
    ).toBe("allow");
  });
  it("collection ids sanity", () => {
    expect([ORG, COLLECTION, CIPHER]).toEqual(["o", "k", "c"]);
  });
});
