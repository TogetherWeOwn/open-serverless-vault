# Offline organization policy

This is an unmounted policy development surface, not organization route support.
It introduces no migration, runtime authentication, key processing, organization
mutation, deployment or oracle connection.

## Entry points

`apps/server/src/policy/org.ts` supplies resource-level `decideOrg`,
`effectiveOrgRole`, `effectiveOrgTriple`, `testOrgPredicate` and
`compileOrgPredicate`. `ORG_ACTIONS` is the completeness inventory for this
**offline subset**, not the HTTP route inventory. `collection.read` and
`collection.link` are fixture actions for collection visibility and link guards.
A bulk fixture calls the same single-target decision for every item before
reporting whether the whole set is allowed.

The internal expression representation declares each predicate once. Its point
interpreter and SQL compiler consume that same representation. SQL compilation
returns `{sql, params}`, matching the guarded-batch fragment convention; the
optional starting bind slot allows composition after existing stamp parameters.
Values are bound, never interpolated. Identifiers are internal and validated.
No database driver or second runtime authorization service is introduced.

## Fact contract

Facts contain identifiers, membership states, role numbers and permission bits
only. They must contain no encrypted payload, key value or authentication token.
The SQL compiler names eight `offline_*` relations. These are a **test-only SQL
contract**, instantiated by `test/policy-org/fact-db.ts`, not proposed production
tables or reserved migration names. The point interpreter receives the same
rows as arrays. The fixture adapter and application schema are deliberately
separate; production adapters need their own reviewed integration.

Target organization scope must be obtained from the stored resource by the
future adapter. Cipher and collection predicates independently check the stored
resource scope again. Organization-scope fixtures represent an existing org;
they do not implement organization existence lookup. Group and collection
relations carry explicit organization scope even in deliberately inconsistent
fixtures. Facts assume unique resource/membership IDs and non-null normalized
permission bits; duplicate memberships with different IDs fail closed.

The triple is authorization metadata, not a plaintext-security guarantee.
Password visibility metadata does not remove encrypted data from a readable
item. Serializers and consumers are not implemented in this subset.

## Verification

- `test/policy-org/actors.ts` deterministically generates 26 synthetic actors and
  independent expected allow sets.
- `matrix.test.ts` covers every offline action, both organization scopes, groups
  on/off and direct/group grant sources.
- `predicates.test.ts` checks restriction composition, direct-grant precedence,
  same-org relations, read/write/manage negatives, state changes, bulk decisions,
  parameter binding and point/SQL equivalence in the Workers D1 test pool.
- `scripts/check-arch.mjs` keeps membership and grant relation access inside
  `policy/` and `db/`; its self-tests cover allowed and rejected source fixtures.

These tests run through the existing Actions unit and architecture jobs. A green
fixture run is **not a live-oracle PASS**, route qualification or milestone
acceptance.

## Integration still gated

The deny map is explicitly `pending D-1`. Its working shapes reuse the personal
deny renderer and are not a final product decision. The overlap-grant conflict
rule and User collection-manage behavior remain working contract values pending
live answers. Route-facing work must resolve those inputs first.

The full route/action matrix, pre-confirmation action allowlist, target-role
transitions, last-owner invariant, reauthentication, policy enforcement,
serialization contracts, create/share multi-target validation, authentication
principal binding and production fact adapters remain outside this output.
An Allow here establishes only the listed resource predicate, **not permission
to execute a complete route**. In particular, purge/export fixture actions do
not implement their additional route preconditions. No runtime consumer may
interpret this offline output as route authorization or mount a route based on
it without the remaining integration gates.
