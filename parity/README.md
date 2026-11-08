# Parity matrix

This directory tracks how far the server is from feature parity with the pinned baseline,
Vaultwarden `1.37.4` (`7c188967`), as seen by unmodified official Bitwarden clients.

| File          | What it is                                                                | Edit it?  |
| ------------- | ------------------------------------------------------------------------- | --------- |
| `matrix.json` | Source of truth: one row per feature ID, plus the intended-deviation rows | Yes       |
| `MATRIX.md`   | Human view, generated from `matrix.json` by `pnpm parity:generate`        | **Never** |

`pnpm parity:check` (CI job `parity`) fails when:

- a row breaks the schema below (unknown status, bad ID, unknown `depends_on`, and so on);
- `MATRIX.md` differs from what `pnpm parity:generate` produces (it was hand-edited or not
  regenerated);
- a test file cites a feature ID that is not in the matrix;
- a `test_coverage` entry points at a file that does not cite that row's ID.

`pnpm test:parity` runs the checker's own tests.

## Feature IDs

`OSV-<DOMAIN>-<NNN>`, three digits, unique within the domain. The 14 domains are listed in
`matrix.json` under `domains`.

1. An ID is never renamed, renumbered or reused. A dropped row stays, with `scope: "out"` and
   the reason in `known_limitations`.
2. A new row takes the next free number in its domain.
3. Intended deviations have their own IDs, `OSV-DELTA-<NNN>`, under `deviations`.

### Citing IDs in tests

Put the ID anywhere in a test file: the test title, a comment, or a contract fixture. For example
`describe("OSV-CONFIG-001 server config", ...)`. Any token shaped like an ID counts as a citation,
so a typo fails CI instead of being skipped. A test that checks deliberate deviation behaviour
cites the `OSV-DELTA-<NNN>` row as well as the feature row.

The checker reads `*.test.*` and `*.spec.*` files anywhere, and text files under directories named
`test`, `tests`, `e2e`, `contract` or `contracts`. It skips `node_modules`, `dist`, `.wrangler`
and `coverage`.

## Row fields

| Field                                           | Values                                                                                                                                                    |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                                            | `OSV-<DOMAIN>-<NNN>`                                                                                                                                      |
| `name`                                          | Text                                                                                                                                                      |
| `domain`                                        | One of the `domains` prefixes; must match the ID                                                                                                          |
| `side`                                          | `S` server, `C` client-only, `S+C` both                                                                                                                   |
| `scope`                                         | `in`, `out`, `OD-n` (out until an owner decision), `in (OD-n)` (in; the decision sets defaults or priority)                                               |
| `status`                                        | See [Statuses](#statuses)                                                                                                                                 |
| `evidence`                                      | `V` verified against the cited baseline source, `U` unverified                                                                                            |
| `reference_version`                             | Baseline tag and commit                                                                                                                                   |
| `sources`                                       | Research references for the row                                                                                                                           |
| `api_endpoints`                                 | Candidate routes. The API contract research confirms them                                                                                                 |
| `expected_behaviour`, `authorization`, `crypto` | Summaries. Contract tests become the precise statement                                                                                                    |
| `supported_clients`                             | `pending R3` until the client matrix assigns client versions                                                                                              |
| `implementation_owner`                          | Agent role, or `unassigned`                                                                                                                               |
| `test_coverage`                                 | List of `{ "kind", "path" }`. `kind` is `unit`, `integration`, `contract`, `differential` or `client`. `path` is repo-relative and must cite the row's ID |
| `security_review`                               | `Not started`, `In review`, `Findings open`, `Passed`                                                                                                     |
| `known_limitations`                             | Text                                                                                                                                                      |
| `parity_measure`                                | `baseline-1.37.4`, `crp-<version>` for current-release parity, or `local-only` for non-reference requirements                                               |
| `depends_on`                                    | Feature IDs, or a whole domain as `OSV-<DOMAIN>-*`                                                                                                        |
| `ux_ref`                                        | Web-vault (`WV-nn`) and admin (`AD-nn`) capability IDs from the UX inventory                                                                              |
| `target`                                        | Optional: `{ "milestone", "status", "note" }`, the status this row must reach in that milestone                                                           |
| `blocker`                                       | Required when `status` is `Blocked`                                                                                                                       |

Deviation rows (`deviations`) have `id`, `kind` (`replaced`, `stricter` or `timing`), `decision`
(`intended`, or `proposed` while an owner decision is pending), `features`, `milestone`,
`summary` and `sources`. A difference that a deviation row covers is not a parity bug. A
difference that no row covers is a bug until someone adds a row with a reason.

## Statuses

The order is linear. A row may skip `Unit-tested` only when it says it has no unit-testable
logic. Client-only (`C`) rows track web-vault work instead of server work.

| Status             | Gate to enter                                                                                       |
| ------------------ | --------------------------------------------------------------------------------------------------- |
| Not researched     | The row exists, but its behaviour is not pinned to a source yet                                     |
| Specified          | Behaviour is summarised from a cited baseline source                                                |
| In development     | An owner is assigned and work has started                                                           |
| Implemented        | Code merged behind its tests                                                                        |
| Unit-tested        | Unit tests merged and green                                                                         |
| Integration-tested | Contract tests against the API pass (behaviour, not just "not 404")                                 |
| Client-verified    | Passes the client test cases on every listed client version                                         |
| Security-reviewed  | Security review `Passed`, including the negative authorization tests                                |
| Accepted           | All the above, and the owner or reviewer accepts it. Merged code alone never makes a row `Accepted` |
| Blocked            | Has a `blocker` reference                                                                           |

The check enforces the parts of each gate it can see: an owner from `In development` on, a
`unit` test for `Unit-tested`, an `integration` or `contract` test from `Integration-tested`
on, a `client` test from `Client-verified` on, and `security_review` `Passed` from
`Security-reviewed` on. Owner acceptance for `Accepted` stays a human step.

## Keeping it current

**Every PR that changes a feature's state updates its rows in the same PR.** When a card
closes, its PR:

1. moves each row it delivered to the status the merged work actually earns (not the target);
2. sets `implementation_owner` when work starts;
3. adds the tests to `test_coverage` and makes sure those tests cite the row ID;
4. sets `security_review` when a security review starts or finishes;
5. adds or updates a deviation row for any deliberate difference from the baseline;
6. runs `pnpm parity:generate` and commits `MATRIX.md` with `matrix.json`.

The reviewer checks that each status change matches its gate in the table above.

### Baseline parity, current-release parity and local-only requirements

They are separate measures and never mix:

- **Baseline rows** (`parity_measure: "baseline-1.37.4"`) describe the pinned baseline. Only
  delivery work edits them: status, owner, tests and review fields.
- **Current-release rows** (`parity_measure: "crp-<version>"`) are added by the weekly
  upstream-review routine for changes upstream made after the baseline. The routine adds new
  rows with new IDs and never edits baseline rows. Moving the baseline is an owner decision.
- **Local-only rows** (`parity_measure: "local-only"`) track requirements with no reference-server
  counterpart, including offline helpers. They retain feature IDs, coverage links and status gates,
  but are excluded from baseline and current-release row counts. Their `reference_version` names
  the local contract instead of a reference-server version; `evidence: "U"` claims no verified
  baseline behavior. Aggregate domain/status totals include all measures, not parity acceptance.

### What stays out of this file

The repository holds requirements, not security analysis. Advisory exploit details, threat-model
notes and open security findings stay in the private project tracker. A row may name a public
advisory ID as a requirement source, and nothing more.
