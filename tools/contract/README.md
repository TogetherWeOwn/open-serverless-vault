# Contract and differential runner

Test tooling only. Nothing in `apps/` may import it.

## Commands

From the repo root:

```sh
pnpm contract check --target osv --start      # every PR: local OSV Workers, all profiles
pnpm contract check --target oracle           # the cases hold against the reference instance
pnpm contract diff --start                    # nightly: OSV and the oracle, compared
pnpm contract seed --target oracle            # synthetic accounts (oracle/up.sh runs it)
pnpm contract list                            # every case
```

`--start` launches one `wrangler dev` Worker per profile (local mode, no Cloudflare account)
on ports 8190–8193 and stops them afterwards. `--out DIR` writes Markdown and JSON reports
plus the Worker logs. `CONTRACT_<TARGET>_<PROFILE>_URL` points a target at another base URL.

## Cases

`src/cases/*.ts`. Each case is one request plus named checks. The expectations come from the
synthetic fixtures in the API compatibility spec (`F-CONFIG-*`, `F-A-*`), its error-shape and
removed-route sections, and its open questions for the live oracle. A few `OBS-n` cases
record behaviour we observed on the oracle that the spec does not state. Every case also
checks the global response headers. Feature ids cite parity-matrix rows (`OSV-…`) or
out-of-scope rows (`OOS-…`).

## Offline personal corpus

[`corpus/manifest.json`](corpus/manifest.json) maps the accepted personal-route source
rows to synthetic request/response examples or explicit source gaps. See
[`corpus/README.md`](corpus/README.md) for provenance, comparison modes, exclusions and
the integration successor boundary. `src/corpus.ts` and `test/*corpus.test.ts` validate
integrity in the existing required Actions unit job. They do not contact an endpoint,
start Workers, certify compliance, or enroll absent routes as passing cases.

## Offline organization source corpus

[`src/offline/README.md`](src/offline/README.md) documents the source-pinned §D
route/fixture corpus, shared syntax-only type-3 values and lab scenario plans.
These are not live `CASES` or runtime parity results. Their integrity tests run in
the existing Actions unit job; live differential, unlock and golden evidence remain pending.

## Pending cases (`pending.json`)

A case OSV does not pass yet. The PR check expects it to fail and **fails if it passes**, so
the PR that implements a route removes its rows. The differential run skips pending cases
but records the oracle's normalized answer in its JSON report, as a reference for whoever
implements them.

## Deviations (`deviations.json`)

Every difference from the oracle is either fixed or recorded as a `DV-n` row:

```json
{
  "id": "DV-1",
  "case": "F-CONFIG-01",
  "where": ["body.server", "check:body.server"],
  "reason": "why we differ",
  "decision": "who accepted it and where"
}
```

- `where` lists difference locations (`status`, `header:<name>`, `body`, `body.<path>`,
  prefix-matched) and check names (`check:<name>`, skipped on OSV).
- `case` may be `*` for a difference that applies to every case.
- Rows are numbered `DV-1`, `DV-2`, … in order. An empty list is valid.
- Never copy a baseline bug that breaks an official client: implement the fixed behaviour
  and record the deviation.

## Normalizer

Before comparing, both responses are normalized:

- JSON keys are sorted; timestamps become `<timestamp:rfc3339-micro-z>` or
  `<timestamp:other-format>`, so a format change still shows;
- `typeOnly` paths compare by JSON type (the build hash, the version string);
- compared headers are a fixed security set plus each case's list, with case, spacing and
  directive order normalized and dates removed;
- `body: "none"` cases (our own HTML pages) compare status and headers only.
