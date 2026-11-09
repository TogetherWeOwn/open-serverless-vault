# Pinned offline estimator qualification

Test tooling only, explicitly loaded by `loadOfflineEstimator`. Nothing activates a
server, UI, generator, live report or provider. The existing injected evaluator and
its zero-clock regression remain unchanged. This is not reports/generator parity,
a deployed estimator, KDF acceptance or a launch claim.

## Identity and loading

`artifact.json` records the accepted official npm `zxcvbn@4.4.2` archive SRI/SHA-256,
all seven shipped CommonJS runtime-module hashes and the shipped dictionary/source
identity. No alternate fork, browser dist, regeneration or build hook is used.
The package is an exact tooling devDependency with no transitive runtime dependency.
The lock delta is recorded from the accepted dependency-free artifact metadata;
only Actions performs acquisition and frozen-lock validation. Registry signature,
publisher identity, compilation reproducibility and historical corpus rights are
not independently established by a matching digest. npm retains the complete MIT
notice in the installed package; no library bytes/dictionaries are vendored or
bundled into this repository or the app.

The adapter loads the actual CommonJS default through native Node TypeScript/ESM
interop, contains load/export/call/result-getter failure as `undefined`, forwards
unchanged scalar strings of 1..100 UTF-16 units and supplies a new `[]` on every
call. Only an integer score 0..4 escapes. No raw result, password, feedback, timing,
error detail, fallback score, cache or context-setting API is returned.
`estimatorBoundary` is the containment seam used for clearly labelled fault
injection and in-memory forwarding observation, not an alternate estimator.

## Actions phases and gates

The existing required `contract` job carries this qualification, so there is no
new optional check masquerading as a required gate.

1. Dependency-free pre-acquisition guard, pinned pnpm 10.34.9, native
   `minimumReleaseAge: 4320` and `ignoreScripts: true`, no lifecycle exceptions,
   fresh store and frozen install. No side-effects cache is restored. Configuration
   overrides/pnpm hooks are rejected; explicit native flags reinforce the policy.
   Existing locks are not a retrospective age audit.
2. `policy_probe.py`: synthetic loopback registry with old/new releases and harmless
   root/dependency marker hooks. Actual pnpm must select the old release and leave
   both markers absent. `acquire.py` verifies registry publication time, tarball
   identity and installed runtime/dictionary bytes without extracting or executing
   the archive. The named tooling typecheck validates the minimal declaration.
3. Network namespace with no external interfaces, clean environment and a verified
   kernel cgroup memory maximum of 512 MiB with no swap. `qualify.py` supervises
   independent real-library single-case Node processes (10 s wall, including
   startup), independent repeat-process isolation, and a 256-item batch process
   (300 s wall). Wall time is enforced outside the synchronous library; cgroup
   limits cover the entire qualification service, stricter than each child alone.
   Cumulative maximum child RSS (not per-case RSS), cgroup peak, per-case durations,
   Node/loader/year and attempts are recorded. Missing enforcement, stderr, invalid
   output, timeout or OOM fails; no score is substituted. Bounded failure records
   retain the case, failure class, measurements, attempt names and preceding results,
   never arbitrary stderr/exception detail. Infrastructure overhead is conservative.
4. Before import, `effects.mjs` instruments network/DNS, process, filesystem mutation,
   console and browser-style persistence APIs. Every attempt fails qualification,
   even if caught by the adapter. Read-only module loading and Date remain allowed.
   This is bounded instrumentation evidence plus external no-network isolation,
   not a malicious-code sandbox or proof against same-realm tampering.
5. All existing Actions suites/checks still apply. Script-disabled platform artifact
   failures are genuine failures: stop the affected build and obtain exact
   Security-reviewed necessity/artifact/script/job evidence, never enable hooks or
   permit fallback downloads silently.

## Baselines and clock interpretation

`cases.json` contains independently inspected/adopted **year-2026** synthetic
scores from [the initial capture](https://github.com/TogetherWeOwn/open-serverless-vault/actions/runs/42551639565)
at head `a97f7184a9659ddea8e1cdeffd5a844274abcfda`, Node v22.23.4/pnpm10.34.9.
That run correctly emitted `CAPTURE_ONLY_NOT_PASS` and failed, not a qualification
PASS. Its 29 case IDs, independent repeat and all 256 cyclic batch rows were
independently checked for input/score/year/artifact consistency before adoption.
The downloaded archive SHA-256 and all three JSON members were then verified against
the GitHub artifact digest; complete run/artifact/hash linkage is in the fixture's
`provenance`. Labels are not strength expectations: `synthetic-weak-a` actually
scores **4**, unchanged. Adapter/direct equality alone remains only an interop
check, not independent baseline proof. A repaired exact-head Actions run must
establish qualification separately.

The pinned library legitimately measures Date and captures a reference year at
module load. Qualification records the process year before import and rejects a
year rollover. There is no clock patch or algorithm rewrite. The baseline is
qualified by that year; a changed year fails closed for requalification instead of
claiming timeless determinism. Year-sensitive cases are explicitly named.

Synthetic cases include unchanged whitespace/case/normalization/NUL, 1/99/100-unit
and astral bounds, years, prototype names, repeat/near-repeat/l33t/dictionary-rich
inputs, A→B→A and independent processes, and a full 256-item report envelope with
no raw score/password result fields. Unit fault-injection tests separately cover
null/empty/exclusions, malformed inputs/results, load failure and fixed unavailable
semantics. The original injected regression is not weakened by real-library Date.

The optional differential workflow now checks a bounded offline-only changed-file
scope, exact tooling manifest delta and only the admitted importer/package/snapshot
lock additions before setup/reference activation. All comparisons use one resolved
merge base, not a moving main manifest. Scheduled/manual runs and other dependency
changes retain reference
execution. No required check is removed. This prevents the pre-existing broad
runner path trigger from activating an oracle for this offline-only PR.

Execution deviation: the first draft push inadvertently triggered that pre-existing
workflow; [the run](https://github.com/TogetherWeOwn/open-serverless-vault/actions/runs/42551639512)
completed its reference teardown before the cancellation attempt. It is outside the
offline qualification authority and is excluded from estimator evidence. This
boundary repair does not retroactively authorize it.

No local acquisition/library execution, local suite/CI mirror, provider, JWKS/IdP,
user data, secrets, deploy or paid service is part of this procedure. Future
estimator qualification must not activate the reference workflow.
