# Offline artifact qualification tooling

Test tooling only. Nothing here is imported by `apps/`, and this is not a backup,
restore, signing-key custody or Worker implementation. No deployment or live service
call is part of qualification. Only public vectors and ephemeral synthetic test
material are used; generated private keys and observed file keys are never persisted.

## Frozen inputs and admission

`pins.json` binds the published `age-encryption@0.3.1` tarball (SHA-256
`5a318d61f29bafc02810feef65dcf9d82b17a44d9c777eed658d2abea5f74bc5`) to source
`38b8b10cb22409de0eaa8a617a01f16dc2e3f9f4`, its complete five-package production
closure, and `cctv-age@0.2.0`. All seven packages are direct, exact test dependencies
in the workspace lock, including the post-quantum dependency even though the
observation seam exercises X25519 only. There is **no upstream dev-toolchain import**:
Node's test runner replaces the upstream Vitest/browser 4.0.16 graph. Existing
workspace development tools retain their separate existing pins and required checks.

The required `supply-chain` job performs these operations, failing closed:

1. Frozen native pnpm install under `minimumReleaseAge: 4320`, `ignoreScripts: true`,
   `strictDepBuilds: true` and the unchanged reviewed build allowlist. Script refusal
   is global; the allowlist grants no exception while scripts are ignored.
2. Guard regressions and actual pnpm old/new-release and harmless-marker probes using
   a synthetic loopback registry. Publication-age filtering governs new resolution;
   frozen locks do not retrospectively authenticate or date-audit old selections.
3. `prepare.py` downloads each object into its own empty directory and verifies both
   pinned SHA-256 and package SRI. It only reads regular tar members, never extracts
   arbitrary paths, executes package code, installs packages or runs upstream hooks.
   `artifact-inventory.json` contains every member hash, actual manifest, lifecycle/
   pack hook inventory, production/dev dependency declarations and full notices.
4. `verify-inputs.mjs` verifies npm ECDSA registry signatures against one pinned npm
   signing key. This authenticates registry artifacts, **not their source builds**.
   GitHub CLI separately verifies the candidate's Sigstore provenance bundle against
   the exact issuer, repository, workflow tag, source digest and SHA-512 subject.
   Failure is a gate, not an invitation to omit provenance flags or accept hashes alone.
5. `pnpm audit --audit-level high` covers production **and development** dependencies
   before crypto qualification; the existing production-only required scan remains.
6. The crypto/vector processes run as the original unprivileged runner user in a new
   network namespace with a clean environment. No network, inherited credentials,
   provider, oracle or client calls are available to the vector runner. Installed
   package files must match the entire authenticated seven-artifact member inventory.

No package hook is enabled. The reviewed existing esbuild 0.28.2/workerd
1.20261023.1 `postinstall: node install.js` hooks can validate/optimise binaries but
also contain download fallbacks. Their published runtime modules resolve optional
platform binaries without those hooks. Setup explicitly exercises esbuild's actual
transform and workerd's resolved `--version`; normal required jobs exercise Wrangler
and the Worker pool. A missing binary is a failing check, never a silent rebuild or
script-policy relaxation. No `.pnpmfile` or `.npmrc` hook override is added.

`NOTICE.txt` retains actual BSD-3-Clause/MIT dependency notices, the CCTV 0BSD election
and Wycheproof's Apache-2.0 licence. The corpus tar lacks its own standalone licence;
the pinned C2SP source README supplies its explicit licence election. Runtime package
code retains its original notices, and the harness remains AGPL-3.0-or-later.

## Per-case receipts, not aggregate qualification

The artifact `offline-qualification-<head SHA>` contains inputs, authenticated
provenance output, transcript and the result files. CI tests the PR's exact head.
A green job means the observed checks passed, **not** that skipped coverage or live
qualification exists. `summary.json` always declares `qualification: false`.

- `corpus-mapping.json` compares every npm export to the 143 files at npm source
  `C2SP/CCTV@e9274a7bdbfdcb89623a03c6308aecb1a029095d` and the 147 required files at
  `b88c4b206254ac543df240097e0f1fcc6a664821`. Membership and per-file hashes are pinned.
  Missing or changed exports are recorded individually, not assumed equivalent.
- `cctv.jsonl` runs **all required source files**, each through buffer, streaming and
  bytewise modes, including malformed X25519/header cases. Every row records the
  original expectation, actual result, error name/message/phase, input hash, released
  plaintext byte count/hash and expected release hash. Streaming continues to EOF or
  the actual error. Published payload-failure prefix hashes are checked after errors.
- The public API aliases `header failure` and `no match` as
  `header-or-recipient-rejection`; this does not alias HMAC, armor or streaming payload
  failures. Buffer rejection releases no plaintext to its caller, so its expected
  released hash is the empty hash; the original corpus payload hash remains recorded.
- Resource exclusions are explicit **SKIP**, never PASS: expanded input over 128 MiB,
  buffered input over 16 MiB, bytewise input over 1 KiB, unknown metadata or unsupported
  compression. Normal streaming is independent of the bytewise exclusion and exercises
  the large corpus cases within the expanded bound. These are tooling limits, **not**
  accepted product or manifest bounds. Each child has a 30-second deadline; termination,
  missing receipts and infrastructure/import errors are ERROR, not expected rejection.
  The ledger is appended per case, preserving partial output if the job is interrupted.
  Unclassified runtime errors retain their original name/message/phase, bounded
  nested causes, input hash and any measured released-plaintext count/hash while
  remaining ERROR, including metadata/decompression/API setup faults. A child
  process's reason, exit/signal/error and stderr are recorded separately; malformed
  receipt stdout is retained and never treated as an expected rejection.
- `nonce-controls.json` binds the incomplete-nonce attribution to exact published
  `index.js`/`io.js` hashes, the unique `read(rest, 16)` call at `index.js:188`,
  `io.js:91` stack origin, the real pinned API and zero release. This is nonce setup,
  not the textual header parser. A coarse buffer `header` phase or matching message
  alone cannot classify it. Different messages, origins, phases, API/runtime faults
  and nonzero release stay unknown/ERROR. Controls cover both unchanged corpus nonce
  inputs in three modes, synthetic 0/15/16-byte nonce boundaries, complete-nonce payload
  failures and valid empty/full/two-chunk inputs. Existing bytewise skips remain SKIP.
- `historical-cctv.jsonl` retains the immutable 441-row baseline at head
  `2036a20d35c8d5271412e161e14c83e661663974`: **326 PASS / 23 FAIL / 50 ERROR / 42 SKIP**.
  Its fixed archive and selected ledger bytes are separately SHA-256 pinned; absence,
  expiry or mismatch stops comparison rather than silently selecting a newer baseline.
  `cctv-delta.json` preserves every before/after row, refusing duplicate/missing
  identities or changed inputs/expectations. Additive stack/origin diagnostics are
  retained but separated from semantic deltas. Any new nonce results need exact-head
  Actions and native specialist review; no historical row is rewritten and the known
  candidate stream/parser incompatibilities are not repaired by this measurement.
- `ed25519-wycheproof.json` records every case in the pinned
  `C2SP/wycheproof@d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9` Ed25519 corpus,
  separately for Node/OpenSSL and noble 2.0.1 with `zip215:false`. Published acceptable
  cases are EITHER, not PASS; S >= L is always required to reject. Noble's equation is
  **cofactored**, rejecting noncanonical A/R and small-order A. OpenSSL's cofactor
  semantics are not independently specified here; empirical per-case outcomes are
  retained. Disagreement fails the composed verifier closed.
- RFC 8032 empty/short-message vectors, canonical RFC 8410 SPKI/PKCS#8 DER round trips,
  cross-implementation signatures, malformed encodings/scalars, trusted key-id lookup,
  unknown/unsigned input and noncanonical-point refusals run in `ed25519.test.mjs`.
  The pinned public encoding is SPKI DER; detached signatures are raw 64-byte R||S.
  `encrypted-manifest-signature.json` signs the complete unaltered binary
  age-encrypted synthetic manifest, never a prehash, JSON reserialization or plaintext.
- `file-key-observation.json` records 10,000 actual library-generated 16-byte file keys
  observed through the documented `Recipient.wrapFileKey` seam and delegated unchanged
  to the exact published `X25519Recipient`. RNG, wrapping, derivation and encryption are
  not replaced. Only counts are persisted; ciphertext uniqueness is not used as a proxy.
  This measures observed nonrepetition, not entropy or cryptographic independence.

The runner exits nonzero on FAIL/ERROR/unsupported signature cases. SKIP and EITHER
remain visible coverage gaps even when no observed assertion fails. The native reviews
must judge what the actual receipts support; source aggregates such as 644/51 are not
substitutes. Full suites, new installs, qualification and benchmarks never run on the
shared development host; GitHub Actions is the CI of record.

## Reader prerequisite observation, not reader release

`reader-capabilities.json` records the exact runner image and inert Go-driver file
identity, existing native launcher files, and two harmless `/usr/bin/true` probes:
an unprivileged user/network namespace and a transient user resource service. It
runs before dependency setup, never downloads or installs a sandbox, never uses
sudo, never opens the reference archive and never invokes Go or the age binary.
A driver/image mismatch or privileged caller stops even these launch probes.

A probe's `STARTED` status only means the fixed synthetic command exited zero;
it does **not** prove effective reader isolation or aggregate limits. Failure
retains the exact command, bounded diagnostics, exit and timeout. The service's
manager environment is not accepted as a clean reader environment. Output stays
in the artifact rather than being interpreted as workflow commands. The receipt
always declares reader execution **NOT_RELEASED**, target access false, and the
unproved controls. Supported immutable mounts, credential/socket/network denial,
aggregate resource/scratch/tree termination, negative controls and final identity
rechecks still need actual exact-head evidence before any target parsing. These
prerequisite observations cannot substitute for the full enforced boundary.

## Explicitly absent evidence

- Pinned **authenticated** reference CLI execution and reciprocal format receipts:
  the previously identified age 1.2.1 archive hash alone is not publisher authenticity.
  Its Sigsum proof needs an accepted verifier/trust policy before execution. No CLI
  archive is executed here and no substitute homemade verifier is introduced.
- Actual Worker-produced output round-trip (BAK-01), real restore-path zero-write
  negative cases (BAK-02), actual Worker verification semantics, CPU/peak isolate
  memory/streaming/backpressure/concurrency measurements and a measured manifest bound.
- Operational key generation/custody/rotation, product format acceptance, deployment
  authorization or any conclusion that a Node fixture is an application path.

REA angle: use immutable public artifact/provenance and published vector contracts,
not upstream server source, an imported vulnerable harness or newly invented crypto.
