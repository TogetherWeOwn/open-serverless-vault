# Third-party asset register

Every non-code asset that comes from someone else gets a row here before it is merged:
icons, fonts, images, datasets, test vectors, identifiers and external artifacts that our
tooling downloads. Code dependencies are not listed here. They are pinned in
`pnpm-lock.yaml`, and CI builds a software bill of materials (the `sbom` job in
`docs/ci.md`).

A row records the source, the licence or legal basis, how we use the asset, and whether it
ships in the deployed server. If you are not sure whether something needs a row, add one.

## Shipped in the deployed server

The server ships no third-party icons, fonts, images or stylesheets. Every page, message
and template is written for this project.

| Asset                                                                                                               | Where                                                                                               | Source                                                         | Licence or basis                                                                                                                                                | Use                                     |
| ------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| Official app identifiers (iOS bundle IDs, the Apple team-prefixed app IDs, the Android signing identity)            | `apps/server/src/http/first-contact.ts` (`/app-id.json`, `/.well-known/apple-app-site-association`) | Recorded from the reference server's responses, as a black box | Functional identifiers that the official apps check; reproduced only so the apps can talk to the server                                                         | Returned unchanged to the official apps |
| Server identity fields in `/api/config` (`server.name`, `server.url`) and the reported client-compatibility version | `apps/server/src/http/first-contact.ts`, `apps/server/src/services/config.ts`                       | Recorded from the reference server's responses, as a black box | Functional values that the official apps read; reproduced for compatibility. Under review: whether `server.name` and `server.url` can name this project instead | Returned to the official apps           |

## Used in tests only (never shipped)

| Asset                                                                                         | Where                                                                                                                     | Source                                   | Licence or basis                                                                                  | Use                                       |
| --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| PBKDF2-HMAC-SHA256 test vectors                                                               | `apps/server/test/admin/verifier.test.ts`                                                                                 | RFC 7914, section 11                     | Published in an IETF RFC; cited at the point of use                                               | Checks the admin passphrase verifier      |
| Official Bitwarden® apps: browser extension 2026.10.1, Linux desktop 2026.10.2, CLI 2026.10.1 | Downloaded by `tools/lab/` from the official GitHub releases; pinned by sha256 in `tools/lab/bcs-1.json`; never committed | `github.com/bitwarden/clients` releases  | GPL-3.0; Bitwarden trademarks. Run unmodified                                                     | Client compatibility lab                  |
| mkcert 1.4.4                                                                                  | Downloaded by `tools/lab/`; pinned by sha256 in `tools/lab/bcs-1.json`; never committed                                   | `github.com/FiloSottile/mkcert` releases | BSD-3-Clause                                                                                      | Local TLS certificates for the client lab |
| Reference server container image (Vaultwarden 1.37.4)                                         | Pulled by `oracle/compose.yaml`, pinned by image digest; never committed                                                  | Docker Hub `vaultwarden/server`          | AGPL-3.0. Run unmodified as a black box; its source is never read and no file is copied out of it | Contract and differential tests           |
| Node.js base image (22, Debian bookworm slim)                                                 | `docker/Dockerfile`, pinned by digest                                                                                     | Docker Official Images                   | Node.js: MIT; Debian packages: their own free licences                                            | Evaluation profile container              |
| Ubuntu base image                                                                             | `tools/lab/desktop/Dockerfile`, pinned by digest                                                                          | Docker Official Images                   | Ubuntu packages: their own free licences                                                          | Linux desktop app in the client lab       |

| CCTV age vectors | Downloaded by `tools/qualification/prepare.py`; per-file SHA-256 and source archives in `tools/qualification/pins.json` | `C2SP/CCTV@e9274a7bdbfdcb89623a03c6308aecb1a029095d` (npm mapping) and `b88c4b206254ac543df240097e0f1fcc6a664821` (required corpus) | 0BSD election from the pinned source README; notice in `tools/qualification/NOTICE.txt` | Offline per-case artifact conformance and corpus mapping; never deployed |
| Wycheproof Ed25519 vectors | Downloaded by `tools/qualification/prepare.py`; exact JSON SHA-256 in `pins.json` | `C2SP/wycheproof@d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9/testvectors_v1/ed25519_test.json` | Apache-2.0; full licence in `tools/qualification/NOTICE.txt`; no upstream NOTICE file at that revision | Offline independent Ed25519 edge-case receipts; never deployed |
| RFC 8032 Ed25519 test vectors | `tools/qualification/ed25519.test.mjs` | RFC 8032 §7.1 TEST 1 and TEST 2 | Published IETF standard test vectors, cited at the point of use | Empty/short-message signatures and RFC 8410 interop; never deployed |

## Adding a row

1. Prefer making the asset yourself. Use a third-party asset only when it is needed for
   compatibility or a standard, or when its licence is permissive and compatible with
   AGPL-3.0-or-later (for example MIT, ISC, BSD or Apache-2.0).
2. Never add the Bitwarden name, logo, icons or visual style as our branding, and never add
   anything from a `bitwarden_license/` directory (see `CONTRIBUTING.md`).
3. Record the exact version or pin, where the file lives or how it is fetched, and the
   licence. Keep any attribution the licence requires next to the asset and in `NOTICE`.
