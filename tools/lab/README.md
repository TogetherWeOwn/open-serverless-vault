# Client lab, tier 0

Unmodified official Bitwarden clients driven against local OSV and the oracle on Linux,
at $0. M1 covers scenario 1 ("Initial connection") on three client families:

| Family | Client                                       | How it is driven                                                                                    |
| ------ | -------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| CLI    | `bw` standalone binary                       | Scripted: `bw config server`, `bw status`, `bw login`                                               |
| CHR    | Chrome extension, unpacked `dist-chrome` zip | Playwright's Chromium with the extension loaded; the popup is opened in a tab                       |
| LNX    | Linux desktop, AppImage                      | Extracted and run in a container under Xvfb, driven by Playwright over the Chrome DevTools Protocol |

## The client set (BCS-1)

`bcs-1.json` is the manifest: version, release tag, asset, download URL, size and sha256
for every client and tool the lab runs. The lab downloads each artifact from its
official GitHub release and refuses to run it unless the sha256 matches. The pinned
hashes were computed on first download and match the digests GitHub publishes for the
release assets.

Moving the pin is a deliberate decision by QA and the Product Lead, never a drive-by
update. Add the new rows (new version, tag, URL, size and sha256), rerun the lab against
both targets, and record the result.

## Running it

Requirements: Docker, an X display (`xvfb-run` on a headless host), and Playwright's
Chromium (`pnpm --filter @osv/lab exec playwright-core install chromium`).

```sh
pnpm lab fetch                                   # download and verify BCS-1 only
xvfb-run -a pnpm lab run                         # both targets, all three clients
xvfb-run -a pnpm lab run --target osv --client CLI,CHR
```

`run` starts each target, points each client at it, and writes evidence to
`tools/lab/lab-runs/<timestamp>/` (or `--out DIR`). It exits with 1 if any cell fails.

- **osv:** `wrangler dev` in local mode (D1 migrations applied first, as in the
  evaluation profile), with `DOMAIN=https://localhost:8443`. Set `LAB_SERVER_DIR` to
  run against another checkout of `apps/server`.
- **oracle:** the digest-pinned reference image, `lab` profile in `oracle/compose.yaml`,
  with `DOMAIN=https://localhost:8444`. Started and removed by the lab.

Each target sits behind a TLS front (`src/proxy.ts`) on its HTTPS port. The front uses a
mkcert certificate for `localhost` that is created for each run and never installed
system-wide. The CLI trusts it through `NODE_EXTRA_CA_CERTS`. The Chromium-based clients
trust only that leaf, through `--ignore-certificate-errors-spki-list`. The front writes
one JSON line per request to `requests-<target>.jsonl`, the server-side half of the
evidence. It logs metadata only: method, path, the names (not values) of query parameters,
status, origin, user agent and the `Bitwarden-Client-*` and `Device-Type` headers. It
never logs bodies or credentials.

## What counts as a pass

A cell passes on client behaviour plus server-side evidence, never on an HTTP status
alone:

| Check     | Client side                                                                                                                                                                                                      | Server side                                                                                                                                      |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `saved`   | The client's own state holds the target as its self-hosted base URL. In the UI clients, the "Environment URLs saved" toast appears and the selector reads "self-hosted". In the CLI, `bw config server` saves it | —                                                                                                                                                |
| `config`  | The client cached the target's config (`version`, `server.name`, `environment`)                                                                                                                                  | The request log shows this client (by `Bitwarden-Client-Name` and version) doing `GET /api/config` with a 200                                    |
| `signIn`  | The UI clients reach the master-password step. The CLI attempts a login                                                                                                                                          | The client's first identity request goes to the identity URL the target advertised                                                               |
| `resolve` | —                                                                                                                                                                                                                | Every URL in the config the client cached is on the target and answers over TLS. Any status below 500 counts; a connection or TLS error does not |

Evidence per cell (`<target>/<family>/`): numbered screenshots of each UI step, or
`transcript.txt` for the CLI; `client-state.json`; and `cdp-version.json` plus
`desktop.log` for the desktop. `report.md` and `report.json` summarise the run, with the
artifact hashes and the server commit.

Accounts are synthetic: `qa+<run>-<family>@example.test`, with a placeholder password
that no account has. Scenario 1 stops at the sign-in step, so no account is needed and
none is created.

## Findings recorded by M1

- **R3 Q3 (desktop automation): CDP works.** The official 2026.10.2 build honours
  `--remote-debugging-port` even with the inspect fuses disabled, and Playwright
  `connectOverCDP` drives the login flow. The AT-SPI fallback is not needed for scenario 1.
- **The desktop runs in a container.** The Electron app needs GTK 3 and friends. The
  `desktop/Dockerfile` image (Ubuntu 24.04, digest-pinned) provides them and runs the
  app under Xvfb. It uses host networking, so it reaches the TLS front on `localhost`;
  CDP stays on loopback. The client binary is mounted read-only from the verified cache;
  it is not baked into the image. The image is built with the host uid (`LAB_UID`),
  because Electron fails to find its user-data path for a uid with no passwd entry. Its
  Xvfb starts at display `:150`, because host networking shares the abstract X socket
  namespace with the host's own `xvfb-run` on `:99`.
- **CORS:** the extension's manifest grants `host_permissions` for `https://*/*`, so its
  requests to the server are not subject to CORS. Scenario 1 needed no origin beyond
  `DOMAIN`.
- **Cloud contact on first start.** Before it uses the self-hosted URL, the CLI and the
  extension fetch `https://api.bitwarden.com/config` (the default region), and the
  extension opens `bitwarden.com/browser-start`. (The desktop was not checked; its
  traffic goes through the same resolver block.) The lab passes the Chromium-based clients
  `--host-resolver-rules` so that only `localhost` resolves and nothing leaves the
  machine. The CLI binary offers no such switch: its first command can reach
  `api.bitwarden.com`, which sends no account data.
- **Identity call:** the BCS-1 clients start sign-in with
  `POST /identity/accounts/prelogin/password`. It is not in the M1 route slice, so OSV
  answers 404 and the clients fall through to the master-password step anyway. The
  oracle answers 200.
- **R3 Q4 (KVM on hosted runners): yes.** On a standard GitHub-hosted `ubuntu-latest`
  runner (image `ubuntu26` 20261026.180.1, this private repo, 2026-11-01), `/dev/kvm`
  is present (`crw-rw---- root:kvm`; the job opens it to the runner user with the udev
  rule GitHub documents). The Android emulator's `-accel-check` reports "KVM (version 12)
  is installed and usable". The emulator itself is not on the image, so the job installs
  it with `sdkmanager`. The `kvm-probe` job in `.github/workflows/lab.yml` repeats the
  check. The M2 Android lane can use hosted runners; no extra runner is needed.
