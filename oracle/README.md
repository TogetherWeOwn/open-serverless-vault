# Reference instance (test oracle)

The published Vaultwarden 1.37.4 container image, run locally as a black box so the
contract runner can compare our server against the behaviour baseline.

- **Image:** `vaultwarden/server@sha256:efb3cde962015fcc036b2ea625242248611943b27212ebf4392841fb30fad055`
  (the multi-arch index digest of the `1.37.4` tag). The digest, not the tag, is what
  `compose.yaml` pulls.
- **Test oracle only.** The server never depends on it, no deploy path starts it, and only
  the nightly `differential` workflow and local developers run it. A test in
  `tools/contract/test/isolation.test.ts` enforces this.
- **Loopback only.** Every port binds to `127.0.0.1`.
- **Synthetic data only.** Accounts are `alice@example.test` and `bob@example.test` with
  placeholder values (`tools/contract/src/seed.ts`). Never use a real vault here.
- **Cost:** $0. A public image on a local Docker engine or a hosted CI runner.
- **Clean room.** Treat the image as a black box: observe HTTP behaviour only. Do not read
  its source, copy files out of it, or vendor anything from it into this repo.

## Profiles

Behaviour depends on startup configuration, so each profile is its own container:

| Profile   | Port | Settings                                                                                             |
| --------- | ---- | ---------------------------------------------------------------------------------------------------- |
| `default` | 8180 | `DOMAIN=https://vault.example.test`, sign-ups open                                                   |
| `flags`   | 8181 | as default, plus experimental client flags and onboarding suppression                                |
| `closed`  | 8182 | sign-ups closed, mail configured (a reserved host; no mail is sent)                                  |
| `subpath` | 8183 | `DOMAIN=https://h.example.test/vw` (served under `/vw`)                                              |
| `lab`     | 8188 | `DOMAIN=https://localhost:8444`, the client lab's TLS front; only with `--profile lab` (`tools/lab`) |

`tools/contract/src/profiles.ts` holds the same list for the runner.

## Up

```sh
oracle/up.sh
```

Starts all four containers, waits until each answers, then registers the synthetic accounts
on every profile with sign-ups open and logs each one in. The `closed` profile has no
accounts: registration is the only way in, and no case authenticates against it. Requires Docker with Compose v2. Takes a few seconds once the image is
pulled.

## Down (teardown)

```sh
oracle/down.sh
```

Removes the containers, the network and any volumes, then checks that nothing with the
`osv-oracle` project label is left and fails if something is. Data lives on tmpfs inside
each container, so no state survives on disk. To also drop the cached image:
`docker image rm vaultwarden/server@sha256:efb3cde962015fcc036b2ea625242248611943b27212ebf4392841fb30fad055`.

## Moving the pin

A newer stable release is proposed by the upstream-review routine with a diff. Moving the
pin means: update the digest here, in `compose.yaml` and in the isolation test; run
`pnpm contract check --target oracle` and record any case that changed.
