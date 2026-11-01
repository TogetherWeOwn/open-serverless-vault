# Contributing

> Stub. The full contributor guide (two-lane clean room, DCO, third-party asset register)
> lands with the docs card.

## DCO sign-off (required)

Every commit must carry a `Signed-off-by` trailer: commit with `git commit -s`.
By signing off you certify the [Developer Certificate of Origin](https://developercertificate.org/).

## Clean room (summary)

- Never read or copy Vaultwarden, NodeWarden, Vaultur or Bitwarden server source, or
  anything under `/bitwarden_license/`, in an implementing run. Contracts come from the
  project's research documents and black-box behaviour only.
- Write every artifact yourself: code, copy, templates, icons and error text.
- The PR template's clean-room checkbox is mandatory on every PR.
- Never commit secrets. `.dev.vars` files stay local and are gitignored.
