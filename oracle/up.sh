#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Starts the reference instance (every profile in compose.yaml) on 127.0.0.1, waits until
# each answers, then registers the synthetic accounts. Undo with oracle/down.sh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
docker compose -f "$here/compose.yaml" up --detach --wait --quiet-pull
pnpm --dir "$here/.." contract wait --target oracle
pnpm --dir "$here/.." contract seed --target oracle
docker compose -f "$here/compose.yaml" ps --format '{{.Name}}  {{.Status}}  {{.Ports}}'
