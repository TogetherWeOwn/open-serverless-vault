#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Stops and removes every oracle container, network and volume, then proves nothing is
# left. Data lives on tmpfs, so nothing persists on disk either.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
docker compose -f "$here/compose.yaml" down --volumes --remove-orphans --timeout 5
left="$(docker ps --all --quiet --filter label=com.docker.compose.project=osv-oracle)"
nets="$(docker network ls --quiet --filter label=com.docker.compose.project=osv-oracle)"
if [[ -n "$left$nets" ]]; then
  echo "teardown incomplete: containers [$left] networks [$nets]" >&2
  exit 1
fi
echo "oracle torn down: no containers, networks or volumes left"
