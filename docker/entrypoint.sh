#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Evaluation profile entrypoint (m1-spec card 12; A1 §5.7). Serves the Worker
# under workerd via the repo-pinned wrangler, with Miniflare state (D1, R2,
# Durable Objects) persisted under $DATA_DIR. First start generates synthetic
# dev secrets into the volume (never into the image); restarts reuse them so
# sessions and stored data stay valid.
set -eu

DATA_DIR="${DATA_DIR:-/data}"
PERSIST_DIR="$DATA_DIR/miniflare"
SECRETS_FILE="$DATA_DIR/dev-secrets.env"
PORT="${PORT:-8787}"

mkdir -p "$PERSIST_DIR"

if [ ! -f "$SECRETS_FILE" ]; then
  DISPLAY_TOKEN="$(node /usr/local/bin/docker-profile/gen-secrets.mjs "$SECRETS_FILE")"
  echo "Evaluation profile first start: generated synthetic dev secrets in the data volume."
  echo "Admin setup token (shown once, also in this log): $DISPLAY_TOKEN"
fi

# Shell-safe values only (hex, base64url, Crockford), one KEY=VALUE per line.
set -a
# shellcheck disable=SC1090
. "$SECRETS_FILE"
set +a

# `wrangler dev` does not run D1 migrations itself: apply any pending local
# migrations to the persisted Miniflare state before booting, so the Worker
# serves the schema in apps/server/migrations/. Same --persist-to directory as
# the dev server below, so both resolve the same local D1 database. CI=true
# (Dockerfile) keeps the confirm step non-interactive; a no-op when applied.
npx wrangler d1 migrations apply DB --local --persist-to "$PERSIST_DIR"

exec npx wrangler dev \
  --ip 0.0.0.0 \
  --port "$PORT" \
  --inspector-ip 127.0.0.1 \
  --persist-to "$PERSIST_DIR" \
  --var "JWT_KEY_WRAP:$JWT_KEY_WRAP" \
  --var "AUTH_KEK:$AUTH_KEK" \
  --var "PRELOGIN_KEY:$PRELOGIN_KEY" \
  --var "ADMIN_SETUP_TOKEN:$ADMIN_SETUP_TOKEN"
