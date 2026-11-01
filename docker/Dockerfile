# SPDX-License-Identifier: AGPL-3.0-or-later
# Evaluation profile image (m1-spec card 12; A1 §5.7): the Worker served by
# workerd through the repo-pinned wrangler/Miniflare toolchain, with local
# SQLite-backed D1, local R2 and local Durable Objects persisted to /data.
# Local development, CI and the client lab only. This image is never presented
# as a production deployment path (see docker/README.md for the OQ-P4 label).
#
# The base image is pinned by digest. Bump it with the same review as any other
# dependency update; Renovate tracks Docker digests via renovate.json.
FROM node:22-bookworm-slim@sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da

ENV CI=true \
  WRANGLER_SEND_METRICS=false

# workerd refuses to start without system CA certificates; the -slim image
# omits them.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*

# pnpm version matches the repo's `packageManager` field.
RUN corepack enable && corepack prepare pnpm@10.34.9 --activate && pnpm --version

WORKDIR /app/apps/server

# Dependency manifests first for layer caching: they change far less often
# than source. The install is the same frozen-lockfile install CI runs.
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml /app/
COPY apps/server/package.json /app/apps/server/
RUN pnpm install --frozen-lockfile

COPY . /app/
COPY docker/entrypoint.sh docker/gen-secrets.mjs /usr/local/bin/docker-profile/
RUN chmod 555 /usr/local/bin/docker-profile/entrypoint.sh \
  && mkdir -p /data && chown -R node:node /app /data /usr/local/bin/docker-profile

USER node

EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/docker-profile/entrypoint.sh"]
