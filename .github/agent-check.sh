#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

case "${#}:${1:-}" in
  1:typecheck) ;;
  *)
    echo "usage: agent-check.sh typecheck" >&2
    exit 64
    ;;
esac

for cmd in node pnpm flock; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "agent-check.sh: missing required command: $cmd" >&2
    exit 127
  fi
done

if [ -n "${XDG_CACHE_HOME:-}" ]; then
  lock_dir="$XDG_CACHE_HOME/agent-check-locks/open-serverless-vault"
elif [ -n "${HOME:-}" ]; then
  lock_dir="$HOME/.cache/agent-check-locks/open-serverless-vault"
else
  lock_dir="${TMPDIR:-/tmp}/agent-check-locks-open-serverless-vault-$(id -u)"
fi
mkdir -p "$lock_dir" || exit 126
[ -d "$lock_dir" ] && [ ! -L "$lock_dir" ] || exit 126
chmod 700 "$lock_dir" || exit 126
if command -v sha256sum >/dev/null 2>&1; then
  lock_key="$(printf '%s\n' "$repo_root" | sha256sum | awk '{print $1}')" || exit 126
else
  lock_key="$(printf '%s\n' "$repo_root" | cksum | awk '{print $1 "-" $2}')" || exit 126
fi
lock_path="$lock_dir/$lock_key.lock"
[ -n "$lock_path" ] && [ ! -L "$lock_path" ] || exit 126
exec 9>>"$lock_path" || exit 126
flock 9 || exit 126

if command -v sha256sum >/dev/null 2>&1; then
  want_hash="$(sha256sum pnpm-lock.yaml | awk '{print $1}')" || exit 126
else
  want_hash="$(cksum pnpm-lock.yaml | awk '{print $1 "-" $2}')" || exit 126
fi
stamp_file="node_modules/.agent-check-lock.sha256"
have_hash=""
if [ -f "$stamp_file" ] && [ ! -L "$stamp_file" ]; then
  have_hash="$(cat "$stamp_file" 2>/dev/null || true)"
fi
if [ ! -d node_modules ] || [ ! -x node_modules/.bin/tsc ] || [ "$have_hash" != "$want_hash" ]; then
  NPM_CONFIG_USERCONFIG=/dev/null NPM_CONFIG_GLOBALCONFIG=/dev/null pnpm install --frozen-lockfile --ignore-scripts --ignore-pnpmfile --config.minimumReleaseAge=4320 9>&- || exit 126
  printf '%s\n' "$want_hash" > "$stamp_file.tmp" || exit 126
  mv -f "$stamp_file.tmp" "$stamp_file" || exit 126
fi

pnpm typecheck 9>&-
