#!/usr/bin/env bash
# Fresh synthetic election on loopback. Does not use /tmp/vvp-demo, does not
# attach to a port that is already listening, and does not bind a public
# address. Stop it with Ctrl-C. This is not a government election.
set -euo pipefail
if [[ "${VVP_BIND:-127.0.0.1}" != "127.0.0.1" ]]; then
  echo "public demo refuses a bind other than 127.0.0.1" >&2
  exit 1
fi
if [[ "${VVP_DATA:-}" == "/tmp/vvp-demo" ]]; then
  echo "public demo refuses the existing demonstration directory" >&2
  exit 1
fi
root=$(cd "$(dirname "$0")/.." && pwd)
export VVP_BIND=127.0.0.1
export VVP_DATA="${VVP_DATA:-$(mktemp -d /tmp/vvp-public-demo-XXXXXX)}"
export VVP_PORT="${VVP_PORT:-8787}"
if ss -ltn | grep -q "127.0.0.1:${VVP_PORT} "; then
  echo "public demo refuses port ${VVP_PORT} because something is already listening there" >&2
  echo "Leave the existing supervisor alone. Choose another VVP_PORT and point the platform proxy at it." >&2
  exit 1
fi
echo "synthetic data directory: $VVP_DATA"
echo "host: http://127.0.0.1:${VVP_PORT}"
cd "$root/packages/host"
exec npx tsx src/main.ts
