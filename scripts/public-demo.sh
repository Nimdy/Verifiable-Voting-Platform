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
export VVP_REGISTRAR_PORT="${VVP_REGISTRAR_PORT:-8788}"
export VVP_CAST_PORT="${VVP_CAST_PORT:-8789}"
export VVP_COORDINATOR_PORT="${VVP_COORDINATOR_PORT:-8790}"
for role_port in "$VVP_PORT" "$VVP_REGISTRAR_PORT" "$VVP_CAST_PORT" "$VVP_COORDINATOR_PORT"; do
  if ss -ltn | grep -q "127.0.0.1:${role_port} "; then
    echo "public demo refuses port ${role_port} because something is already listening there" >&2
    echo "Leave the existing supervisor alone. Choose another port set. The platform proxy reads the same VVP_PORT, VVP_REGISTRAR_PORT, VVP_CAST_PORT, and VVP_COORDINATOR_PORT values." >&2
    exit 1
  fi
done
echo "synthetic data directory: $VVP_DATA"
echo "host: http://127.0.0.1:${VVP_PORT}"
cd "$root/packages/host"
exec npx tsx src/main.ts
