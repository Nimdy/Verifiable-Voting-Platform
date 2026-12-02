#!/bin/sh
# Writes node.json from the coordinator public key, then serves one trustee.
# The scalar share stays in this directory. The coordinator public key is not
# the coordinator secret.
set -eu
dir="${VVP_TRUSTEE_DIR:-/var/lib/vvp-trustee}"
mkdir -p "$dir"
if [ ! -f "$dir/node.json" ]; then
  test -n "${VVP_COORDINATOR_PUB:-}"
  VVP_TRUSTEE_DIR="$dir" node --input-type=module -e '
    import { writeFileSync } from "node:fs";
    const pub = process.env.VVP_COORDINATOR_PUB ?? "";
    if (!/^[0-9a-f]{64}$/.test(pub)) throw new Error("bad coordinator public key");
    const dir = process.env.VVP_TRUSTEE_DIR;
    writeFileSync(dir + "/node.json", JSON.stringify({
      index: 1,
      n: 1,
      k: 1,
      boundary: "shared-host",
      coordinatorPubs: [pub],
    }) + "\n", { mode: 0o600 });
  '
fi
cd /app/packages/roles
exec npx tsx src/trustee-main.ts --dir "$dir" --port "${VVP_PORT:-8093}"
