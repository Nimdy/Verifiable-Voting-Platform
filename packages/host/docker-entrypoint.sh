#!/bin/sh
# Start the board with the database URL, then replace this process with a
# supervisor whose startup environment does not contain that URL.
# The image binds 0.0.0.0 so a published port can reach it. The compose file
# publishes those ports on 127.0.0.1 only.
set -eu
cd /app/packages/host
if [ -n "${VVP_DATABASE_URL:-}" ]; then
  export VVP_BOARD=postgres
  VVP_ROLE=board-starter npx tsx src/main.ts
  unset VVP_DATABASE_URL
  unset VVP_BOARD_FAULT
fi
exec npx tsx src/main.ts
