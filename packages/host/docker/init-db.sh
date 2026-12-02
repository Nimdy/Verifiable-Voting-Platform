#!/bin/bash
# Runs once, while the official image still allows a local socket. The last
# step replaces pg_hba.conf. The next server start requires a password for
# local sockets and for TCP. pg_isready does not authenticate.
set -euo pipefail
: "${POSTGRES_USER:?}"
: "${POSTGRES_DB:?}"
: "${VVP_BOARD_DB_PASSWORD:?}"
: "${VVP_READER_DB_PASSWORD:?}"
if [[ ! "$POSTGRES_DB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  echo "database name is not an identifier" >&2
  exit 1
fi
if [[ ! "$VVP_BOARD_DB_PASSWORD" =~ ^[A-Za-z0-9-]{8,64}$ ]]; then
  echo "board database password is not a lab token" >&2
  exit 1
fi
if [[ ! "$VVP_READER_DB_PASSWORD" =~ ^[A-Za-z0-9-]{8,64}$ ]]; then
  echo "reader database password is not a lab token" >&2
  exit 1
fi
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<EOSQL
REVOKE ALL ON DATABASE ${POSTGRES_DB} FROM PUBLIC;
CREATE ROLE vvp_board LOGIN PASSWORD '${VVP_BOARD_DB_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE vvp_reader LOGIN PASSWORD '${VVP_READER_DB_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT, CREATE ON DATABASE ${POSTGRES_DB} TO vvp_board;
GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO vvp_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE vvp_board GRANT SELECT ON TABLES TO vvp_reader;
EOSQL
cat > "$PGDATA/pg_hba.conf" <<EOF
local all all scram-sha-256
host all all 127.0.0.1/32 scram-sha-256
host all all ::1/128 scram-sha-256
host all all 0.0.0.0/0 scram-sha-256
host all all ::/0 scram-sha-256
EOF
