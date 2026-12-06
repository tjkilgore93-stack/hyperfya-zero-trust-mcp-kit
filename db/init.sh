#!/bin/bash
# Runs once, on first boot of the Postgres container.
set -euo pipefail

: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set}"
: "${TENANT_CONTEXT_HMAC_KEY:?TENANT_CONTEXT_HMAC_KEY must be set}"
if [[ ! "${TENANT_CONTEXT_HMAC_KEY}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "TENANT_CONTEXT_HMAC_KEY must be exactly 64 hexadecimal characters (32 bytes)" >&2
  exit 1
fi

# Application role: limited to the grants in schema.sql. Not a superuser.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
\getenv app_db_password APP_DB_PASSWORD
CREATE ROLE mcp_app LOGIN PASSWORD :'app_db_password';
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /docker-entrypoint-initdb.d/schema.sql

# Seed the database-side verification key. mcp_app has no privileges on this table.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
\getenv tenant_context_hmac_key TENANT_CONTEXT_HMAC_KEY
INSERT INTO private.tenant_context_secret (singleton, secret)
VALUES (TRUE, decode(:'tenant_context_hmac_key', 'hex'))
ON CONFLICT (singleton) DO NOTHING;
EOSQL
