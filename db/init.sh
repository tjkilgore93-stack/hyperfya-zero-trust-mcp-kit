#!/bin/bash
# Runs once, on first boot of the Postgres container.
set -euo pipefail

: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set}"

# Use psql's SQL-literal quoting instead of interpolating a password into SQL.
psql -v ON_ERROR_STOP=1 -v app_db_password="$APP_DB_PASSWORD" \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
CREATE ROLE mcp_app LOGIN PASSWORD :'app_db_password';
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" -f /docker-entrypoint-initdb.d/schema.sql
