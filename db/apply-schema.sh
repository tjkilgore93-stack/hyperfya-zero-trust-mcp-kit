#!/bin/bash
# Apply the schema and provision the database-side tenant-context verifier.
# Safe to re-run: an existing verification key is not silently overwritten.
set -euo pipefail

: "${TENANT_CONTEXT_HMAC_KEY:?TENANT_CONTEXT_HMAC_KEY must be set}"
if [[ ! "${TENANT_CONTEXT_HMAC_KEY}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "TENANT_CONTEXT_HMAC_KEY must be exactly 64 hexadecimal characters (32 bytes)" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /docker-entrypoint-initdb.d/schema.sql

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'EOSQL'
\getenv tenant_context_hmac_key TENANT_CONTEXT_HMAC_KEY
INSERT INTO private.tenant_context_secret (singleton, secret)
VALUES (TRUE, decode(:'tenant_context_hmac_key', 'hex'))
ON CONFLICT (singleton) DO NOTHING;
EOSQL
