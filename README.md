# Secure MCP server starter: bearer auth + Postgres RLS + Docker

A starter kit for running MCP (Model Context Protocol) servers that hold data for more than one user. Every request is authenticated with a bearer token, and every tenant-owned data query is scoped by PostgreSQL row-level security.

```bash
git clone https://github.com/tjkilgore93-stack/hyperfya-zero-trust-mcp-kit.git
cd hyperfya-zero-trust-mcp-kit
cp .env.example .env   # change every password before running
docker compose up -d
```

Issue a tenant token with a separate administrator credential. Run the command from your host shell, substituting the values from your local .env file:

```bash
set -a
. ./.env
set +a
docker compose exec -e ADMIN_DATABASE_URL="postgres://${POSTGRES_USER:-postgres}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-mcp}" server npm run issue-token -- my-tenant
```

Do not add ADMIN_DATABASE_URL to the server service's normal environment. It is passed only to this one-off administrative command. Store the printed token securely; it is shown only once.

Point an MCP client at `https://YOUR_HOST/mcp` with that token. Terminate TLS at a trusted reverse proxy or managed ingress; do not expose the plain HTTP container port directly to the public internet.

## Why this exists

A database-backed MCP server needs authorization that does not depend on the model behaving correctly. This kit uses bearer authentication and database-enforced tenant isolation.

| Layer | Design |
|---|---|
| Bearer auth | Random tokens are SHA-256 hashed before storage. |
| PostgreSQL RLS | Tenant-owned rows are filtered by a transaction-local tenant context. |
| Fail-closed | Queries against protected tables without tenant context fail. |
| Minimal runtime role | `mcp_app` can read token hashes and operate on RLS-protected notes; it cannot create or rotate tenant credentials. |
| Admin separation | Token issuance uses a separate administrator database URL, never the runtime service credential. |
| Tenant binding | The tenant ID comes from authentication and is never accepted as a tool argument. |

## Architecture

![Architecture](docs/architecture.svg)

## What's inside

```
├── docker-compose.yml
├── db/
│   ├── init.sh
│   └── schema.sql
└── server/
    ├── src/
    │   ├── index.ts
    │   ├── auth.ts
    │   ├── db.ts
    │   ├── tools.ts
    │   └── scripts/issue-token.ts
    └── test/
```

The `notes` table and its four tools are examples. For every new tenant-owned table, add a `tenant_id` column, enable and force RLS, create the isolation policy, and ensure every query runs inside `withTenant()`.

## Adding your own table

```sql
CREATE TABLE documents (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  title      TEXT NOT NULL,
  content    TEXT NOT NULL DEFAULT ''
);

GRANT SELECT, INSERT, UPDATE, DELETE ON documents TO mcp_app;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON documents
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
```

Register tools in `server/src/tools.ts` and execute their SQL only inside `withTenant(tenantId, ...)`.

## Connecting a client

Any MCP client that supports Streamable HTTP can connect. Use HTTPS in deployed environments:

```json
{
  "mcpServers": {
    "notes": {
      "type": "http",
      "url": "https://YOUR_HOST/mcp",
      "headers": { "Authorization": "Bearer hyf_YOUR_TOKEN" }
    }
  }
}
```

## Tests

```bash
cd server
npm ci
npm test
npm run test:integration
```

The integration suite runs against a real PostgreSQL instance and verifies authentication rejection, administrator-only tenant provisioning, tenant isolation, cross-tenant read/delete denial, and fail-closed behavior. CI runs both suites on pushes to `main` and pull requests.

## License

MIT — see [LICENSE](LICENSE).
