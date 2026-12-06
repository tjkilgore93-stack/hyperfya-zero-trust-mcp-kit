# Secure MCP server starter: bearer auth + Postgres RLS + Docker

A starter kit for running an MCP (Model Context Protocol) server with bearer-token authentication and PostgreSQL row-level security (RLS). The example binds tenant context from the authenticated token in trusted server code and scopes the example queries to that tenant.

**Security scope:** this starter uses one shared PostgreSQL runtime role and a transaction-local custom setting (`app.tenant_id`). That setting is writable by the runtime role. RLS therefore provides defense in depth for the intended parameterized application query path, but it is **not** a security boundary against arbitrary SQL execution as `mcp_app`, SQL injection, or compromised database credentials. Review [SECURITY.md](SECURITY.md) before using this starter with sensitive or production data.

```bash
git clone https://github.com/tjkilgore93-stack/hyperfya-zero-trust-mcp-kit.git
cd hyperfya-zero-trust-mcp-kit
cp .env.example .env   # change the passwords
docker compose up -d
docker compose exec server npm run issue-token -- my-tenant
```

This command creates a **new** tenant and prints its API token once. It deliberately refuses to change an existing tenant’s token because the server’s `mcp_app` database role has no UPDATE permission on tenant credentials. Rotate an existing token only through a separately controlled database-administrator procedure; do not grant the runtime application role permission to update tenant credentials.

Point any MCP client at `http://localhost:3000/mcp` with that token. The included example tools demonstrate authenticated, tenant-scoped access for the intended application query path.

## Database bootstrap and credential handling

On first database initialization, `db/init.sh` requires `APP_DB_PASSWORD` to be present in the container environment. It reads that value into `psql` with `\\getenv` and uses psql's quoted SQL-literal substitution when creating the limited `mcp_app` role. Keep the bootstrap password in the deployment environment or secret store; do not hard-code it in the SQL file or commit it to the repository. The runtime `mcp_app` role remains separate from the database-administrator path used for tenant credential rotation.

## Why this exists

Many MCP examples connect an agent to a database without a clear tenant boundary. This kit demonstrates several useful controls:

- bearer tokens are hashed before storage
- tenant IDs are derived from successful authentication, not accepted as tool arguments
- application queries use parameterized SQL
- example notes queries run inside a transaction with RLS context
- the runtime role has limited grants and cannot update tenant credential hashes

These controls reduce accidental cross-tenant access in the intended code path. They do not make arbitrary SQL execution safe; see [SECURITY.md](SECURITY.md).

| Layer | What it provides | Important limit |
|---|---|---|
| Bearer auth | SHA-256 token hashes are stored in the database. | Token generation, delivery, and rotation still require secure operational handling. |
| Postgres RLS | Policies scope rows using transaction-local `app.tenant_id`. | The shared `mcp_app` role can set this custom setting; RLS does not contain arbitrary SQL executed as that role. |
| Fail-closed | A query without tenant context fails instead of returning unscoped rows. | A caller with SQL access as `mcp_app` can set its own tenant context. |
| Minimal role | The app is not a superuser and cannot update or delete tenant credential records. | It still has direct SQL access under one shared role. |
| Tenant binding | The server derives tenant ID from the authenticated token; tools do not accept tenant IDs. | This protects the intended tool path, not a compromised process or arbitrary SQL execution. |

## Architecture

![Architecture](docs/architecture.svg)

## What's inside

```
├── docker-compose.yml      # postgres + gateway, wired and healthy
├── db/
│   ├── init.sh             # creates the mcp_app role on first boot
│   └── schema.sql          # tables, grants, RLS policies
└── server/
    ├── src/
    │   ├── index.ts        # HTTP endpoint, bearer auth, per-request server
    │   ├── auth.ts         # token hashing + lookup
    │   ├── db.ts           # withTenant(): transaction-local RLS context
    │   ├── tools.ts        # example tenant-scoped tools
    │   └── scripts/issue-token.ts
    └── test/               # unit tests + full integration suite
```

The `notes` table and its four tools are examples. Replace them with your own tables and copy the pattern only after reviewing the trust-boundary limitations: a `tenant_id` column, an RLS policy, and parameterized queries inside `withTenant()` are not sufficient protection against arbitrary SQL running under the shared application role.

## Adding your own table

```sql
-- in db/schema.sql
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

Then register a tool in `server/src/tools.ts` that queries it inside `withTenant(tenantId, ...)`. Do not expose tenant IDs as model-controlled tool arguments.

## Connecting a client

Any MCP client that speaks streamable HTTP works. Example for Claude Code or a generic client config:

```json
{
  "mcpServers": {
    "notes": {
      "type": "http",
      "url": "http://localhost:3000/mcp",
      "headers": { "Authorization": "Bearer hyf_YOUR_TOKEN" }
    }
  }
}
```

Raw request, for testing:

```bash
curl http://localhost:3000/mcp \
  -H "Authorization: Bearer hyf_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"notes_create","arguments":{"title":"hello"}}}'
```

## Tests

The integration suite boots a real Postgres, applies the schema, and exercises the running server:

```bash
cd server
npm test                 # unit: auth, token hashing
npm run test:integration # integration checks against real Postgres
```

The current checks cover missing and invalid tokens, duplicate tenant issuance, runtime credential-update denial, normal tenant-scoped reads, cross-tenant access through the example tools, and missing tenant context. Passing these tests does not establish resistance to arbitrary SQL execution or replace a production security review.

## Paid tier

The free core here is complete and MIT-licensed. A paid tier ($49–$149) adds production configs, Nginx/HAProxy setup, and a multi-tenant RLS guide — the parts you'd otherwise figure out the week something breaks.

## License

MIT — see [LICENSE](LICENSE).
