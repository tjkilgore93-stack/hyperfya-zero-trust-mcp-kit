# Secure MCP server starter: bearer auth + PostgreSQL RLS + Docker

A starter kit for an MCP (Model Context Protocol) server with bearer-token authentication and PostgreSQL row-level security (RLS). Tenant identity is derived from the authenticated bearer token. PostgreSQL independently verifies a transaction-local HMAC assertion before allowing access to a tenant's rows.

## Quick start

```bash
git clone https://github.com/tjkilgore93-stack/hyperfya-zero-trust-mcp-kit.git
cd hyperfya-zero-trust-mcp-kit
cp .env.example .env
```

Generate a strong 32-byte tenant-context key:

```bash
openssl rand -hex 32
```

Put the resulting 64-character hexadecimal value in `TENANT_CONTEXT_HMAC_KEY` in `.env`. Keep it stable, private, and identical for the PostgreSQL and server services. Replace the database passwords in `.env` too.

```bash
docker compose up -d --build
docker compose exec server npm run issue-token -- my-tenant
```

The token command creates a **new** tenant and prints its API token once. It deliberately refuses to change an existing tenant's token because the `mcp_app` database role has no UPDATE permission on tenant credentials. Rotate an existing token only through a separately controlled database-administrator procedure.

Point a local MCP client at `http://localhost:3000/mcp` with that token. The Docker port is bound to loopback by default, so it is not directly exposed on every network interface. For remote clients, put the service behind a trusted TLS-terminating reverse proxy or managed ingress and expose only the HTTPS endpoint; do not publish the container's plain HTTP port directly to the public internet.

## Tenant-isolation design

The server computes an HMAC-SHA256 signature over the authenticated tenant UUID. It places only that signature in the transaction-local `app.tenant_sig` setting. Each RLS policy asks a PostgreSQL `SECURITY DEFINER` function to verify the signature against a 32-byte key stored in the `private` schema.

The shared `mcp_app` role can change custom PostgreSQL settings, but it cannot read the verification key. Changing the setting to a different tenant ID or supplying a forged signature does not satisfy the RLS policy. The application also binds the authenticated tenant UUID directly as a SQL parameter for inserts.

| Layer | Guarantee |
|---|---|
| Bearer authentication | Tokens are SHA-256 hashed before storage. |
| Tenant assertion | HMAC-SHA256 binds the signature to one authenticated tenant UUID. |
| Database verification | RLS policies call a fixed-search-path SECURITY DEFINER function; the signing key table is not readable or writable by `mcp_app`. |
| Transaction isolation | The signature setting is transaction-local and reverts automatically at COMMIT/ROLLBACK. |
| Least privilege | The runtime role is not a superuser and cannot read the HMAC key or update tenant credentials. |

**Residual trust boundary:** the application process receives the HMAC key so it can sign the authenticated tenant UUID. This design is intended to prevent a SQL-only attacker operating as `mcp_app` from changing tenant context. It does not protect against compromise of the application process, theft of its environment/secrets, compromise of the database administrator, or theft of the HMAC key. Protect the key as a production secret and rotate it through a coordinated database-and-application procedure.

## Database bootstrap and upgrades

On a fresh database, the Postgres initialization script creates the limited `mcp_app` role, applies `db/schema.sql`, and seeds the private HMAC key from `TENANT_CONTEXT_HMAC_KEY`.

For an existing database with a persistent Docker volume, initialization scripts do not run again automatically. After setting the same `TENANT_CONTEXT_HMAC_KEY` in `.env`, apply the schema upgrade explicitly:

```bash
docker compose exec postgres bash /docker-entrypoint-initdb.d/apply-schema.sh
docker compose up -d --build server
```

The apply script is safe to re-run and does not silently overwrite an already provisioned key. If the database already contains a different key, the app's signature checks will fail closed; coordinate key rotation rather than changing one side independently. Back up the database before applying schema changes.

## What's inside

```
├── docker-compose.yml
├── db/
│   ├── init.sh                # creates the mcp_app role
│   ├── apply-schema.sh        # applies schema and provisions the verifier key
│   └── schema.sql             # tables, private verifier, grants, and RLS
└── server/
    ├── src/
    │   ├── index.ts           # HTTP endpoint, bearer auth, per-request server
    │   ├── auth.ts            # token hashing + lookup
    │   ├── db.ts              # transaction-local HMAC tenant assertion
    │   ├── tools.ts           # tenant-scoped example tools
    │   └── scripts/issue-token.ts
    └── test/                  # unit tests + PostgreSQL integration suite
```

The `notes` table and its four tools are examples. For each new tenant-owned table:
1. Add a non-null `tenant_id` foreign key.
2. Enable and FORCE row-level security.
3. Add both `USING` and `WITH CHECK` predicates that call `private.tenant_context_is_valid(tenant_id, current_setting('app.tenant_sig', TRUE))`.
4. Keep queries parameterized and bind the authenticated tenant UUID from trusted server code.
5. Add tests for normal access, cross-tenant reads/writes, missing signatures, and forged signatures.

Do not create tenant policies that trust a raw, caller-writable tenant ID setting.

## Connecting a client

Any MCP client that speaks streamable HTTP works. Example:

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

## Tests

```bash
cd server
npm test
npm run test:integration
```

The integration suite exercises real PostgreSQL RLS, normal tenant access, cross-tenant reads/deletes, denial of HMAC-key reads, attempts to change the custom setting, forged signatures, and missing context. Run it before deploying changes. A passing test suite is not a substitute for an independent production security review.

## License

MIT — see [LICENSE](LICENSE).
