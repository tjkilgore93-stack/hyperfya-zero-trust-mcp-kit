# Security model and production-readiness notes

## Current tenant-isolation design

The example server authenticates a bearer token, looks up its tenant, and passes that tenant ID to server-side tool handlers. The handlers use parameterized SQL inside a transaction. The transaction sets the custom PostgreSQL setting `app.tenant_id`, and row-level security policies compare each row's `tenant_id` against that setting.

This is useful defense in depth for the intended application query path. It is not a complete database-enforced tenant identity boundary.

## Known limitation: mutable tenant context

The application connects to PostgreSQL using one shared role, `mcp_app`. PostgreSQL custom settings such as `app.tenant_id` can be changed by a session using that role. Consequently, SQL executed as `mcp_app` can set a different tenant ID before querying an RLS-protected table.

This means the current RLS design does **not** protect tenant data if an attacker obtains arbitrary SQL execution under the shared runtime role, if a SQL injection is introduced, or if the runtime database credentials are compromised. The fact that the normal MCP tools do not accept a tenant ID does not remove this database-level limitation.

## Required work before sensitive production use

Do not describe the current implementation as providing isolation against arbitrary SQL execution. Before using it as a production multi-tenant security boundary, redesign tenant identity so that the database can authenticate the tenant context independently of a caller-writable custom setting.

Evaluate and threat-model options such as tenant-specific database principals or a carefully designed database-side verification mechanism for signed tenant assertions. Any chosen design must account for connection pooling, role switching, secret storage, function ownership and execution privileges, migrations, operational rotation, and tests attempting to impersonate another tenant. Do not assume that simply revoking access to `set_config` or hiding the tenant ID from tool arguments solves the problem.

## Existing controls worth retaining

- Hash bearer tokens before storing them.
- Generate high-entropy tokens and display them only at issuance.
- Derive tenant identity from successful authentication, never from model-controlled tool arguments.
- Use parameterized SQL.
- Keep the runtime database role separate from the administrator role.
- Keep runtime grants minimal; do not grant it permission to rotate tenant credentials.
- Use transaction-local tenant context to prevent context leaking across pooled transactions.
- Add adversarial database tests for every tenant-isolation change.

## Reporting

If you find a security issue, do not include live credentials or customer data in a public issue. Contact the repository maintainer privately with a minimal reproduction and impact description.
