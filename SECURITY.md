# Security model and production-readiness notes

## Tenant authentication and database enforcement

The MCP server authenticates a bearer token and resolves its tenant UUID. For each tenant-scoped transaction, the server computes HMAC-SHA256 over that UUID using `TENANT_CONTEXT_HMAC_KEY`, then sets the resulting signature in the transaction-local PostgreSQL setting `app.tenant_sig`.

The database stores the 32-byte verification key in `private.tenant_context_secret`. The `mcp_app` role has no SELECT, INSERT, UPDATE, or DELETE privileges on that table. RLS policies call `private.tenant_context_is_valid`, a fixed-search-path `SECURITY DEFINER` function owned by the database bootstrap administrator. The function verifies the signature for each row's tenant UUID. A signature for tenant A cannot authorize tenant B's rows.

The runtime role can set custom GUC values, but it cannot read the verification key or forge an HMAC for another tenant. The application binds tenant IDs from authenticated server-side state; model-controlled tool arguments never supply tenant identity.

## Residual trust boundary

The application process must possess `TENANT_CONTEXT_HMAC_KEY` to sign authenticated tenant IDs. This design is intended to resist arbitrary SQL execution as the restricted `mcp_app` role, including attempts to change the tenant-context setting. It does **not** protect against:

- compromise of the application process or its environment/secrets;
- theft or disclosure of `TENANT_CONTEXT_HMAC_KEY`;
- compromise of the database administrator or host;
- application logic that authenticates the wrong tenant before signing;
- other tables or policies that are created without the signed-tenant predicate.

Keep the HMAC key in a secret manager for production. Do not log it, commit it, expose it to MCP clients, or pass it as a tool argument. Use a coordinated rotation procedure that updates the database verifier key and application secret together. A mismatch should fail closed and interrupt tenant-scoped access.

## Database function controls

- The private schema is not writable by `PUBLIC`.
- The verification function has a fixed `search_path` and schema-qualifies pgcrypto's `hmac` function.
- PUBLIC execution is revoked; only `mcp_app` is granted function execution.
- The private key table is not readable or writable by `mcp_app`.
- Keep the function owner and database administrator credentials separate from the runtime role.
- Do not grant `mcp_app` membership in privileged roles or ownership of protected tables/functions.

## Deployment and migration

For a fresh database, `db/init.sh` creates the runtime role and invokes `db/apply-schema.sh`. Existing persistent databases do not rerun container initialization automatically; apply the schema explicitly with `docker compose exec postgres bash /docker-entrypoint-initdb.d/apply-schema.sh` after setting the intended key. Back up before schema changes. The apply script does not overwrite an existing verifier key; rotate the database and application key together.

## Required security tests

Keep adversarial tests that verify:
- the runtime role cannot read the verifier key;
- a valid tenant A signature cannot read tenant B rows even when the runtime role changes the GUC;
- a forged signature returns no rows;
- missing context returns no rows;
- tenant B cannot read, update, or delete tenant A's rows;
- inserts with a mismatched tenant ID fail RLS WITH CHECK;
- connection-pool transactions do not retain a previous tenant's signature.

## Reporting

Do not include live credentials or customer data in a public issue. Contact the repository maintainer privately with a minimal reproduction and impact description.
