-- Tenant data schema with signed tenant context.
-- Run as the database administrator (the postgres container's POSTGRES_USER).

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name            TEXT NOT NULL UNIQUE,
  api_token_hash  TEXT NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS notes (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notes_tenant_created_idx ON notes (tenant_id, created_at DESC);

-- The signing key is readable only by the SECURITY DEFINER verification
-- function's owner. The shared runtime role cannot read or modify this table.
CREATE SCHEMA IF NOT EXISTS private AUTHORIZATION CURRENT_USER;
REVOKE ALL ON SCHEMA private FROM PUBLIC;
CREATE TABLE IF NOT EXISTS private.tenant_context_secret (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  secret BYTEA NOT NULL CHECK (octet_length(secret) = 32)
);
REVOKE ALL ON TABLE private.tenant_context_secret FROM PUBLIC;

-- Verify a signature over the tenant UUID using a key inaccessible to mcp_app.
-- The application can set a custom GUC, but cannot forge a signature for a
-- different tenant without the HMAC key. search_path is fixed; pgcrypto's
-- hmac function is schema-qualified.
CREATE OR REPLACE FUNCTION private.tenant_context_is_valid(
  p_tenant_id UUID,
  p_signature TEXT
)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, private
AS $function$
  SELECT COALESCE(
    CASE
      WHEN p_signature ~ '^[0-9a-f]{64}$' THEN
        public.hmac(
          pg_catalog.convert_to(p_tenant_id::text, 'UTF8'),
          secret,
          'sha256'
        ) = pg_catalog.decode(p_signature, 'hex')
      ELSE FALSE
    END,
    FALSE
  )
  FROM private.tenant_context_secret
  WHERE singleton = TRUE;
$function$;

REVOKE ALL ON FUNCTION private.tenant_context_is_valid(UUID, TEXT) FROM PUBLIC;
GRANT USAGE ON SCHEMA private TO mcp_app;
GRANT EXECUTE ON FUNCTION private.tenant_context_is_valid(UUID, TEXT) TO mcp_app;

GRANT SELECT (id, name, api_token_hash) ON tenants TO mcp_app;
GRANT INSERT (name, api_token_hash) ON tenants TO mcp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO mcp_app;

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON notes;
CREATE POLICY tenant_isolation ON notes
  USING (
    private.tenant_context_is_valid(
      tenant_id,
      current_setting('app.tenant_sig', TRUE)
    )
  )
  WITH CHECK (
    private.tenant_context_is_valid(
      tenant_id,
      current_setting('app.tenant_sig', TRUE)
    )
  );
