import { randomBytes } from "node:crypto";
import pg from "pg";
import { hashToken } from "../auth.js";

/**
 * Issue or rotate a tenant API token using a separate administrator credential.
 *
 * Usage:
 *   ADMIN_DATABASE_URL=postgres://... node dist/scripts/issue-token.js <tenant-name>
 *
 * The runtime mcp_app role intentionally cannot create or rotate tenant tokens.
 * The plaintext token is printed once; only its SHA-256 hash is stored.
 */
const [name] = process.argv.slice(2);
if (!name) {
  console.error("Usage: node dist/scripts/issue-token.js <tenant-name>");
  process.exit(1);
}

const adminDatabaseUrl = process.env.ADMIN_DATABASE_URL;
if (!adminDatabaseUrl) {
  console.error("ADMIN_DATABASE_URL is required; do not grant admin credentials to the runtime service.");
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: adminDatabaseUrl, max: 1 });
const token = `hyf_${randomBytes(24).toString("hex")}`;

try {
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO tenants (name, api_token_hash)
     VALUES ($1, $2)
     ON CONFLICT (name) DO UPDATE SET api_token_hash = EXCLUDED.api_token_hash
     RETURNING id`,
    [name, hashToken(token)],
  );

  console.log(`tenant: ${name} (${rows[0].id})`);
  console.log(`token:  ${token}`);
  console.log("\nStore this token now — it cannot be shown again.");
} finally {
  await pool.end();
}
