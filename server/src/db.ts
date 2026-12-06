import { createHmac } from "node:crypto";
import pg from "pg";
import { config } from "./config.js";

const pool = new pg.Pool({
  connectionString: config.databaseUrl,
  max: 10,
});

export async function closePool(): Promise<void> {
  await pool.end();
}

/**
 * Run queries with a transaction-local HMAC assertion for the authenticated
 * tenant. PostgreSQL verifies the assertion against a key stored in a private
 * schema that the mcp_app role cannot read. The tenant ID is never taken from
 * model-controlled tool arguments.
 */
export async function withTenant<T>(
  tenantId: string,
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const signature = createHmac(
    "sha256",
    Buffer.from(config.tenantContextHmacKey, "hex"),
  )
    .update(tenantId, "utf8")
    .digest("hex");

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    try {
      // The GUC is writable, but its value is a tenant-bound HMAC that
      // PostgreSQL verifies using a key unavailable to mcp_app.
      await client.query("SELECT set_config('app.tenant_sig', $1, true)", [signature]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    }
  } finally {
    client.release();
  }
}

export default pool;
