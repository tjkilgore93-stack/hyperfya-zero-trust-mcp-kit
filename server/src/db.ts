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
 * Run queries as a tenant inside a transaction with transaction-local RLS
 * context. The tenant ID must come only from successful bearer-token
 * authentication; never accept it from MCP tool arguments or model input.
 *
 * Security boundary: app.tenant_id is a custom PostgreSQL setting. A role
 * with direct SQL access as mcp_app can set that setting itself, so this
 * pattern is defense in depth for the controlled, parameterized application
 * query path—not protection against arbitrary SQL execution or compromised
 * mcp_app credentials. See SECURITY.md before production use.
 */
export async function withTenant<T>(
  tenantId: string,
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    try {
      // true = transaction-scoped; reverts automatically at COMMIT/ROLLBACK.
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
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
