import EmbeddedPostgres from "embedded-postgres";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createHash, createHmac } from "node:crypto";
import pg from "pg";

const DB_PASS = "apppass";
const TENANT_CONTEXT_HMAC_KEY = "a".repeat(64);
const results = [];
const check = (name, cond, extra = "") => {
  results.push({ name, ok: !!cond, extra });
  console.log(`${cond ? "PASS" : "FAIL"} ${name}${extra ? " — " + extra : ""}`);
};

const pgc = new EmbeddedPostgres({
  databaseDir: "/tmp/embpg/data",
  user: "postgres",
  password: "postgres",
  port: 5433,
  persistent: false,
});
let server;
let appPool;
let supPool;
let mcpSuper;
let postgresPool;

try {
  await pgc.initialise();
  await pgc.start();

  postgresPool = new pg.Pool({
    connectionString: "postgres://postgres:postgres@localhost:5433/postgres",
  });
  await postgresPool.query("CREATE DATABASE mcp");
  await postgresPool.end();
  postgresPool = null;

  mcpSuper = new pg.Pool({
    connectionString: "postgres://postgres:postgres@localhost:5433/mcp",
  });
  // This integration-only password is a fixed test literal.
  await mcpSuper.query("CREATE ROLE mcp_app LOGIN PASSWORD 'apppass'");
  const schema = readFileSync(new URL("../../db/schema.sql", import.meta.url), "utf8");
  await mcpSuper.query(schema);
  await mcpSuper.query(
    "INSERT INTO private.tenant_context_secret (singleton, secret) VALUES (TRUE, decode($1, 'hex'))",
    [TENANT_CONTEXT_HMAC_KEY],
  );
  console.log("schema and private HMAC key applied");
  await mcpSuper.end();
  mcpSuper = null;

  appPool = new pg.Pool({
    connectionString: `postgres://mcp_app:${DB_PASS}@localhost:5433/mcp`,
  });

  const serverEnv = {
    ...process.env,
    PORT: "3100",
    DATABASE_URL: `postgres://mcp_app:${DB_PASS}@localhost:5433/mcp`,
    TENANT_CONTEXT_HMAC_KEY,
  };
  server = spawn(process.execPath, ["dist/index.js"], {
    cwd: new URL("..", import.meta.url).pathname,
    env: serverEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  server.stderr.on("data", (d) => process.stderr.write(d));
  await new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error(`server failed to start: ${output}`)), 10_000);
    server.stdout.on("data", (data) => {
      output += data.toString();
      if (/listening/.test(output)) {
        clearTimeout(timeout);
        resolve();
      }
    });
    server.once("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    server.once("exit", (code) => {
      clearTimeout(timeout);
      reject(new Error(`server exited before ready (code ${code}): ${output}`));
    });
  });

  const BASE = "http://localhost:3100/mcp";
  const headers = (extra = {}) => ({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    ...extra,
  });
  async function mcp(token, method, params, id = 1) {
    const res = await fetch(BASE, {
      method: "POST",
      headers: headers(token ? { authorization: `Bearer ${token}` } : {}),
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    let body = null;
    try { body = await res.json(); } catch {}
    return { status: res.status, body };
  }

  const sha = (token) => createHash("sha256").update(token, "utf8").digest("hex");
  const signTenant = (tenantId) =>
    createHmac("sha256", Buffer.from(TENANT_CONTEXT_HMAC_KEY, "hex"))
      .update(tenantId, "utf8")
      .digest("hex");

  // 1. Authentication rejects missing and invalid tokens.
  check(
    "no token rejected",
    (await mcp(null, "initialize", {
      protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" },
    })).status === 401,
  );
  check(
    "bogus token rejected",
    (await mcp("hyf_deadbeef", "initialize", {
      protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" },
    })).status === 401,
  );

  // 2. Provision two tenants using the same insert permissions as issue-token.
  const tokenA = "hyf_" + "a".repeat(48);
  const tokenB = "hyf_" + "b".repeat(48);
  const tenants = await appPool.query(
    "INSERT INTO tenants (name, api_token_hash) VALUES ('alpha', $1), ('beta', $2) RETURNING id, name",
    [sha(tokenA), sha(tokenB)],
  );
  const tenantIds = Object.fromEntries(tenants.rows.map((row) => [row.name, row.id]));
  const tenantAId = tenantIds.alpha;
  const tenantBId = tenantIds.beta;

  const originalAlphaHash = sha(tokenA);
  const replacementAlphaHash = sha("hyf_" + "c".repeat(48));
  const duplicateIssue = await appPool.query(
    `INSERT INTO tenants (name, api_token_hash)
     VALUES ($1, $2)
     ON CONFLICT (name) DO NOTHING
     RETURNING id`,
    ["alpha", replacementAlphaHash],
  );
  const storedAlpha = await appPool.query(
    "SELECT api_token_hash FROM tenants WHERE name = $1",
    ["alpha"],
  );
  check(
    "duplicate tenant issuance preserves existing token",
    duplicateIssue.rows.length === 0 && storedAlpha.rows[0]?.api_token_hash === originalAlphaHash,
  );

  let tenantTokenUpdateDenied = false;
  try {
    await appPool.query(
      "UPDATE tenants SET api_token_hash = $1 WHERE name = $2",
      [replacementAlphaHash, "alpha"],
    );
  } catch (error) {
    tenantTokenUpdateDenied = error?.code === "42501";
  }
  check("runtime role cannot update tenant token hashes", tenantTokenUpdateDenied);

  // The shared runtime role must not be able to read the HMAC verification key.
  let hmacKeyReadDenied = false;
  try {
    await appPool.query("SELECT secret FROM private.tenant_context_secret");
  } catch (error) {
    hmacKeyReadDenied = error?.code === "42501";
  }
  check("runtime role cannot read tenant-context HMAC key", hmacKeyReadDenied);

  // 3. Normal authenticated MCP flow.
  const init = await mcp(tokenA, "initialize", {
    protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" },
  });
  check(
    "initialize with valid token",
    init.status === 200 && init.body?.result?.serverInfo?.name === "hyperfya-zero-trust-mcp",
    JSON.stringify(init.body).slice(0, 120),
  );

  const created = await mcp(
    tokenA,
    "tools/call",
    { name: "notes_create", arguments: { title: "alpha secret", body: "only alpha sees this" } },
    2,
  );
  const noteId = created.body?.result?.content
    ? JSON.parse(created.body.result.content[0].text).id
    : null;
  check("tenant A creates note", !!noteId, JSON.stringify(created.body).slice(0, 200));

  const listA = await mcp(tokenA, "tools/call", { name: "notes_list", arguments: {} }, 3);
  const rowsA = JSON.parse(listA.body.result.content[0].text);
  check("tenant A lists own note", rowsA.length === 1 && rowsA[0].title === "alpha secret");

  // RLS WITH CHECK must reject moving an A-owned row into tenant B.
  const updateAttempt = await appPool.connect();
  let tenantMoveDenied = false;
  try {
    await updateAttempt.query("BEGIN");
    await updateAttempt.query("SELECT set_config('app.tenant_sig', $1, true)", [signTenant(tenantAId)]);
    try {
      await updateAttempt.query("UPDATE notes SET tenant_id = $1 WHERE id = $2", [tenantBId, noteId]);
    } catch (error) {
      tenantMoveDenied = error?.code === "42501";
    }
    await updateAttempt.query("ROLLBACK");
  } finally {
    updateAttempt.release();
  }
  check("RLS WITH CHECK rejects moving A's note to tenant B", tenantMoveDenied);

  const listB = await mcp(tokenB, "tools/call", { name: "notes_list", arguments: {} }, 4);
  const rowsB = JSON.parse(listB.body.result.content[0].text);
  check("tenant B sees zero rows (signed RLS)", rowsB.length === 0);

  const getB = await mcp(tokenB, "tools/call", { name: "notes_get", arguments: { id: noteId } }, 5);
  check("tenant B cannot read A's note by id", JSON.parse(getB.body.result.content[0].text) === null);

  const delB = await mcp(tokenB, "tools/call", { name: "notes_delete", arguments: { id: noteId } }, 6);
  check("tenant B cannot delete A's note", JSON.parse(delB.body.result.content[0].text) === 0);

  // 4. Adversarial check: mcp_app can set a GUC, but cannot forge another
  // tenant's HMAC. Replaying tenant A's valid signature cannot expose tenant B.
  const attacker = await appPool.connect();
  try {
    await attacker.query("BEGIN");
    await attacker.query("SELECT set_config('app.tenant_sig', $1, true)", [signTenant(tenantAId)]);
    const crossTenant = await attacker.query(
      "SELECT count(*)::int AS count FROM notes WHERE tenant_id = $1",
      [tenantBId],
    );
    check("setting GUC to another tenant with A signature exposes zero B rows", crossTenant.rows[0].count === 0);
    await attacker.query("ROLLBACK");

    await attacker.query("BEGIN");
    await attacker.query("SELECT set_config('app.tenant_sig', $1, true)", ["0".repeat(64)]);
    const forged = await attacker.query("SELECT count(*)::int AS count FROM notes");
    check("forged HMAC signature exposes zero rows", forged.rows[0].count === 0);
    await attacker.query("ROLLBACK");
  } finally {
    attacker.release();
  }

  // 5. Missing context is fail-closed (zero rows), not an unscoped read.
  const noContext = await appPool.query("SELECT count(*)::int AS count FROM notes");
  check("query without tenant signature returns zero rows", noContext.rows[0].count === 0);

  // 6. Runtime role cannot read the private key, but the database owner can
  // still verify that the inserted row exists.
  supPool = new pg.Pool({
    connectionString: "postgres://postgres:postgres@localhost:5433/mcp",
  });
  const count = (await supPool.query("SELECT count(*) FROM notes")).rows[0].count;
  check("row exists (count via database owner)", Number(count) === 1, `count=${count}`);
} finally {
  if (server && server.exitCode === null) {
    server.kill("SIGTERM");
    await new Promise((resolve) => server.once("exit", resolve));
  }
  await Promise.all([
    appPool?.end(),
    supPool?.end(),
    mcpSuper?.end(),
    postgresPool?.end(),
  ].filter(Boolean));
  await pgc.stop().catch(() => {});
}

const failures = results.filter((result) => !result.ok);
console.log(`\n${results.length - failures.length}/${results.length} passed`);
process.exitCode = failures.length ? 1 : 0;
