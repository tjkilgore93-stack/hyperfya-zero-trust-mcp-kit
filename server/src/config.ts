import "dotenv/config";

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

const tenantContextHmacKey = required("TENANT_CONTEXT_HMAC_KEY");
if (!/^[0-9a-fA-F]{64}$/.test(tenantContextHmacKey)) {
  throw new Error("TENANT_CONTEXT_HMAC_KEY must be exactly 64 hexadecimal characters (32 bytes)");
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  databaseUrl: required("DATABASE_URL"),
  tenantContextHmacKey,
  tokenPrefix: "hyf_",
};
