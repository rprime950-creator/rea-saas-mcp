import path from "node:path";
import { z } from "zod";

const TenantIdSchema = z
  .string()
  .min(1)
  .max(64)
  .regex(
    /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/,
    "tenant id must be alphanumeric with . _ - only",
  );

const TenantConfigSchema = z
  .object({
    id: TenantIdSchema,
    name: z.string().min(1).max(120).optional(),
    /** Plaintext API key (hashed in memory on load). */
    apiKey: z.string().min(16).optional(),
    /** Pre-hashed lowercase hex SHA-256 of the API key (preferred for production). */
    apiKeySha256: z
      .string()
      .regex(/^[a-fA-F0-9]{64}$/, "apiKeySha256 must be a 64-char hex SHA-256 digest")
      .optional(),
    /** Optional per-tenant override for requests per minute. */
    rateLimitPerMinute: z.number().int().positive().max(100_000).optional(),
    /** Optional per-tenant override for max stored artifact bytes. */
    maxStorageBytes: z.number().int().positive().optional(),
    /** Optional per-tenant override for max concurrent tool calls. */
    maxConcurrentCalls: z.number().int().positive().max(32).optional(),
    /** Optional extra allowed tools for this tenant (must still be a subset of gateway allowlist unless configured globally). */
    disabledTools: z.array(z.string().min(1)).optional(),
  })
  .refine((t) => Boolean(t.apiKey) !== Boolean(t.apiKeySha256), {
    message: "Each tenant must specify exactly one of apiKey or apiKeySha256",
  });

export type TenantConfig = z.infer<typeof TenantConfigSchema>;

const RawConfigSchema = z.object({
  host: z.string().min(1).default("127.0.0.1"),
  port: z.number().int().min(0).max(65535).default(3100),
  logLevel: z
    .enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"])
    .default("info"),
  dataDir: z.string().min(1).default("./data"),
  allowedHosts: z.array(z.string().min(1)).default([]),
  allowedOrigins: z.array(z.string().min(1)).default([]),
  tenants: z.array(TenantConfigSchema).min(1),
  rateLimitPerMinute: z.number().int().positive().default(60),
  maxConcurrentCallsPerTenant: z.number().int().positive().default(2),
  maxActiveWorkers: z.number().int().positive().default(16),
  workerIdleTtlMs: z.number().int().positive().default(10 * 60 * 1000),
  toolCallTimeoutMs: z.number().int().positive().default(120 * 1000),
  mcpSessionIdleTtlMs: z.number().int().positive().default(30 * 60 * 1000),
  maxSessionsPerTenant: z.number().int().positive().default(10),
  maxHttpBodyBytes: z.number().int().positive().default(4 * 1024 * 1024),
  maxUploadBytes: z.number().int().positive().default(50 * 1024 * 1024),
  maxUncompressedZipBytes: z.number().int().positive().default(150 * 1024 * 1024),
  maxZipEntries: z.number().int().positive().default(2000),
  maxTenantStorageBytes: z.number().int().positive().default(500 * 1024 * 1024),
  maxArtifactsPerTenant: z.number().int().positive().default(50),
  /** Optional explicit override for the REA CLI binary/script path. */
  reaCommand: z.string().min(1).optional(),
  reaArgs: z.array(z.string()).default(["mcp"]),
  /** Optional additional tool allowlist override (strictly intersects if not set to replace). */
  extraAllowedTools: z.array(z.string().min(1)).default([]),
  /** Optional tools to remove from the default allowlist. */
  blockedTools: z.array(z.string().min(1)).default([]),
  /** Trust X-Forwarded-For for client IP logging only (auth is always by API key). */
  trustProxy: z.boolean().default(false),
});

export type AppConfig = z.infer<typeof RawConfigSchema> & {
  readonly resolvedDataDir: string;
};

function parsePositiveInt(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Expected non-negative integer, got "${raw}"`);
  }
  return n;
}

function parseCsv(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseTenantsFromEnv(env: NodeJS.ProcessEnv): unknown {
  if (env.REA_SAAS_TENANTS_JSON) {
    return JSON.parse(env.REA_SAAS_TENANTS_JSON);
  }
  if (env.REA_SAAS_API_KEY) {
    return [
      {
        id: env.REA_SAAS_DEFAULT_TENANT_ID || "default",
        name: "Default Tenant",
        apiKey: env.REA_SAAS_API_KEY,
      },
    ];
  }
  throw new Error(
    "Missing tenant configuration: set REA_SAAS_TENANTS_JSON (recommended) or REA_SAAS_API_KEY.",
  );
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const raw = {
    host: env.HOST || env.MCP_HOST || "127.0.0.1",
    port: parsePositiveInt(env.PORT || env.MCP_PORT),
    logLevel: env.LOG_LEVEL || undefined,
    dataDir: env.DATA_DIR || "./data",
    allowedHosts: parseCsv(env.ALLOWED_HOSTS),
    allowedOrigins: parseCsv(env.ALLOWED_ORIGINS),
    tenants: parseTenantsFromEnv(env),
    rateLimitPerMinute: parsePositiveInt(env.RATE_LIMIT_PER_MINUTE),
    maxConcurrentCallsPerTenant: parsePositiveInt(env.MAX_CONCURRENT_CALLS_PER_TENANT),
    maxActiveWorkers: parsePositiveInt(env.MAX_ACTIVE_WORKERS),
    workerIdleTtlMs: parsePositiveInt(env.WORKER_IDLE_TTL_MS),
    toolCallTimeoutMs: parsePositiveInt(env.TOOL_CALL_TIMEOUT_MS),
    mcpSessionIdleTtlMs: parsePositiveInt(env.MCP_SESSION_IDLE_TTL_MS),
    maxSessionsPerTenant: parsePositiveInt(env.MAX_SESSIONS_PER_TENANT),
    maxHttpBodyBytes: parsePositiveInt(env.MAX_HTTP_BODY_BYTES),
    maxUploadBytes: parsePositiveInt(env.MAX_UPLOAD_BYTES),
    maxUncompressedZipBytes: parsePositiveInt(env.MAX_UNCOMPRESSED_ZIP_BYTES),
    maxZipEntries: parsePositiveInt(env.MAX_ZIP_ENTRIES),
    maxTenantStorageBytes: parsePositiveInt(env.MAX_TENANT_STORAGE_BYTES),
    maxArtifactsPerTenant: parsePositiveInt(env.MAX_ARTIFACTS_PER_TENANT),
    reaCommand: env.REA_COMMAND || undefined,
    reaArgs: env.REA_ARGS ? env.REA_ARGS.split(" ").filter(Boolean) : undefined,
    extraAllowedTools: parseCsv(env.EXTRA_ALLOWED_TOOLS),
    blockedTools: parseCsv(env.BLOCKED_TOOLS),
    trustProxy: env.TRUST_PROXY === "true",
  };

  return parseConfig(raw);
}

export function parseConfig(input: unknown): AppConfig {
  const parsed = RawConfigSchema.parse(input);
  const seenIds = new Set<string>();
  for (const tenant of parsed.tenants) {
    if (seenIds.has(tenant.id)) {
      throw new Error(`Duplicate tenant id in configuration: "${tenant.id}"`);
    }
    seenIds.add(tenant.id);
  }
  return {
    ...parsed,
    resolvedDataDir: path.resolve(parsed.dataDir),
  };
}
