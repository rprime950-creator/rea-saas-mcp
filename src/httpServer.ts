import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { Logger } from "pino";
import { z } from "zod";
import { ArtifactError, TenantArtifactStore } from "./artifacts.js";
import { TenantAuthenticator, type AuthenticatedTenant } from "./auth.js";
import type { AppConfig } from "./config.js";
import { McpSessionManager } from "./mcpSessionManager.js";
import { TenantRateLimiter } from "./rateLimit.js";
import { ensureTenantWorkspace } from "./sandbox.js";
import { ToolPolicy } from "./toolPolicy.js";
import { TenantWorkerPool } from "./workerPool.js";

const JsonArtifactUploadSchema = z
  .object({
    filename: z.string().min(1).max(200),
    content: z.string().optional(),
    contentBase64: z.string().optional(),
    extractZip: z.boolean().optional(),
  })
  .refine((v) => v.content !== undefined || v.contentBase64 !== undefined, {
    message: "Provide either content (UTF-8 string) or contentBase64",
  });

export interface GatewayRuntime {
  readonly server: http.Server;
  readonly url: string;
  readonly host: string;
  readonly port: number;
  readonly workerPool: TenantWorkerPool;
  readonly sessionManager: McpSessionManager;
  readonly artifactStore: TenantArtifactStore;
  readonly toolPolicy: ToolPolicy;
  close(): Promise<void>;
}

function writeJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(Buffer.byteLength(body)),
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeded max size (${maxBytes} bytes)`);
    this.name = "PayloadTooLargeError";
  }
}

async function readBodyBuffer(
  req: IncomingMessage,
  maxBytes: number,
): Promise<Buffer> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string") {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function isHostAllowed(req: IncomingMessage, allowedHosts: readonly string[]): boolean {
  if (allowedHosts.length === 0) return true;
  const hostHeader = req.headers.host;
  if (!hostHeader) return false;
  const bare = hostHeader.includes("]")
    ? hostHeader.slice(0, hostHeader.indexOf("]") + 1).toLowerCase()
    : hostHeader.split(":")[0]?.toLowerCase() ?? "";
  return allowedHosts.some((h) => h.toLowerCase() === bare || h.toLowerCase() === hostHeader.toLowerCase());
}

function applyCorsHeaders(
  req: IncomingMessage,
  res: ServerResponse,
  allowedOrigins: readonly string[],
): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (allowedOrigins.length === 0) {
    return false;
  }
  const allowed =
    allowedOrigins.includes("*") ||
    allowedOrigins.some((o) => o.toLowerCase() === origin.toLowerCase());
  if (!allowed) return false;

  res.setHeader("access-control-allow-origin", allowedOrigins.includes("*") ? origin : origin);
  res.setHeader("vary", "Origin");
  res.setHeader("access-control-allow-methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader(
    "access-control-allow-headers",
    "Authorization, X-API-Key, Content-Type, Accept, Mcp-Session-Id, Last-Event-ID, X-Filename",
  );
  res.setHeader("access-control-expose-headers", "Mcp-Session-Id, Retry-After");
  return true;
}

function clientIpForLog(req: IncomingMessage, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim().length > 0) {
      return xff.split(",")[0]!.trim();
    }
  }
  return req.socket.remoteAddress ?? "unknown";
}

export async function startGatewayServer(
  config: AppConfig,
  logger: Logger,
): Promise<GatewayRuntime> {
  const authenticator = new TenantAuthenticator(config.tenants);
  const rateLimiter = new TenantRateLimiter(config.rateLimitPerMinute);
  const toolPolicy = new ToolPolicy({
    extraAllowedTools: config.extraAllowedTools,
    blockedTools: config.blockedTools,
  });
  const artifactStore = new TenantArtifactStore({
    maxUploadBytes: config.maxUploadBytes,
    maxUncompressedZipBytes: config.maxUncompressedZipBytes,
    maxZipEntries: config.maxZipEntries,
    maxTenantStorageBytes: config.maxTenantStorageBytes,
    maxArtifactsPerTenant: config.maxArtifactsPerTenant,
  });
  const workerPool = new TenantWorkerPool(config, logger);
  const sessionManager = new McpSessionManager(
    config,
    workerPool,
    artifactStore,
    toolPolicy,
    logger,
  );

  const pruneTimer = setInterval(() => rateLimiter.prune(), 60_000);
  pruneTimer.unref();

  const authenticateAndLimit = (
    req: IncomingMessage,
    res: ServerResponse,
  ): AuthenticatedTenant | null => {
    const tenant = authenticator.authenticateHeaders(req.headers);
    if (!tenant) {
      logger.warn(
        {
          path: req.url,
          method: req.method,
          ip: clientIpForLog(req, config.trustProxy),
        },
        "Rejected unauthenticated request",
      );
      writeJson(res, 401, {
        error: {
          code: "unauthorized",
          message: "Missing or invalid API key. Pass Authorization: Bearer <key> or X-API-Key.",
        },
      });
      return null;
    }

    const decision = rateLimiter.check(tenant.id, tenant.rateLimitPerMinute);
    res.setHeader("x-ratelimit-remaining", String(decision.remaining));
    if (!decision.allowed) {
      logger.warn({ tenantId: tenant.id, path: req.url }, "Tenant rate limit exceeded");
      writeJson(
        res,
        429,
        {
          error: {
            code: "rate_limit_exceeded",
            message: "Per-tenant rate limit exceeded. Retry after backoff.",
          },
        },
        { "retry-after": String(decision.retryAfterSeconds) },
      );
      return null;
    }
    return tenant;
  };

  const handleRequest = async (
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> => {
    if (!isHostAllowed(req, config.allowedHosts)) {
      writeJson(res, 403, {
        error: { code: "forbidden_host", message: "Host header is not allowed" },
      });
      return;
    }

    const originOk = applyCorsHeaders(req, res, config.allowedOrigins);
    if (!originOk) {
      writeJson(res, 403, {
        error: { code: "forbidden_origin", message: "Origin header is not allowed" },
      });
      return;
    }

    const method = (req.method ?? "GET").toUpperCase();
    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = url.pathname;

    // Unauthenticated health/readiness probes
    if (method === "GET" && pathname === "/healthz") {
      writeJson(res, 200, { status: "ok", service: "rea-saas-mcp" });
      return;
    }
    if (method === "GET" && pathname === "/readyz") {
      writeJson(res, 200, {
        status: "ready",
        service: "rea-saas-mcp",
        activeWorkers: workerPool.getActiveWorkerCount(),
        activeSessions: sessionManager.getActiveSessionCount(),
        allowedToolCount: toolPolicy.listAllowedNames().length,
      });
      return;
    }

    // All API & MCP routes require authentication + rate limiting
    const tenant = authenticateAndLimit(req, res);
    if (!tenant) return;

    // Authenticated metadata endpoint (useful for SaaS plugin discovery)
    if (method === "GET" && pathname === "/api/v1/info") {
      writeJson(res, 200, {
        service: "rea-saas-mcp",
        version: "0.1.0",
        tenant: {
          id: tenant.id,
          name: tenant.name,
        },
        endpoints: {
          mcp: "/mcp",
          artifacts: "/api/v1/artifacts",
        },
        limits: {
          maxUploadBytes: config.maxUploadBytes,
          maxUncompressedZipBytes: config.maxUncompressedZipBytes,
          maxTenantStorageBytes: tenant.maxStorageBytes ?? config.maxTenantStorageBytes,
          maxArtifactsPerTenant: config.maxArtifactsPerTenant,
          maxConcurrentCalls:
            tenant.maxConcurrentCalls ?? config.maxConcurrentCallsPerTenant,
        },
        allowedTools: toolPolicy
          .listAllowedNames()
          .filter((name) => !tenant.disabledTools.has(name)),
      });
      return;
    }

    // Artifact Management API: /api/v1/artifacts and /api/v1/artifacts/:id
    if (pathname === "/api/v1/artifacts" || pathname.startsWith("/api/v1/artifacts/")) {
      const workspace = await ensureTenantWorkspace(config.resolvedDataDir, tenant.id);

      if (pathname === "/api/v1/artifacts" && method === "GET") {
        const artifacts = await artifactStore.listArtifacts(workspace);
        writeJson(res, 200, { artifacts, count: artifacts.length });
        return;
      }

      if (pathname === "/api/v1/artifacts" && method === "POST") {
        const contentType = (req.headers["content-type"] ?? "").toLowerCase();
        if (contentType.includes("application/json")) {
          const rawBuf = await readBodyBuffer(
            req,
            Math.max(config.maxHttpBodyBytes, Math.ceil(config.maxUploadBytes * 1.4)),
          );
          let parsedJson: unknown;
          try {
            parsedJson = JSON.parse(rawBuf.toString("utf8"));
          } catch {
            writeJson(res, 400, {
              error: { code: "invalid_json", message: "Request body is not valid JSON" },
            });
            return;
          }
          const validated = JsonArtifactUploadSchema.safeParse(parsedJson);
          if (!validated.success) {
            writeJson(res, 400, {
              error: {
                code: "invalid_upload",
                message: validated.error.issues.map((i) => i.message).join("; "),
              },
            });
            return;
          }
          const data =
            validated.data.contentBase64 !== undefined
              ? Buffer.from(validated.data.contentBase64, "base64")
              : Buffer.from(validated.data.content!, "utf8");
          const artifact = await artifactStore.storeArtifact(workspace, {
            filename: validated.data.filename,
            data,
            extractZip: validated.data.extractZip,
            maxStorageBytesOverride: tenant.maxStorageBytes,
          });
          logger.info(
            {
              tenantId: tenant.id,
              artifactId: artifact.id,
              kind: artifact.kind,
              sizeBytes: artifact.sizeBytes,
            },
            "Stored uploaded tenant artifact",
          );
          writeJson(res, 201, artifact);
          return;
        }

        // Raw binary upload: filename from ?filename= or X-Filename header
        const filename =
          url.searchParams.get("filename") ??
          (typeof req.headers["x-filename"] === "string"
            ? req.headers["x-filename"]
            : undefined);
        if (!filename) {
          writeJson(res, 400, {
            error: {
              code: "missing_filename",
              message: "Provide filename via ?filename=<name> or X-Filename header (or upload JSON with filename + content/contentBase64).",
            },
          });
          return;
        }
        const extractZipParam = url.searchParams.get("extractZip");
        const data = await readBodyBuffer(req, config.maxUploadBytes);
        const artifact = await artifactStore.storeArtifact(workspace, {
          filename,
          data,
          extractZip: extractZipParam === "false" ? false : undefined,
          maxStorageBytesOverride: tenant.maxStorageBytes,
        });
        logger.info(
          {
            tenantId: tenant.id,
            artifactId: artifact.id,
            kind: artifact.kind,
            sizeBytes: artifact.sizeBytes,
          },
          "Stored raw uploaded tenant artifact",
        );
        writeJson(res, 201, artifact);
        return;
      }

      const artifactId = pathname.slice("/api/v1/artifacts/".length);
      if (artifactId && !artifactId.includes("/")) {
        if (method === "GET") {
          const artifact = await artifactStore.getArtifact(workspace, artifactId, true);
          if (!artifact) {
            writeJson(res, 404, {
              error: { code: "not_found", message: "Artifact not found" },
            });
            return;
          }
          writeJson(res, 200, artifact);
          return;
        }
        if (method === "DELETE") {
          const deleted = await artifactStore.deleteArtifact(workspace, artifactId);
          if (!deleted) {
            writeJson(res, 404, {
              error: { code: "not_found", message: "Artifact not found" },
            });
            return;
          }
          logger.info({ tenantId: tenant.id, artifactId }, "Deleted tenant artifact");
          writeJson(res, 200, { deleted: true, id: artifactId });
          return;
        }
      }

      writeJson(res, 405, {
        error: { code: "method_not_allowed", message: "Method not allowed" },
      });
      return;
    }

    // Multi-tenant Streamable HTTP MCP Endpoint
    if (pathname === "/mcp") {
      let parsedBody: unknown;
      if (method === "POST") {
        const raw = await readBodyBuffer(req, config.maxHttpBodyBytes);
        if (raw.length > 0) {
          try {
            parsedBody = JSON.parse(raw.toString("utf8"));
          } catch {
            writeJson(res, 400, {
              jsonrpc: "2.0",
              error: { code: -32700, message: "Parse error: invalid JSON" },
              id: null,
            });
            return;
          }
        }
      }
      await sessionManager.handleRequest(req, res, tenant, parsedBody);
      return;
    }

    writeJson(res, 404, {
      error: { code: "not_found", message: `Unknown route: ${pathname}` },
    });
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof PayloadTooLargeError) {
        writeJson(res, 413, {
          error: { code: "payload_too_large", message: err.message },
        });
        return;
      }
      if (err instanceof ArtifactError) {
        writeJson(res, err.statusCode, {
          error: { code: err.code, message: err.message },
        });
        return;
      }
      logger.error({ err, path: req.url, method: req.method }, "Unhandled HTTP error");
      if (!res.headersSent) {
        writeJson(res, 500, {
          error: { code: "internal_error", message: "Internal server error" },
        });
      } else {
        res.end();
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const hostForUrl = addr.address.includes(":") ? `[${addr.address}]` : addr.address;
  const url = `http://${hostForUrl}:${addr.port}`;

  logger.info(
    {
      url,
      mcpEndpoint: `${url}/mcp`,
      tenants: config.tenants.length,
      allowedTools: toolPolicy.listAllowedNames().length,
    },
    "REA SaaS Remote MCP Gateway listening",
  );

  return {
    server,
    url,
    host: addr.address,
    port: addr.port,
    workerPool,
    sessionManager,
    artifactStore,
    toolPolicy,
    async close() {
      clearInterval(pruneTimer);
      await sessionManager.closeAll();
      await workerPool.closeAll();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
