import { createRequire } from "node:module";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import type { Logger } from "pino";
import type { AppConfig } from "./config.js";
import { ensureTenantWorkspace, type TenantWorkspacePaths } from "./sandbox.js";

const require = createRequire(import.meta.url);

export function resolveReaLaunchSpec(config: AppConfig): {
  command: string;
  args: string[];
} {
  if (config.reaCommand) {
    return { command: config.reaCommand, args: [...config.reaArgs] };
  }
  const reaPkgPath = require.resolve("rea-agents/package.json");
  const reaScript = path.join(path.dirname(reaPkgPath), "scripts", "rea.mjs");
  return {
    command: process.execPath,
    args: [reaScript, ...config.reaArgs],
  };
}

/**
 * Constructs a minimal child-process environment so gateway secrets
 * (API keys, tenant configuration, tokens) are NEVER visible inside REA workers.
 */
function buildSandboxedChildEnv(workspace: TenantWorkspacePaths): Record<string, string> {
  const env: Record<string, string> = {
    HOME: workspace.homeDir,
    TMPDIR: workspace.tmpDir,
    TEMP: workspace.tmpDir,
    TMP: workspace.tmpDir,
    XDG_CACHE_HOME: path.join(workspace.runtimeDir, "cache"),
    XDG_CONFIG_HOME: path.join(workspace.runtimeDir, "config"),
    XDG_DATA_HOME: path.join(workspace.runtimeDir, "data"),
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    LANG: process.env.LANG ?? "C.UTF-8",
    NODE_ENV: "production",
    REA_LOG_LEVEL: "warn",
  };
  return env;
}

class TenantWorker {
  readonly tenantId: string;
  readonly workspace: TenantWorkspacePaths;
  private readonly client: Client;
  private readonly transport: StdioClientTransport;
  private readonly logger: Logger;
  private lastUsedAt = Date.now();
  private activeCalls = 0;
  private closed = false;
  private cachedTools: Tool[] | null = null;
  private connectPromise: Promise<void> | null = null;

  constructor(
    tenantId: string,
    workspace: TenantWorkspacePaths,
    launch: { command: string; args: string[] },
    logger: Logger,
  ) {
    this.tenantId = tenantId;
    this.workspace = workspace;
    this.logger = logger.child({ component: "tenant-worker", tenantId });
    this.transport = new StdioClientTransport({
      command: launch.command,
      args: launch.args,
      cwd: workspace.root,
      env: buildSandboxedChildEnv(workspace),
      stderr: "pipe",
    });
    this.client = new Client({
      name: "rea-saas-mcp-gateway",
      version: "0.1.0",
    });

    this.transport.stderr?.on("data", (chunk: Buffer) => {
      const line = chunk.toString("utf8").trim();
      if (line) {
        this.logger.debug({ stderr: line.slice(0, 500) }, "REA worker stderr");
      }
    });
  }

  async connect(): Promise<void> {
    if (this.closed) {
      throw new Error(`Worker for tenant "${this.tenantId}" is closed`);
    }
    if (!this.connectPromise) {
      this.connectPromise = this.client.connect(this.transport).then(() => {
        this.lastUsedAt = Date.now();
        this.logger.info("Started isolated REA worker subprocess");
      });
    }
    await this.connectPromise;
  }

  isClosed(): boolean {
    return this.closed;
  }

  getLastUsedAt(): number {
    return this.lastUsedAt;
  }

  getActiveCalls(): number {
    return this.activeCalls;
  }

  async listAllTools(): Promise<Tool[]> {
    await this.connect();
    this.lastUsedAt = Date.now();
    if (this.cachedTools) {
      return this.cachedTools;
    }

    const tools: Tool[] = [];
    let cursor: string | undefined;
    do {
      const page = await this.client.listTools(cursor ? { cursor } : undefined);
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor);

    this.cachedTools = tools;
    return tools;
  }

  async callTool(
    name: string,
    args: Record<string, unknown>,
    maxConcurrent: number,
    timeoutMs: number,
  ): Promise<Awaited<ReturnType<Client["callTool"]>>> {
    if (this.activeCalls >= maxConcurrent) {
      throw new WorkerBusyError(
        `Tenant "${this.tenantId}" reached max concurrent tool calls (${maxConcurrent})`,
      );
    }

    await this.connect();
    this.activeCalls += 1;
    this.lastUsedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const result = await this.client.callTool(
        { name, arguments: args },
        undefined,
        { signal: controller.signal, timeout: timeoutMs },
      );
      return result;
    } finally {
      clearTimeout(timer);
      this.activeCalls -= 1;
      this.lastUsedAt = Date.now();
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.client.close();
    } catch (err) {
      this.logger.warn({ err }, "Error closing REA worker client");
    }
    try {
      await this.transport.close();
    } catch (err) {
      this.logger.warn({ err }, "Error closing REA worker transport");
    }
    this.logger.info("Stopped isolated REA worker subprocess");
  }
}

export class WorkerBusyError extends Error {
  readonly statusCode = 429;
  readonly code = "tenant_concurrency_limit";
  constructor(message: string) {
    super(message);
    this.name = "WorkerBusyError";
  }
}

export class WorkerCapacityError extends Error {
  readonly statusCode = 503;
  readonly code = "worker_pool_full";
  constructor(message: string) {
    super(message);
    this.name = "WorkerCapacityError";
  }
}

export class TenantWorkerPool {
  private readonly workers = new Map<string, TenantWorker>();
  private readonly creating = new Map<string, Promise<TenantWorker>>();
  private readonly launchSpec: { command: string; args: string[] };
  private readonly sweepTimer: NodeJS.Timeout;

  constructor(
    private readonly config: AppConfig,
    private readonly logger: Logger,
  ) {
    this.launchSpec = resolveReaLaunchSpec(config);
    this.sweepTimer = setInterval(() => {
      void this.evictIdleWorkers();
    }, Math.min(60_000, Math.max(5_000, Math.floor(config.workerIdleTtlMs / 2))));
    this.sweepTimer.unref();
  }

  getActiveWorkerCount(): number {
    return this.workers.size;
  }

  async getOrCreate(tenantId: string): Promise<{
    workspace: TenantWorkspacePaths;
    worker: TenantWorker;
  }> {
    const existing = this.workers.get(tenantId);
    if (existing && !existing.isClosed()) {
      await existing.connect();
      return { workspace: existing.workspace, worker: existing };
    }

    const pending = this.creating.get(tenantId);
    if (pending) {
      const worker = await pending;
      return { workspace: worker.workspace, worker };
    }

    const promise = (async () => {
      if (this.workers.size >= this.config.maxActiveWorkers) {
        await this.evictOldestIdleWorker();
      }
      if (this.workers.size >= this.config.maxActiveWorkers) {
        throw new WorkerCapacityError(
          `Server reached max active isolated tenant workers (${this.config.maxActiveWorkers}). Retry shortly.`,
        );
      }

      const workspace = await ensureTenantWorkspace(
        this.config.resolvedDataDir,
        tenantId,
      );
      const worker = new TenantWorker(
        tenantId,
        workspace,
        this.launchSpec,
        this.logger,
      );
      try {
        await worker.connect();
        this.workers.set(tenantId, worker);
        return worker;
      } catch (err) {
        await worker.close();
        throw err;
      }
    })();

    this.creating.set(tenantId, promise);
    try {
      const worker = await promise;
      return { workspace: worker.workspace, worker };
    } finally {
      this.creating.delete(tenantId);
    }
  }

  async evictIdleWorkers(): Promise<void> {
    const cutoff = Date.now() - this.config.workerIdleTtlMs;
    const toClose: TenantWorker[] = [];
    for (const [tenantId, worker] of this.workers.entries()) {
      if (worker.getActiveCalls() === 0 && worker.getLastUsedAt() < cutoff) {
        this.workers.delete(tenantId);
        toClose.push(worker);
      }
    }
    await Promise.all(toClose.map((w) => w.close()));
  }

  private async evictOldestIdleWorker(): Promise<void> {
    let oldestId: string | null = null;
    let oldestTime = Infinity;
    for (const [tenantId, worker] of this.workers.entries()) {
      if (worker.getActiveCalls() === 0 && worker.getLastUsedAt() < oldestTime) {
        oldestTime = worker.getLastUsedAt();
        oldestId = tenantId;
      }
    }
    if (oldestId !== null) {
      const worker = this.workers.get(oldestId);
      this.workers.delete(oldestId);
      if (worker) {
        await worker.close();
      }
    }
  }

  async closeAll(): Promise<void> {
    clearInterval(this.sweepTimer);
    const all = [...this.workers.values()];
    this.workers.clear();
    await Promise.all(all.map((w) => w.close()));
  }
}
