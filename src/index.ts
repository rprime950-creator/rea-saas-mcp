import { loadConfigFromEnv } from "./config.js";
import { startGatewayServer } from "./httpServer.js";
import { createLogger } from "./logger.js";

async function main(): Promise<void> {
  const config = loadConfigFromEnv(process.env);
  const logger = createLogger(config.logLevel);
  const runtime = await startGatewayServer(config, logger);

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, "Shutting down REA SaaS MCP gateway");
    await runtime.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Fatal startup error: ${message}\n`);
  process.exit(1);
});
