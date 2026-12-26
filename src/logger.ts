import pino, { type Logger } from "pino";

export function createLogger(level = "info"): Logger {
  return pino({
    name: "rea-saas-mcp",
    level,
    redact: {
      paths: [
        "req.headers.authorization",
        'req.headers["x-api-key"]',
        "*.apiKey",
        "*.apiKeyHash",
        "*.token",
      ],
      censor: "[REDACTED]",
    },
    timestamp: pino.stdTimeFunctions.isoTime,
  });
}
