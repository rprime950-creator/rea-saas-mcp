import { createHash, timingSafeEqual } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";
import type { TenantConfig } from "./config.js";

export interface AuthenticatedTenant {
  readonly id: string;
  readonly name: string;
  readonly rateLimitPerMinute?: number;
  readonly maxStorageBytes?: number;
  readonly maxConcurrentCalls?: number;
  readonly disabledTools: ReadonlySet<string>;
}

interface StoredCredential {
  readonly digest: Buffer;
  readonly tenant: AuthenticatedTenant;
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function sha256Buffer(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

export function extractApiKey(headers: IncomingHttpHeaders): string | null {
  const auth = headers.authorization;
  if (typeof auth === "string") {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  const xApiKey = headers["x-api-key"];
  if (typeof xApiKey === "string" && xApiKey.trim().length > 0) {
    return xApiKey.trim();
  }
  return null;
}

export class TenantAuthenticator {
  private readonly credentials: readonly StoredCredential[];

  constructor(tenants: readonly TenantConfig[]) {
    const seenDigests = new Set<string>();
    const creds: StoredCredential[] = [];

    for (const tenant of tenants) {
      const hex = (tenant.apiKeySha256 ?? sha256Hex(tenant.apiKey!)).toLowerCase();
      if (seenDigests.has(hex)) {
        throw new Error(`Duplicate API key configured (tenant "${tenant.id}")`);
      }
      seenDigests.add(hex);
      creds.push({
        digest: Buffer.from(hex, "hex"),
        tenant: {
          id: tenant.id,
          name: tenant.name ?? tenant.id,
          rateLimitPerMinute: tenant.rateLimitPerMinute,
          maxStorageBytes: tenant.maxStorageBytes,
          maxConcurrentCalls: tenant.maxConcurrentCalls,
          disabledTools: new Set(tenant.disabledTools ?? []),
        },
      });
    }

    this.credentials = creds;
  }

  /**
   * Authenticates a presented API key using constant-time digest comparison
   * across every configured tenant credential to avoid timing side channels.
   */
  authenticateKey(apiKey: string | null): AuthenticatedTenant | null {
    if (!apiKey || apiKey.length < 8) {
      return null;
    }
    const candidate = sha256Buffer(apiKey);
    let matched: AuthenticatedTenant | null = null;

    for (const cred of this.credentials) {
      if (
        cred.digest.length === candidate.length &&
        timingSafeEqual(cred.digest, candidate)
      ) {
        matched = cred.tenant;
      }
    }

    return matched;
  }

  authenticateHeaders(headers: IncomingHttpHeaders): AuthenticatedTenant | null {
    return this.authenticateKey(extractApiKey(headers));
  }
}
