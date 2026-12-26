export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
  readonly resetAtMs: number;
}

/**
 * In-memory per-tenant sliding-window rate limiter.
 * Suitable for single-instance gateways; swap with Redis for horizontal scaling.
 */
export class TenantRateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly windowMs: number;
  private readonly defaultLimit: number;
  private readonly now: () => number;

  constructor(
    defaultLimitPerMinute: number,
    options?: { readonly windowMs?: number; readonly now?: () => number },
  ) {
    this.defaultLimit = defaultLimitPerMinute;
    this.windowMs = options?.windowMs ?? 60_000;
    this.now = options?.now ?? (() => Date.now());
  }

  check(tenantId: string, limitOverride?: number): RateLimitDecision {
    const limit = limitOverride ?? this.defaultLimit;
    const now = this.now();
    const cutoff = now - this.windowMs;
    const existing = this.hits.get(tenantId) ?? [];
    const recent = existing.filter((t) => t > cutoff);

    if (recent.length >= limit) {
      const oldest = recent[0] ?? now;
      const resetAtMs = oldest + this.windowMs;
      this.hits.set(tenantId, recent);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((resetAtMs - now) / 1000)),
        resetAtMs,
      };
    }

    recent.push(now);
    this.hits.set(tenantId, recent);
    const oldest = recent[0] ?? now;
    return {
      allowed: true,
      remaining: Math.max(0, limit - recent.length),
      retryAfterSeconds: 0,
      resetAtMs: oldest + this.windowMs,
    };
  }

  prune(): void {
    const cutoff = this.now() - this.windowMs;
    for (const [tenantId, timestamps] of this.hits.entries()) {
      const recent = timestamps.filter((t) => t > cutoff);
      if (recent.length === 0) {
        this.hits.delete(tenantId);
      } else {
        this.hits.set(tenantId, recent);
      }
    }
  }
}
