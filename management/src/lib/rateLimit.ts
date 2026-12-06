// Redis-backed rate limiter with in-memory fallback.
//
// When REDIS_URL is set the limiter uses Redis INCR + EXPIRE so all replicas
// share the same counter — required for correct horizontal scaling.
// When REDIS_URL is absent (local dev, single-replica deployments) the limiter
// falls back to a simple in-memory Map.

import Redis from "ioredis";

// Lazily-initialised Redis client.  The connection is established on first use
// and then reused across all requests in the same Node.js process.
let redisClient: Redis | null = null;

function getRedisClient(): Redis | null {
    if (redisClient) return redisClient;
    const url = process.env.REDIS_URL;
    if (!url) return null;
    redisClient = new Redis(url, {
        // Connect only when a command is first issued.
        lazyConnect: true,
        // Fail fast so the in-memory fallback kicks in quickly on errors.
        connectTimeout: 2000,
        maxRetriesPerRequest: 1,
    });
    // Suppress unhandled-error events; operation errors are caught in checkRateLimit.
    redisClient.on("error", (err) => {
        console.error("[rateLimit] Redis error:", err.message);
    });
    return redisClient;
}

// In-memory fallback store (single-replica only).
const attempts = new Map<string, { count: number; resetAt: number }>();

// Sweep expired entries once the map grows beyond this size to prevent OOM.
const CLEANUP_THRESHOLD = 1000;

function purgeExpired(): void {
    const now = Date.now();
    const toDelete: string[] = [];
    attempts.forEach((v, k) => {
        if (v.resetAt < now) toDelete.push(k);
    });
    toDelete.forEach((k) => attempts.delete(k));
}

/**
 * Check whether the caller identified by `key` is within the allowed rate.
 *
 * Uses Redis INCR + EXPIRE when REDIS_URL is configured so that the counter is
 * shared across all management replicas.  Falls back to an in-memory Map when
 * Redis is unavailable.
 *
 * @param key      - Unique identifier for the caller (e.g. `login:<ip>`)
 * @param limit    - Maximum allowed requests per window
 * @param windowMs - Window duration in milliseconds
 * @returns `true` if the request is allowed, `false` if the limit is exceeded
 */
export async function checkRateLimit(
    key: string,
    limit: number,
    windowMs: number
): Promise<boolean> {
    const redis = getRedisClient();
    if (redis) {
        try {
            // Bucket the window by time so the key naturally ages out.
            const bucket = Math.floor(Date.now() / windowMs);
            const redisKey = `rl:${key}:${bucket}`;
            const count = await redis.incr(redisKey);
            // Set TTL only on the first increment to avoid resetting the window.
            if (count === 1) {
                await redis.expire(redisKey, Math.ceil(windowMs / 1000));
            }
            return count <= limit;
        } catch (err) {
            // Redis temporarily unavailable — fall through to in-memory fallback.
            console.error("[rateLimit] Redis operation failed — using in-memory fallback:", err);
        }
    }

    // In-memory fallback: works correctly only in single-replica deployments.
    const now = Date.now();
    if (attempts.size > CLEANUP_THRESHOLD) purgeExpired();
    const entry = attempts.get(key);
    if (!entry || entry.resetAt < now) {
        attempts.set(key, { count: 1, resetAt: now + windowMs });
        return true;
    }
    if (entry.count >= limit) {
        return false;
    }
    entry.count++;
    return true;
}
