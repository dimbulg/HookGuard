import Redis from 'ioredis';
import { ensureRedisConnected } from '@/lib/redisConnect';

const STREAM_NAME = 'events_queue';
const FORWARDER_GROUP = 'forwarder_group';
const REPLAY_RATE_LIMITER_TTL_MS = 2000;
const backlogSignalPollIntervalDefaultMs = 250;

const replayRateLimiterScript = `
local globalKey = KEYS[1]
local endpointKey = KEYS[2]
local ttlMs = tonumber(ARGV[1])
if ttlMs == nil or ttlMs < 1 then
  ttlMs = 2000
end

local globalCount = redis.call('INCR', globalKey)
if globalCount == 1 then
  redis.call('PEXPIRE', globalKey, ttlMs)
end

local endpointCount = redis.call('INCR', endpointKey)
if endpointCount == 1 then
  redis.call('PEXPIRE', endpointKey, ttlMs)
end

return {globalCount, endpointCount}
`;

type ForwarderGroupSignal = {
    lag: number;
    pending: number;
};

type BacklogSignalSnapshot = {
    signal: ForwarderGroupSignal | null;
    updatedAtMs: number;
};

export class ReplayAdmissionError extends Error {
    status: number;
    code: string;
    retryAfterSeconds: number;

    constructor(message: string, status: number, code: string, retryAfterSeconds = 1) {
        super(message);
        this.name = 'ReplayAdmissionError';
        this.status = status;
        this.code = code;
        this.retryAfterSeconds = retryAfterSeconds;
    }
}

function parseNonNegativeInt(value: string | undefined, fallback: number): number {
    if (!value || value.trim() === '') {
        return fallback;
    }
    const parsed = Number.parseInt(value, 10);
    if (Number.isNaN(parsed) || parsed < 0) {
        return fallback;
    }
    return parsed;
}

function parsePositiveInt(value: string | undefined, fallback: number): number {
    if (!value || value.trim() === '') {
        return fallback;
    }
    const parsed = Number.parseInt(value, 10);
    if (Number.isNaN(parsed) || parsed <= 0) {
        return fallback;
    }
    return parsed;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
    if (!value || value.trim() === '') {
        return fallback;
    }
    const normalized = value.trim().toLowerCase();
    if (['1', 'true', 'yes', 'y', 'on'].includes(normalized)) {
        return true;
    }
    if (['0', 'false', 'no', 'n', 'off'].includes(normalized)) {
        return false;
    }
    return fallback;
}

function toInt(value: unknown): number | null {
    if (typeof value === 'number' && Number.isFinite(value)) {
        return Math.trunc(value);
    }
    if (typeof value === 'string') {
        const parsed = Number.parseInt(value, 10);
        return Number.isNaN(parsed) ? null : parsed;
    }
    if (Buffer.isBuffer(value)) {
        const parsed = Number.parseInt(value.toString('utf8'), 10);
        return Number.isNaN(parsed) ? null : parsed;
    }
    return null;
}

function toText(value: unknown): string {
    if (typeof value === 'string') {
        return value;
    }
    if (Buffer.isBuffer(value)) {
        return value.toString('utf8');
    }
    if (typeof value === 'number') {
        return String(value);
    }
    return '';
}

function parseForwarderGroupSignal(raw: unknown): ForwarderGroupSignal | null {
    if (!Array.isArray(raw)) {
        return null;
    }

    for (const entry of raw) {
        let name = '';
        let lag: number | null = null;
        let pending: number | null = null;

        if (Array.isArray(entry)) {
            const map = new Map<string, unknown>();
            for (let i = 0; i + 1 < entry.length; i += 2) {
                map.set(toText(entry[i]).toLowerCase(), entry[i + 1]);
            }
            name = toText(map.get('name'));
            lag = toInt(map.get('lag'));
            pending = toInt(map.get('pending'));
        } else if (entry && typeof entry === 'object') {
            const record = entry as Record<string, unknown>;
            name = toText(record.name);
            lag = toInt(record.lag);
            pending = toInt(record.pending);
        }

        if (name !== FORWARDER_GROUP) {
            continue;
        }
        if (lag == null || pending == null || lag < 0 || pending < 0) {
            return null;
        }
        return { lag, pending };
    }

    return null;
}

function computeRetryAfterSeconds(): number {
    const msUntilNextSecond = 1000 - (Date.now() % 1000);
    return Math.max(1, Math.ceil(msUntilNextSecond / 1000));
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
    if (timeoutMs <= 0) {
        return promise;
    }

    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
        return await Promise.race([
            promise,
            new Promise<T>((_resolve, reject) => {
                timer = setTimeout(() => {
                    reject(new Error(`${label} timed out after ${timeoutMs}ms`));
                }, timeoutMs);
            }),
        ]);
    } finally {
        if (timer) {
            clearTimeout(timer);
        }
    }
}

const waitReplicas = parseNonNegativeInt(
    process.env.MANAGEMENT_REDIS_WAIT_REPLICAS ?? process.env.INGRESS_REDIS_WAIT_REPLICAS,
    0,
);
const waitTimeoutMs = parseNonNegativeInt(
    process.env.MANAGEMENT_REDIS_WAIT_TIMEOUT_MS ?? process.env.INGRESS_REDIS_WAIT_TIMEOUT_MS,
    1000,
);
const maxStreamBacklog = parseNonNegativeInt(
    process.env.MANAGEMENT_MAX_STREAM_BACKLOG ?? process.env.INGRESS_MAX_STREAM_BACKLOG,
    0,
);
const backlogFailOpen = parseBoolean(
    process.env.MANAGEMENT_STREAM_BACKLOG_FAIL_OPEN ?? process.env.INGRESS_BACKLOG_FAIL_OPEN,
    true,
);
const replayGlobalRps = parseNonNegativeInt(process.env.MANAGEMENT_REPLAY_GLOBAL_RPS, 100);
const replayEndpointRps = parseNonNegativeInt(process.env.MANAGEMENT_REPLAY_ENDPOINT_RPS, 20);
const replayRateLimitTimeoutMs = parseNonNegativeInt(process.env.MANAGEMENT_REPLAY_RATE_LIMIT_REDIS_TIMEOUT_MS, 100);
const backlogSignalTimeoutMs = parseNonNegativeInt(process.env.MANAGEMENT_BACKLOG_SIGNAL_REDIS_TIMEOUT_MS, 200);
let backlogSignalPollIntervalMs = parsePositiveInt(process.env.MANAGEMENT_BACKLOG_SIGNAL_POLL_INTERVAL_MS, backlogSignalPollIntervalDefaultMs);
if (backlogSignalPollIntervalMs < 50) {
    backlogSignalPollIntervalMs = 50;
}
if (backlogSignalPollIntervalMs > 5000) {
    backlogSignalPollIntervalMs = 5000;
}

let redisClient: Redis | null = null;
let backlogSignalSnapshot: BacklogSignalSnapshot = {
    signal: null,
    updatedAtMs: 0,
};
let backlogSignalRefreshInFlight: Promise<ForwarderGroupSignal | null> | null = null;

function getRedisClient(): Redis {
    if (redisClient) {
        return redisClient;
    }

    const redisURL = process.env.REDIS_URL?.trim();
    if (!redisURL) {
        throw new Error('REDIS_URL is required for replay queueing');
    }

    redisClient = new Redis(redisURL, {
        lazyConnect: true,
        connectTimeout: 3000,
        maxRetriesPerRequest: 1,
        enableOfflineQueue: false,
    });

    redisClient.on('error', (err) => {
        console.error('[streamQueue] Redis error:', err.message);
    });

    return redisClient;
}

async function fetchForwarderGroupSignal(redis: Redis): Promise<ForwarderGroupSignal | null> {
    const groupsRaw = await withTimeout(
        redis.xinfo('GROUPS', STREAM_NAME) as Promise<unknown>,
        backlogSignalTimeoutMs,
        'management replay backlog signal',
    );
    return parseForwarderGroupSignal(groupsRaw);
}

async function getForwarderGroupSignalCached(redis: Redis): Promise<ForwarderGroupSignal | null> {
    const now = Date.now();
    if (now-backlogSignalSnapshot.updatedAtMs <= backlogSignalPollIntervalMs) {
        return backlogSignalSnapshot.signal;
    }

    if (backlogSignalRefreshInFlight) {
        return backlogSignalRefreshInFlight;
    }

    backlogSignalRefreshInFlight = (async () => {
        try {
            const signal = await fetchForwarderGroupSignal(redis);
            backlogSignalSnapshot = {
                signal,
                updatedAtMs: Date.now(),
            };
            return signal;
        } finally {
            backlogSignalRefreshInFlight = null;
        }
    })();

    return backlogSignalRefreshInFlight;
}

async function enforceReplayBacklogGuard(redis: Redis): Promise<void> {
    if (maxStreamBacklog <= 0) {
        return;
    }

    try {
        const signal = await getForwarderGroupSignalCached(redis);
        if (!signal) {
            if (backlogFailOpen) {
                console.warn('[streamQueue] forwarder backlog signal unavailable; fail-open enabled');
                return;
            }
            throw new ReplayAdmissionError(
                'Replay temporarily unavailable: backlog signal unavailable',
                503,
                'backlog_signal_unavailable',
                computeRetryAfterSeconds(),
            );
        }

        let backlogSignal = signal.lag;
        if (signal.pending > Number.MAX_SAFE_INTEGER - backlogSignal) {
            backlogSignal = Number.MAX_SAFE_INTEGER;
        } else {
            backlogSignal += signal.pending;
        }

        if (backlogSignal >= maxStreamBacklog) {
            throw new ReplayAdmissionError(
                'Replay temporarily unavailable: stream backlog is high',
                503,
                'stream_backlog_exceeded',
                computeRetryAfterSeconds(),
            );
        }
    } catch (error) {
        if (error instanceof ReplayAdmissionError) {
            throw error;
        }
        if (backlogFailOpen) {
            console.warn('[streamQueue] failed to read backlog signal; fail-open enabled:', error);
            return;
        }
        throw new ReplayAdmissionError(
            'Replay temporarily unavailable: backlog signal unavailable',
            503,
            'backlog_signal_unavailable',
            computeRetryAfterSeconds(),
        );
    }
}

async function enforceReplayRateLimit(redis: Redis, endpointId: string): Promise<void> {
    if (replayGlobalRps <= 0 && replayEndpointRps <= 0) {
        return;
    }

    const safeEndpointId = endpointId.trim() || 'unknown';
    const bucket = Math.floor(Date.now() / 1000);
    const globalKey = `mrl:replay:global:${bucket}`;
    const endpointKey = `mrl:replay:endpoint:${safeEndpointId}:${bucket}`;

    try {
        const rawResult = await withTimeout(
            redis.eval(replayRateLimiterScript, 2, globalKey, endpointKey, REPLAY_RATE_LIMITER_TTL_MS) as Promise<unknown>,
            replayRateLimitTimeoutMs,
            'management replay rate limiter',
        );
        if (!Array.isArray(rawResult) || rawResult.length < 2) {
            throw new Error(`unexpected replay rate limiter result type: ${typeof rawResult}`);
        }

        const globalCount = toInt(rawResult[0]);
        const endpointCount = toInt(rawResult[1]);
        if (globalCount == null || endpointCount == null) {
            throw new Error('failed to parse replay rate limiter counters');
        }

        if (replayGlobalRps > 0 && globalCount > replayGlobalRps) {
            throw new ReplayAdmissionError(
                'Replay rate limit exceeded: global replay throughput is capped',
                429,
                'replay_global_rate_limited',
                computeRetryAfterSeconds(),
            );
        }
        if (replayEndpointRps > 0 && endpointCount > replayEndpointRps) {
            throw new ReplayAdmissionError(
                'Replay rate limit exceeded: endpoint replay throughput is capped',
                429,
                'replay_endpoint_rate_limited',
                computeRetryAfterSeconds(),
            );
        }
    } catch (error) {
        if (error instanceof ReplayAdmissionError) {
            throw error;
        }
        throw new ReplayAdmissionError(
            'Replay temporarily unavailable: rate limiter is degraded',
            503,
            'replay_rate_limiter_unavailable',
            computeRetryAfterSeconds(),
        );
    }
}

export async function enforceReplayAdmission(endpointId: string): Promise<void> {
    const redis = getRedisClient();
    await ensureRedisConnected(redis);
    await enforceReplayBacklogGuard(redis);
    await enforceReplayRateLimit(redis, endpointId);
}

export async function enqueueStreamEvent(payload: string): Promise<void> {
    const redis = getRedisClient();
    await ensureRedisConnected(redis);

    await redis.xadd(STREAM_NAME, '*', 'payload', payload);

    if (waitReplicas > 0) {
        const acked = await redis.wait(waitReplicas, waitTimeoutMs <= 0 ? 1000 : waitTimeoutMs);
        if (acked < waitReplicas) {
            throw new Error(`insufficient Redis replica acks: got ${acked}, required ${waitReplicas}`);
        }
    }
}
