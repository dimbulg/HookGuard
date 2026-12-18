package main

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

const (
	streamName     = "events_queue"
	forwarderGroup = "forwarder_group"
	dlqStreamName  = "events_dlq"
	retryZSetName  = "deliveries_retry_zset"
	// streamReadBatchSize controls the number of stream entries fetched per read.
	streamReadBatchSize = 128
	// streamReadBlock is the block timeout for reading new stream entries.
	streamReadBlock = 2 * time.Second
	// streamPostPendingReadBlock is used after a pending-drain cycle so we don't
	// spin the CPU while still polling new messages with low latency.
	streamPostPendingReadBlock = 200 * time.Millisecond
	// streamProcessTimeout bounds processing time for a single stream message.
	streamProcessTimeout = 30 * time.Second
	// streamEndpointAcquireTimeoutDefault limits how long initial stream workers
	// can wait on endpoint throttle/inflight gates before deferring delivery to
	// delayed retry queue to preserve fairness across tenants.
	streamEndpointAcquireTimeoutDefault = 500 * time.Millisecond
	// streamBackpressureRetryDelayDefault controls how long deferred initial
	// deliveries wait before retrying when endpoint backpressure gate is busy.
	streamBackpressureRetryDelayDefault = 3 * time.Second
	// streamConcurrencyDefault is the default concurrent processing limit for
	// stream messages in a single forwarder instance.
	streamConcurrencyDefault = 32
	// stalePELMinIdle controls how long an unacked stream message must be idle
	// before it can be reclaimed from a dead consumer.
	stalePELMinIdle = 1 * time.Minute
	// pelReclaimIntervalDefault controls how often background stale-PEL reclaim runs.
	pelReclaimIntervalDefault = 1 * time.Minute
	// pelReclaimBatchSizeDefault controls XAUTOCLAIM batch size per Redis call.
	pelReclaimBatchSizeDefault = 100
	// pelReclaimMaxPerCycleDefault limits reclaimed messages processed per cycle,
	// preventing unbounded catch-up bursts from monopolizing worker resources.
	pelReclaimMaxPerCycleDefault = 1000
	// pelReclaimRedisTimeoutDefault bounds one Redis XAUTOCLAIM call latency so
	// reclaim loop degrades fast during Redis incidents instead of hanging.
	pelReclaimRedisTimeoutDefault = 3 * time.Second
	// streamTrimRetentionDefault keeps acknowledged stream entries for a bounded
	// time window before safe trimming.
	streamTrimRetentionDefault = 24 * time.Hour
	// streamTrimIntervalDefault controls how often stream-trim worker runs.
	streamTrimIntervalDefault = 30 * time.Second
	// streamTrimMaxPerCycleDefault limits how many stream entries can be trimmed
	// in one cycle to avoid large Redis spikes.
	streamTrimMaxPerCycleDefault = 5000
	// streamTrimRedisTimeoutDefault bounds one stream-trim Redis cycle.
	streamTrimRedisTimeoutDefault = 3 * time.Second

	// maxRetriesDefault is the maximum number of automatic retry attempts after
	// the initial delivery.
	maxRetriesDefault = 5
	// retryBaseDelayDefault is the base delay for exponential backoff.
	retryBaseDelayDefault = 30 * time.Second
	// retryBatchSize is the maximum number of due retries to process per polling cycle.
	retryBatchSize = 100
	// retryDrainWindowFactor controls how many due retry IDs are inspected per
	// poll cycle before selecting up to retryBatchSize for processing. Values >1
	// improve fairness when a single endpoint dominates the queue head.
	retryDrainWindowFactorDefault = 4
	// retryConcurrency is the maximum number of concurrent retry goroutines.
	retryConcurrency = 10
	// retryEndpointMaxInflightDefault limits concurrent retry workers per endpoint
	// in a single forwarder instance to prevent noisy-neighbor starvation.
	retryEndpointMaxInflightDefault = 2
	// retryEndpointFairnessDelayDefault is used when per-endpoint retry worker cap
	// is hit and a delivery must be deferred briefly for fairness.
	retryEndpointFairnessDelayDefault = 2 * time.Second
	// retryPollInterval controls how often due retries are drained.
	retryPollInterval = 10 * time.Second
	// retryClaimConflictBackoffDefault throttles retry dequeue tight loops when
	// multiple workers contend for the same due IDs.
	retryClaimConflictBackoffDefault = 25 * time.Millisecond
	// retryReconcileInterval controls how often DB -> ZSET reconciliation runs.
	retryReconcileInterval = 1 * time.Minute
	// periodicLoopJitterPercentDefault controls jitter for periodic background
	// loops to reduce synchronized Redis/DB bursts across replicas.
	periodicLoopJitterPercentDefault = 20
	// retryReconcileLookaheadDefault limits reconciliation scan horizon so DB
	// backfill work stays bounded at scale while still restoring near-due jobs.
	retryReconcileLookaheadDefault = 15 * time.Minute
	// retryReconcileBatch is the number of retry jobs reconciled per iteration.
	retryReconcileBatch = 1000
	// retryRecoveryBatchSizeDefault bounds stale retry-claim recovery UPDATE size
	// per SQL statement to avoid large lock spikes.
	retryRecoveryBatchSizeDefault = 500
	// retryRecoveryMaxBatchesDefault bounds total stale retry-claim recovery
	// work per cycle.
	retryRecoveryMaxBatchesDefault = 20
	// retryRecoveryJitterMsDefault spreads recovered stale retry claims over a
	// short time window to avoid synchronized retry spikes after outages.
	retryRecoveryJitterMsDefault = 5000
	// inactiveEndpointRetryRequeueDelayDefault controls how often deliveries are
	// re-scheduled when retry claim is non-claimable (e.g. endpoint inactive).
	inactiveEndpointRetryRequeueDelayDefault = 2 * time.Minute
	// inactiveEndpointRetryRequeueJitterPercentDefault controls jitter for
	// non-claimable retry requeue cadence to avoid synchronized reactivation spikes.
	inactiveEndpointRetryRequeueJitterPercentDefault = 20
	// retryProcessingLease bounds how long a claimed retry can stay in progress
	// before being considered stale and automatically recovered.
	retryProcessingLease = 2 * time.Minute
	// transientRetryDelay is used for short-lived transient failures where quick
	// recovery is expected (network hiccups, temporary contention).
	transientRetryDelay = 30 * time.Second
	// encryptionKeyUnavailableRetryDelayDefault controls retry cadence when
	// encrypted deliveries cannot be decrypted due to missing key material.
	encryptionKeyUnavailableRetryDelayDefault = 5 * time.Minute
	// retryJitterPercentDefault controls randomized +/- jitter applied to retry
	// delay to avoid synchronized retry storms after outages.
	retryJitterPercentDefault = 20
	// encryptionVersion identifies the AES-GCM envelope format.
	encryptionVersion = "aes-gcm-v1"
	// aesGCMNonceSize is the nonce length produced by Go's cipher.NewGCM.
	aesGCMNonceSize = 12
	// aesGCMTagSize is the authentication tag length appended to ciphertext.
	aesGCMTagSize = 16
	// endpointRPSDefault is the per-endpoint outbound throttle when env var is not set.
	endpointRPSDefault = 50
	// endpointInflightDefault is the per-endpoint max number of concurrent outbound
	// requests handled by a single forwarder instance.
	endpointInflightDefault = 10
	// endpointGlobalInflightDefault is the cluster-wide per-endpoint max number
	// of concurrent outbound requests when Redis-backed global inflight limiting
	// is enabled (0 disables global limit).
	endpointGlobalInflightDefault = 0
	// endpointGlobalInflightLeaseDefault controls TTL of Redis inflight counters
	// to self-heal leaked slots after worker crashes.
	endpointGlobalInflightLeaseDefault = 30 * time.Second
	// outboundRequestTimeout bounds a single outbound webhook delivery attempt.
	outboundRequestTimeout = 10 * time.Second
	// endpointGlobalInflightLeaseSafetyMargin keeps global inflight lease safely
	// above outbound timeout to avoid premature slot expiry mid-request.
	endpointGlobalInflightLeaseSafetyMargin = 2 * time.Second
	// endpointInflightCleanupInterval controls how often idle per-endpoint inflight
	// semaphores are garbage-collected.
	endpointInflightCleanupInterval = 1 * time.Minute
	// endpointInflightSlotIdleTTL is how long an idle per-endpoint semaphore entry
	// can stay in memory before cleanup removes it.
	endpointInflightSlotIdleTTL = 10 * time.Minute
	// endpointGlobalInflightAcquireRetryBase controls initial polling interval
	// when global inflight slots are saturated.
	endpointGlobalInflightAcquireRetryBase = 20 * time.Millisecond
	// endpointGlobalInflightAcquireRetryMax caps polling delay to keep recovery
	// responsive while reducing Redis churn under sustained saturation.
	endpointGlobalInflightAcquireRetryMax = 250 * time.Millisecond
	// endpointGlobalInflightAcquireRetryJitterPercent spreads acquire retries
	// across workers/endpoints to avoid synchronized Redis bursts.
	endpointGlobalInflightAcquireRetryJitterPercent = 20
	// endpointLocalRateMaxEntriesDefault caps local fallback limiter keyspace.
	endpointLocalRateMaxEntriesDefault = 200000
	// endpointCacheTTLDefault controls how long endpoint metadata lookup results
	// are cached in-memory to reduce DB pressure on hot slugs.
	endpointCacheTTLDefault = 1 * time.Second
	// endpointCacheMaxEntriesDefault bounds endpoint metadata cache cardinality
	// to prevent unbounded memory growth under random-slug abuse.
	endpointCacheMaxEntriesDefault = 200000
	// deliveryCircuitBreakerThresholdDefault disables per-endpoint downstream
	// circuit breaker unless explicitly configured on endpoint.
	deliveryCircuitBreakerThresholdDefault = 0
	// deliveryCircuitBreakerThresholdMax bounds accidental extreme thresholds.
	deliveryCircuitBreakerThresholdMax = 10000
	// deliveryCircuitBreakerOpenSecondsDefault is the fallback open-window length
	// when threshold is enabled but open duration is not configured.
	deliveryCircuitBreakerOpenSecondsDefault = 60
	// deliveryCircuitBreakerOpenSecondsMax prevents accidental very long open
	// windows from locking a target for extended periods.
	deliveryCircuitBreakerOpenSecondsMax = 86400
	// dnsValidationAllowTTL caches successful DNS validations for public targets.
	dnsValidationAllowTTL = 60 * time.Second
	// dnsValidationDenyTTL caches failed DNS validations to avoid resolver storms.
	dnsValidationDenyTTL = 10 * time.Second
	// dnsValidationCacheMaxEntries caps DNS validation cache keyspace.
	dnsValidationCacheMaxEntries = 10000
	// ackRetryAttempts controls how many times XACK is retried before failing.
	ackRetryAttempts = 3
	// ackRetryBaseDelay is the initial delay between XACK retries.
	ackRetryBaseDelay = 50 * time.Millisecond
	// ackFailureCacheTTL keeps failed-ack message IDs hot to avoid expensive
	// full re-processing loops when only XACK is failing.
	ackFailureCacheTTL = 2 * time.Minute
	// ackFailureCacheMaxEntries caps in-memory failed-ack cache cardinality.
	ackFailureCacheMaxEntries = 100000
	// streamTransientBackoffBaseDefault is the initial in-memory cooldown applied
	// to a stream message after transient processing failure.
	streamTransientBackoffBaseDefault = 200 * time.Millisecond
	// streamTransientBackoffMaxDefault is the max in-memory cooldown for a
	// repeatedly failing stream message.
	streamTransientBackoffMaxDefault = 5 * time.Second
	// streamTransientBackoffJitterPercentDefault controls deterministic jitter
	// for stream transient backoff windows to avoid synchronized retry waves.
	streamTransientBackoffJitterPercentDefault = 20
	// streamFailureCacheTTL bounds lifetime of per-message transient failure state.
	streamFailureCacheTTL = 10 * time.Minute
	// streamFailureCacheMaxEntries caps in-memory transient failure map cardinality.
	streamFailureCacheMaxEntries = 100000
)

var (
	db                         *sql.DB
	redisClient                *redis.Client
	httpClient                 *http.Client
	encryptionKey              []byte
	maxRetries                 = maxRetriesDefault
	retryBaseDelay             = retryBaseDelayDefault
	endpointRPSLimit           int
	endpointInflightLimit      int
	endpointGlobalInflight     int
	endpointGlobalLease        time.Duration
	retryReconcileLookahead    = retryReconcileLookaheadDefault
	retryRecoveryBatchSize     = retryRecoveryBatchSizeDefault
	retryRecoveryMaxBatches    = retryRecoveryMaxBatchesDefault
	retryRecoveryJitterMs      = retryRecoveryJitterMsDefault
	retryClaimConflictBackoff  = retryClaimConflictBackoffDefault
	periodicLoopJitterPercent  = periodicLoopJitterPercentDefault
	retryDrainWindowFactor     int
	retryEndpointMaxInflight   int
	retryEndpointFairnessDly   = retryEndpointFairnessDelayDefault
	encryptionKeyRetryDelay    time.Duration
	inactiveEndpointRequeue    = inactiveEndpointRetryRequeueDelayDefault
	inactiveEndpointRequeueJ   = inactiveEndpointRetryRequeueJitterPercentDefault
	endpointCacheTTL           = endpointCacheTTLDefault
	endpointCacheMaxEntries    = endpointCacheMaxEntriesDefault
	retryJitterPercent         int
	streamEndpointAcquireTO    = streamEndpointAcquireTimeoutDefault
	streamBackpressureDelay    = streamBackpressureRetryDelayDefault
	streamTransientBackoffBase = streamTransientBackoffBaseDefault
	streamTransientBackoffMax  = streamTransientBackoffMaxDefault
	streamTransientBackoffJ    = streamTransientBackoffJitterPercentDefault
	pelReclaimInterval         = pelReclaimIntervalDefault
	pelReclaimBatchSize        = pelReclaimBatchSizeDefault
	pelReclaimMaxPerCycle      = pelReclaimMaxPerCycleDefault
	pelReclaimRedisTimeout     = pelReclaimRedisTimeoutDefault
	streamTrimRetention        = streamTrimRetentionDefault
	streamTrimInterval         = streamTrimIntervalDefault
	streamTrimMaxPerCycle      = streamTrimMaxPerCycleDefault
	streamTrimRedisTimeout     = streamTrimRedisTimeoutDefault
	endpointLocalRateMaxKeys   int
	streamConcurrency          int
	payloadPartitionsEnabled   bool

	endpointInflightMu    sync.Mutex
	endpointInflightSlots = map[string]*endpointInflightEntry{}
	retryEndpointMu       sync.Mutex
	retryEndpointSlots    = map[string]*endpointInflightEntry{}
	endpointCacheMu       sync.RWMutex
	endpointCache         = map[string]endpointCacheEntry{}
	endpointCacheLastGC   time.Time
	payloadPartitionMu    sync.Mutex
	payloadPartitionDays  = map[string]struct{}{}
	localRateMu           sync.Mutex
	localRateWindows      = map[string]endpointRateWindow{}
	localRateLastCleanup  int64
	dnsValidationMu       sync.RWMutex
	dnsValidationCache    = map[string]dnsValidationCacheEntry{}
	dnsValidationLastGC   time.Time
	ssrfAllowlistedHosts  = map[string]struct{}{}
	ackFailureMu          sync.Mutex
	ackFailureMessages    = map[string]time.Time{}
	ackFailureLastGC      time.Time
	streamFailureMu       sync.Mutex
	streamFailureEntries  = map[string]streamFailureEntry{}
	streamFailureLastGC   time.Time
	forwarderReady        atomic.Bool
)

var periodicJitterInt63nFn = rand.Int63n

var processStreamMessageFn = processMessage
var pushToDLQStrictFn = pushToDLQStrict
var processReclaimedMessageFn = processMessageWithTransientBackoff
var endpointGlobalInflightAcquireFn = tryAcquireEndpointGlobalInflight
var marshalQueryParamsFn = func(values url.Values) ([]byte, error) {
	return json.Marshal(values)
}
var xAutoClaimFn = func(ctx context.Context, args *redis.XAutoClaimArgs) ([]redis.XMessage, string, error) {
	if redisClient == nil {
		return nil, "", errors.New("redis client is not initialized")
	}
	return redisClient.XAutoClaim(ctx, args).Result()
}

var redisReadinessPingFn = func(ctx context.Context) error {
	if redisClient == nil {
		return errors.New("redis client is not initialized")
	}
	return redisClient.Ping(ctx).Err()
}

var dbReadinessPingFn = func(ctx context.Context) error {
	if db == nil {
		return errors.New("database client is not initialized")
	}
	return db.PingContext(ctx)
}

var errEncryptionKeyMissing = errors.New("HOOKGUARD_ENCRYPTION_KEY is required to process encrypted events")

// claimDueRetriesScript atomically removes only the provided members that are
// still due (score <= maxScore) from retry ZSET. It returns removed members.
var claimDueRetriesScript = redis.NewScript(`
local key = KEYS[1]
local maxScore = tonumber(ARGV[1])
local removed = {}
for i = 2, #ARGV do
  local member = ARGV[i]
  local score = redis.call('ZSCORE', key, member)
  if score then
    local nscore = tonumber(score)
    if nscore and nscore <= maxScore then
      if redis.call('ZREM', key, member) == 1 then
        table.insert(removed, member)
      end
    end
  end
end
return removed
`)

// endpointRateLimiterScript implements a Redis token bucket per endpoint.
// It returns [allowed(0/1), retry_after_ms] and keeps state in a hash key.
var endpointRateLimiterScript = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local refill_per_sec = tonumber(ARGV[2])
local capacity = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])

if refill_per_sec == nil or refill_per_sec <= 0 or capacity == nil or capacity <= 0 or requested == nil or requested <= 0 then
  return {1, 0}
end

local state = redis.call('HMGET', key, 'tokens', 'last_ms')
local tokens = tonumber(state[1])
local last_ms = tonumber(state[2])
if tokens == nil then
  tokens = capacity
end
if last_ms == nil then
  last_ms = now_ms
end

local elapsed_ms = now_ms - last_ms
if elapsed_ms < 0 then
  elapsed_ms = 0
end

tokens = math.min(capacity, tokens + (elapsed_ms * refill_per_sec / 1000.0))

local allowed = 0
local retry_after_ms = 0
if tokens >= requested then
  tokens = tokens - requested
  allowed = 1
else
  local deficit = requested - tokens
  retry_after_ms = math.ceil((deficit / refill_per_sec) * 1000.0)
  if retry_after_ms < 1 then
    retry_after_ms = 1
  end
end

redis.call('HSET', key, 'tokens', tokens, 'last_ms', now_ms)
local ttl_ms = math.ceil((capacity / refill_per_sec) * 2000.0)
if ttl_ms < 2000 then
  ttl_ms = 2000
end
redis.call('PEXPIRE', key, ttl_ms)

return {allowed, retry_after_ms}
`)

// endpointGlobalInflightAcquireScript acquires one global in-flight slot for
// an endpoint using a Redis counter with TTL-based crash recovery.
var endpointGlobalInflightAcquireScript = redis.NewScript(`
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local ttl_ms = tonumber(ARGV[2])

if limit == nil or limit <= 0 then
  return {1, 0}
end
if ttl_ms == nil or ttl_ms < 1000 then
  ttl_ms = 1000
end

local current = tonumber(redis.call('GET', key) or '0')
if current >= limit then
  local ttl = redis.call('PTTL', key)
  if ttl < 0 then
    redis.call('PEXPIRE', key, ttl_ms)
  end
  return {0, current}
end

current = redis.call('INCR', key)
redis.call('PEXPIRE', key, ttl_ms)
return {1, current}
`)

// endpointGlobalInflightReleaseScript releases one global in-flight slot and
// keeps the same TTL while slots remain occupied.
var endpointGlobalInflightReleaseScript = redis.NewScript(`
local key = KEYS[1]
local ttl_ms = tonumber(ARGV[1])
if ttl_ms == nil or ttl_ms < 1000 then
  ttl_ms = 1000
end

local current = tonumber(redis.call('GET', key) or '0')
if current <= 1 then
  redis.call('DEL', key)
  return 0
end

current = redis.call('DECR', key)
if current <= 0 then
  redis.call('DEL', key)
  return 0
end

redis.call('PEXPIRE', key, ttl_ms)
return current
`)

// endpointCircuitBreakerRecordFailureScript increments consecutive failure count
// and opens breaker window once threshold is reached.
// Return shape: [is_open(0/1), opened_now(0/1), retry_after_ms]
var endpointCircuitBreakerRecordFailureScript = redis.NewScript(`
local failures_key = KEYS[1]
local open_key = KEYS[2]
local now_ms = tonumber(ARGV[1])
local threshold = tonumber(ARGV[2])
local open_ms = tonumber(ARGV[3])
local failures_ttl_ms = tonumber(ARGV[4])

if threshold == nil or threshold <= 0 then
  return {0, 0, 0}
end
if open_ms == nil or open_ms < 1000 then
  open_ms = 1000
end
if failures_ttl_ms == nil or failures_ttl_ms < open_ms then
  failures_ttl_ms = open_ms
end

local existing_open_until = tonumber(redis.call('GET', open_key) or '0')
if existing_open_until > now_ms then
  return {1, 0, existing_open_until - now_ms}
end

local failures = tonumber(redis.call('INCR', failures_key) or '0')
redis.call('PEXPIRE', failures_key, failures_ttl_ms)
if failures >= threshold then
  redis.call('DEL', failures_key)
  local open_until = now_ms + open_ms
  redis.call('SET', open_key, tostring(open_until), 'PX', open_ms)
  return {1, 1, open_ms}
end

return {0, 0, 0}
`)

const payloadPartitionSchemaSQL = `
CREATE TABLE IF NOT EXISTS event_payloads (
	event_id UUID NOT NULL REFERENCES events(id) ON DELETE CASCADE,
	created_at TIMESTAMPTZ NOT NULL,
	payload BYTEA,
	payload_nonce BYTEA,
	encryption_version VARCHAR(32),
	PRIMARY KEY (event_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS event_payloads_default PARTITION OF event_payloads DEFAULT;
CREATE INDEX IF NOT EXISTS idx_event_payloads_event_id_created_at ON event_payloads(event_id, created_at DESC);

CREATE OR REPLACE FUNCTION ensure_event_payloads_partition(partition_day DATE)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
	start_ts TIMESTAMPTZ;
	end_ts TIMESTAMPTZ;
	partition_name TEXT;
BEGIN
	start_ts := (partition_day::timestamp AT TIME ZONE 'UTC');
	end_ts := ((partition_day + INTERVAL '1 day')::timestamp AT TIME ZONE 'UTC');
	partition_name := format('event_payloads_%s', to_char(partition_day, 'YYYYMMDD'));
	EXECUTE format(
		'CREATE TABLE IF NOT EXISTS %I PARTITION OF event_payloads FOR VALUES FROM (%L) TO (%L)',
		partition_name, start_ts, end_ts
	);
END;
$$;
`

// Prometheus metrics for the forwarder service.
var (
	deliveriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_deliveries_total",
			Help: "Total webhook deliveries processed, labeled by outcome (success, failed, retry_scheduled).",
		},
		[]string{"outcome"},
	)
	forwardDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "hookguard_forwarder_forward_duration_seconds",
			Help:    "Duration of outbound HTTP forwarding requests in seconds.",
			Buckets: prometheus.DefBuckets,
		},
	)
	retryQueueDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_retry_queue_depth",
			Help: "Current number of delivery IDs in delayed retry queue (Redis ZSET).",
		},
	)
	dlqDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_dlq_depth",
			Help: "Current number of entries in dead-letter stream.",
		},
	)
	dlqWriteFailuresTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_dlq_write_failures_total",
			Help: "Total number of failed attempts to write entries into DLQ stream.",
		},
	)
	mainStreamDepth = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_main_stream_depth",
			Help: "Current number of entries in main Redis stream.",
		},
	)
	streamGroupPending = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_group_pending",
			Help: "Current number of pending messages in forwarder consumer group.",
		},
	)
	streamGroupLag = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_group_lag",
			Help: "Current lag of forwarder consumer group on main stream.",
		},
	)
	endpointInflightGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_forwarder_endpoint_inflight_total",
			Help: "Current total number of in-flight outbound requests across all endpoints in this worker.",
		},
	)
	retryClaimsRecoveredTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_claims_recovered_total",
			Help: "Total number of stale RETRY_IN_PROGRESS claims recovered back to pending retry.",
		},
	)
	retryNonClaimableRequeuesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_non_claimable_requeues_total",
			Help: "Total number of retry deliveries requeued because they were non-claimable (for example, endpoint inactive).",
		},
	)
	retryEndpointFairnessDeferralsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_endpoint_fairness_deferrals_total",
			Help: "Total number of retry deliveries deferred because per-endpoint retry worker concurrency cap was reached.",
		},
	)
	retryDueCandidatesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_due_candidates_total",
			Help: "Total number of due retry IDs inspected during retry dequeue selection.",
		},
	)
	retryDueClaimedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_due_claimed_total",
			Help: "Total number of due retry IDs successfully claimed (removed) from Redis delayed queue.",
		},
	)
	retryDueClaimConflictsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_retry_due_claim_conflicts_total",
			Help: "Total number of retry dequeue selection rounds where no candidate IDs were claimable due to contention or score drift.",
		},
	)
	dnsValidationCacheHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_dns_validation_cache_hits_total",
			Help: "Total number of DNS validation cache hits for target host checks.",
		},
	)
	dnsValidationCacheMissesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_dns_validation_cache_misses_total",
			Help: "Total number of DNS validation cache misses for target host checks.",
		},
	)
	endpointThrottleFallbackTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_throttle_fallback_total",
			Help: "Total number of times endpoint throttling fell back to local limiter due to Redis errors.",
		},
	)
	endpointLocalLimiterOverflowTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_local_limiter_overflow_total",
			Help: "Total number of outbound requests rejected because local endpoint limiter keyspace cap was reached.",
		},
	)
	endpointGlobalInflightFallbackTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_global_inflight_fallback_total",
			Help: "Total number of times global endpoint inflight limiting fell back to local-only mode due to Redis errors.",
		},
	)
	endpointCircuitBreakerOpenTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_circuit_breaker_open_total",
			Help: "Total number of delivery attempts short-circuited because endpoint downstream circuit breaker was open.",
		},
	)
	endpointCircuitBreakerTripsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_circuit_breaker_trips_total",
			Help: "Total number of times endpoint downstream circuit breaker transitioned to open state.",
		},
	)
	endpointCircuitBreakerFallbackTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_circuit_breaker_fallback_total",
			Help: "Total number of times endpoint downstream circuit breaker checks were bypassed due to Redis errors.",
		},
	)
	streamBackpressureDeferralsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_backpressure_deferrals_total",
			Help: "Total number of initial stream deliveries deferred to delayed retry queue due to endpoint backpressure gate timeouts.",
		},
		[]string{"reason"},
	)
	streamAckFailuresTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_ack_failures_total",
			Help: "Total number of Redis XACK failures while acknowledging processed stream messages.",
		},
	)
	streamAckFailureCacheHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_ack_failure_cache_hits_total",
			Help: "Total number of times a message was short-circuited due to prior XACK failures.",
		},
	)
	streamTransientFailuresTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_transient_failures_total",
			Help: "Total number of transient stream-message processing failures tracked for in-memory backoff.",
		},
	)
	streamTransientDeferralsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_transient_deferrals_total",
			Help: "Total number of stream-message processing attempts deferred by in-memory transient backoff.",
		},
	)
	streamTerminalDropsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_terminal_drops_total",
			Help: "Total number of stream messages dropped as terminally invalid and acknowledged, labeled by reason.",
		},
		[]string{"reason"},
	)
	pelReclaimCyclesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_pel_reclaim_cycles_total",
			Help: "Total number of stale-PEL reclaim cycles by outcome.",
		},
		[]string{"outcome"},
	)
	pelReclaimedMessagesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_pel_reclaimed_messages_total",
			Help: "Total number of reclaimed pending stream messages processed via XAUTOCLAIM.",
		},
	)
	pelReclaimErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_pel_reclaim_errors_total",
			Help: "Total number of stale-PEL reclaim cycles that failed due to Redis reclaim errors.",
		},
	)
	streamTrimCyclesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_trim_cycles_total",
			Help: "Total number of main-stream trim cycles by outcome.",
		},
		[]string{"outcome"},
	)
	streamTrimmedEntriesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_stream_trimmed_entries_total",
			Help: "Total number of acknowledged main-stream entries trimmed from Redis.",
		},
	)
	endpointCacheHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_cache_hits_total",
			Help: "Total number of in-memory endpoint metadata cache hits in the stream processing path.",
		},
	)
	endpointCacheMissesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_endpoint_cache_misses_total",
			Help: "Total number of endpoint metadata cache misses in the stream processing path.",
		},
	)
)

type encryptedBlob struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type EventPayload struct {
	DeliveryID        string              `json:"delivery_id"`
	EventID           string              `json:"event_id,omitempty"`
	TargetID          string              `json:"target_id,omitempty"`
	Slug              string              `json:"slug"`
	HTTPMethod        string              `json:"http_method"`
	IsManual          bool                `json:"is_manual,omitempty"`
	Headers           map[string][]string `json:"headers,omitempty"`
	QueryParams       url.Values          `json:"query_params"`
	Payload           []byte              `json:"payload,omitempty"`
	HeadersEncrypted  *encryptedBlob      `json:"headers_encrypted,omitempty"`
	PayloadEncrypted  *encryptedBlob      `json:"payload_encrypted,omitempty"`
	EncryptionVersion  string            `json:"encryption_version,omitempty"`
	PayloadSize        int64             `json:"payload_size_bytes"`
	ReceivedAt         time.Time         `json:"received_at"`
	OutboundSigningKey string            `json:"-"`
	CustomHeaders      map[string]string `json:"-"`
	DeliveryTimeoutMs  int               `json:"-"`
}

type encryptedHeadersEnvelope struct {
	HookGuardEncrypted bool   `json:"hookguard_encrypted"`
	Version            string `json:"version"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

type decodedEvent struct {
	forwardHeaders    map[string][]string
	forwardPayload    []byte
	headersForDB      []byte
	payloadForDB      []byte
	payloadNonceForDB []byte
	encryptionVersion sql.NullString
}

type storedDispatchEvent struct {
	EventID                   string
	HTTPMethod                string
	HeadersJSON               []byte
	QueryParamsJSON           []byte
	Payload                   []byte
	PayloadNonce              []byte
	EncryptionVersion         sql.NullString
	PayloadSize               int64
	ReceivedAt                time.Time
	Slug                      string
	EndpointID                string
	TargetURL                 string
	CircuitBreakerThreshold   int
	CircuitBreakerOpenSeconds int
	EndpointFound             bool
	EndpointActive            bool
}

type retryDeliveryRow struct {
	DeliveryID                string
	EventID                   string
	RetryCount                int
	RetryLeaseID              string
	IsManual                  bool
	HTTPMethod                string
	HeadersJSON               []byte
	Payload                   []byte
	PayloadNonce              []byte
	EncryptionVersion         sql.NullString
	QueryParamsJSON           []byte
	ReceivedAt                time.Time
	Slug                      string
	TargetURL                 string
	EndpointID                string
	CircuitBreakerThreshold   int
	CircuitBreakerOpenSeconds int
}

type retryDispatchHint struct {
	endpointID     string
	pendingRetry   bool
	endpointActive bool
}

type endpointRateWindow struct {
	second int64
	count  int64
}

type endpointCacheEntry struct {
	endpointID                string
	targetURL                 string
	isActive                  bool
	circuitBreakerThreshold   int
	circuitBreakerOpenSeconds int
	expiresAt                 time.Time
}

type deliveryTarget struct {
	targetID  string
	targetURL string
	primary   bool
}

type endpointInflightEntry struct {
	slots    chan struct{}
	lastUsed time.Time
}

type dnsValidationCacheEntry struct {
	expiresAt time.Time
	errMsg    string
}

type streamFailureEntry struct {
	attempt     int
	nextAttempt time.Time
	expiresAt   time.Time
}

// hopByHopHeaders are headers that should not be forwarded to the target.
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Host":                true,
}

// blockedHostRegexp matches RFC-1918 172.16–172.31 ranges.
var blockedHostRegexp = regexp.MustCompile(`^172\.(1[6-9]|2\d|3[01])\.`)

// privateIPNets is precomputed once to keep SSRF IP checks cheap at high RPS.
var privateIPNets = mustParseCIDRs([]string{
	"0.0.0.0/8", // unspecified / this-network
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"198.18.0.0/15",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
})

func mustParseCIDRs(cidrs []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		out = append(out, network)
	}
	return out
}

func normalizeAllowlistedHost(host string) string {
	normalized := strings.ToLower(strings.TrimSpace(host))
	if normalized == "" {
		return ""
	}
	// Remove optional IPv6 literal brackets.
	normalized = strings.TrimPrefix(normalized, "[")
	normalized = strings.TrimSuffix(normalized, "]")
	if ip := net.ParseIP(normalized); ip != nil {
		return ip.String()
	}
	return normalized
}

func parseHostAllowlist(raw string) map[string]struct{} {
	allowlisted := make(map[string]struct{})
	for _, token := range strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', '\n', '\r', '\t', ' ':
			return true
		default:
			return false
		}
	}) {
		normalized := normalizeAllowlistedHost(token)
		if normalized == "" {
			continue
		}
		allowlisted[normalized] = struct{}{}
	}
	return allowlisted
}

func isHostAllowlisted(host string) bool {
	normalized := normalizeAllowlistedHost(host)
	if normalized == "" {
		return false
	}
	_, ok := ssrfAllowlistedHosts[normalized]
	return ok
}

// isBlockedHost returns true if hostname resolves to a private/internal address.
// This provides defence-in-depth: target_url values stored in the DB are
// validated on write, but this check guards against direct DB manipulation.
// It also handles literal IP addresses (including all standard formats) by
// running them through isPrivateIP when the hostname parses as a valid IP.
func isBlockedHost(hostname string) bool {
	return isBlockedHostFast(hostname)
}

// isPrivateIP returns true if the given IP string falls within any private,
// loopback, link-local, or CGNAT range.  It is used for DNS-based SSRF
// protection to block DNS-rebinding attacks where a public hostname resolves
// to an internal IP at request time.
func isPrivateIP(ip string) bool {
	return isPrivateIPFast(ip)
}

// dnsLookupFn resolves a hostname to its IP addresses.  Tests may replace
// this to simulate DNS responses without making real network calls.
var dnsLookupFn = func(hostname string) ([]string, error) {
	return net.LookupHost(hostname)
}

func validateTargetHostnameDNS(hostname string, deliveryID string) error {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if hostname == "" {
		return errors.New("target URL hostname is empty")
	}
	if isHostAllowlisted(hostname) {
		return nil
	}
	// Literal IPs are already validated by blockedHostFn/isPrivateIP path.
	if net.ParseIP(hostname) != nil {
		return nil
	}

	now := time.Now().UTC()
	if cachedErr, ok := getCachedDNSValidation(hostname, now); ok {
		dnsValidationCacheHitsTotal.Inc()
		if cachedErr != "" {
			return errors.New(cachedErr)
		}
		return nil
	}
	dnsValidationCacheMissesTotal.Inc()

	addrs, err := dnsLookupFn(hostname)
	if err != nil {
		errMsg := fmt.Sprintf("DNS resolution failed: %v", err)
		cacheDNSValidation(hostname, errMsg, dnsValidationDenyTTL, now)
		return errors.New(errMsg)
	}
	if len(addrs) == 0 {
		errMsg := "DNS resolution returned no addresses"
		cacheDNSValidation(hostname, errMsg, dnsValidationDenyTTL, now)
		return errors.New(errMsg)
	}
	for _, addr := range addrs {
		if isPrivateIP(addr) {
			errMsg := "target URL resolves to a private/internal IP address (DNS rebinding blocked)"
			slog.Warn("SSRF DNS rebinding blocked", "delivery_id", deliveryID, "host", hostname, "resolved_ip", addr)
			cacheDNSValidation(hostname, errMsg, dnsValidationDenyTTL, now)
			return errors.New(errMsg)
		}
	}

	cacheDNSValidation(hostname, "", dnsValidationAllowTTL, now)
	return nil
}

func getCachedDNSValidation(hostname string, now time.Time) (string, bool) {
	dnsValidationMu.RLock()
	entry, ok := dnsValidationCache[hostname]
	dnsValidationMu.RUnlock()
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		dnsValidationMu.Lock()
		if cur, exists := dnsValidationCache[hostname]; exists && now.After(cur.expiresAt) {
			delete(dnsValidationCache, hostname)
		}
		dnsValidationMu.Unlock()
		return "", false
	}
	return entry.errMsg, true
}

func cacheDNSValidation(hostname string, errMsg string, ttl time.Duration, now time.Time) {
	dnsValidationMu.Lock()
	defer dnsValidationMu.Unlock()

	if now.Sub(dnsValidationLastGC) >= time.Minute || len(dnsValidationCache) >= dnsValidationCacheMaxEntries {
		for key, entry := range dnsValidationCache {
			if now.After(entry.expiresAt) {
				delete(dnsValidationCache, key)
			}
		}
		dnsValidationLastGC = now
		if len(dnsValidationCache) >= dnsValidationCacheMaxEntries {
			for key := range dnsValidationCache {
				delete(dnsValidationCache, key)
				break
			}
		}
	}

	dnsValidationCache[hostname] = dnsValidationCacheEntry{
		expiresAt: now.Add(ttl),
		errMsg:    errMsg,
	}
}

type dialContextFn func(ctx context.Context, network, addr string) (net.Conn, error)

// dialValidatedAddress resolves hostnames via dnsLookupFn, blocks private
// targets, and dials validated IPs directly to prevent DNS rebinding TOCTOU.
// When multiple public IPs are returned, it tries them sequentially so one
// unhealthy edge node does not immediately fail the whole delivery attempt.
func dialValidatedAddress(ctx context.Context, network, addr string, dialFn dialContextFn) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return dialFn(ctx, network, addr)
	}
	allowlisted := isHostAllowlisted(host)

	if ip := net.ParseIP(host); ip != nil {
		if !allowlisted && isPrivateIP(ip.String()) {
			return nil, fmt.Errorf("SSRF blocked: connection to private IP %s", host)
		}
		return dialFn(ctx, network, addr)
	}

	addrs, lookupErr := dnsLookupFn(host)
	if lookupErr != nil {
		return nil, fmt.Errorf("DNS resolution failed for %s: %w", host, lookupErr)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", host)
	}
	for _, a := range addrs {
		if !allowlisted && isPrivateIP(a) {
			return nil, fmt.Errorf("SSRF blocked: %s resolves to private IP %s", host, a)
		}
	}

	var lastErr error
	for _, a := range addrs {
		candidateAddr := net.JoinHostPort(a, port)
		conn, dialErr := dialFn(ctx, network, candidateAddr)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, fmt.Errorf("all resolved addresses failed for %s: %w", host, lastErr)
	}
	return nil, fmt.Errorf("all resolved addresses failed for %s", host)
}

func getCachedEndpoint(slug string, now time.Time) (endpointCacheEntry, bool) {
	if endpointCacheTTL <= 0 || endpointCacheMaxEntries <= 0 || slug == "" {
		return endpointCacheEntry{}, false
	}

	endpointCacheMu.RLock()
	entry, ok := endpointCache[slug]
	endpointCacheMu.RUnlock()
	if !ok {
		return endpointCacheEntry{}, false
	}
	if now.After(entry.expiresAt) {
		endpointCacheMu.Lock()
		if cur, exists := endpointCache[slug]; exists && now.After(cur.expiresAt) {
			delete(endpointCache, slug)
		}
		endpointCacheMu.Unlock()
		return endpointCacheEntry{}, false
	}
	return entry, true
}

func setCachedEndpoint(slug string, entry endpointCacheEntry, now time.Time) {
	if endpointCacheTTL <= 0 || endpointCacheMaxEntries <= 0 || slug == "" {
		return
	}

	endpointCacheMu.Lock()
	defer endpointCacheMu.Unlock()

	if now.Sub(endpointCacheLastGC) >= time.Minute || len(endpointCache) >= endpointCacheMaxEntries {
		for key, cached := range endpointCache {
			if now.After(cached.expiresAt) {
				delete(endpointCache, key)
			}
		}
		endpointCacheLastGC = now
	}
	if len(endpointCache) >= endpointCacheMaxEntries {
		for key := range endpointCache {
			delete(endpointCache, key)
			break
		}
	}

	entry.expiresAt = now.Add(endpointCacheTTL)
	endpointCache[slug] = entry
}

func resolveEndpointBySlug(ctx context.Context, slug string) (
	endpointID string,
	targetURL string,
	endpointActive bool,
	circuitBreakerThreshold int,
	circuitBreakerOpenSeconds int,
	endpointFound bool,
	err error,
) {
	now := time.Now().UTC()
	if cached, ok := getCachedEndpoint(slug, now); ok {
		endpointCacheHitsTotal.Inc()
		return cached.endpointID, cached.targetURL, cached.isActive, cached.circuitBreakerThreshold, cached.circuitBreakerOpenSeconds, true, nil
	}
	endpointCacheMissesTotal.Inc()

	err = db.QueryRowContext(ctx, `
		SELECT id,
		       target_url,
		       is_active,
		       COALESCE(delivery_circuit_breaker_threshold, $2),
		       COALESCE(delivery_circuit_breaker_open_seconds, $3)
		FROM endpoints
		WHERE slug = $1
	`, slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).Scan(
		&endpointID,
		&targetURL,
		&endpointActive,
		&circuitBreakerThreshold,
		&circuitBreakerOpenSeconds,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Do not negative-cache misses: stale "not found" values can cause
			// false terminal failures right after endpoint creation.
			return "", "", false, 0, 0, false, nil
		}
		return "", "", false, 0, 0, false, err
	}

	setCachedEndpoint(slug, endpointCacheEntry{
		endpointID:                endpointID,
		targetURL:                 targetURL,
		isActive:                  endpointActive,
		circuitBreakerThreshold:   circuitBreakerThreshold,
		circuitBreakerOpenSeconds: circuitBreakerOpenSeconds,
	}, now)

	return endpointID, targetURL, endpointActive, circuitBreakerThreshold, circuitBreakerOpenSeconds, true, nil
}

func deriveFanoutDeliveryID(rootDeliveryID string, targetID string) string {
	root := strings.TrimSpace(rootDeliveryID)
	target := strings.TrimSpace(targetID)
	if root == "" || target == "" {
		return root
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(root+":"+target)).String()
}

func loadEndpointFanoutTargets(ctx context.Context, endpointID string, primaryTargetURL string) []deliveryTarget {
	targets := []deliveryTarget{
		{
			targetID:  "",
			targetURL: strings.TrimSpace(primaryTargetURL),
			primary:   true,
		},
	}

	id := strings.TrimSpace(endpointID)
	if id == "" || db == nil {
		return targets
	}

	now := time.Now().UTC()
	if cachedExtra, ok := getCachedFanoutTargets(id, now); ok {
		if len(cachedExtra) == 0 {
			return targets
		}
		primaryURL := strings.TrimSpace(primaryTargetURL)
		for _, extra := range cachedExtra {
			if extra.targetURL != "" && extra.targetURL != primaryURL {
				targets = append(targets, extra)
			}
		}
		return targets
	}

	rows, err := db.QueryContext(ctx, `
		SELECT id::text, target_url
		FROM endpoint_targets
		WHERE endpoint_id = $1::uuid
		  AND is_active = TRUE
		ORDER BY created_at ASC, id ASC
	`, id)
	if err != nil {
		slog.Warn("Failed to load fanout targets; falling back to primary target only", "endpoint_id", id, "error", err)
		return targets
	}
	defer rows.Close()

	seenURLs := map[string]struct{}{}
	primaryURL := strings.TrimSpace(primaryTargetURL)
	if primaryURL != "" {
		seenURLs[primaryURL] = struct{}{}
	}
	var extraTargets []deliveryTarget

	for rows.Next() {
		var targetID string
		var targetURL string
		if scanErr := rows.Scan(&targetID, &targetURL); scanErr != nil {
			slog.Warn("Failed to scan fanout target row; skipping", "endpoint_id", id, "error", scanErr)
			continue
		}
		targetID = strings.TrimSpace(targetID)
		targetURL = strings.TrimSpace(targetURL)
		if targetID == "" || targetURL == "" {
			continue
		}
		if _, exists := seenURLs[targetURL]; exists {
			continue
		}
		seenURLs[targetURL] = struct{}{}
		item := deliveryTarget{
			targetID:  targetID,
			targetURL: targetURL,
			primary:   false,
		}
		extraTargets = append(extraTargets, item)
		targets = append(targets, item)
	}
	if err := rows.Err(); err != nil {
		slog.Warn("Fanout targets iteration failed; using successfully scanned subset", "endpoint_id", id, "error", err)
	} else {
		setCachedFanoutTargets(id, extraTargets, now)
	}

	return targets
}

func filterTargetsForQueuedTargetID(targets []deliveryTarget, queuedTargetID string) []deliveryTarget {
	targetID := strings.TrimSpace(queuedTargetID)
	if targetID == "" {
		return targets
	}
	for i := range targets {
		if targets[i].targetID == targetID {
			return []deliveryTarget{targets[i]}
		}
	}
	return nil
}

func bindDeliveryTargetForRetry(ctx context.Context, deliveryID string, eventID string, targetID string, targetURL string) {
	normalizedDeliveryID := strings.TrimSpace(deliveryID)
	if normalizedDeliveryID == "" {
		return
	}
	normalizedTargetURL := strings.TrimSpace(targetURL)
	if normalizedTargetURL == "" {
		return
	}
	targetID = strings.TrimSpace(targetID)
	if targetID != "" {
		if _, err := uuid.Parse(targetID); err != nil {
			slog.Warn("Skipping binding delivery target due to invalid target id", "delivery_id", normalizedDeliveryID, "target_id", targetID, "error", err)
			return
		}
	}

	if _, err := db.ExecContext(ctx, `
		UPDATE deliveries
		SET target_id = CASE WHEN $3::text = '' THEN NULL ELSE $3::uuid END,
		    target_url = $4
		WHERE id = $1
		  AND event_id = $2
		  AND (target_url IS NULL OR target_url = '')
	`, normalizedDeliveryID, strings.TrimSpace(eventID), targetID, normalizedTargetURL); err != nil {
		slog.Warn("Failed to bind delivery target metadata", "delivery_id", normalizedDeliveryID, "target_id", targetID, "error", err)
	}
}

func initServices() {
	// Structured JSON logging and Prometheus metrics registration.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	prometheus.MustRegister(
		deliveriesTotal,
		forwardDuration,
		retryQueueDepth,
		dlqDepth,
		dlqWriteFailuresTotal,
		mainStreamDepth,
		streamGroupPending,
		streamGroupLag,
		endpointInflightGauge,
		retryClaimsRecoveredTotal,
		retryNonClaimableRequeuesTotal,
		retryEndpointFairnessDeferralsTotal,
		retryDueCandidatesTotal,
		retryDueClaimedTotal,
		retryDueClaimConflictsTotal,
		dnsValidationCacheHitsTotal,
		dnsValidationCacheMissesTotal,
		endpointThrottleFallbackTotal,
		endpointLocalLimiterOverflowTotal,
		endpointGlobalInflightFallbackTotal,
		endpointCircuitBreakerOpenTotal,
		endpointCircuitBreakerTripsTotal,
		endpointCircuitBreakerFallbackTotal,
		streamBackpressureDeferralsTotal,
		streamAckFailuresTotal,
		streamAckFailureCacheHitsTotal,
		streamTransientFailuresTotal,
		streamTransientDeferralsTotal,
		streamTerminalDropsTotal,
		pelReclaimCyclesTotal,
		pelReclaimedMessagesTotal,
		pelReclaimErrorsTotal,
		streamTrimCyclesTotal,
		streamTrimmedEntriesTotal,
		endpointCacheHitsTotal,
		endpointCacheMissesTotal,
		forwarderAlertsTotal,
	)
	endpointRPSLimit = parsePositiveIntEnv("FORWARDER_ENDPOINT_RPS", endpointRPSDefault)
	endpointInflightLimit = parsePositiveIntEnv("FORWARDER_ENDPOINT_MAX_INFLIGHT", endpointInflightDefault)
	endpointGlobalInflight = parseNonNegativeIntEnv("FORWARDER_ENDPOINT_GLOBAL_MAX_INFLIGHT", endpointGlobalInflightDefault)
	maxRetries = parseNonNegativeIntEnv("FORWARDER_MAX_RETRIES", maxRetriesDefault)
	if maxRetries > 50 {
		slog.Warn("FORWARDER_MAX_RETRIES too high; clamping", "configured", maxRetries, "clamped", 50)
		maxRetries = 50
	}
	retryBaseDelaySec := parsePositiveIntEnv("FORWARDER_RETRY_BASE_DELAY_SEC", int(retryBaseDelayDefault/time.Second))
	if retryBaseDelaySec > 3600 {
		slog.Warn("FORWARDER_RETRY_BASE_DELAY_SEC too high; clamping", "configured_sec", retryBaseDelaySec, "clamped_sec", 3600)
		retryBaseDelaySec = 3600
	}
	retryBaseDelay = time.Duration(retryBaseDelaySec) * time.Second
	retryJitterPercent = parseNonNegativeIntEnv("FORWARDER_RETRY_JITTER_PERCENT", retryJitterPercentDefault)
	if retryJitterPercent > 90 {
		slog.Warn("FORWARDER_RETRY_JITTER_PERCENT too high; clamping", "configured", retryJitterPercent, "clamped", 90)
		retryJitterPercent = 90
	}
	ssrfAllowlistedHosts = parseHostAllowlist(os.Getenv("FORWARDER_SSRF_ALLOWLIST_HOSTS"))
	streamAcquireTimeoutMs := parseNonNegativeIntEnv("FORWARDER_STREAM_ENDPOINT_ACQUIRE_TIMEOUT_MS", int(streamEndpointAcquireTimeoutDefault.Milliseconds()))
	if streamAcquireTimeoutMs < 50 {
		slog.Warn("FORWARDER_STREAM_ENDPOINT_ACQUIRE_TIMEOUT_MS too low; clamping", "configured_ms", streamAcquireTimeoutMs, "clamped_ms", 50)
		streamAcquireTimeoutMs = 50
	}
	streamEndpointAcquireTO = time.Duration(streamAcquireTimeoutMs) * time.Millisecond
	streamBackpressureDelayMs := parseNonNegativeIntEnv("FORWARDER_STREAM_BACKPRESSURE_RETRY_DELAY_MS", int(streamBackpressureRetryDelayDefault.Milliseconds()))
	if streamBackpressureDelayMs < 100 {
		slog.Warn("FORWARDER_STREAM_BACKPRESSURE_RETRY_DELAY_MS too low; clamping", "configured_ms", streamBackpressureDelayMs, "clamped_ms", 100)
		streamBackpressureDelayMs = 100
	}
	streamBackpressureDelay = time.Duration(streamBackpressureDelayMs) * time.Millisecond
	streamTransientBackoffBaseMs := parseNonNegativeIntEnv("FORWARDER_STREAM_TRANSIENT_BACKOFF_BASE_MS", int(streamTransientBackoffBaseDefault.Milliseconds()))
	if streamTransientBackoffBaseMs < 25 {
		slog.Warn("FORWARDER_STREAM_TRANSIENT_BACKOFF_BASE_MS too low; clamping", "configured_ms", streamTransientBackoffBaseMs, "clamped_ms", 25)
		streamTransientBackoffBaseMs = 25
	}
	streamTransientBackoffBase = time.Duration(streamTransientBackoffBaseMs) * time.Millisecond
	streamTransientBackoffMaxMs := parsePositiveIntEnv("FORWARDER_STREAM_TRANSIENT_BACKOFF_MAX_MS", int(streamTransientBackoffMaxDefault.Milliseconds()))
	if streamTransientBackoffMaxMs < streamTransientBackoffBaseMs {
		slog.Warn("FORWARDER_STREAM_TRANSIENT_BACKOFF_MAX_MS below base; clamping to base",
			"configured_ms", streamTransientBackoffMaxMs,
			"base_ms", streamTransientBackoffBaseMs,
		)
		streamTransientBackoffMaxMs = streamTransientBackoffBaseMs
	}
	streamTransientBackoffMax = time.Duration(streamTransientBackoffMaxMs) * time.Millisecond
	streamTransientBackoffJ = parseNonNegativeIntEnv("FORWARDER_STREAM_TRANSIENT_BACKOFF_JITTER_PERCENT", streamTransientBackoffJitterPercentDefault)
	if streamTransientBackoffJ > 90 {
		slog.Warn("FORWARDER_STREAM_TRANSIENT_BACKOFF_JITTER_PERCENT too high; clamping", "configured", streamTransientBackoffJ, "clamped", 90)
		streamTransientBackoffJ = 90
	}
	encryptionKeyRetryDelaySec := parseNonNegativeIntEnv("FORWARDER_ENCRYPTION_KEY_RETRY_DELAY_SEC", int(encryptionKeyUnavailableRetryDelayDefault/time.Second))
	if encryptionKeyRetryDelaySec < 30 {
		slog.Warn("FORWARDER_ENCRYPTION_KEY_RETRY_DELAY_SEC too low; clamping", "configured_sec", encryptionKeyRetryDelaySec, "clamped_sec", 30)
		encryptionKeyRetryDelaySec = 30
	}
	encryptionKeyRetryDelay = time.Duration(encryptionKeyRetryDelaySec) * time.Second
	inactiveEndpointRetryDelaySec := parseNonNegativeIntEnv("FORWARDER_INACTIVE_ENDPOINT_REQUEUE_DELAY_SEC", int(inactiveEndpointRetryRequeueDelayDefault/time.Second))
	if inactiveEndpointRetryDelaySec < 30 {
		slog.Warn("FORWARDER_INACTIVE_ENDPOINT_REQUEUE_DELAY_SEC too low; clamping", "configured_sec", inactiveEndpointRetryDelaySec, "clamped_sec", 30)
		inactiveEndpointRetryDelaySec = 30
	}
	inactiveEndpointRequeue = time.Duration(inactiveEndpointRetryDelaySec) * time.Second
	inactiveEndpointRequeueJ = parseNonNegativeIntEnv("FORWARDER_INACTIVE_ENDPOINT_REQUEUE_JITTER_PERCENT", inactiveEndpointRetryRequeueJitterPercentDefault)
	if inactiveEndpointRequeueJ > 90 {
		slog.Warn("FORWARDER_INACTIVE_ENDPOINT_REQUEUE_JITTER_PERCENT too high; clamping", "configured", inactiveEndpointRequeueJ, "clamped", 90)
		inactiveEndpointRequeueJ = 90
	}
	globalLeaseMs := parseNonNegativeIntEnv("FORWARDER_ENDPOINT_GLOBAL_INFLIGHT_LEASE_MS", int(endpointGlobalInflightLeaseDefault.Milliseconds()))
	minLeaseMs := int((outboundRequestTimeout + endpointGlobalInflightLeaseSafetyMargin).Milliseconds())
	if globalLeaseMs < minLeaseMs {
		slog.Warn("FORWARDER_ENDPOINT_GLOBAL_INFLIGHT_LEASE_MS is below safe minimum; clamping",
			"configured_ms", globalLeaseMs,
			"minimum_ms", minLeaseMs,
		)
		globalLeaseMs = minLeaseMs
	}
	endpointGlobalLease = time.Duration(globalLeaseMs) * time.Millisecond
	retryDrainWindowFactor = parsePositiveIntEnv("FORWARDER_RETRY_DRAIN_WINDOW_FACTOR", retryDrainWindowFactorDefault)
	if retryDrainWindowFactor > 20 {
		slog.Warn("FORWARDER_RETRY_DRAIN_WINDOW_FACTOR too high; clamping", "configured", retryDrainWindowFactor, "clamped", 20)
		retryDrainWindowFactor = 20
	}
	retryReconcileLookaheadSec := parsePositiveIntEnv("FORWARDER_RETRY_RECONCILE_LOOKAHEAD_SEC", int(retryReconcileLookaheadDefault/time.Second))
	if retryReconcileLookaheadSec < 60 {
		slog.Warn("FORWARDER_RETRY_RECONCILE_LOOKAHEAD_SEC too low; clamping", "configured_sec", retryReconcileLookaheadSec, "clamped_sec", 60)
		retryReconcileLookaheadSec = 60
	}
	retryReconcileLookahead = time.Duration(retryReconcileLookaheadSec) * time.Second
	retryRecoveryBatchSize = parsePositiveIntEnv("FORWARDER_RETRY_RECOVERY_BATCH_SIZE", retryRecoveryBatchSizeDefault)
	if retryRecoveryBatchSize > 5000 {
		slog.Warn("FORWARDER_RETRY_RECOVERY_BATCH_SIZE too high; clamping", "configured", retryRecoveryBatchSize, "clamped", 5000)
		retryRecoveryBatchSize = 5000
	}
	retryRecoveryMaxBatches = parsePositiveIntEnv("FORWARDER_RETRY_RECOVERY_MAX_BATCHES", retryRecoveryMaxBatchesDefault)
	if retryRecoveryMaxBatches > 200 {
		slog.Warn("FORWARDER_RETRY_RECOVERY_MAX_BATCHES too high; clamping", "configured", retryRecoveryMaxBatches, "clamped", 200)
		retryRecoveryMaxBatches = 200
	}
	retryRecoveryJitterMs = parseNonNegativeIntEnv("FORWARDER_RETRY_RECOVERY_JITTER_MS", retryRecoveryJitterMsDefault)
	if retryRecoveryJitterMs > 60000 {
		slog.Warn("FORWARDER_RETRY_RECOVERY_JITTER_MS too high; clamping", "configured_ms", retryRecoveryJitterMs, "clamped_ms", 60000)
		retryRecoveryJitterMs = 60000
	}
	periodicLoopJitterPercent = parseNonNegativeIntEnv("FORWARDER_PERIODIC_LOOP_JITTER_PERCENT", periodicLoopJitterPercentDefault)
	if periodicLoopJitterPercent > 90 {
		slog.Warn("FORWARDER_PERIODIC_LOOP_JITTER_PERCENT too high; clamping", "configured", periodicLoopJitterPercent, "clamped", 90)
		periodicLoopJitterPercent = 90
	}
	retryClaimConflictBackoffMs := parseNonNegativeIntEnv("FORWARDER_RETRY_CLAIM_CONFLICT_BACKOFF_MS", int(retryClaimConflictBackoffDefault.Milliseconds()))
	if retryClaimConflictBackoffMs > 0 && retryClaimConflictBackoffMs < 5 {
		slog.Warn("FORWARDER_RETRY_CLAIM_CONFLICT_BACKOFF_MS too low; clamping", "configured_ms", retryClaimConflictBackoffMs, "clamped_ms", 5)
		retryClaimConflictBackoffMs = 5
	}
	if retryClaimConflictBackoffMs > 1000 {
		slog.Warn("FORWARDER_RETRY_CLAIM_CONFLICT_BACKOFF_MS too high; clamping", "configured_ms", retryClaimConflictBackoffMs, "clamped_ms", 1000)
		retryClaimConflictBackoffMs = 1000
	}
	retryClaimConflictBackoff = time.Duration(retryClaimConflictBackoffMs) * time.Millisecond
	retryEndpointMaxInflight = parseNonNegativeIntEnv("FORWARDER_RETRY_ENDPOINT_MAX_INFLIGHT", retryEndpointMaxInflightDefault)
	retryEndpointFairnessDelayMs := parseNonNegativeIntEnv("FORWARDER_RETRY_ENDPOINT_FAIRNESS_DELAY_MS", int(retryEndpointFairnessDelayDefault.Milliseconds()))
	if retryEndpointFairnessDelayMs > 0 && retryEndpointFairnessDelayMs < 100 {
		slog.Warn("FORWARDER_RETRY_ENDPOINT_FAIRNESS_DELAY_MS too low; clamping", "configured_ms", retryEndpointFairnessDelayMs, "clamped_ms", 100)
		retryEndpointFairnessDelayMs = 100
	}
	retryEndpointFairnessDly = time.Duration(retryEndpointFairnessDelayMs) * time.Millisecond
	endpointLocalRateMaxKeys = parsePositiveIntEnv("FORWARDER_LOCAL_LIMITER_MAX_KEYS", endpointLocalRateMaxEntriesDefault)
	endpointCacheTTLms := parseNonNegativeIntEnv("FORWARDER_ENDPOINT_CACHE_TTL_MS", int(endpointCacheTTLDefault.Milliseconds()))
	if endpointCacheTTLms > 0 && endpointCacheTTLms < 50 {
		slog.Warn("FORWARDER_ENDPOINT_CACHE_TTL_MS too low; clamping", "configured_ms", endpointCacheTTLms, "clamped_ms", 50)
		endpointCacheTTLms = 50
	}
	endpointCacheTTL = time.Duration(endpointCacheTTLms) * time.Millisecond
	endpointCacheMaxEntries = parseNonNegativeIntEnv("FORWARDER_ENDPOINT_CACHE_MAX_ENTRIES", endpointCacheMaxEntriesDefault)
	streamConcurrency = parsePositiveIntEnv("FORWARDER_STREAM_CONCURRENCY", streamConcurrencyDefault)
	pelReclaimBatchSize = parsePositiveIntEnv("FORWARDER_PEL_RECLAIM_BATCH_SIZE", pelReclaimBatchSizeDefault)
	if pelReclaimBatchSize > 1000 {
		slog.Warn("FORWARDER_PEL_RECLAIM_BATCH_SIZE too high; clamping", "configured", pelReclaimBatchSize, "clamped", 1000)
		pelReclaimBatchSize = 1000
	}
	pelReclaimMaxPerCycle = parsePositiveIntEnv("FORWARDER_PEL_RECLAIM_MAX_PER_CYCLE", pelReclaimMaxPerCycleDefault)
	if pelReclaimMaxPerCycle > 50000 {
		slog.Warn("FORWARDER_PEL_RECLAIM_MAX_PER_CYCLE too high; clamping", "configured", pelReclaimMaxPerCycle, "clamped", 50000)
		pelReclaimMaxPerCycle = 50000
	}
	if pelReclaimMaxPerCycle < pelReclaimBatchSize {
		slog.Warn("FORWARDER_PEL_RECLAIM_MAX_PER_CYCLE below batch size; clamping to batch size",
			"configured_max", pelReclaimMaxPerCycle,
			"batch_size", pelReclaimBatchSize,
		)
		pelReclaimMaxPerCycle = pelReclaimBatchSize
	}
	pelReclaimRedisTimeoutMs := parsePositiveIntEnv("FORWARDER_PEL_RECLAIM_REDIS_TIMEOUT_MS", int(pelReclaimRedisTimeoutDefault.Milliseconds()))
	if pelReclaimRedisTimeoutMs < 200 {
		slog.Warn("FORWARDER_PEL_RECLAIM_REDIS_TIMEOUT_MS too low; clamping", "configured_ms", pelReclaimRedisTimeoutMs, "clamped_ms", 200)
		pelReclaimRedisTimeoutMs = 200
	}
	if pelReclaimRedisTimeoutMs > 30000 {
		slog.Warn("FORWARDER_PEL_RECLAIM_REDIS_TIMEOUT_MS too high; clamping", "configured_ms", pelReclaimRedisTimeoutMs, "clamped_ms", 30000)
		pelReclaimRedisTimeoutMs = 30000
	}
	pelReclaimRedisTimeout = time.Duration(pelReclaimRedisTimeoutMs) * time.Millisecond
	pelReclaimIntervalSec := parsePositiveIntEnv("FORWARDER_PEL_RECLAIM_INTERVAL_SEC", int(pelReclaimIntervalDefault/time.Second))
	if pelReclaimIntervalSec < 5 {
		slog.Warn("FORWARDER_PEL_RECLAIM_INTERVAL_SEC too low; clamping", "configured_sec", pelReclaimIntervalSec, "clamped_sec", 5)
		pelReclaimIntervalSec = 5
	}
	pelReclaimInterval = time.Duration(pelReclaimIntervalSec) * time.Second
	streamTrimRetentionSec := parseNonNegativeIntEnv("FORWARDER_STREAM_RETENTION_SEC", int(streamTrimRetentionDefault/time.Second))
	if streamTrimRetentionSec > 0 && streamTrimRetentionSec < 60 {
		slog.Warn("FORWARDER_STREAM_RETENTION_SEC too low; clamping", "configured_sec", streamTrimRetentionSec, "clamped_sec", 60)
		streamTrimRetentionSec = 60
	}
	streamTrimRetention = time.Duration(streamTrimRetentionSec) * time.Second
	streamTrimIntervalSec := parsePositiveIntEnv("FORWARDER_STREAM_TRIM_INTERVAL_SEC", int(streamTrimIntervalDefault/time.Second))
	if streamTrimIntervalSec < 5 {
		slog.Warn("FORWARDER_STREAM_TRIM_INTERVAL_SEC too low; clamping", "configured_sec", streamTrimIntervalSec, "clamped_sec", 5)
		streamTrimIntervalSec = 5
	}
	streamTrimInterval = time.Duration(streamTrimIntervalSec) * time.Second
	streamTrimMaxPerCycle = parsePositiveIntEnv("FORWARDER_STREAM_TRIM_MAX_PER_CYCLE", streamTrimMaxPerCycleDefault)
	if streamTrimMaxPerCycle > 50000 {
		slog.Warn("FORWARDER_STREAM_TRIM_MAX_PER_CYCLE too high; clamping", "configured", streamTrimMaxPerCycle, "clamped", 50000)
		streamTrimMaxPerCycle = 50000
	}
	streamTrimRedisTimeoutMs := parsePositiveIntEnv("FORWARDER_STREAM_TRIM_REDIS_TIMEOUT_MS", int(streamTrimRedisTimeoutDefault.Milliseconds()))
	if streamTrimRedisTimeoutMs < 200 {
		slog.Warn("FORWARDER_STREAM_TRIM_REDIS_TIMEOUT_MS too low; clamping", "configured_ms", streamTrimRedisTimeoutMs, "clamped_ms", 200)
		streamTrimRedisTimeoutMs = 200
	}
	if streamTrimRedisTimeoutMs > 30000 {
		slog.Warn("FORWARDER_STREAM_TRIM_REDIS_TIMEOUT_MS too high; clamping", "configured_ms", streamTrimRedisTimeoutMs, "clamped_ms", 30000)
		streamTrimRedisTimeoutMs = 30000
	}
	streamTrimRedisTimeout = time.Duration(streamTrimRedisTimeoutMs) * time.Millisecond
	slog.Info("Forwarder endpoint inflight limits configured",
		"local_per_worker", endpointInflightLimit,
		"global_cluster", endpointGlobalInflight,
		"global_lease_ms", endpointGlobalLease.Milliseconds(),
	)
	slog.Info("Forwarder retry fairness configured",
		"retry_drain_window_factor", retryDrainWindowFactor,
		"retry_reconcile_lookahead_sec", int(retryReconcileLookahead/time.Second),
		"retry_claim_conflict_backoff_ms", retryClaimConflictBackoff.Milliseconds(),
		"retry_endpoint_max_inflight", retryEndpointMaxInflight,
		"retry_endpoint_fairness_delay_ms", retryEndpointFairnessDly.Milliseconds(),
	)
	slog.Info("Forwarder stale retry-claim recovery configured",
		"batch_size", retryRecoveryBatchSize,
		"max_batches", retryRecoveryMaxBatches,
		"jitter_ms", retryRecoveryJitterMs,
	)
	slog.Info("Forwarder endpoint metadata cache configured",
		"enabled", endpointCacheTTL > 0 && endpointCacheMaxEntries > 0,
		"ttl_ms", endpointCacheTTL.Milliseconds(),
		"max_entries", endpointCacheMaxEntries,
	)
	slog.Info("Forwarder stream backpressure deferral configured",
		"acquire_timeout_ms", streamEndpointAcquireTO.Milliseconds(),
		"retry_delay_ms", streamBackpressureDelay.Milliseconds(),
	)
	slog.Info("Forwarder stream transient-failure backoff configured",
		"base_ms", streamTransientBackoffBase.Milliseconds(),
		"max_ms", streamTransientBackoffMax.Milliseconds(),
		"jitter_percent", streamTransientBackoffJ,
	)
	slog.Info("Forwarder stale PEL reclaim configured",
		"interval_sec", int(pelReclaimInterval/time.Second),
		"batch_size", pelReclaimBatchSize,
		"max_per_cycle", pelReclaimMaxPerCycle,
		"redis_timeout_ms", pelReclaimRedisTimeout.Milliseconds(),
	)
	slog.Info("Forwarder stream trim configured",
		"enabled", streamTrimRetention > 0,
		"retention_sec", int(streamTrimRetention/time.Second),
		"interval_sec", int(streamTrimInterval/time.Second),
		"max_per_cycle", streamTrimMaxPerCycle,
		"redis_timeout_ms", streamTrimRedisTimeout.Milliseconds(),
	)
	slog.Info("Forwarder periodic loop jitter configured", "percent", periodicLoopJitterPercent)
	slog.Info("Forwarder retry policy configured",
		"max_retries", maxRetries,
		"base_delay_sec", int(retryBaseDelay/time.Second),
		"jitter_percent", retryJitterPercent,
	)
	slog.Info("Forwarder encryption-key-missing retry cadence configured", "delay_sec", encryptionKeyRetryDelay.Seconds())
	slog.Info("Forwarder non-claimable retry requeue cadence configured", "delay_sec", inactiveEndpointRequeue.Seconds(), "jitter_percent", inactiveEndpointRequeueJ)
	slog.Info("Forwarder SSRF hostname allowlist configured", "entries", len(ssrfAllowlistedHosts))
	encryptionKey = loadEncryptionKey()
	if len(encryptionKey) == 0 {
		slog.Warn("HOOKGUARD_ENCRYPTION_KEY is not set; plaintext events can be processed, encrypted events will be retried")
	}

	// Redis Init — supports both host:port and redis:// URL formats
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		redisURL = "localhost:6379"
	}

	var redisOpts *redis.Options
	if strings.HasPrefix(redisURL, "redis://") || strings.HasPrefix(redisURL, "rediss://") {
		var err error
		redisOpts, err = redis.ParseURL(redisURL)
		if err != nil {
			slog.Error("Failed to parse REDIS_URL", "error", err)
			os.Exit(1)
		}
	} else {
		redisOpts = &redis.Options{Addr: redisURL}
	}
	redisOpts.PoolSize = parsePositiveIntEnv("FORWARDER_REDIS_POOL_SIZE", 64)
	redisOpts.MinIdleConns = min(16, redisOpts.PoolSize)
	redisOpts.ReadTimeout = 3 * time.Second
	redisOpts.WriteTimeout = 3 * time.Second

	redisClient = redis.NewClient(redisOpts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := redisClient.Ping(ctx).Result(); err != nil {
		slog.Warn("Redis ping warning", "error", err)
	}

	// Create Consumer Group from stream start so existing entries are never skipped.
	err := redisClient.XGroupCreateMkStream(context.Background(), streamName, forwarderGroup, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		slog.Error("Error creating consumer group", "error", err)
	}

	// DB Init
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		slog.Error("DATABASE_URL environment variable is required")
		os.Exit(1)
	}
	var dbErr error
	db, dbErr = sql.Open("postgres", dbURL)
	if dbErr != nil {
		slog.Error("Failed to open DB", "error", dbErr)
		os.Exit(1)
	}

	// Configure connection pool to prevent exhaustion under high concurrency
	dbMaxOpen := parsePositiveIntEnv("FORWARDER_DB_MAX_OPEN_CONNS", 50)
	dbMaxIdle := parsePositiveIntEnv("FORWARDER_DB_MAX_IDLE_CONNS", 25)
	if dbMaxIdle > dbMaxOpen {
		dbMaxIdle = dbMaxOpen
	}
	db.SetMaxOpenConns(dbMaxOpen)
	db.SetMaxIdleConns(dbMaxIdle)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		slog.Warn("DB ping warning", "error", err)
	}
	schemaCtx, schemaCancel := context.WithTimeout(context.Background(), 10*time.Second)
	payloadPartitionsEnabled = ensurePayloadPartitioningSchema(schemaCtx)
	schemaCancel()
	slog.Info("Payload partitioning mode", "enabled", payloadPartitionsEnabled)

	// HTTP Client Init with connection pooling and SSRF-safe dialer.
	// The custom DialContext resolves DNS and validates IPs atomically before
	// connecting, preventing TOCTOU DNS rebinding attacks where a hostname
	// resolves to a private IP between the check in forwardRequest and the
	// actual TCP connection.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	dialFn := dialer.DialContext
	transport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		ReadBufferSize:      16 * 1024,
		WriteBufferSize:     16 * 1024,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialValidatedAddress(ctx, network, addr, dialFn)
		},
	}
	httpClient = &http.Client{
		Timeout:   outboundRequestTimeout,
		Transport: transport,
	}
}

func parsePositiveIntEnv(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		slog.Warn("Invalid integer env var; using fallback", "env", name, "value", raw, "fallback", fallback)
		return fallback
	}
	return value
}

func parseNonNegativeIntEnv(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		slog.Warn("Invalid non-negative integer env var; using fallback", "env", name, "value", raw, "fallback", fallback)
		return fallback
	}
	return value
}

func loadEncryptionKey() []byte {
	keyB64 := strings.TrimSpace(os.Getenv("HOOKGUARD_ENCRYPTION_KEY"))
	if keyB64 == "" {
		return nil
	}
	key, err := decodeBase64(keyB64)
	if err != nil {
		slog.Error("Failed to decode HOOKGUARD_ENCRYPTION_KEY", "error", err)
		os.Exit(1)
	}
	if len(key) != 32 {
		slog.Error("HOOKGUARD_ENCRYPTION_KEY must decode to exactly 32 bytes for AES-256-GCM", "decoded_len", len(key))
		os.Exit(1)
	}
	return key
}

func ensurePayloadPartitioningSchema(ctx context.Context) bool {
	if _, err := db.ExecContext(ctx, payloadPartitionSchemaSQL); err != nil {
		available, detectErr := payloadPartitionTableExists(ctx)
		if detectErr != nil {
			slog.Warn("Failed to initialize payload partitioning schema and failed to detect existing table; falling back to legacy events payload storage", "error", err, "detect_error", detectErr)
			return false
		}
		if !available {
			slog.Warn("Failed to initialize payload partitioning schema; falling back to legacy events payload storage", "error", err)
			return false
		}
		slog.Warn("Payload partition schema init failed, but existing event_payloads table detected; continuing in compatibility mode", "error", err)
		return true
	}
	if err := ensureEventPayloadPartitionForDay(ctx, time.Now().UTC()); err != nil {
		slog.Warn("Failed to ensure payload partition for current day; default partition fallback will be used", "error", err)
	}
	if err := ensureEventPayloadPartitionForDay(ctx, time.Now().UTC().Add(24*time.Hour)); err != nil {
		slog.Warn("Failed to ensure payload partition for next day; default partition fallback will be used", "error", err)
	}
	return true
}

func payloadPartitionTableExists(ctx context.Context) (bool, error) {
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('public.event_payloads') IS NOT NULL`).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func ensureEventPayloadPartition(ctx context.Context, ts time.Time) error {
	if !payloadPartitionsEnabled {
		return nil
	}
	return ensureEventPayloadPartitionForDay(ctx, ts)
}

func ensureEventPayloadPartitionForDay(ctx context.Context, ts time.Time) error {
	day := ts.UTC().Format("2006-01-02")

	payloadPartitionMu.Lock()
	if _, ok := payloadPartitionDays[day]; ok {
		payloadPartitionMu.Unlock()
		return nil
	}
	payloadPartitionMu.Unlock()

	if _, err := db.ExecContext(ctx, `SELECT ensure_event_payloads_partition($1::date)`, day); err != nil {
		return err
	}

	payloadPartitionMu.Lock()
	payloadPartitionDays[day] = struct{}{}
	payloadPartitionMu.Unlock()
	return nil
}

func loadStoredDispatchEvent(ctx context.Context, eventID string) (storedDispatchEvent, bool, error) {
	row := storedDispatchEvent{}
	query := `
		SELECT e.id::text,
		       e.http_method,
		       e.headers,
		       e.query_params,
		       e.payload,
		       e.payload_nonce,
		       e.encryption_version,
		       e.payload_size_bytes,
		       e.created_at,
		       COALESCE(ep.slug, ''),
		       COALESCE(ep.id::text, ''),
		       COALESCE(ep.target_url, ''),
		       COALESCE(ep.delivery_circuit_breaker_threshold, $2),
		       COALESCE(ep.delivery_circuit_breaker_open_seconds, $3),
		       COALESCE(ep.is_active, false),
		       ep.id IS NOT NULL
		FROM events e
		LEFT JOIN endpoints ep ON ep.id = e.endpoint_id
		WHERE e.id = $1
	`
	if payloadPartitionsEnabled {
		query = `
			SELECT e.id::text,
			       e.http_method,
			       e.headers,
			       e.query_params,
			       COALESCE(p.payload, e.payload),
			       COALESCE(p.payload_nonce, e.payload_nonce),
			       COALESCE(p.encryption_version, e.encryption_version),
			       e.payload_size_bytes,
			       e.created_at,
			       COALESCE(ep.slug, ''),
			       COALESCE(ep.id::text, ''),
			       COALESCE(ep.target_url, ''),
			       COALESCE(ep.delivery_circuit_breaker_threshold, $2),
			       COALESCE(ep.delivery_circuit_breaker_open_seconds, $3),
			       COALESCE(ep.is_active, false),
			       ep.id IS NOT NULL
			FROM events e
			LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
			LEFT JOIN endpoints ep ON ep.id = e.endpoint_id
			WHERE e.id = $1
		`
	}

	err := db.QueryRowContext(
		ctx,
		query,
		eventID,
		deliveryCircuitBreakerThresholdDefault,
		deliveryCircuitBreakerOpenSecondsDefault,
	).Scan(
		&row.EventID,
		&row.HTTPMethod,
		&row.HeadersJSON,
		&row.QueryParamsJSON,
		&row.Payload,
		&row.PayloadNonce,
		&row.EncryptionVersion,
		&row.PayloadSize,
		&row.ReceivedAt,
		&row.Slug,
		&row.EndpointID,
		&row.TargetURL,
		&row.CircuitBreakerThreshold,
		&row.CircuitBreakerOpenSeconds,
		&row.EndpointActive,
		&row.EndpointFound,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return storedDispatchEvent{}, false, nil
		}
		return storedDispatchEvent{}, false, err
	}
	return row, true, nil
}

func processReferencedStreamEvent(ctx context.Context, msg redis.XMessage, queued EventPayload) error {
	eventID := strings.TrimSpace(queued.EventID)
	if _, err := uuid.Parse(eventID); err != nil {
		streamTerminalDropsTotal.WithLabelValues("invalid_event_reference_id").Inc()
		if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"delivery_id":     queued.DeliveryID,
			"event_id":        eventID,
			"slug":            queued.Slug,
			"reason":          "invalid_event_reference_id",
			"error":           err.Error(),
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); dlqErr != nil {
			return dlqErr
		}
		return ackProcessedMessage(msg.ID)
	}

	stored, found, err := loadStoredDispatchEvent(ctx, eventID)
	if err != nil {
		return err
	}
	if !found {
		streamTerminalDropsTotal.WithLabelValues("missing_event_reference").Inc()
		if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"delivery_id":     queued.DeliveryID,
			"event_id":        eventID,
			"slug":            queued.Slug,
			"reason":          "missing_event_reference",
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); dlqErr != nil {
			return dlqErr
		}
		return ackProcessedMessage(msg.ID)
	}

	deliveryID := strings.TrimSpace(queued.DeliveryID)
	if deliveryID == "" {
		deliveryID = eventID
	}
	if _, err := uuid.Parse(deliveryID); err != nil {
		// Keep deterministic fallback to avoid duplicate initial deliveries on
		// stream redelivery of malformed queue envelopes.
		deliveryID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(msg.ID+":"+eventID)).String()
	}

	encryptionKeyUnavailable := false
	headers, payload, err := decodeStoredEvent(stored.HeadersJSON, stored.Payload, stored.PayloadNonce, stored.EncryptionVersion)
	if err != nil {
		if errors.Is(err, errEncryptionKeyMissing) {
			encryptionKeyUnavailable = true
		} else {
			streamTerminalDropsTotal.WithLabelValues("invalid_event_reference_payload").Inc()
			if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
				"message_id":      msg.ID,
				"delivery_id":     deliveryID,
				"event_id":        eventID,
				"slug":            stored.Slug,
				"reason":          "invalid_event_reference_payload",
				"error":           err.Error(),
				"source_stream":   streamName,
				"source_consumer": forwarderGroup,
				"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
			}); dlqErr != nil {
				return dlqErr
			}
			return ackProcessedMessage(msg.ID)
		}
	}

	var queryParams url.Values
	if len(stored.QueryParamsJSON) > 0 {
		if err := json.Unmarshal(stored.QueryParamsJSON, &queryParams); err != nil {
			streamTerminalDropsTotal.WithLabelValues("invalid_event_reference_query_params").Inc()
			if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
				"message_id":      msg.ID,
				"delivery_id":     deliveryID,
				"event_id":        eventID,
				"slug":            stored.Slug,
				"reason":          "invalid_event_reference_query_params",
				"error":           err.Error(),
				"source_stream":   streamName,
				"source_consumer": forwarderGroup,
				"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
			}); dlqErr != nil {
				return dlqErr
			}
			return ackProcessedMessage(msg.ID)
		}
	}

	receivedAt := stored.ReceivedAt
	if !queued.ReceivedAt.IsZero() {
		receivedAt = queued.ReceivedAt
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	slug := strings.TrimSpace(stored.Slug)
	if slug == "" {
		slug = strings.TrimSpace(queued.Slug)
	}
	httpMethod := strings.TrimSpace(stored.HTTPMethod)
	if httpMethod == "" {
		httpMethod = "POST"
	}

	forwardEvent := EventPayload{
		DeliveryID:  deliveryID,
		EventID:     eventID,
		Slug:        slug,
		HTTPMethod:  httpMethod,
		IsManual:    queued.IsManual,
		Headers:     headers,
		QueryParams: queryParams,
		Payload:     payload,
		PayloadSize: stored.PayloadSize,
		ReceivedAt:  receivedAt,
	}

	endpointID := strings.TrimSpace(stored.EndpointID)
	endpointFound := stored.EndpointFound && endpointID != ""
	endpointActive := stored.EndpointActive
	primaryTargetURL := strings.TrimSpace(stored.TargetURL)
	circuitBreakerThreshold := stored.CircuitBreakerThreshold
	circuitBreakerOpenSeconds := stored.CircuitBreakerOpenSeconds

	if !endpointFound {
		marked, err := markUndeliverableDeliveryFailed(ctx, deliveryID, eventID, "endpoint_not_found", forwardEvent.IsManual)
		if err != nil {
			return err
		}
		if marked {
			deliveriesTotal.WithLabelValues("failed").Inc()
			pushToDLQ(ctx, map[string]interface{}{
				"delivery_id": deliveryID,
				"event_id":    eventID,
				"slug":        forwardEvent.Slug,
				"reason":      "endpoint_not_found",
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			})
		}
		return ackProcessedMessage(msg.ID)
	}

	targets := loadEndpointFanoutTargets(ctx, endpointID, primaryTargetURL)
	targets = filterTargetsForQueuedTargetID(targets, queued.TargetID)
	if len(targets) == 0 {
		streamTerminalDropsTotal.WithLabelValues("invalid_event_reference_target").Inc()
		if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"delivery_id":     deliveryID,
			"event_id":        eventID,
			"slug":            forwardEvent.Slug,
			"reason":          "invalid_event_reference_target",
			"target_id":       queued.TargetID,
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); dlqErr != nil {
			return dlqErr
		}
		return ackProcessedMessage(msg.ID)
	}

	for _, target := range targets {
		targetDeliveryID := deliveryID
		if !target.primary {
			targetDeliveryID = deriveFanoutDeliveryID(deliveryID, target.targetID)
		}
		if strings.TrimSpace(targetDeliveryID) == "" {
			continue
		}
		targetEvent := forwardEvent
		targetEvent.DeliveryID = targetDeliveryID
		targetEvent.TargetID = target.targetID
		targetEvent.EventID = eventID
		targetEvent.OutboundSigningKey = loadOutboundSigningKey(ctx, endpointID)

		if !endpointActive {
			nextRetryAt, scheduled, parkErr := parkInactiveEndpointDelivery(ctx, targetDeliveryID, eventID, targetEvent.IsManual)
			if parkErr != nil {
				return parkErr
			}
			if scheduled {
				bindDeliveryTargetForRetry(ctx, targetDeliveryID, eventID, target.targetID, target.targetURL)
				deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
				slog.Info("Delivery parked for inactive endpoint", "delivery_id", targetDeliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339), "target_id", target.targetID)
			}
			continue
		}

		if encryptionKeyUnavailable {
			nextRetryAt, scheduled, parkErr := parkDeliveryForRetry(ctx, targetDeliveryID, eventID, targetEvent.IsManual, encryptionKeyRetryDelay)
			if parkErr != nil {
				return parkErr
			}
			if scheduled {
				bindDeliveryTargetForRetry(ctx, targetDeliveryID, eventID, target.targetID, target.targetURL)
				deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
				slog.Warn("Encrypted delivery parked because encryption key is unavailable", "delivery_id", targetDeliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339), "target_id", target.targetID)
			}
			continue
		}

		initialLeaseID, claimed, err := claimInitialDeliveryForTarget(ctx, targetDeliveryID, eventID, targetEvent.IsManual, target.targetID, target.targetURL)
		if err != nil {
			return err
		}
		if !claimed {
			slog.Info("Initial delivery already claimed or completed; skipping duplicate stream message", "delivery_id", targetDeliveryID)
			continue
		}

		deliveryPolicy := loadEndpointDeliveryPolicy(ctx, endpointID)
		targetEvent.CustomHeaders = deliveryPolicy.CustomHeaders
		targetEvent.DeliveryTimeoutMs = deliveryPolicy.DeliveryTimeoutMs
		if !targetEvent.IsManual && deliveryPolicy.FilterRules != nil {
			matched, filterReason := evaluateFilterRules(deliveryPolicy.FilterRules, targetEvent.Headers, targetEvent.Payload)
			if !matched {
				filterBody := "filtered: " + filterReason
				if len(filterBody) > 1000 {
					filterBody = filterBody[:1000]
				}
				res, filterUpdateErr := db.ExecContext(ctx, `
					UPDATE deliveries
					SET status = 'FILTERED', response_status_code = NULL, response_time_ms = 0, response_body = $1, next_retry_at = NULL, retry_lease_id = NULL
					WHERE id = $2 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $3
				`, filterBody, targetDeliveryID, initialLeaseID)
				if filterUpdateErr != nil {
					return filterUpdateErr
				}
				if rows, _ := res.RowsAffected(); rows > 0 {
					deliveriesTotal.WithLabelValues("filtered").Inc()
					slog.Info("Delivery filtered by endpoint rule", "delivery_id", targetDeliveryID, "slug", targetEvent.Slug, "reason", filterReason)
				}
				continue
			}
		}

		circuitOpen, circuitRetryAfter, circuitErr := readEndpointCircuitBreakerState(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
		if circuitErr != nil {
			endpointCircuitBreakerFallbackTotal.Inc()
			slog.Warn("Downstream circuit breaker state lookup failed; continuing delivery", "endpoint_id", endpointID, "delivery_id", targetDeliveryID, "error", circuitErr)
			circuitOpen = false
		}
		if circuitOpen {
			if circuitRetryAfter <= 0 {
				_, openDuration := normalizeDeliveryCircuitBreakerPolicy(circuitBreakerThreshold, circuitBreakerOpenSeconds)
				circuitRetryAfter = openDuration
			}
			if circuitRetryAfter <= 0 {
				circuitRetryAfter = time.Duration(deliveryCircuitBreakerOpenSecondsDefault) * time.Second
			}
			endpointCircuitBreakerOpenTotal.Inc()
			slog.Info("Downstream circuit breaker is open; requeueing initial delivery",
				"endpoint_id", endpointID,
				"delivery_id", targetDeliveryID,
				"retry_after_ms", circuitRetryAfter.Milliseconds(),
			)
			if requeueErr := requeueRetryWithDelay(ctx, targetDeliveryID, initialLeaseID, circuitRetryAfter); requeueErr != nil {
				return requeueErr
			}
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			circuitErrMsg := "downstream circuit breaker open"
			if _, updateErr := db.ExecContext(ctx, `
				UPDATE deliveries
				SET response_status_code = NULL, response_time_ms = NULL, response_body = $1
				WHERE id = $2 AND status = 'PENDING_RETRY'
			`, circuitErrMsg, targetDeliveryID); updateErr != nil {
				slog.Warn("Failed to update response fields for circuit-breaker deferral", "delivery_id", targetDeliveryID, "error", updateErr)
			}
			continue
		}

		acquireCtx, acquireCancel := context.WithTimeout(ctx, streamEndpointAcquireTO)
		if err := waitForEndpointRateLimit(acquireCtx, endpointID); err != nil {
			acquireCancel()
			if ctx.Err() == nil {
				streamBackpressureDeferralsTotal.WithLabelValues("rate_limit_timeout").Inc()
				if requeueErr := requeueRetryWithDelay(ctx, targetDeliveryID, initialLeaseID, streamBackpressureDelay); requeueErr != nil {
					return requeueErr
				}
				deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
				continue
			}
			return err
		}
		releaseInflight, err := acquireEndpointInflightSlot(acquireCtx, endpointID)
		acquireCancel()
		if err != nil {
			if ctx.Err() == nil {
				streamBackpressureDeferralsTotal.WithLabelValues("inflight_timeout").Inc()
				if requeueErr := requeueRetryWithDelay(ctx, targetDeliveryID, initialLeaseID, streamBackpressureDelay); requeueErr != nil {
					return requeueErr
				}
				deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
				continue
			}
			return err
		}

		status, statusCode, responseTimeMs, responseBodySnippet := forwardRequest(ctx, target.targetURL, targetDeliveryID, targetEvent)
		releaseInflight()

		if status == "FAILED" {
			opened, retryAfter, cbErr := recordEndpointCircuitBreakerFailure(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
			if cbErr != nil {
				endpointCircuitBreakerFallbackTotal.Inc()
				slog.Warn("Failed to record downstream circuit breaker failure", "endpoint_id", endpointID, "delivery_id", targetDeliveryID, "error", cbErr)
			} else if opened {
				slog.Warn("Downstream circuit breaker opened after failure",
					"endpoint_id", endpointID,
					"delivery_id", targetDeliveryID,
					"retry_after_ms", retryAfter.Milliseconds(),
				)
				notifyOpsAlertAsync(OpsAlertEvent{
					Type:       "circuit_breaker_opened",
					Slug:       targetEvent.Slug,
					EndpointID: endpointID,
					DeliveryID: targetDeliveryID,
					EventID:    eventID,
					TargetURL:  target.targetURL,
					Reason:     "circuit_breaker_opened",
					Details:    fmt.Sprintf("Circuit breaker opened for %dms after consecutive failures.", retryAfter.Milliseconds()),
				})
			}
			nextRetryAt, scheduled, scheduleErr := scheduleRetryFromLease(ctx, targetDeliveryID, 0, initialLeaseID)
			if scheduleErr != nil {
				return scheduleErr
			}
			if scheduled {
				deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
				slog.Info("Delivery failed; retry scheduled", "delivery_id", targetDeliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339))
				if _, updateErr := db.ExecContext(ctx, `
					UPDATE deliveries
					SET response_status_code = $1, response_time_ms = $2, response_body = $3
					WHERE id = $4 AND status = 'PENDING_RETRY'
				`, statusCode, responseTimeMs, responseBodySnippet, targetDeliveryID); updateErr != nil {
					slog.Warn("Failed to update response fields for scheduled initial retry", "delivery_id", targetDeliveryID, "error", updateErr)
				}
			} else {
				res, updateErr := db.ExecContext(ctx, `
					UPDATE deliveries
					SET status = 'FAILED', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
					WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
				`, statusCode, responseTimeMs, responseBodySnippet, targetDeliveryID, initialLeaseID)
				if updateErr != nil {
					return updateErr
				}
				rows, _ := res.RowsAffected()
				if rows > 0 {
					deliveriesTotal.WithLabelValues("failed").Inc()
					pushToDLQ(ctx, map[string]interface{}{
						"delivery_id": targetDeliveryID,
						"event_id":    eventID,
						"slug":        targetEvent.Slug,
						"target_url":  target.targetURL,
						"reason":      "max_retries_exceeded_initial_delivery",
						"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
					})
				}
			}
		} else {
			resetEndpointCircuitBreaker(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
			res, updateErr := db.ExecContext(ctx, `
				UPDATE deliveries
				SET status = 'SUCCESS', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
				WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
			`, statusCode, responseTimeMs, responseBodySnippet, targetDeliveryID, initialLeaseID)
			if updateErr != nil {
				return updateErr
			}
			rows, _ := res.RowsAffected()
			if rows > 0 {
				deliveriesTotal.WithLabelValues("success").Inc()
			}
		}
	}

	return ackProcessedMessage(msg.ID)
}

func processMessage(ctx context.Context, msg redis.XMessage) error {
	if wasAckFailureRecently(msg.ID) {
		streamAckFailureCacheHitsTotal.Inc()
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	payloadRaw, ok := msg.Values["payload"]
	if !ok {
		slog.Error("Invalid payload format", "message_id", msg.ID)
		streamTerminalDropsTotal.WithLabelValues("missing_stream_payload").Inc()
		if err := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"reason":          "missing_stream_payload",
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			slog.Error("Failed to push malformed stream message to DLQ; keeping message unacked", "message_id", msg.ID, "reason", "missing_stream_payload", "error", err)
			return err
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}
	var payloadBytes []byte
	switch v := payloadRaw.(type) {
	case string:
		payloadBytes = []byte(v)
	case []byte:
		payloadBytes = v
	default:
		slog.Error("Unexpected payload type", "message_id", msg.ID, "type", fmt.Sprintf("%T", payloadRaw))
		streamTerminalDropsTotal.WithLabelValues("invalid_stream_payload_type").Inc()
		if err := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"reason":          "invalid_stream_payload_type",
			"payload_type":    fmt.Sprintf("%T", payloadRaw),
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			slog.Error("Failed to push malformed stream message to DLQ; keeping message unacked", "message_id", msg.ID, "reason", "invalid_stream_payload_type", "error", err)
			return err
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	var event EventPayload
	if err := json.Unmarshal(payloadBytes, &event); err != nil {
		slog.Error("Error unmarshaling payload", "message_id", msg.ID, "error", err)
		streamTerminalDropsTotal.WithLabelValues("invalid_stream_event_json").Inc()
		payloadSnippet := string(payloadBytes)
		if len(payloadSnippet) > 1024 {
			payloadSnippet = payloadSnippet[:1024]
		}
		if err := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"reason":          "invalid_stream_event_json",
			"error":           err.Error(),
			"payload_snippet": payloadSnippet,
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			slog.Error("Failed to push malformed stream message to DLQ; keeping message unacked", "message_id", msg.ID, "reason", "invalid_stream_event_json", "error", err)
			return err
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}
	if event.ReceivedAt.IsZero() {
		event.ReceivedAt = time.Now().UTC()
	}
	if strings.TrimSpace(event.EventID) != "" {
		return processReferencedStreamEvent(ctx, msg, event)
	}

	var endpointID string
	var targetURL string
	var circuitBreakerThreshold int
	var circuitBreakerOpenSeconds int
	endpointFound := true
	endpointActive := false

	// Lookup endpoint. Unknown slugs are treated as terminal failures (DLQ + FAILED
	// delivery). Inactive endpoints are parked in retry state and rechecked later.
	endpointID, targetURL, endpointActive, circuitBreakerThreshold, circuitBreakerOpenSeconds, endpointFound, err := resolveEndpointBySlug(ctx, event.Slug)
	if err != nil {
		// Transient DB error — do NOT ack so the message is retried later.
		slog.Error("DB error looking up endpoint", "slug", event.Slug, "error", err)
		return err
	}
	if !endpointFound {
		slog.Warn("Endpoint not found for slug; event will be recorded as failed and moved to DLQ", "slug", event.Slug)
	} else if !endpointActive {
		slog.Info("Endpoint inactive; event will be parked in retry queue", "slug", event.Slug, "endpoint_id", endpointID)
	} else {
		slog.Debug("Endpoint resolved for delivery", "slug", event.Slug, "endpoint_id", endpointID)
	}

	decoded, err := decodeIncomingEvent(event)
	encryptionKeyUnavailable := false
	if err != nil {
		if errors.Is(err, errEncryptionKeyMissing) {
			decodedFallback, fallbackErr := decodeIncomingEventWithoutDecrypt(event)
			if fallbackErr != nil {
				slog.Error("Invalid encrypted event payload; acking and sending to DLQ", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", fallbackErr)
				streamTerminalDropsTotal.WithLabelValues("invalid_event_payload").Inc()
				if err := pushToDLQStrictFn(ctx, map[string]interface{}{
					"delivery_id": event.DeliveryID,
					"slug":        event.Slug,
					"reason":      "invalid_event_payload",
					"error":       fallbackErr.Error(),
					"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
				}); err != nil {
					slog.Error("Failed to push invalid event payload to DLQ; keeping message unacked", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", err)
					return err
				}
				if err := ackProcessedMessage(msg.ID); err != nil {
					return err
				}
				return nil
			}
			decoded = decodedFallback
			encryptionKeyUnavailable = true
		}
		if !encryptionKeyUnavailable {
			slog.Error("Invalid event payload; acking and sending to DLQ", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", err)
			streamTerminalDropsTotal.WithLabelValues("invalid_event_payload").Inc()
			if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
				"delivery_id": event.DeliveryID,
				"slug":        event.Slug,
				"reason":      "invalid_event_payload",
				"error":       err.Error(),
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			}); dlqErr != nil {
				slog.Error("Failed to push invalid event payload to DLQ; keeping message unacked", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", dlqErr)
				return dlqErr
			}
			if err := ackProcessedMessage(msg.ID); err != nil {
				return err
			}
			return nil
		}
	}

	queryParamsJSON, err := marshalQueryParamsFn(event.QueryParams)
	if err != nil {
		slog.Error("Invalid query params payload; acking and sending to DLQ", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", err)
		streamTerminalDropsTotal.WithLabelValues("invalid_query_params").Inc()
		if dlqErr := pushToDLQStrictFn(ctx, map[string]interface{}{
			"message_id":      msg.ID,
			"delivery_id":     event.DeliveryID,
			"slug":            event.Slug,
			"reason":          "invalid_query_params",
			"error":           err.Error(),
			"source_stream":   streamName,
			"source_consumer": forwarderGroup,
			"failed_at":       time.Now().UTC().Format(time.RFC3339Nano),
		}); dlqErr != nil {
			slog.Error("Failed to push invalid query params event to DLQ; keeping message unacked", "delivery_id", event.DeliveryID, "message_id", msg.ID, "error", dlqErr)
			return dlqErr
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	eventInsertQuery := `
		WITH inserted AS (
			INSERT INTO events (id, endpoint_id, http_method, headers, query_params, payload, payload_nonce, encryption_version, payload_size_bytes, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (id) DO NOTHING
			RETURNING created_at
		)
		SELECT created_at FROM inserted
		UNION ALL
		SELECT e.created_at
		FROM events e
		WHERE e.id = $1
		  AND NOT EXISTS (SELECT 1 FROM inserted)
		LIMIT 1
	`
	eventID := event.DeliveryID
	if _, err := uuid.Parse(eventID); err != nil {
		// Keep fallback deterministic per stream message to avoid duplicate events
		// if the same malformed message is re-delivered from Redis.
		eventID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(msg.ID)).String()
	}

	eventPayloadForEvents := decoded.payloadForDB
	eventPayloadNonceForEvents := decoded.payloadNonceForDB
	if payloadPartitionsEnabled {
		// Payload bytes are stored in partitioned event_payloads for cheaper retention.
		eventPayloadForEvents = nil
		eventPayloadNonceForEvents = nil
	}

	var eventEndpointID interface{}
	if endpointFound {
		eventEndpointID = endpointID
	}

	var eventCreatedAt time.Time
	err = db.QueryRowContext(ctx, eventInsertQuery,
		eventID, eventEndpointID, event.HTTPMethod, decoded.headersForDB, queryParamsJSON, eventPayloadForEvents, eventPayloadNonceForEvents, decoded.encryptionVersion, event.PayloadSize, event.ReceivedAt).Scan(&eventCreatedAt)
	if err != nil {
		slog.Error("Failed to insert event (transient DB error likely)", "delivery_id", eventID, "error", err)
		// We do NOT ack here because we want to retry this message later.
		return err
	}

	if payloadPartitionsEnabled {
		if err := ensureEventPayloadPartition(ctx, eventCreatedAt); err != nil {
			// Partition creation is an optimization; default partition preserves correctness.
			slog.Warn("Failed to ensure payload partition; continuing with default partition fallback", "event_id", eventID, "created_at", eventCreatedAt, "error", err)
		}
		_, err := db.ExecContext(ctx, `
			INSERT INTO event_payloads (event_id, created_at, payload, payload_nonce, encryption_version)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (event_id, created_at)
			DO UPDATE SET payload = EXCLUDED.payload, payload_nonce = EXCLUDED.payload_nonce, encryption_version = EXCLUDED.encryption_version
		`, eventID, eventCreatedAt, decoded.payloadForDB, decoded.payloadNonceForDB, decoded.encryptionVersion)
		if err != nil {
			slog.Error("Failed to upsert payload partition row", "event_id", eventID, "error", err)
			return err
		}
	}

	// Use deterministic initial delivery ID == event ID so stream redelivery does not
	// create duplicate initial delivery rows.
	deliveryID := eventID

	if !endpointFound {
		marked, err := markUndeliverableDeliveryFailed(ctx, deliveryID, eventID, "endpoint_not_found", event.IsManual)
		if err != nil {
			slog.Error("Failed to mark undeliverable delivery as FAILED", "delivery_id", deliveryID, "error", err)
			return err
		}
		if marked {
			deliveriesTotal.WithLabelValues("failed").Inc()
			pushToDLQ(ctx, map[string]interface{}{
				"delivery_id": deliveryID,
				"event_id":    eventID,
				"slug":        event.Slug,
				"reason":      "endpoint_not_found",
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			})
		} else {
			slog.Warn("Undeliverable endpoint-not-found transition skipped due terminal delivery status", "delivery_id", deliveryID)
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	if !endpointActive {
		nextRetryAt, scheduled, parkErr := parkInactiveEndpointDelivery(ctx, deliveryID, eventID, event.IsManual)
		if parkErr != nil {
			slog.Error("Failed to park delivery for inactive endpoint", "delivery_id", deliveryID, "error", parkErr)
			return parkErr
		}
		if scheduled {
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			slog.Info("Delivery parked for inactive endpoint", "delivery_id", deliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339))
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	if encryptionKeyUnavailable {
		nextRetryAt, scheduled, parkErr := parkDeliveryForRetry(ctx, deliveryID, eventID, event.IsManual, encryptionKeyRetryDelay)
		if parkErr != nil {
			slog.Error("Failed to park delivery while encryption key is unavailable", "delivery_id", deliveryID, "error", parkErr)
			return parkErr
		}
		if scheduled {
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			slog.Warn("Encrypted delivery parked because encryption key is unavailable", "delivery_id", deliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339))
		}
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	initialLeaseID, claimed, err := claimInitialDelivery(ctx, deliveryID, eventID, event.IsManual)
	if err != nil {
		slog.Error("Failed to claim initial delivery", "delivery_id", deliveryID, "error", err)
		return err
	}
	if !claimed {
		slog.Info("Initial delivery already claimed or completed; acking duplicate stream message", "delivery_id", deliveryID)
		if err := ackProcessedMessage(msg.ID); err != nil {
			return err
		}
		return nil
	}

	circuitOpen, circuitRetryAfter, circuitErr := readEndpointCircuitBreakerState(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
	if circuitErr != nil {
		endpointCircuitBreakerFallbackTotal.Inc()
		slog.Warn("Downstream circuit breaker state lookup failed; continuing delivery", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", circuitErr)
		circuitOpen = false
	}
	if circuitOpen {
		if circuitRetryAfter <= 0 {
			_, openDuration := normalizeDeliveryCircuitBreakerPolicy(circuitBreakerThreshold, circuitBreakerOpenSeconds)
			circuitRetryAfter = openDuration
		}
		if circuitRetryAfter <= 0 {
			circuitRetryAfter = time.Duration(deliveryCircuitBreakerOpenSecondsDefault) * time.Second
		}
		endpointCircuitBreakerOpenTotal.Inc()
		slog.Info("Downstream circuit breaker is open; requeueing initial delivery",
			"endpoint_id", endpointID,
			"delivery_id", deliveryID,
			"retry_after_ms", circuitRetryAfter.Milliseconds(),
		)
		if requeueErr := requeueRetryWithDelay(ctx, deliveryID, initialLeaseID, circuitRetryAfter); requeueErr != nil {
			return requeueErr
		}
		deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
		circuitErrMsg := "downstream circuit breaker open"
		if _, updateErr := db.ExecContext(ctx, `
			UPDATE deliveries
			SET response_status_code = NULL, response_time_ms = NULL, response_body = $1
			WHERE id = $2 AND status = 'PENDING_RETRY'
		`, circuitErrMsg, deliveryID); updateErr != nil {
			slog.Warn("Failed to update response fields for circuit-breaker deferral", "delivery_id", deliveryID, "error", updateErr)
		}
		if ackErr := ackProcessedMessage(msg.ID); ackErr != nil {
			return ackErr
		}
		return nil
	}

	acquireCtx, acquireCancel := context.WithTimeout(ctx, streamEndpointAcquireTO)
	defer acquireCancel()

	if err := waitForEndpointRateLimit(acquireCtx, endpointID); err != nil {
		// Backpressure deferral prevents stream worker starvation/head-of-line
		// blocking when a hot endpoint saturates throttle/inflight gates.
		if ctx.Err() == nil {
			slog.Info("Deferring initial delivery due to endpoint throttle gate timeout", "endpoint_id", endpointID, "delivery_id", deliveryID, "retry_delay_ms", streamBackpressureDelay.Milliseconds())
			streamBackpressureDeferralsTotal.WithLabelValues("rate_limit_timeout").Inc()
			if requeueErr := requeueRetryWithDelay(ctx, deliveryID, initialLeaseID, streamBackpressureDelay); requeueErr != nil {
				slog.Error("Failed to defer initial delivery after endpoint throttle timeout", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", requeueErr)
				return requeueErr
			}
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			if ackErr := ackProcessedMessage(msg.ID); ackErr != nil {
				return ackErr
			}
			return nil
		}
		slog.Error("Endpoint backpressure wait interrupted", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", err)
		return err
	}
	releaseInflight, err := acquireEndpointInflightSlot(acquireCtx, endpointID)
	if err != nil {
		if ctx.Err() == nil {
			slog.Info("Deferring initial delivery due to endpoint inflight gate timeout", "endpoint_id", endpointID, "delivery_id", deliveryID, "retry_delay_ms", streamBackpressureDelay.Milliseconds())
			streamBackpressureDeferralsTotal.WithLabelValues("inflight_timeout").Inc()
			if requeueErr := requeueRetryWithDelay(ctx, deliveryID, initialLeaseID, streamBackpressureDelay); requeueErr != nil {
				slog.Error("Failed to defer initial delivery after endpoint inflight timeout", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", requeueErr)
				return requeueErr
			}
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			if ackErr := ackProcessedMessage(msg.ID); ackErr != nil {
				return ackErr
			}
			return nil
		}
		slog.Error("Endpoint inflight slot wait interrupted", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", err)
		return err
	}
	defer releaseInflight()

	forwardEvent := EventPayload{
		DeliveryID:            event.DeliveryID,
		EventID:               event.EventID,
		Slug:                  event.Slug,
		HTTPMethod:            event.HTTPMethod,
		IsManual:              event.IsManual,
		Headers:               decoded.forwardHeaders,
		QueryParams:           event.QueryParams,
		Payload:               decoded.forwardPayload,
		PayloadSize:           event.PayloadSize,
		ReceivedAt:            event.ReceivedAt,
		OutboundSigningKey: loadOutboundSigningKey(ctx, endpointID),
	}

	// Forward Request
	status, statusCode, responseTimeMs, responseBodySnippet := forwardRequest(ctx, targetURL, deliveryID, forwardEvent)

	if status == "FAILED" {
		opened, retryAfter, cbErr := recordEndpointCircuitBreakerFailure(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
		if cbErr != nil {
			endpointCircuitBreakerFallbackTotal.Inc()
			slog.Warn("Failed to record downstream circuit breaker failure", "endpoint_id", endpointID, "delivery_id", deliveryID, "error", cbErr)
		} else if opened {
			slog.Warn("Downstream circuit breaker opened after failure",
				"endpoint_id", endpointID,
				"delivery_id", deliveryID,
				"retry_after_ms", retryAfter.Milliseconds(),
			)
		}
		nextRetryAt, scheduled, scheduleErr := scheduleRetryFromLease(ctx, deliveryID, 0, initialLeaseID)
		if scheduleErr != nil {
			slog.Error("Failed to schedule initial retry", "delivery_id", deliveryID, "error", scheduleErr)
			return scheduleErr
		}
		if scheduled {
			slog.Info("Delivery failed; retry scheduled", "delivery_id", deliveryID, "next_retry_at", nextRetryAt.Format(time.RFC3339))
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			if _, updateErr := db.ExecContext(ctx, `
				UPDATE deliveries
				SET response_status_code = $1, response_time_ms = $2, response_body = $3
				WHERE id = $4 AND status = 'PENDING_RETRY'
			`, statusCode, responseTimeMs, responseBodySnippet, deliveryID); updateErr != nil {
				slog.Warn("Failed to update response fields for scheduled initial retry", "delivery_id", deliveryID, "error", updateErr)
			}
		} else {
			res, updateErr := db.ExecContext(ctx, `
				UPDATE deliveries
				SET status = 'FAILED', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
				WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
			`, statusCode, responseTimeMs, responseBodySnippet, deliveryID, initialLeaseID)
			if updateErr != nil {
				slog.Error("Failed to update initial delivery to FAILED", "delivery_id", deliveryID, "error", updateErr)
				return updateErr
			}
			rows, _ := res.RowsAffected()
			if rows == 0 {
				slog.Warn("Skipping FAILED transition for initial delivery because lease ownership changed", "delivery_id", deliveryID)
			} else {
				deliveriesTotal.WithLabelValues("failed").Inc()
				pushToDLQ(ctx, map[string]interface{}{
					"delivery_id": deliveryID,
					"event_id":    eventID,
					"slug":        event.Slug,
					"target_url":  targetURL,
					"reason":      "max_retries_exceeded_initial_delivery",
					"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
				})
			}
		}
	} else {
		resetEndpointCircuitBreaker(ctx, endpointID, circuitBreakerThreshold, circuitBreakerOpenSeconds)
		res, updateErr := db.ExecContext(ctx, `
			UPDATE deliveries
			SET status = 'SUCCESS', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
			WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
		`, statusCode, responseTimeMs, responseBodySnippet, deliveryID, initialLeaseID)
		if updateErr != nil {
			slog.Error("Failed to update initial delivery to SUCCESS", "delivery_id", deliveryID, "error", updateErr)
			return updateErr
		}
		rows, _ := res.RowsAffected()
		if rows == 0 {
			slog.Warn("Skipping SUCCESS transition for initial delivery because lease ownership changed", "delivery_id", deliveryID)
		} else {
			deliveriesTotal.WithLabelValues("success").Inc()
		}
	}

	// Ack message
	if err := ackProcessedMessage(msg.ID); err != nil {
		return err
	}
	return nil
}

func decodeIncomingEvent(event EventPayload) (decodedEvent, error) {
	if strings.TrimSpace(event.EncryptionVersion) == "" {
		headers := event.Headers
		if headers == nil {
			headers = map[string][]string{}
		}
		headersJSON, err := json.Marshal(headers)
		if err != nil {
			return decodedEvent{}, fmt.Errorf("marshal headers: %w", err)
		}
		return decodedEvent{
			forwardHeaders:    headers,
			forwardPayload:    event.Payload,
			headersForDB:      headersJSON,
			payloadForDB:      event.Payload,
			payloadNonceForDB: nil,
			encryptionVersion: sql.NullString{},
		}, nil
	}

	if event.EncryptionVersion != encryptionVersion {
		return decodedEvent{}, fmt.Errorf("unsupported encryption version: %s", event.EncryptionVersion)
	}
	if len(encryptionKey) == 0 {
		return decodedEvent{}, errEncryptionKeyMissing
	}
	if event.HeadersEncrypted == nil || event.PayloadEncrypted == nil {
		return decodedEvent{}, errors.New("missing encrypted payload fields")
	}

	headersPlaintext, headersCiphertext, _, err := decryptAndDecodeBlob(event.HeadersEncrypted)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("decrypt headers: %w", err)
	}
	payloadPlaintext, payloadCiphertext, payloadNonce, err := decryptAndDecodeBlob(event.PayloadEncrypted)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("decrypt payload: %w", err)
	}

	var headers map[string][]string
	if err := json.Unmarshal(headersPlaintext, &headers); err != nil {
		return decodedEvent{}, fmt.Errorf("unmarshal decrypted headers: %w", err)
	}

	headersEnvelope := encryptedHeadersEnvelope{
		HookGuardEncrypted: true,
		Version:            event.EncryptionVersion,
		Nonce:              event.HeadersEncrypted.Nonce,
		Ciphertext:         base64.StdEncoding.EncodeToString(headersCiphertext),
	}
	headersForDB, err := json.Marshal(headersEnvelope)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("marshal encrypted headers envelope: %w", err)
	}

	return decodedEvent{
		forwardHeaders:    headers,
		forwardPayload:    payloadPlaintext,
		headersForDB:      headersForDB,
		payloadForDB:      payloadCiphertext,
		payloadNonceForDB: payloadNonce,
		encryptionVersion: sql.NullString{String: event.EncryptionVersion, Valid: true},
	}, nil
}

func decodeIncomingEventWithoutDecrypt(event EventPayload) (decodedEvent, error) {
	if strings.TrimSpace(event.EncryptionVersion) == "" {
		return decodeIncomingEvent(event)
	}
	if event.EncryptionVersion != encryptionVersion {
		return decodedEvent{}, fmt.Errorf("unsupported encryption version: %s", event.EncryptionVersion)
	}
	if event.HeadersEncrypted == nil || event.PayloadEncrypted == nil {
		return decodedEvent{}, errors.New("missing encrypted payload fields")
	}

	headersCiphertext, headersNonce, err := decodeBlobWithoutDecrypt(event.HeadersEncrypted)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("decode encrypted headers blob: %w", err)
	}
	payloadCiphertext, payloadNonce, err := decodeBlobWithoutDecrypt(event.PayloadEncrypted)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("decode encrypted payload blob: %w", err)
	}

	headersEnvelope := encryptedHeadersEnvelope{
		HookGuardEncrypted: true,
		Version:            event.EncryptionVersion,
		Nonce:              base64.StdEncoding.EncodeToString(headersNonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(headersCiphertext),
	}
	headersForDB, err := json.Marshal(headersEnvelope)
	if err != nil {
		return decodedEvent{}, fmt.Errorf("marshal encrypted headers envelope: %w", err)
	}

	return decodedEvent{
		forwardHeaders:    nil,
		forwardPayload:    nil,
		headersForDB:      headersForDB,
		payloadForDB:      payloadCiphertext,
		payloadNonceForDB: payloadNonce,
		encryptionVersion: sql.NullString{String: event.EncryptionVersion, Valid: true},
	}, nil
}

func decodeBlobWithoutDecrypt(blob *encryptedBlob) (ciphertext []byte, nonce []byte, err error) {
	if blob == nil {
		return nil, nil, errors.New("encrypted blob is nil")
	}
	nonce, err = decodeBase64(blob.Nonce)
	if err != nil {
		return nil, nil, fmt.Errorf("decode nonce: %w", err)
	}
	if len(nonce) != aesGCMNonceSize {
		return nil, nil, fmt.Errorf("invalid nonce size: got %d want %d", len(nonce), aesGCMNonceSize)
	}
	ciphertext, err = decodeBase64(blob.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	if len(ciphertext) < aesGCMTagSize {
		return nil, nil, fmt.Errorf("ciphertext too short for AES-GCM tag: got %d want >= %d", len(ciphertext), aesGCMTagSize)
	}
	return ciphertext, nonce, nil
}

func decryptAndDecodeBlob(blob *encryptedBlob) (plaintext []byte, ciphertext []byte, nonce []byte, err error) {
	if blob == nil {
		return nil, nil, nil, errors.New("encrypted blob is nil")
	}
	nonce, err = decodeBase64(blob.Nonce)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err = decodeBase64(blob.Ciphertext)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode ciphertext: %w", err)
	}
	plaintext, err = decryptAESGCM(nonce, ciphertext)
	if err != nil {
		return nil, nil, nil, err
	}
	return plaintext, ciphertext, nonce, nil
}

func decryptAESGCM(nonce, ciphertext []byte) ([]byte, error) {
	gcm, err := getForwarderAESGCM()
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce size: got %d want %d", len(nonce), gcm.NonceSize())
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}
	return plaintext, nil
}

func decodeBase64(value string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

// blockedHostFn is the SSRF host-check function used by forwardRequest.
// Tests may replace this with a no-op to run against loopback httptest servers.
var blockedHostFn = isBlockedHost

func forwardRequest(ctx context.Context, targetURL string, deliveryID string, event EventPayload) (status string, statusCode *int, responseTimeMs *int, responseBodySnippet *string) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		errMsg := "invalid target URL scheme"
		return "FAILED", nil, nil, &errMsg
	}

	// Defence-in-depth SSRF check: reject private/internal hosts even when the
	// URL was stored in the DB (guards against direct DB manipulation).
	// isBlockedHost handles both literal IPs (via net.ParseIP + isPrivateIP) and
	// hostname-based checks; blockedHostFn is used so tests can override this.
	hostname := parsedURL.Hostname()
	if blockedHostFn(hostname) {
		errMsg := "target URL points to a blocked private/internal host"
		slog.Warn("SSRF blocked", "delivery_id", deliveryID, "target_url", targetURL)
		return "FAILED", nil, nil, &errMsg
	}

	// DNS-rebinding protection with cache: resolves hostname and verifies that
	// none of the destination IPs are private/internal.
	if err := validateTargetHostnameDNS(hostname, deliveryID); err != nil {
		errMsg := err.Error()
		return "FAILED", nil, nil, &errMsg
	}

	// Preserve original query params by appending them to the target URL.
	targetWithQuery := *parsedURL
	if len(event.QueryParams) > 0 {
		query := targetWithQuery.Query()
		for key, values := range event.QueryParams {
			for _, value := range values {
				query.Add(key, value)
			}
		}
		targetWithQuery.RawQuery = query.Encode()
	}

	method := strings.ToUpper(event.HTTPMethod)
	var body io.Reader
	if method != http.MethodGet && method != http.MethodHead {
		body = bytes.NewReader(event.Payload)
	}
	reqCtx := ctx
	var reqCancel context.CancelFunc
	if event.DeliveryTimeoutMs >= minDeliveryTimeoutMs && event.DeliveryTimeoutMs <= maxDeliveryTimeoutMs {
		reqCtx, reqCancel = context.WithTimeout(ctx, time.Duration(event.DeliveryTimeoutMs)*time.Millisecond)
		defer reqCancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, targetWithQuery.String(), body)
	if err != nil {
		slog.Error("Error creating request", "delivery_id", deliveryID, "error", err)
		errMsg := err.Error()
		return "FAILED", nil, nil, &errMsg
	}

	// Forward original headers, skipping hop-by-hop headers
	for k, vals := range event.Headers {
		if hopByHopHeaders[k] {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	for k, v := range event.CustomHeaders {
		canon := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if canon == "" || hopByHopHeaders[canon] || strings.EqualFold(canon, "Content-Length") {
			continue
		}
		req.Header.Set(canon, v)
	}
	req.Header.Set("X-HookGuard-Delivery", deliveryID)
	if event.IsManual {
		req.Header.Set("X-HookGuard-Replay", "true")
	}
	applyOutboundSigningHeaders(req, deliveryID, event.EventID, event.Payload, event.OutboundSigningKey, time.Now().UTC())

	start := time.Now()
	resp, err := httpClient.Do(req)
	elapsed := time.Since(start)
	durationMs := int(elapsed.Milliseconds())
	forwardDuration.Observe(elapsed.Seconds())

	if err != nil {
		errMsg := err.Error()
		if len(errMsg) > 1000 {
			errMsg = errMsg[:1000]
		}
		return "FAILED", nil, &durationMs, &errMsg
	}
	defer resp.Body.Close()

	code := resp.StatusCode

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1000))
	// Drain bounded remainder so net/http can reuse the underlying TCP/TLS keep-alive connection.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	bodyStr := string(bodyBytes)

	finalStatus := "SUCCESS"
	if code < 200 || code >= 300 {
		finalStatus = "FAILED"
	}

	return finalStatus, &code, &durationMs, &bodyStr
}

func ackMessage(msgID string) error {
	if forwarderAckBatcher != nil {
		return forwarderAckBatcher.Ack(msgID)
	}
	return ackMessageDirect(msgID)
}

func ackMessageDirect(msgID string) error {
	if redisClient == nil {
		return errors.New("redis client is not initialized")
	}

	delay := ackRetryBaseDelay
	var lastErr error
	for attempt := 1; attempt <= ackRetryAttempts; attempt++ {
		ackCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := redisClient.XAck(ackCtx, streamName, forwarderGroup, msgID).Err()
		cancel()
		if err == nil {
			return nil
		}

		lastErr = err
		streamAckFailuresTotal.Inc()
		slog.Warn("Failed to ack message", "message_id", msgID, "attempt", attempt, "error", err)
		if attempt == ackRetryAttempts {
			break
		}

		time.Sleep(delay)
		delay *= 2
		if delay > 500*time.Millisecond {
			delay = 500 * time.Millisecond
		}
	}

	return fmt.Errorf("xack failed after %d attempts: %w", ackRetryAttempts, lastErr)
}

func ackProcessedMessage(msgID string) error {
	if err := ackMessage(msgID); err != nil {
		rememberAckFailure(msgID)
		return err
	}
	clearAckFailure(msgID)
	return nil
}

func wasAckFailureRecently(msgID string) bool {
	now := time.Now().UTC()

	ackFailureMu.Lock()
	defer ackFailureMu.Unlock()

	if entry, ok := ackFailureMessages[msgID]; ok {
		if now.Before(entry) {
			return true
		}
		delete(ackFailureMessages, msgID)
	}
	return false
}

func rememberAckFailure(msgID string) {
	now := time.Now().UTC()

	ackFailureMu.Lock()
	defer ackFailureMu.Unlock()

	if now.Sub(ackFailureLastGC) >= time.Minute || len(ackFailureMessages) >= ackFailureCacheMaxEntries {
		for id, expiresAt := range ackFailureMessages {
			if now.After(expiresAt) {
				delete(ackFailureMessages, id)
			}
		}
		ackFailureLastGC = now
	}

	if len(ackFailureMessages) >= ackFailureCacheMaxEntries {
		for id := range ackFailureMessages {
			delete(ackFailureMessages, id)
			break
		}
	}

	ackFailureMessages[msgID] = now.Add(ackFailureCacheTTL)
}

func clearAckFailure(msgID string) {
	ackFailureMu.Lock()
	defer ackFailureMu.Unlock()
	delete(ackFailureMessages, msgID)
}

func computeStreamTransientBackoff(attempt int, jitterKey string) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := streamTransientBackoffBase
	if delay <= 0 {
		delay = streamTransientBackoffBaseDefault
	}
	maxDelay := streamTransientBackoffMax
	if maxDelay < delay {
		maxDelay = delay
	}
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay || delay > maxDelay/2 {
			return maxDelay
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if streamTransientBackoffJ > 0 {
		h := fnv.New64a()
		_, _ = h.Write([]byte("stream-transient-backoff"))
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(jitterKey))
		_, _ = h.Write([]byte(":"))
		_, _ = h.Write([]byte(strconv.Itoa(attempt)))
		normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
		signed := normalized*2 - 1                             // [-1,1]
		multiplier := 1 + signed*(float64(streamTransientBackoffJ)/100.0)
		jittered := time.Duration(float64(delay) * multiplier)
		minDelay := delay / 2
		if minDelay < 25*time.Millisecond {
			minDelay = 25 * time.Millisecond
		}
		if jittered < minDelay {
			jittered = minDelay
		}
		if jittered > maxDelay {
			jittered = maxDelay
		}
		delay = jittered
	}
	return delay
}

func shouldDeferStreamMessage(msgID string, now time.Time) bool {
	if msgID == "" {
		return false
	}

	streamFailureMu.Lock()
	defer streamFailureMu.Unlock()

	entry, ok := streamFailureEntries[msgID]
	if !ok {
		return false
	}
	if now.After(entry.expiresAt) {
		delete(streamFailureEntries, msgID)
		return false
	}
	return now.Before(entry.nextAttempt)
}

func rememberStreamMessageFailure(msgID string, now time.Time) (time.Duration, int) {
	if msgID == "" {
		return 0, 0
	}

	streamFailureMu.Lock()
	defer streamFailureMu.Unlock()

	if now.Sub(streamFailureLastGC) >= time.Minute || len(streamFailureEntries) >= streamFailureCacheMaxEntries {
		for id, entry := range streamFailureEntries {
			if now.After(entry.expiresAt) {
				delete(streamFailureEntries, id)
			}
		}
		streamFailureLastGC = now
	}
	if len(streamFailureEntries) >= streamFailureCacheMaxEntries {
		for id := range streamFailureEntries {
			delete(streamFailureEntries, id)
			break
		}
	}

	entry := streamFailureEntries[msgID]
	if now.After(entry.expiresAt) {
		entry = streamFailureEntry{}
	}
	entry.attempt++
	if entry.attempt > 16 {
		entry.attempt = 16
	}
	delay := computeStreamTransientBackoff(entry.attempt, msgID)
	entry.nextAttempt = now.Add(delay)
	entry.expiresAt = now.Add(streamFailureCacheTTL)
	streamFailureEntries[msgID] = entry
	return delay, entry.attempt
}

func clearStreamMessageFailure(msgID string) {
	if msgID == "" {
		return
	}
	streamFailureMu.Lock()
	defer streamFailureMu.Unlock()
	delete(streamFailureEntries, msgID)
}

func processMessageWithTransientBackoff(ctx context.Context, msg redis.XMessage) error {
	now := time.Now().UTC()
	if shouldDeferStreamMessage(msg.ID, now) {
		streamTransientDeferralsTotal.Inc()
		return nil
	}

	err := processStreamMessageFn(ctx, msg)
	if err != nil {
		streamTransientFailuresTotal.Inc()
		rememberStreamMessageFailure(msg.ID, time.Now().UTC())
		return err
	}

	clearStreamMessageFailure(msg.ID)
	return nil
}

func claimInitialDelivery(ctx context.Context, deliveryID string, eventID string, isManual bool) (string, bool, error) {
	leaseDeadline := time.Now().UTC().Add(retryProcessingLease)
	leaseID := uuid.New().String()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (id, event_id, status, is_manual, created_at)
		VALUES ($1, $2, 'PENDING', $3, NOW())
		ON CONFLICT (id) DO NOTHING
	`, deliveryID, eventID, isManual); err != nil {
		_ = tx.Rollback()
		return "", false, err
	}

	var claimedLeaseID string
	err = tx.QueryRowContext(ctx, `
		UPDATE deliveries
		SET status = 'RETRY_IN_PROGRESS', next_retry_at = $3, retry_lease_id = $4
		WHERE id = $1 AND event_id = $2 AND status = 'PENDING'
		RETURNING retry_lease_id
	`, deliveryID, eventID, leaseDeadline, leaseID).Scan(&claimedLeaseID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			_ = tx.Rollback()
			return "", false, nil
		}
		_ = tx.Rollback()
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return claimedLeaseID, true, nil
}

func claimInitialDeliveryForTarget(
	ctx context.Context,
	deliveryID string,
	eventID string,
	isManual bool,
	targetID string,
	targetURL string,
) (string, bool, error) {
	leaseID, claimed, err := claimInitialDelivery(ctx, deliveryID, eventID, isManual)
	if err != nil || !claimed {
		return leaseID, claimed, err
	}
	bindDeliveryTargetForRetry(ctx, deliveryID, eventID, targetID, targetURL)
	return leaseID, true, nil
}

func markUndeliverableDeliveryFailed(ctx context.Context, deliveryID string, eventID string, reason string, isManual bool) (bool, error) {
	responseBody := reason
	if len(responseBody) > 1000 {
		responseBody = responseBody[:1000]
	}
	res, err := db.ExecContext(ctx, `
		INSERT INTO deliveries (id, event_id, status, is_manual, response_body, created_at)
		VALUES ($1, $2, 'FAILED', $4, $3, NOW())
		ON CONFLICT (id) DO UPDATE
		SET status = 'FAILED',
		    response_status_code = NULL,
		    response_time_ms = NULL,
		    response_body = EXCLUDED.response_body,
		    next_retry_at = NULL,
		    retry_lease_id = NULL
		WHERE deliveries.status IN ('PENDING', 'PENDING_RETRY', 'RETRY_IN_PROGRESS')
	`, deliveryID, eventID, responseBody, isManual)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows > 0, nil
}

func parkInactiveEndpointDelivery(ctx context.Context, deliveryID string, eventID string, isManual bool) (time.Time, bool, error) {
	return parkDeliveryForRetry(ctx, deliveryID, eventID, isManual, transientRetryDelay)
}

func parkDeliveryForRetry(ctx context.Context, deliveryID string, eventID string, isManual bool, delay time.Duration) (time.Time, bool, error) {
	if delay <= 0 {
		delay = transientRetryDelay
	}
	nextRetryAt := time.Now().UTC().Add(delay)
	res, err := db.ExecContext(ctx, `
		INSERT INTO deliveries (id, event_id, status, is_manual, retry_count, next_retry_at, created_at)
		VALUES ($1, $2, 'PENDING_RETRY', $4, 0, $3, NOW())
		ON CONFLICT (id) DO UPDATE
		SET status = 'PENDING_RETRY',
		    next_retry_at = EXCLUDED.next_retry_at,
		    retry_lease_id = NULL
		WHERE deliveries.status IN ('PENDING', 'PENDING_RETRY', 'RETRY_IN_PROGRESS')
	`, deliveryID, eventID, nextRetryAt, isManual)
	if err != nil {
		return time.Time{}, false, err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return time.Time{}, false, nil
	}
	if err := enqueueRetryDelivery(ctx, deliveryID, nextRetryAt); err != nil {
		slog.Error("Failed to enqueue parked inactive-endpoint delivery; DB state kept for reconciliation", "delivery_id", deliveryID, "next_retry_at", nextRetryAt, "error", err)
	}
	return nextRetryAt, true, nil
}

func scheduleRetryFromLease(ctx context.Context, deliveryID string, currentRetryCount int, retryLeaseID string) (time.Time, bool, error) {
	if currentRetryCount >= maxRetries {
		return time.Time{}, false, nil
	}
	delay := computeRetryDelay(currentRetryCount, deliveryID)
	nextRetryAt := time.Now().UTC().Add(delay)
	res, err := db.ExecContext(ctx, `
		UPDATE deliveries
		SET status = 'PENDING_RETRY', retry_count = $1, next_retry_at = $2, retry_lease_id = NULL
		WHERE id = $3 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $4
	`, currentRetryCount+1, nextRetryAt, deliveryID, retryLeaseID)
	if err != nil {
		return time.Time{}, false, err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return time.Time{}, false, nil
	}
	if err := enqueueRetryDelivery(ctx, deliveryID, nextRetryAt); err != nil {
		slog.Error("Failed to enqueue retry in delayed queue; DB state kept for reconciliation", "delivery_id", deliveryID, "next_retry_at", nextRetryAt, "error", err)
	}
	return nextRetryAt, true, nil
}

func computeRetryDelay(currentRetryCount int, jitterKey string) time.Duration {
	if currentRetryCount < 0 {
		currentRetryCount = 0
	}

	baseDelay := time.Duration(math.Pow(2, float64(currentRetryCount))) * retryBaseDelay
	if retryJitterPercent <= 0 {
		return baseDelay
	}

	// Deterministic jitter keeps retries idempotent across redeliveries while
	// still spreading load between distinct delivery IDs.
	h := fnv.New64a()
	_, _ = h.Write([]byte(jitterKey))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strconv.Itoa(currentRetryCount)))
	normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
	signed := normalized*2 - 1                             // [-1,1]
	multiplier := 1 + signed*(float64(retryJitterPercent)/100.0)
	delay := time.Duration(float64(baseDelay) * multiplier)
	minDelay := retryBaseDelay / 2
	if minDelay < time.Second {
		minDelay = time.Second
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func computeInactiveEndpointRequeueDelay(deliveryID string) time.Duration {
	baseDelay := inactiveEndpointRequeue
	if baseDelay <= 0 {
		baseDelay = inactiveEndpointRetryRequeueDelayDefault
	}
	if inactiveEndpointRequeueJ <= 0 {
		return baseDelay
	}

	// Deterministic jitter avoids synchronized requeue spikes for inactive endpoints.
	h := fnv.New64a()
	_, _ = h.Write([]byte("inactive-requeue"))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(deliveryID))
	normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
	signed := normalized*2 - 1                             // [-1,1]
	multiplier := 1 + signed*(float64(inactiveEndpointRequeueJ)/100.0)
	delay := time.Duration(float64(baseDelay) * multiplier)
	minDelay := baseDelay / 2
	if minDelay < 5*time.Second {
		minDelay = 5 * time.Second
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func computeTransientRequeueDelay(jitterKey string) time.Duration {
	baseDelay := transientRetryDelay
	if retryJitterPercent <= 0 {
		return baseDelay
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("transient-requeue"))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(jitterKey))
	normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
	signed := normalized*2 - 1                             // [-1,1]
	multiplier := 1 + signed*(float64(retryJitterPercent)/100.0)
	delay := time.Duration(float64(baseDelay) * multiplier)
	minDelay := baseDelay / 2
	if minDelay < time.Second {
		minDelay = time.Second
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func computeRetryEndpointFairnessDelay(jitterKey string) time.Duration {
	baseDelay := retryEndpointFairnessDly
	if baseDelay <= 0 {
		baseDelay = retryEndpointFairnessDelayDefault
	}
	if retryJitterPercent <= 0 {
		return baseDelay
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("retry-endpoint-fairness"))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(jitterKey))
	normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
	signed := normalized*2 - 1                             // [-1,1]
	multiplier := 1 + signed*(float64(retryJitterPercent)/100.0)
	delay := time.Duration(float64(baseDelay) * multiplier)
	minDelay := baseDelay / 2
	if minDelay < 100*time.Millisecond {
		minDelay = 100 * time.Millisecond
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func computeEndpointInflightAcquireRetryDelay(attempt int, endpointID string) time.Duration {
	if attempt < 1 {
		attempt = 1
	}

	delay := endpointGlobalInflightAcquireRetryBase
	maxDelay := endpointGlobalInflightAcquireRetryMax
	if maxDelay < delay {
		maxDelay = delay
	}
	for i := 1; i < attempt; i++ {
		if delay >= maxDelay || delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if endpointID == "" {
		return delay
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("endpoint-inflight-acquire-retry"))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(endpointID))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strconv.Itoa(attempt)))
	normalized := float64(h.Sum64()%1_000_000) / 999_999.0 // [0,1]
	signed := normalized*2 - 1                             // [-1,1]
	multiplier := 1 + signed*(float64(endpointGlobalInflightAcquireRetryJitterPercent)/100.0)
	jittered := time.Duration(float64(delay) * multiplier)
	minDelay := delay / 2
	if minDelay < 10*time.Millisecond {
		minDelay = 10 * time.Millisecond
	}
	if jittered < minDelay {
		jittered = minDelay
	}
	if jittered > maxDelay {
		jittered = maxDelay
	}
	return jittered
}

func enqueueRetryDelivery(ctx context.Context, deliveryID string, nextRetryAt time.Time) error {
	retryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return redisClient.ZAdd(retryCtx, retryZSetName, redis.Z{
		Score:  float64(nextRetryAt.UnixMilli()),
		Member: deliveryID,
	}).Err()
}

func enqueueRetryDeliveryBatch(ctx context.Context, members []redis.Z) error {
	if len(members) == 0 {
		return nil
	}
	retryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return redisClient.ZAdd(retryCtx, retryZSetName, members...).Err()
}

func buildPeriodicJitterSeed(consumerID string) int64 {
	var seedBytes [8]byte
	if _, err := cryptorand.Read(seedBytes[:]); err == nil {
		seed := int64(binary.LittleEndian.Uint64(seedBytes[:]))
		if seed == 0 {
			seed = 1
		}
		return seed
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("forwarder-periodic-jitter"))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(consumerID))
	_, _ = h.Write([]byte(":"))
	if hostname, err := os.Hostname(); err == nil {
		_, _ = h.Write([]byte(hostname))
	}
	seed := int64(h.Sum64() ^ uint64(time.Now().UnixNano()) ^ uint64(os.Getpid()))
	if seed == 0 {
		seed = 1
	}
	return seed
}

func configurePeriodicJitterRNG(consumerID string) {
	seed := buildPeriodicJitterSeed(consumerID)
	rng := rand.New(rand.NewSource(seed))
	var jitterMu sync.Mutex
	periodicJitterInt63nFn = func(n int64) int64 {
		if n <= 1 {
			return 0
		}
		jitterMu.Lock()
		v := rng.Int63n(n)
		jitterMu.Unlock()
		return v
	}
}

func computePeriodicLoopDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	if periodicLoopJitterPercent <= 0 {
		return base
	}

	window := (base * time.Duration(periodicLoopJitterPercent)) / 100
	if window <= 0 {
		return base
	}

	maxJitterNs := int64(window)
	if maxJitterNs > (math.MaxInt64-1)/2 {
		maxJitterNs = (math.MaxInt64 - 1) / 2
	}
	offset := periodicJitterInt63nFn(maxJitterNs*2+1) - maxJitterNs
	delay := base + time.Duration(offset)
	minDelay := base / 2
	if minDelay < 100*time.Millisecond {
		minDelay = 100 * time.Millisecond
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func newJitteredTicker(ctx context.Context, base time.Duration) <-chan time.Time {
	ch := make(chan time.Time)
	if base <= 0 {
		close(ch)
		return ch
	}

	go func() {
		defer close(ch)
		for {
			delay := computePeriodicLoopDelay(base)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			case tick := <-timer.C:
				select {
				case <-ctx.Done():
					return
				case ch <- tick:
				}
			}
		}
	}()
	return ch
}

func parseRedisStreamID(id string) (ms int64, seq uint64, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(id), "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	parsedMS, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || parsedMS < 0 {
		return 0, 0, false
	}
	parsedSeq, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return parsedMS, parsedSeq, true
}

func compareRedisStreamIDs(a string, b string) int {
	aMS, aSeq, aOK := parseRedisStreamID(a)
	bMS, bSeq, bOK := parseRedisStreamID(b)
	if !aOK || !bOK {
		return strings.Compare(a, b)
	}
	if aMS < bMS {
		return -1
	}
	if aMS > bMS {
		return 1
	}
	if aSeq < bSeq {
		return -1
	}
	if aSeq > bSeq {
		return 1
	}
	return 0
}

func minRedisStreamID(a string, b string) string {
	if compareRedisStreamIDs(a, b) <= 0 {
		return a
	}
	return b
}

func previousRedisStreamID(id string) (string, bool) {
	ms, seq, ok := parseRedisStreamID(id)
	if !ok {
		return "", false
	}
	if seq > 0 {
		return fmt.Sprintf("%d-%d", ms, seq-1), true
	}
	if ms == 0 {
		return "", false
	}
	return fmt.Sprintf("%d-%d", ms-1, uint64(math.MaxUint64)), true
}

func nextRedisStreamID(id string) (string, bool) {
	ms, seq, ok := parseRedisStreamID(id)
	if !ok {
		return "", false
	}
	if seq < uint64(math.MaxUint64) {
		return fmt.Sprintf("%d-%d", ms, seq+1), true
	}
	if ms == math.MaxInt64 {
		return "", false
	}
	return fmt.Sprintf("%d-0", ms+1), true
}

func findStreamGroup(groups []redis.XInfoGroup, name string) (redis.XInfoGroup, bool) {
	for _, group := range groups {
		if group.Name == name {
			return group, true
		}
	}
	return redis.XInfoGroup{}, false
}

func computeSafeStreamTrimUpperBound(ctx context.Context, group redis.XInfoGroup) (string, bool, error) {
	if group.Pending <= 0 {
		lastDelivered := strings.TrimSpace(group.LastDeliveredID)
		if lastDelivered == "" || compareRedisStreamIDs(lastDelivered, "0-0") <= 0 {
			return "", false, nil
		}
		return lastDelivered, true, nil
	}

	pending, err := redisClient.XPending(ctx, streamName, group.Name).Result()
	if err != nil {
		return "", false, err
	}
	if pending == nil || pending.Count <= 0 {
		return "", false, nil
	}

	oldestPending := strings.TrimSpace(pending.Lower)
	if oldestPending == "" {
		return "", false, nil
	}
	safeUpper, ok := previousRedisStreamID(oldestPending)
	if !ok || compareRedisStreamIDs(safeUpper, "0-0") <= 0 {
		return "", false, nil
	}
	return safeUpper, true, nil
}

func trimMainStreamOnce(ctx context.Context, now time.Time) (int64, bool, error) {
	trimCtx, cancel := context.WithTimeout(ctx, streamTrimRedisTimeout)
	defer cancel()

	groups, err := redisClient.XInfoGroups(trimCtx, streamName).Result()
	if err != nil {
		if strings.Contains(err.Error(), "no such key") {
			return 0, false, nil
		}
		return 0, false, err
	}

	group, ok := findStreamGroup(groups, forwarderGroup)
	if !ok {
		return 0, false, nil
	}

	safeUpper, ok, err := computeSafeStreamTrimUpperBound(trimCtx, group)
	if err != nil {
		return 0, false, err
	}
	if !ok {
		return 0, false, nil
	}

	safeExclusiveUpper, ok := nextRedisStreamID(safeUpper)
	if !ok {
		return 0, false, nil
	}

	if streamTrimRetention <= 0 {
		return 0, false, nil
	}
	retentionCutoffMs := now.UTC().Add(-streamTrimRetention).UnixMilli()
	if retentionCutoffMs < 0 {
		retentionCutoffMs = 0
	}
	retentionCutoffID := fmt.Sprintf("%d-0", retentionCutoffMs)
	trimUpTo := minRedisStreamID(safeExclusiveUpper, retentionCutoffID)
	if compareRedisStreamIDs(trimUpTo, "0-0") <= 0 {
		return 0, false, nil
	}

	trimmed, err := redisClient.Do(trimCtx, "XTRIM", streamName, "MINID", "~", trimUpTo, "LIMIT", streamTrimMaxPerCycle).Int64()
	if err != nil {
		return 0, false, err
	}
	// Approximate trim may keep a small tail due to radix-tree granularity.
	// Run exact trim fallback to clean up leftover acknowledged entries.
	if trimmed == 0 {
		trimmed, err = redisClient.Do(trimCtx, "XTRIM", streamName, "MINID", trimUpTo).Int64()
		if err != nil {
			return 0, false, err
		}
	}
	return trimmed, trimmed > 0, nil
}

// retryWorker drains delayed retries from Redis ZSET and re-forwards them.
// PostgreSQL remains source of truth; periodic reconciliation rehydrates ZSET.
func retryWorker(ctx context.Context) {
	reconcileCtx, reconcileCancel := context.WithTimeout(ctx, 45*time.Second)
	if err := recoverStaleRetryClaims(reconcileCtx); err != nil {
		slog.Error("Initial stale retry-claim recovery failed", "error", err)
	}
	if err := reconcileRetryQueue(reconcileCtx); err != nil {
		slog.Error("Initial retry queue reconciliation failed", "error", err)
	}
	reconcileCancel()
	processPendingRetries(ctx)

	retryTicker := newJitteredTicker(ctx, retryPollInterval)
	reconcileTicker := newJitteredTicker(ctx, retryReconcileInterval)

	for {
		select {
		case <-ctx.Done():
			return
		case <-retryTicker:
			processPendingRetries(ctx)
		case <-reconcileTicker:
			reconcileCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			if err := recoverStaleRetryClaims(reconcileCtx); err != nil {
				slog.Error("Stale retry-claim recovery failed", "error", err)
			}
			if err := reconcileRetryQueue(reconcileCtx); err != nil {
				slog.Error("Retry queue reconciliation failed", "error", err)
			}
			cancel()
			processPendingRetries(ctx)
		}
	}
}

func queueMetricsWorker(ctx context.Context) {
	collectQueueMetrics(ctx)
	ticker := newJitteredTicker(ctx, 10*time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker:
			collectQueueMetrics(ctx)
		}
	}
}

func streamTrimWorker(ctx context.Context) {
	if streamTrimRetention <= 0 {
		slog.Info("Main stream trim is disabled")
		return
	}
	ticker := newJitteredTicker(ctx, streamTrimInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker:
			trimmed, changed, err := trimMainStreamOnce(ctx, time.Now().UTC())
			if err != nil {
				streamTrimCyclesTotal.WithLabelValues("error").Inc()
				slog.Error("Main stream trim cycle failed", "error", err)
				continue
			}
			if !changed {
				streamTrimCyclesTotal.WithLabelValues("noop").Inc()
				continue
			}
			streamTrimCyclesTotal.WithLabelValues("trimmed").Inc()
			streamTrimmedEntriesTotal.Add(float64(trimmed))
		}
	}
}

func collectQueueMetrics(ctx context.Context) {
	metricsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if retryDepth, err := redisClient.ZCard(metricsCtx, retryZSetName).Result(); err == nil {
		retryQueueDepth.Set(float64(retryDepth))
	} else {
		slog.Warn("Failed to read retry queue depth", "error", err)
	}

	if dlqLen, err := redisClient.XLen(metricsCtx, dlqStreamName).Result(); err == nil {
		dlqDepth.Set(float64(dlqLen))
	} else if strings.Contains(err.Error(), "no such key") {
		dlqDepth.Set(0)
	} else {
		slog.Warn("Failed to read DLQ depth", "error", err)
	}

	if mainLen, err := redisClient.XLen(metricsCtx, streamName).Result(); err == nil {
		mainStreamDepth.Set(float64(mainLen))
	} else if strings.Contains(err.Error(), "no such key") {
		mainStreamDepth.Set(0)
	} else {
		slog.Warn("Failed to read main stream depth", "error", err)
	}

	groups, err := redisClient.XInfoGroups(metricsCtx, streamName).Result()
	if err != nil {
		if strings.Contains(err.Error(), "no such key") {
			streamGroupPending.Set(0)
			streamGroupLag.Set(0)
			return
		}
		slog.Warn("Failed to read consumer group metrics", "error", err)
		return
	}
	for _, group := range groups {
		if group.Name != forwarderGroup {
			continue
		}
		streamGroupPending.Set(float64(group.Pending))
		streamGroupLag.Set(float64(group.Lag))
		return
	}
	streamGroupPending.Set(0)
	streamGroupLag.Set(0)
}

// processPendingRetries fetches and processes due retry IDs from Redis delayed queue.
func processPendingRetries(ctx context.Context) {
	windowSize := retryBatchSize * retryDrainWindowFactor
	if windowSize < retryBatchSize {
		windowSize = retryBatchSize
	}

	for {
		now := time.Now().UTC()
		candidateIDs, err := listDueRetryDeliveryIDs(ctx, now, windowSize)
		if err != nil {
			slog.Error("Error listing due retries from delayed queue", "error", err)
			return
		}
		if len(candidateIDs) == 0 {
			return
		}
		retryDueCandidatesTotal.Add(float64(len(candidateIDs)))

		selectedIDs := candidateIDs
		var selectedHints map[string]retryDispatchHint
		if retryEndpointMaxInflight > 0 {
			hints, hintErr := loadRetryDispatchHints(ctx, candidateIDs)
			if hintErr != nil {
				slog.Error("Failed to preload retry dispatch hints for fair dequeue; falling back to queue order", "error", hintErr)
			} else {
				ordered := reorderRetryIDsByEndpointFairness(candidateIDs, hints)
				if len(ordered) > retryBatchSize {
					selectedIDs = ordered[:retryBatchSize]
				} else {
					selectedIDs = ordered
				}
				selectedHints = make(map[string]retryDispatchHint, len(selectedIDs))
				for i := range selectedIDs {
					if hint, ok := hints[selectedIDs[i]]; ok {
						selectedHints[selectedIDs[i]] = hint
					}
				}
			}
		}
		if len(selectedIDs) > retryBatchSize {
			selectedIDs = selectedIDs[:retryBatchSize]
		}

		claimNow := time.Now().UTC()
		claimedIDs, claimErr := claimDueRetryDeliveryIDs(ctx, claimNow, selectedIDs)
		if claimErr != nil {
			slog.Error("Error claiming due retries from delayed queue", "error", claimErr)
			return
		}
		if len(claimedIDs) == 0 {
			retryDueClaimConflictsTotal.Inc()
			if len(candidateIDs) < windowSize {
				return
			}
			if retryClaimConflictBackoff > 0 {
				timer := time.NewTimer(retryClaimConflictBackoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			continue
		}
		retryDueClaimedTotal.Add(float64(len(claimedIDs)))

		processRetryIDBatchWithHints(ctx, claimedIDs, selectedHints)
		if len(candidateIDs) < windowSize {
			return
		}
	}
}

func processRetryIDBatch(ctx context.Context, ids []string) {
	processRetryIDBatchWithHints(ctx, ids, nil)
}

func processRetryIDBatchWithHints(ctx context.Context, ids []string, preloadedHints map[string]retryDispatchHint) {
	retryHints := map[string]retryDispatchHint{}
	if retryEndpointMaxInflight > 0 && len(ids) > 0 {
		if len(preloadedHints) > 0 {
			retryHints = preloadedHints
			ids = reorderRetryIDsByEndpointFairness(ids, retryHints)
		} else {
			hints, err := loadRetryDispatchHints(ctx, ids)
			if err != nil {
				slog.Error("Failed to load retry dispatch hints in bulk; falling back to per-delivery lookups", "error", err)
			} else {
				retryHints = hints
				ids = reorderRetryIDsByEndpointFairness(ids, hints)
			}
		}
	}

	sem := make(chan struct{}, retryConcurrency)
	var wg sync.WaitGroup

	for i := range ids {
		deliveryID := ids[i]
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			retryCtx, retryCancel := context.WithTimeout(ctx, 30*time.Second)
			defer retryCancel()

			if retryEndpointMaxInflight > 0 {
				hint, ok := retryHints[deliveryID]
				hintErr := error(nil)
				if !ok {
					hint, hintErr = loadRetryDispatchHint(retryCtx, deliveryID)
				}
				if hintErr != nil {
					slog.Error("Failed to load retry dispatch hint; requeueing in delayed queue", "delivery_id", deliveryID, "error", hintErr)
					delay := computeTransientRequeueDelay(deliveryID)
					if enqueueErr := enqueueRetryDelivery(retryCtx, deliveryID, time.Now().UTC().Add(delay)); enqueueErr != nil {
						slog.Error("Failed to requeue delivery after hint error", "delivery_id", deliveryID, "error", enqueueErr)
					}
					return
				}
				if !hint.pendingRetry {
					// Delivery is already terminal or currently handled by another worker.
					return
				}
				if !hint.endpointActive {
					delay := computeInactiveEndpointRequeueDelay(deliveryID)
					requeued, requeueErr := requeuePendingRetryDelivery(retryCtx, deliveryID, delay)
					if requeueErr != nil {
						slog.Error("Failed to requeue inactive-endpoint retry delivery", "delivery_id", deliveryID, "error", requeueErr)
						return
					}
					if requeued {
						retryNonClaimableRequeuesTotal.Inc()
						slog.Info("Inactive-endpoint retry delivery requeued", "delivery_id", deliveryID, "delay_ms", delay.Milliseconds())
					}
					return
				}

				releaseRetrySlot, acquired := tryAcquireRetryEndpointSlot(hint.endpointID)
				if !acquired {
					delay := computeRetryEndpointFairnessDelay(deliveryID)
					retryEndpointFairnessDeferralsTotal.Inc()
					slog.Info("Deferring retry delivery due to per-endpoint retry worker cap",
						"endpoint_id", hint.endpointID,
						"delivery_id", deliveryID,
						"retry_delay_ms", delay.Milliseconds(),
						"endpoint_retry_cap", retryEndpointMaxInflight,
					)
					requeued, requeueErr := requeuePendingRetryDelivery(retryCtx, deliveryID, delay)
					if requeueErr != nil {
						slog.Error("Failed to defer retry delivery after per-endpoint cap", "delivery_id", deliveryID, "endpoint_id", hint.endpointID, "error", requeueErr)
						return
					}
					if !requeued {
						slog.Debug("Skipping fairness deferral update because delivery is no longer pending retry", "delivery_id", deliveryID)
					}
					return
				}
				defer releaseRetrySlot()
			}

			row, ok, err := claimRetryDelivery(retryCtx, deliveryID)
			if err != nil {
				slog.Error("Failed to claim retry delivery from DB; requeueing in delayed queue", "delivery_id", deliveryID, "error", err)
				delay := computeTransientRequeueDelay(deliveryID)
				if enqueueErr := enqueueRetryDelivery(retryCtx, deliveryID, time.Now().UTC().Add(delay)); enqueueErr != nil {
					slog.Error("Failed to requeue delivery after claim error", "delivery_id", deliveryID, "error", enqueueErr)
				}
				return
			}
			if !ok {
				// Delivery may be temporarily non-claimable (e.g. endpoint inactive)
				// or already terminal. Requeue only if it is still PENDING_RETRY.
				delay := computeInactiveEndpointRequeueDelay(deliveryID)
				requeued, requeueErr := requeuePendingRetryDelivery(retryCtx, deliveryID, delay)
				if requeueErr != nil {
					slog.Error("Failed to requeue non-claimable retry delivery", "delivery_id", deliveryID, "error", requeueErr)
					return
				}
				if requeued {
					retryNonClaimableRequeuesTotal.Inc()
					slog.Info("Non-claimable retry delivery requeued", "delivery_id", deliveryID, "delay_ms", delay.Milliseconds())
				}
				return
			}

			processSingleRetry(retryCtx, row)
		}()
	}

	wg.Wait()
}

func tryAcquireRetryEndpointSlot(endpointID string) (func(), bool) {
	if retryEndpointMaxInflight <= 0 || endpointID == "" {
		return func() {}, true
	}

	now := time.Now().UTC()
	retryEndpointMu.Lock()
	entry, ok := retryEndpointSlots[endpointID]
	if !ok {
		entry = &endpointInflightEntry{
			slots:    make(chan struct{}, retryEndpointMaxInflight),
			lastUsed: now,
		}
		retryEndpointSlots[endpointID] = entry
	} else {
		entry.lastUsed = now
	}

	select {
	case entry.slots <- struct{}{}:
		retryEndpointMu.Unlock()
		released := false
		return func() {
			if released {
				return
			}
			released = true
			<-entry.slots
			retryEndpointMu.Lock()
			entry.lastUsed = time.Now().UTC()
			retryEndpointMu.Unlock()
		}, true
	default:
		retryEndpointMu.Unlock()
		return nil, false
	}
}

func loadRetryDispatchHints(ctx context.Context, deliveryIDs []string) (map[string]retryDispatchHint, error) {
	hints := make(map[string]retryDispatchHint, len(deliveryIDs))
	if len(deliveryIDs) == 0 {
		return hints, nil
	}

	args := make([]interface{}, 0, len(deliveryIDs))
	placeholders := make([]string, 0, len(deliveryIDs))
	for i := range deliveryIDs {
		args = append(args, deliveryIDs[i])
		placeholders = append(placeholders, fmt.Sprintf("$%d", i+1))
	}

	query := fmt.Sprintf(`
		SELECT d.id::text, d.status, ep.id::text, ep.is_active
		FROM deliveries d
		JOIN events e ON e.id = d.event_id
		JOIN endpoints ep ON ep.id = e.endpoint_id
		WHERE d.id IN (%s)
	`, strings.Join(placeholders, ","))

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			deliveryID     string
			status         string
			endpointID     string
			endpointActive bool
		)
		if err := rows.Scan(&deliveryID, &status, &endpointID, &endpointActive); err != nil {
			return nil, err
		}
		hints[deliveryID] = retryDispatchHint{
			endpointID:     endpointID,
			pendingRetry:   status == "PENDING_RETRY",
			endpointActive: endpointActive,
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return hints, nil
}

func reorderRetryIDsByEndpointFairness(ids []string, hints map[string]retryDispatchHint) []string {
	if len(ids) <= 1 || len(hints) == 0 {
		return ids
	}

	perEndpoint := make(map[string][]string, len(ids))
	endpointOrder := make([]string, 0, len(ids))
	passthrough := make([]string, 0, len(ids))

	for i := range ids {
		deliveryID := ids[i]
		hint, ok := hints[deliveryID]
		if !ok || !hint.pendingRetry || !hint.endpointActive || hint.endpointID == "" {
			passthrough = append(passthrough, deliveryID)
			continue
		}
		if _, exists := perEndpoint[hint.endpointID]; !exists {
			endpointOrder = append(endpointOrder, hint.endpointID)
		}
		perEndpoint[hint.endpointID] = append(perEndpoint[hint.endpointID], deliveryID)
	}

	if len(perEndpoint) <= 1 {
		return ids
	}

	ordered := make([]string, 0, len(ids))
	for {
		added := false
		for i := range endpointOrder {
			endpointID := endpointOrder[i]
			queue := perEndpoint[endpointID]
			if len(queue) == 0 {
				continue
			}
			ordered = append(ordered, queue[0])
			perEndpoint[endpointID] = queue[1:]
			added = true
		}
		if !added {
			break
		}
	}

	ordered = append(ordered, passthrough...)
	return ordered
}

func loadRetryDispatchHint(ctx context.Context, deliveryID string) (retryDispatchHint, error) {
	hint := retryDispatchHint{}
	var status string
	err := db.QueryRowContext(ctx, `
		SELECT d.status, ep.id, ep.is_active
		FROM deliveries d
		JOIN events e ON e.id = d.event_id
		JOIN endpoints ep ON ep.id = e.endpoint_id
		WHERE d.id = $1
	`, deliveryID).Scan(&status, &hint.endpointID, &hint.endpointActive)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return retryDispatchHint{}, nil
		}
		return retryDispatchHint{}, err
	}

	hint.pendingRetry = status == "PENDING_RETRY"
	return hint, nil
}

func claimRetryDelivery(ctx context.Context, deliveryID string) (retryDeliveryRow, bool, error) {
	row := retryDeliveryRow{}
	leaseDeadline := time.Now().UTC().Add(retryProcessingLease)
	leaseID := uuid.New().String()

	query := `
		WITH claimed AS (
			SELECT d.id, d.retry_count, d.event_id
			FROM deliveries d
			WHERE d.id = $1 AND d.status = 'PENDING_RETRY'
			FOR UPDATE
		)
		UPDATE deliveries d
		SET status = 'RETRY_IN_PROGRESS', next_retry_at = $2, retry_lease_id = $3
		FROM claimed c
		JOIN events e ON e.id = c.event_id
		JOIN endpoints ep ON ep.id = e.endpoint_id AND ep.is_active = true
		WHERE d.id = c.id
		RETURNING d.id, c.event_id, c.retry_count, d.retry_lease_id, d.is_manual,
		          e.http_method, e.encryption_version, e.query_params, e.created_at,
		          ep.slug, ep.target_url, ep.id,
		          COALESCE(ep.delivery_circuit_breaker_threshold, $4),
		          COALESCE(ep.delivery_circuit_breaker_open_seconds, $5)
	`

	err := db.QueryRowContext(
		ctx,
		query,
		deliveryID,
		leaseDeadline,
		leaseID,
		deliveryCircuitBreakerThresholdDefault,
		deliveryCircuitBreakerOpenSecondsDefault,
	).Scan(
		&row.DeliveryID,
		&row.EventID,
		&row.RetryCount,
		&row.RetryLeaseID,
		&row.IsManual,
		&row.HTTPMethod,
		&row.EncryptionVersion,
		&row.QueryParamsJSON,
		&row.ReceivedAt,
		&row.Slug,
		&row.TargetURL,
		&row.EndpointID,
		&row.CircuitBreakerThreshold,
		&row.CircuitBreakerOpenSeconds,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return retryDeliveryRow{}, false, nil
		}
		return retryDeliveryRow{}, false, err
	}
	row.TargetURL = resolveBoundDeliveryTargetURL(ctx, row.DeliveryID, row.TargetURL)
	return row, true, nil
}

func resolveBoundDeliveryTargetURL(ctx context.Context, deliveryID string, fallback string) string {
	resolved := strings.TrimSpace(fallback)
	if strings.TrimSpace(deliveryID) == "" {
		return resolved
	}
	var storedTargetURL string
	if err := db.QueryRowContext(ctx, `
		SELECT COALESCE(target_url, '')
		FROM deliveries
		WHERE id = $1
	`, deliveryID).Scan(&storedTargetURL); err != nil {
		return resolved
	}
	storedTargetURL = strings.TrimSpace(storedTargetURL)
	if storedTargetURL == "" {
		return resolved
	}
	return storedTargetURL
}

func listDueRetryDeliveryIDs(ctx context.Context, now time.Time, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	if redisClient == nil {
		return nil, errors.New("redis client is not initialized")
	}

	scanCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return redisClient.ZRangeByScore(scanCtx, retryZSetName, &redis.ZRangeBy{
		Min:    "-inf",
		Max:    strconv.FormatInt(now.UnixMilli(), 10),
		Offset: 0,
		Count:  int64(limit),
	}).Result()
}

func claimDueRetryDeliveryIDs(ctx context.Context, now time.Time, candidateIDs []string) ([]string, error) {
	if len(candidateIDs) == 0 {
		return nil, nil
	}
	if redisClient == nil {
		return nil, errors.New("redis client is not initialized")
	}

	claimCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	args := make([]interface{}, 0, len(candidateIDs)+1)
	args = append(args, now.UnixMilli())
	for i := range candidateIDs {
		args = append(args, candidateIDs[i])
	}

	result, err := claimDueRetriesScript.Run(claimCtx, redisClient, []string{retryZSetName}, args...).Result()
	if err != nil {
		return nil, err
	}
	rawMembers, ok := result.([]interface{})
	if !ok {
		if stringMembers, ok := result.([]string); ok {
			return stringMembers, nil
		}
		return nil, fmt.Errorf("unexpected delayed queue claim result type %T", result)
	}
	ids := make([]string, 0, len(rawMembers))
	for i := range rawMembers {
		switch typed := rawMembers[i].(type) {
		case string:
			ids = append(ids, typed)
		case []byte:
			ids = append(ids, string(typed))
		default:
			ids = append(ids, fmt.Sprint(typed))
		}
	}
	return ids, nil
}

// reconcileRetryQueue backfills Redis delayed queue from Postgres source of truth.
// This recovers jobs when ZSET enqueue failed or Redis was restored from empty state.
func reconcileRetryQueue(ctx context.Context) error {
	cursorTime := time.Time{}
	cursorID := "00000000-0000-0000-0000-000000000000"
	reconcileUntil := time.Now().UTC().Add(retryReconcileLookahead)

	for {
		rows, err := db.QueryContext(ctx, `
			SELECT id, next_retry_at
			FROM deliveries
			WHERE status = 'PENDING_RETRY'
			  AND next_retry_at IS NOT NULL
			  AND next_retry_at <= $3
			  AND (next_retry_at > $1 OR (next_retry_at = $1 AND id::text > $2))
			ORDER BY next_retry_at ASC, id::text ASC
			LIMIT $4
		`, cursorTime, cursorID, reconcileUntil, retryReconcileBatch)
		if err != nil {
			return err
		}

		type pendingRetry struct {
			deliveryID string
			nextRetry  time.Time
		}
		items := make([]pendingRetry, 0, retryReconcileBatch)
		for rows.Next() {
			var item pendingRetry
			if err := rows.Scan(&item.deliveryID, &item.nextRetry); err != nil {
				rows.Close()
				return err
			}
			items = append(items, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		if len(items) == 0 {
			return nil
		}

		batchMembers := make([]redis.Z, 0, len(items))
		for i := range items {
			batchMembers = append(batchMembers, redis.Z{
				Score:  float64(items[i].nextRetry.UnixMilli()),
				Member: items[i].deliveryID,
			})
		}
		if err := enqueueRetryDeliveryBatch(ctx, batchMembers); err != nil {
			slog.Error("Failed to backfill retry batch into delayed queue; falling back to per-delivery enqueue", "batch_size", len(items), "error", err)
			for _, item := range items {
				if singleErr := enqueueRetryDelivery(ctx, item.deliveryID, item.nextRetry); singleErr != nil {
					slog.Error("Failed to backfill retry into delayed queue", "delivery_id", item.deliveryID, "error", singleErr)
				}
			}
		}

		last := items[len(items)-1]
		cursorTime = last.nextRetry
		cursorID = last.deliveryID
		if len(items) < retryReconcileBatch {
			return nil
		}
	}
}

// recoverStaleRetryClaims moves expired RETRY_IN_PROGRESS rows back to
// PENDING_RETRY and re-enqueues them into the delayed queue.
func recoverStaleRetryClaims(ctx context.Context) error {
	recoveredCount := 0
	hitBatchCap := false
	for batch := 0; batch < retryRecoveryMaxBatches; batch++ {
		rows, err := db.QueryContext(ctx, `
			WITH candidates AS (
				SELECT id
				FROM deliveries
				WHERE status = 'RETRY_IN_PROGRESS'
				  AND next_retry_at IS NOT NULL
				  AND next_retry_at <= NOW()
				ORDER BY next_retry_at ASC, id ASC
				LIMIT $1
				FOR UPDATE SKIP LOCKED
			),
			recovered AS (
				UPDATE deliveries d
				SET status = 'PENDING_RETRY',
				    next_retry_at = NOW() + (random() * $2::double precision) * INTERVAL '1 millisecond',
				    retry_lease_id = NULL
				FROM candidates c
				WHERE d.id = c.id
				RETURNING d.id, d.next_retry_at
			)
			SELECT id, next_retry_at FROM recovered
		`, retryRecoveryBatchSize, retryRecoveryJitterMs)
		if err != nil {
			return err
		}

		batchMembers := make([]redis.Z, 0, retryRecoveryBatchSize)
		batchRecovered := 0
		for rows.Next() {
			var deliveryID string
			var nextRetryAt time.Time
			if scanErr := rows.Scan(&deliveryID, &nextRetryAt); scanErr != nil {
				rows.Close()
				return scanErr
			}
			batchRecovered++
			recoveredCount++
			retryClaimsRecoveredTotal.Inc()
			batchMembers = append(batchMembers, redis.Z{
				Score:  float64(nextRetryAt.UnixMilli()),
				Member: deliveryID,
			})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		if batchRecovered == 0 {
			break
		}
		if enqueueErr := enqueueRetryDeliveryBatch(ctx, batchMembers); enqueueErr != nil {
			slog.Error("Failed to enqueue recovered stale retry claim batch; falling back to per-delivery enqueue",
				"batch_size", batchRecovered,
				"error", enqueueErr,
			)
			for i := range batchMembers {
				deliveryID, _ := batchMembers[i].Member.(string)
				nextRetryAt := time.UnixMilli(int64(batchMembers[i].Score)).UTC()
				if singleErr := enqueueRetryDelivery(ctx, deliveryID, nextRetryAt); singleErr != nil {
					slog.Error("Failed to enqueue recovered stale retry claim", "delivery_id", deliveryID, "error", singleErr)
				}
			}
		}
		if batchRecovered < retryRecoveryBatchSize {
			break
		}
		if batch == retryRecoveryMaxBatches-1 {
			hitBatchCap = true
		}
	}
	if recoveredCount > 0 {
		slog.Warn("Recovered stale retry claims", "count", recoveredCount, "hit_batch_cap", hitBatchCap)
	}
	return nil
}

func loadRetryDeliveryPayload(ctx context.Context, row *retryDeliveryRow) error {
	if row == nil {
		return errors.New("retry delivery row is nil")
	}
	// Tests that construct retry rows directly may already embed payload bytes.
	if len(row.HeadersJSON) > 0 {
		return nil
	}

	query := `
		SELECT headers, payload, payload_nonce, encryption_version
		FROM events
		WHERE id = $1
	`
	if payloadPartitionsEnabled {
		query = `
			SELECT e.headers,
			       COALESCE(p.payload, e.payload),
			       COALESCE(p.payload_nonce, e.payload_nonce),
			       COALESCE(p.encryption_version, e.encryption_version)
			FROM events e
			LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
			WHERE e.id = $1
		`
	}

	return db.QueryRowContext(ctx, query, row.EventID).Scan(
		&row.HeadersJSON,
		&row.Payload,
		&row.PayloadNonce,
		&row.EncryptionVersion,
	)
}

func processSingleRetry(ctx context.Context, row retryDeliveryRow) {
	// Fast-path guard: do not burn endpoint gates while key material is missing.
	if row.EncryptionVersion.Valid && strings.TrimSpace(row.EncryptionVersion.String) != "" && len(encryptionKey) == 0 {
		slog.Warn("Encrypted retry cannot be processed yet; requeueing", "delivery_id", row.DeliveryID)
		if requeueErr := requeueRetryWithDelay(ctx, row.DeliveryID, row.RetryLeaseID, encryptionKeyRetryDelay); requeueErr != nil {
			slog.Error("Failed to requeue encrypted retry", "delivery_id", row.DeliveryID, "error", requeueErr)
		}
		return
	}

	circuitOpen, circuitRetryAfter, circuitErr := readEndpointCircuitBreakerState(ctx, row.EndpointID, row.CircuitBreakerThreshold, row.CircuitBreakerOpenSeconds)
	if circuitErr != nil {
		endpointCircuitBreakerFallbackTotal.Inc()
		slog.Warn("Downstream circuit breaker state lookup failed; continuing retry delivery", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "error", circuitErr)
		circuitOpen = false
	}
	if circuitOpen {
		if circuitRetryAfter <= 0 {
			_, openDuration := normalizeDeliveryCircuitBreakerPolicy(row.CircuitBreakerThreshold, row.CircuitBreakerOpenSeconds)
			circuitRetryAfter = openDuration
		}
		if circuitRetryAfter <= 0 {
			circuitRetryAfter = time.Duration(deliveryCircuitBreakerOpenSecondsDefault) * time.Second
		}
		endpointCircuitBreakerOpenTotal.Inc()
		slog.Info("Downstream circuit breaker is open; requeueing retry delivery",
			"endpoint_id", row.EndpointID,
			"delivery_id", row.DeliveryID,
			"retry_after_ms", circuitRetryAfter.Milliseconds(),
		)
		if requeueErr := requeueRetryWithDelay(ctx, row.DeliveryID, row.RetryLeaseID, circuitRetryAfter); requeueErr != nil {
			slog.Error("Failed to requeue retry delivery while downstream circuit breaker is open", "delivery_id", row.DeliveryID, "error", requeueErr)
		}
		deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
		circuitErrMsg := "downstream circuit breaker open"
		if _, updateErr := db.ExecContext(ctx, `
			UPDATE deliveries
			SET response_status_code = NULL, response_time_ms = NULL, response_body = $1
			WHERE id = $2 AND status = 'PENDING_RETRY'
		`, circuitErrMsg, row.DeliveryID); updateErr != nil {
			slog.Warn("Failed to update response fields for retry circuit-breaker deferral", "delivery_id", row.DeliveryID, "error", updateErr)
		}
		return
	}

	acquireCtx, acquireCancel := context.WithTimeout(ctx, streamEndpointAcquireTO)
	defer acquireCancel()

	if err := waitForEndpointRateLimit(acquireCtx, row.EndpointID); err != nil {
		// Keep retry worker fair under endpoint hotspots: do not block a retry
		// goroutine for long gate waits; defer lease back to delayed queue.
		if ctx.Err() == nil {
			retryDelay := computeTransientRequeueDelay(row.DeliveryID)
			slog.Info("Deferring retry delivery due to endpoint throttle gate timeout", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "retry_delay_ms", retryDelay.Milliseconds())
			streamBackpressureDeferralsTotal.WithLabelValues("retry_rate_limit_timeout").Inc()
			if requeueErr := requeueRetryWithDelay(ctx, row.DeliveryID, row.RetryLeaseID, retryDelay); requeueErr != nil {
				slog.Error("Failed to defer retry after endpoint throttle timeout", "delivery_id", row.DeliveryID, "error", requeueErr)
			}
			return
		}
		slog.Error("Endpoint backpressure wait interrupted", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "error", err)
		if requeueErr := requeueRetrySoon(ctx, row.DeliveryID, row.RetryLeaseID); requeueErr != nil {
			slog.Error("Failed to requeue after throttle interruption", "delivery_id", row.DeliveryID, "error", requeueErr)
		}
		return
	}
	releaseInflight, err := acquireEndpointInflightSlot(acquireCtx, row.EndpointID)
	if err != nil {
		if ctx.Err() == nil {
			retryDelay := computeTransientRequeueDelay(row.DeliveryID)
			slog.Info("Deferring retry delivery due to endpoint inflight gate timeout", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "retry_delay_ms", retryDelay.Milliseconds())
			streamBackpressureDeferralsTotal.WithLabelValues("retry_inflight_timeout").Inc()
			if requeueErr := requeueRetryWithDelay(ctx, row.DeliveryID, row.RetryLeaseID, retryDelay); requeueErr != nil {
				slog.Error("Failed to defer retry after endpoint inflight timeout", "delivery_id", row.DeliveryID, "error", requeueErr)
			}
			return
		}
		slog.Error("Endpoint inflight slot wait interrupted", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "error", err)
		if requeueErr := requeueRetrySoon(ctx, row.DeliveryID, row.RetryLeaseID); requeueErr != nil {
			slog.Error("Failed to requeue after inflight interruption", "delivery_id", row.DeliveryID, "error", requeueErr)
		}
		return
	}
	defer releaseInflight()

	if err := loadRetryDeliveryPayload(ctx, &row); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			corruptionErr := errors.New("retry event payload missing")
			slog.Error("Retry event payload missing; moving to FAILED", "delivery_id", row.DeliveryID, "event_id", row.EventID)
			marked, markErr := markRetryCorrupted(ctx, row.DeliveryID, row.RetryLeaseID, corruptionErr)
			if markErr != nil {
				slog.Error("Failed to mark retry with missing payload", "delivery_id", row.DeliveryID, "error", markErr)
				return
			}
			if !marked {
				slog.Warn("Skipping missing-payload retry transition because lease ownership changed", "delivery_id", row.DeliveryID)
				return
			}
			pushToDLQ(ctx, map[string]interface{}{
				"delivery_id": row.DeliveryID,
				"event_id":    row.EventID,
				"slug":        row.Slug,
				"target_url":  row.TargetURL,
				"reason":      "retry_event_payload_missing",
				"error":       corruptionErr.Error(),
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			})
			deliveriesTotal.WithLabelValues("failed").Inc()
			return
		}

		slog.Error("Failed to load retry payload; requeueing soon", "delivery_id", row.DeliveryID, "event_id", row.EventID, "error", err)
		if requeueErr := requeueRetrySoon(ctx, row.DeliveryID, row.RetryLeaseID); requeueErr != nil {
			slog.Error("Failed to requeue retry after payload load error", "delivery_id", row.DeliveryID, "error", requeueErr)
		}
		return
	}

	headers, payload, err := decodeStoredEvent(row.HeadersJSON, row.Payload, row.PayloadNonce, row.EncryptionVersion)
	if err != nil {
		if errors.Is(err, errEncryptionKeyMissing) {
			slog.Warn("Encrypted retry cannot be processed yet; requeueing", "delivery_id", row.DeliveryID)
			if requeueErr := requeueRetryWithDelay(ctx, row.DeliveryID, row.RetryLeaseID, encryptionKeyRetryDelay); requeueErr != nil {
				slog.Error("Failed to requeue encrypted retry", "delivery_id", row.DeliveryID, "error", requeueErr)
			}
			return
		}
		slog.Error("Corrupted retry payload; moving to FAILED", "delivery_id", row.DeliveryID, "error", err)
		marked, markErr := markRetryCorrupted(ctx, row.DeliveryID, row.RetryLeaseID, err)
		if markErr != nil {
			slog.Error("Failed to mark corrupted retry", "delivery_id", row.DeliveryID, "error", markErr)
			return
		}
		if !marked {
			slog.Warn("Skipping corrupted retry transition because lease ownership changed", "delivery_id", row.DeliveryID)
			return
		}
		pushToDLQ(ctx, map[string]interface{}{
			"delivery_id": row.DeliveryID,
			"event_id":    row.EventID,
			"slug":        row.Slug,
			"target_url":  row.TargetURL,
			"reason":      "corrupted_retry_payload",
			"error":       err.Error(),
			"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
		})
		deliveriesTotal.WithLabelValues("failed").Inc()
		return
	}

	var queryParams url.Values
	if len(row.QueryParamsJSON) > 0 {
		if err := json.Unmarshal(row.QueryParamsJSON, &queryParams); err != nil {
			corruptionErr := fmt.Errorf("invalid query params json: %w", err)
			slog.Error("Corrupted retry query params; moving to FAILED", "delivery_id", row.DeliveryID, "error", corruptionErr)
			marked, markErr := markRetryCorrupted(ctx, row.DeliveryID, row.RetryLeaseID, corruptionErr)
			if markErr != nil {
				slog.Error("Failed to mark retry with corrupted query params", "delivery_id", row.DeliveryID, "error", markErr)
				return
			}
			if !marked {
				slog.Warn("Skipping corrupted query params retry transition because lease ownership changed", "delivery_id", row.DeliveryID)
				return
			}
			pushToDLQ(ctx, map[string]interface{}{
				"delivery_id": row.DeliveryID,
				"event_id":    row.EventID,
				"slug":        row.Slug,
				"target_url":  row.TargetURL,
				"reason":      "corrupted_retry_query_params",
				"error":       corruptionErr.Error(),
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			})
			deliveriesTotal.WithLabelValues("failed").Inc()
			return
		}
	}

	retryPolicy := loadEndpointDeliveryPolicy(ctx, row.EndpointID)
	event := EventPayload{
		DeliveryID:         row.DeliveryID,
		EventID:            row.EventID,
		Slug:               row.Slug,
		HTTPMethod:         row.HTTPMethod,
		IsManual:           row.IsManual,
		Headers:            headers,
		QueryParams:        queryParams,
		Payload:            payload,
		ReceivedAt:         row.ReceivedAt,
		OutboundSigningKey: loadOutboundSigningKey(ctx, row.EndpointID),
		CustomHeaders:      retryPolicy.CustomHeaders,
		DeliveryTimeoutMs:  retryPolicy.DeliveryTimeoutMs,
	}

	slog.Info("Retrying delivery", "delivery_id", row.DeliveryID, "attempt", row.RetryCount, "max_retries", maxRetries, "target_url", row.TargetURL)
	status, statusCode, responseTimeMs, responseBodySnippet := forwardRequest(ctx, row.TargetURL, row.DeliveryID, event)

	var updateErr error
	if status == "FAILED" {
		opened, retryAfter, cbErr := recordEndpointCircuitBreakerFailure(ctx, row.EndpointID, row.CircuitBreakerThreshold, row.CircuitBreakerOpenSeconds)
		if cbErr != nil {
			endpointCircuitBreakerFallbackTotal.Inc()
			slog.Warn("Failed to record downstream circuit breaker failure", "endpoint_id", row.EndpointID, "delivery_id", row.DeliveryID, "error", cbErr)
		} else if opened {
			slog.Warn("Downstream circuit breaker opened after retry failure",
				"endpoint_id", row.EndpointID,
				"delivery_id", row.DeliveryID,
				"retry_after_ms", retryAfter.Milliseconds(),
			)
			notifyOpsAlertAsync(OpsAlertEvent{
				Type:       "circuit_breaker_opened",
				Slug:       row.Slug,
				EndpointID: row.EndpointID,
				DeliveryID: row.DeliveryID,
				EventID:    row.EventID,
				TargetURL:  row.TargetURL,
				Reason:     "circuit_breaker_opened",
				Details:    fmt.Sprintf("Circuit breaker opened for %dms after retry failure.", retryAfter.Milliseconds()),
			})
		}
		_, scheduled, scheduleErr := scheduleRetryFromLease(ctx, row.DeliveryID, row.RetryCount, row.RetryLeaseID)
		if scheduleErr != nil {
			slog.Error("Failed to schedule retry from lease; requeueing soon", "delivery_id", row.DeliveryID, "error", scheduleErr)
			if requeueErr := requeueRetrySoon(ctx, row.DeliveryID, row.RetryLeaseID); requeueErr != nil {
				slog.Error("Failed to requeue delivery after retry scheduling error", "delivery_id", row.DeliveryID, "error", requeueErr)
			}
			return
		}
		if scheduled {
			slog.Info("Retry failed; rescheduled", "delivery_id", row.DeliveryID, "attempt", row.RetryCount+1, "max_retries", maxRetries)
			deliveriesTotal.WithLabelValues("retry_scheduled").Inc()
			_, updateErr = db.ExecContext(ctx, `
				UPDATE deliveries
				SET response_status_code = $1, response_time_ms = $2, response_body = $3
				WHERE id = $4 AND status = 'PENDING_RETRY'
			`, statusCode, responseTimeMs, responseBodySnippet, row.DeliveryID)
		} else {
			slog.Warn("Delivery permanently failed", "delivery_id", row.DeliveryID, "retries", row.RetryCount)
			res, err := db.ExecContext(ctx, `
				UPDATE deliveries
				SET status = 'FAILED', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
				WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
			`, statusCode, responseTimeMs, responseBodySnippet, row.DeliveryID, row.RetryLeaseID)
			if err != nil {
				updateErr = err
			} else {
				rows, _ := res.RowsAffected()
				if rows == 0 {
					slog.Warn("Skipping FAILED transition for retry delivery because lease ownership changed", "delivery_id", row.DeliveryID)
					return
				}
				deliveriesTotal.WithLabelValues("failed").Inc()
				pushToDLQ(ctx, map[string]interface{}{
					"delivery_id": row.DeliveryID,
					"slug":        row.Slug,
					"target_url":  row.TargetURL,
					"reason":      "max_retries_exceeded",
					"retry_count": row.RetryCount,
					"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
				})
			}
		}
	} else {
		resetEndpointCircuitBreaker(ctx, row.EndpointID, row.CircuitBreakerThreshold, row.CircuitBreakerOpenSeconds)
		res, err := db.ExecContext(ctx, `
			UPDATE deliveries
			SET status = 'SUCCESS', response_status_code = $1, response_time_ms = $2, response_body = $3, next_retry_at = NULL, retry_lease_id = NULL
			WHERE id = $4 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $5
		`, statusCode, responseTimeMs, responseBodySnippet, row.DeliveryID, row.RetryLeaseID)
		if err != nil {
			updateErr = err
		} else {
			rows, _ := res.RowsAffected()
			if rows == 0 {
				slog.Warn("Skipping SUCCESS transition for retry delivery because lease ownership changed", "delivery_id", row.DeliveryID)
				return
			}
			deliveriesTotal.WithLabelValues("success").Inc()
		}
	}
	if updateErr != nil {
		slog.Error("Failed to update retry delivery", "delivery_id", row.DeliveryID, "error", updateErr)
	}
}

func decodeStoredEvent(headersJSON, payload, payloadNonce []byte, version sql.NullString) (map[string][]string, []byte, error) {
	if !version.Valid || strings.TrimSpace(version.String) == "" {
		var headers map[string][]string
		if err := json.Unmarshal(headersJSON, &headers); err != nil {
			return nil, nil, fmt.Errorf("unmarshal stored headers: %w", err)
		}
		if headers == nil {
			headers = map[string][]string{}
		}
		return headers, payload, nil
	}

	if version.String != encryptionVersion {
		return nil, nil, fmt.Errorf("unsupported stored encryption version: %s", version.String)
	}
	if len(encryptionKey) == 0 {
		return nil, nil, errEncryptionKeyMissing
	}
	if len(payloadNonce) == 0 {
		return nil, nil, errors.New("missing payload nonce for encrypted event")
	}

	var envelope encryptedHeadersEnvelope
	if err := json.Unmarshal(headersJSON, &envelope); err != nil {
		return nil, nil, fmt.Errorf("unmarshal encrypted headers envelope: %w", err)
	}
	if !envelope.HookGuardEncrypted {
		return nil, nil, errors.New("invalid encrypted headers envelope marker")
	}

	encryptedHeaders := &encryptedBlob{
		Nonce:      envelope.Nonce,
		Ciphertext: envelope.Ciphertext,
	}
	headersPlaintext, _, _, err := decryptAndDecodeBlob(encryptedHeaders)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt stored headers: %w", err)
	}
	var headers map[string][]string
	if err := json.Unmarshal(headersPlaintext, &headers); err != nil {
		return nil, nil, fmt.Errorf("unmarshal decrypted headers: %w", err)
	}

	payloadPlaintext, err := decryptAESGCM(payloadNonce, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt stored payload: %w", err)
	}
	return headers, payloadPlaintext, nil
}

func requeueRetrySoon(ctx context.Context, deliveryID string, retryLeaseID string) error {
	return requeueRetryWithDelay(ctx, deliveryID, retryLeaseID, computeTransientRequeueDelay(deliveryID))
}

func requeueRetryWithDelay(ctx context.Context, deliveryID string, retryLeaseID string, delay time.Duration) error {
	if delay <= 0 {
		delay = transientRetryDelay
	}
	nextRetryAt := time.Now().UTC().Add(delay)
	res, err := db.ExecContext(ctx, `
		UPDATE deliveries
		SET status = 'PENDING_RETRY', next_retry_at = $2, retry_lease_id = NULL
		WHERE id = $1 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $3
	`, deliveryID, nextRetryAt, retryLeaseID)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return nil
	}
	if enqueueErr := enqueueRetryDelivery(ctx, deliveryID, nextRetryAt); enqueueErr != nil {
		return enqueueErr
	}
	return nil
}

func requeuePendingRetryDelivery(ctx context.Context, deliveryID string, delay time.Duration) (bool, error) {
	nextRetryAt := time.Now().UTC().Add(delay)
	res, err := db.ExecContext(ctx, `
		UPDATE deliveries
		SET next_retry_at = $2
		WHERE id = $1 AND status = 'PENDING_RETRY'
	`, deliveryID, nextRetryAt)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return false, nil
	}
	if enqueueErr := enqueueRetryDelivery(ctx, deliveryID, nextRetryAt); enqueueErr != nil {
		return false, enqueueErr
	}
	return true, nil
}

func markRetryCorrupted(ctx context.Context, deliveryID string, retryLeaseID string, cause error) (bool, error) {
	responseBody := cause.Error()
	if len(responseBody) > 1000 {
		responseBody = responseBody[:1000]
	}
	res, err := db.ExecContext(ctx, `
		UPDATE deliveries
		SET status = 'FAILED', response_body = $1, next_retry_at = NULL, retry_lease_id = NULL
		WHERE id = $2 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = $3
	`, responseBody, deliveryID, retryLeaseID)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

func normalizeDeliveryCircuitBreakerPolicy(threshold int, openSeconds int) (int, time.Duration) {
	if threshold <= 0 {
		return 0, 0
	}
	if threshold > deliveryCircuitBreakerThresholdMax {
		threshold = deliveryCircuitBreakerThresholdMax
	}
	if openSeconds <= 0 {
		openSeconds = deliveryCircuitBreakerOpenSecondsDefault
	}
	if openSeconds > deliveryCircuitBreakerOpenSecondsMax {
		openSeconds = deliveryCircuitBreakerOpenSecondsMax
	}
	return threshold, time.Duration(openSeconds) * time.Second
}

func endpointCircuitBreakerFailuresKey(endpointID string) string {
	return "frl:cb:failures:" + endpointID
}

func endpointCircuitBreakerOpenKey(endpointID string) string {
	return "frl:cb:open:" + endpointID
}

func readEndpointCircuitBreakerState(ctx context.Context, endpointID string, threshold int, openSeconds int) (bool, time.Duration, error) {
	normalizedThreshold, openDuration := normalizeDeliveryCircuitBreakerPolicy(threshold, openSeconds)
	if normalizedThreshold <= 0 || endpointID == "" {
		return false, 0, nil
	}
	if redisClient == nil {
		return false, 0, errors.New("redis client is not initialized")
	}

	readCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	rawOpenUntil, err := redisClient.Get(readCtx, endpointCircuitBreakerOpenKey(endpointID)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return false, 0, nil
		}
		return false, 0, err
	}
	openUntilMs, parseErr := strconv.ParseInt(strings.TrimSpace(rawOpenUntil), 10, 64)
	if parseErr != nil {
		// Self-heal malformed value.
		_, _ = redisClient.Del(readCtx, endpointCircuitBreakerOpenKey(endpointID)).Result()
		return false, 0, nil
	}
	retryAfter := time.Until(time.UnixMilli(openUntilMs))
	if retryAfter <= 0 {
		return false, 0, nil
	}
	if retryAfter > openDuration {
		retryAfter = openDuration
	}
	return true, retryAfter, nil
}

func recordEndpointCircuitBreakerFailure(ctx context.Context, endpointID string, threshold int, openSeconds int) (bool, time.Duration, error) {
	normalizedThreshold, openDuration := normalizeDeliveryCircuitBreakerPolicy(threshold, openSeconds)
	if normalizedThreshold <= 0 || endpointID == "" {
		return false, 0, nil
	}
	if redisClient == nil {
		return false, 0, errors.New("redis client is not initialized")
	}

	openMs := openDuration.Milliseconds()
	if openMs < 1000 {
		openMs = 1000
	}
	failuresTTL := openDuration * 4
	if failuresTTL < 30*time.Second {
		failuresTTL = 30 * time.Second
	}
	if failuresTTL > 24*time.Hour {
		failuresTTL = 24 * time.Hour
	}

	scriptCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	result, err := endpointCircuitBreakerRecordFailureScript.Run(
		scriptCtx,
		redisClient,
		[]string{endpointCircuitBreakerFailuresKey(endpointID), endpointCircuitBreakerOpenKey(endpointID)},
		time.Now().UTC().UnixMilli(),
		normalizedThreshold,
		openMs,
		failuresTTL.Milliseconds(),
	).Result()
	if err != nil {
		return false, 0, err
	}

	values, ok := result.([]interface{})
	if !ok || len(values) < 3 {
		return false, 0, fmt.Errorf("unexpected endpoint circuit breaker result type %T", result)
	}
	isOpen, convErr := toInt64(values[0])
	if convErr != nil {
		return false, 0, convErr
	}
	openedNow, convErr := toInt64(values[1])
	if convErr != nil {
		return false, 0, convErr
	}
	retryAfterMs, convErr := toInt64(values[2])
	if convErr != nil {
		return false, 0, convErr
	}
	if openedNow == 1 {
		endpointCircuitBreakerTripsTotal.Inc()
	}
	if isOpen != 1 {
		return false, 0, nil
	}
	if retryAfterMs < 1 {
		retryAfterMs = openMs
	}
	retryAfter := time.Duration(retryAfterMs) * time.Millisecond
	if retryAfter > openDuration {
		retryAfter = openDuration
	}
	return true, retryAfter, nil
}

func resetEndpointCircuitBreaker(ctx context.Context, endpointID string, threshold int, openSeconds int) {
	normalizedThreshold, _ := normalizeDeliveryCircuitBreakerPolicy(threshold, openSeconds)
	if normalizedThreshold <= 0 || endpointID == "" || redisClient == nil {
		return
	}

	resetCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := redisClient.Del(resetCtx, endpointCircuitBreakerFailuresKey(endpointID), endpointCircuitBreakerOpenKey(endpointID)).Err(); err != nil {
		slog.Warn("Failed to reset endpoint downstream circuit breaker state", "endpoint_id", endpointID, "error", err)
	}
}

func toInt64(value interface{}) (int64, error) {
	switch typed := value.(type) {
	case int64:
		return typed, nil
	case int:
		return int64(typed), nil
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse int64 from string %q: %w", typed, err)
		}
		return parsed, nil
	case []byte:
		parsed, err := strconv.ParseInt(strings.TrimSpace(string(typed)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse int64 from bytes %q: %w", string(typed), err)
		}
		return parsed, nil
	default:
		return 0, fmt.Errorf("unsupported integer type %T", value)
	}
}

func waitForEndpointRateLimit(ctx context.Context, endpointID string) error {
	if endpointRPSLimit <= 0 || endpointID == "" {
		return nil
	}
	for {
		now := time.Now().UTC()
		allowed, retryAfter, err := tryAcquireEndpointToken(ctx, endpointID, now)
		if err != nil {
			endpointThrottleFallbackTotal.Inc()
			allowed = tryAcquireEndpointSlotLocal(endpointID, now.Unix())
			slog.Warn("Endpoint throttle Redis token-bucket error; using local fallback limiter", "endpoint_id", endpointID, "error", err)
			if allowed {
				return nil
			}
			// Local fallback uses second windows.
			retryAfter = time.Until(now.Truncate(time.Second).Add(time.Second))
		}
		if allowed {
			return nil
		}

		if retryAfter < 5*time.Millisecond {
			retryAfter = 5 * time.Millisecond
		}
		if retryAfter > 250*time.Millisecond {
			retryAfter = 250 * time.Millisecond
		}

		timer := time.NewTimer(retryAfter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func tryAcquireEndpointToken(ctx context.Context, endpointID string, now time.Time) (bool, time.Duration, error) {
	if redisClient == nil {
		allowed := tryAcquireEndpointSlotLocal(endpointID, now.Unix())
		if allowed {
			return true, 0, nil
		}
		retryAfter := time.Until(now.Truncate(time.Second).Add(time.Second))
		if retryAfter < 0 {
			retryAfter = 0
		}
		return false, retryAfter, nil
	}
	key := fmt.Sprintf("frl:tb:%s", endpointID)
	result, err := endpointRateLimiterScript.Run(
		ctx,
		redisClient,
		[]string{key},
		now.UnixMilli(),
		endpointRPSLimit,
		endpointRPSLimit, // burst capacity: up to one second of quota
		1,                // each outbound request consumes one token
	).Result()
	if err != nil {
		return false, 0, err
	}
	values, ok := result.([]interface{})
	if !ok || len(values) < 2 {
		return false, 0, fmt.Errorf("unexpected token-bucket result type %T", result)
	}
	allowedFlag, err := scriptInt64(values[0])
	if err != nil {
		return false, 0, fmt.Errorf("parse token-bucket allowed flag: %w", err)
	}
	retryAfterMs, err := scriptInt64(values[1])
	if err != nil {
		return false, 0, fmt.Errorf("parse token-bucket retry ms: %w", err)
	}
	if retryAfterMs < 0 {
		retryAfterMs = 0
	}
	return allowedFlag == 1, time.Duration(retryAfterMs) * time.Millisecond, nil
}

func scriptInt64(value interface{}) (int64, error) {
	switch typed := value.(type) {
	case int64:
		return typed, nil
	case int:
		return int64(typed), nil
	case float64:
		return int64(typed), nil
	case string:
		return strconv.ParseInt(typed, 10, 64)
	case []byte:
		return strconv.ParseInt(string(typed), 10, 64)
	default:
		return 0, fmt.Errorf("unsupported numeric type %T", value)
	}
}

func tryAcquireEndpointSlot(ctx context.Context, endpointID string, currentSecond int64) (bool, error) {
	if redisClient == nil {
		return tryAcquireEndpointSlotLocal(endpointID, currentSecond), nil
	}
	key := fmt.Sprintf("frl:%s:%d", endpointID, currentSecond)
	pipe := redisClient.TxPipeline()
	countCmd := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, 2*time.Second)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, err
	}
	return countCmd.Val() <= int64(endpointRPSLimit), nil
}

func tryAcquireEndpointSlotLocal(endpointID string, currentSecond int64) bool {
	localRateMu.Lock()
	defer localRateMu.Unlock()

	if currentSecond-localRateLastCleanup >= 10 {
		for key, window := range localRateWindows {
			if currentSecond-window.second > 120 {
				delete(localRateWindows, key)
			}
		}
		localRateLastCleanup = currentSecond
	}

	window, exists := localRateWindows[endpointID]
	if !exists && endpointLocalRateMaxKeys > 0 && len(localRateWindows) >= endpointLocalRateMaxKeys {
		endpointLocalLimiterOverflowTotal.Inc()
		return false
	}
	if window.second != currentSecond {
		window.second = currentSecond
		window.count = 0
	}
	window.count++
	localRateWindows[endpointID] = window
	return window.count <= int64(endpointRPSLimit)
}

func tryAcquireEndpointGlobalInflight(ctx context.Context, endpointID string) (bool, error) {
	if endpointGlobalInflight <= 0 || endpointID == "" {
		return true, nil
	}
	if redisClient == nil {
		return false, errors.New("redis client is not initialized")
	}

	key := fmt.Sprintf("frl:inflight:%s", endpointID)
	result, err := endpointGlobalInflightAcquireScript.Run(
		ctx,
		redisClient,
		[]string{key},
		endpointGlobalInflight,
		endpointGlobalLease.Milliseconds(),
	).Result()
	if err != nil {
		return false, err
	}
	values, ok := result.([]interface{})
	if !ok || len(values) < 1 {
		return false, fmt.Errorf("unexpected global inflight acquire result type %T", result)
	}
	allowedFlag, err := scriptInt64(values[0])
	if err != nil {
		return false, fmt.Errorf("parse global inflight allowed flag: %w", err)
	}
	return allowedFlag == 1, nil
}

func releaseEndpointGlobalInflight(endpointID string) {
	if endpointGlobalInflight <= 0 || endpointID == "" || redisClient == nil {
		return
	}

	releaseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	key := fmt.Sprintf("frl:inflight:%s", endpointID)
	if _, err := endpointGlobalInflightReleaseScript.Run(
		releaseCtx,
		redisClient,
		[]string{key},
		endpointGlobalLease.Milliseconds(),
	).Result(); err != nil {
		slog.Warn("Failed to release global endpoint inflight slot", "endpoint_id", endpointID, "error", err)
	}
}

func acquireLocalEndpointInflightSlot(ctx context.Context, endpointID string) (func(), error) {
	if endpointInflightLimit <= 0 || endpointID == "" {
		return func() {}, nil
	}

	endpointInflightMu.Lock()
	entry, ok := endpointInflightSlots[endpointID]
	if !ok {
		entry = &endpointInflightEntry{
			slots:    make(chan struct{}, endpointInflightLimit),
			lastUsed: time.Now().UTC(),
		}
		endpointInflightSlots[endpointID] = entry
	} else {
		entry.lastUsed = time.Now().UTC()
	}
	endpointInflightMu.Unlock()

	select {
	case entry.slots <- struct{}{}:
		endpointInflightGauge.Inc()
		released := false
		return func() {
			if released {
				return
			}
			released = true
			<-entry.slots
			endpointInflightMu.Lock()
			entry.lastUsed = time.Now().UTC()
			endpointInflightMu.Unlock()
			endpointInflightGauge.Dec()
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func acquireEndpointInflightSlot(ctx context.Context, endpointID string) (func(), error) {
	if endpointID == "" {
		return func() {}, nil
	}

	if endpointGlobalInflight <= 0 {
		return acquireLocalEndpointInflightSlot(ctx, endpointID)
	}

	attempt := 0
	for {
		releaseLocal, err := acquireLocalEndpointInflightSlot(ctx, endpointID)
		if err != nil {
			return nil, err
		}

		allowed, acquireErr := endpointGlobalInflightAcquireFn(ctx, endpointID)
		if acquireErr != nil {
			if errors.Is(acquireErr, context.Canceled) || errors.Is(acquireErr, context.DeadlineExceeded) {
				releaseLocal()
				if ctxErr := ctx.Err(); ctxErr != nil {
					return nil, ctxErr
				}
				return nil, acquireErr
			}
			endpointGlobalInflightFallbackTotal.Inc()
			slog.Warn("Global endpoint inflight limiter error; using local-only inflight cap", "endpoint_id", endpointID, "error", acquireErr)
			return releaseLocal, nil
		}
		if allowed {
			released := false
			return func() {
				if released {
					return
				}
				released = true
				releaseEndpointGlobalInflight(endpointID)
				releaseLocal()
			}, nil
		}

		releaseLocal()
		attempt++
		delay := computeEndpointInflightAcquireRetryDelay(attempt, endpointID)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func endpointInflightCleanupWorker(ctx context.Context) {
	now := time.Now().UTC()
	runEndpointInflightCleanup(now)
	runRetryEndpointSlotCleanup(now)
	ticker := newJitteredTicker(ctx, endpointInflightCleanupInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker:
			now := time.Now().UTC()
			runEndpointInflightCleanup(now)
			runRetryEndpointSlotCleanup(now)
		}
	}
}

func runEndpointInflightCleanup(now time.Time) {
	endpointInflightMu.Lock()
	defer endpointInflightMu.Unlock()
	for endpointID, entry := range endpointInflightSlots {
		if entry == nil {
			delete(endpointInflightSlots, endpointID)
			continue
		}
		if len(entry.slots) != 0 {
			continue
		}
		if now.Sub(entry.lastUsed) < endpointInflightSlotIdleTTL {
			continue
		}
		delete(endpointInflightSlots, endpointID)
	}
}

func runRetryEndpointSlotCleanup(now time.Time) {
	retryEndpointMu.Lock()
	defer retryEndpointMu.Unlock()
	for endpointID, entry := range retryEndpointSlots {
		if entry == nil {
			delete(retryEndpointSlots, endpointID)
			continue
		}
		if len(entry.slots) != 0 {
			continue
		}
		if now.Sub(entry.lastUsed) < endpointInflightSlotIdleTTL {
			continue
		}
		delete(retryEndpointSlots, endpointID)
	}
}

func pushToDLQ(ctx context.Context, fields map[string]interface{}) {
	if err := pushToDLQStrict(ctx, fields); err != nil {
		slog.Error("Failed to push message to DLQ", "error", err)
	}
}

func pushToDLQStrict(ctx context.Context, fields map[string]interface{}) error {
	if redisClient == nil {
		dlqWriteFailuresTotal.Inc()
		return errors.New("redis client is nil")
	}
	if fields == nil {
		fields = map[string]interface{}{}
	}
	if _, ok := fields["failed_at"]; !ok {
		fields["failed_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	dlqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := redisClient.XAdd(dlqCtx, &redis.XAddArgs{
		Stream: dlqStreamName,
		Values: fields,
	}).Err(); err != nil {
		dlqWriteFailuresTotal.Inc()
		return err
	}
	notifyOpsAlertAsync(OpsAlertEvent{
		Type:       "dlq_delivery_failed",
		Slug:       fmt.Sprintf("%v", fields["slug"]),
		DeliveryID: fmt.Sprintf("%v", fields["delivery_id"]),
		EventID:    fmt.Sprintf("%v", fields["event_id"]),
		TargetURL:  fmt.Sprintf("%v", fields["target_url"]),
		Reason:     fmt.Sprintf("%v", fields["reason"]),
		Details:    fmt.Sprintf("%v", fields["error"]),
	})
	return nil
}

func reclaimStalePendingOnce(ctx context.Context, consumerID string) (int, bool, error) {
	if pelReclaimBatchSize <= 0 || pelReclaimMaxPerCycle <= 0 {
		return 0, false, nil
	}

	reclaimed := 0
	start := "0-0"
	for reclaimed < pelReclaimMaxPerCycle {
		remaining := pelReclaimMaxPerCycle - reclaimed
		count := pelReclaimBatchSize
		if remaining < count {
			count = remaining
		}

		reclaimCtx, reclaimCancel := context.WithTimeout(ctx, pelReclaimRedisTimeout)
		msgs, nextStart, err := xAutoClaimFn(reclaimCtx, &redis.XAutoClaimArgs{
			Stream:   streamName,
			Group:    forwarderGroup,
			Consumer: consumerID,
			MinIdle:  stalePELMinIdle,
			Start:    start,
			Count:    int64(count),
		})
		reclaimCancel()
		if err != nil {
			return reclaimed, false, err
		}
		if len(msgs) == 0 {
			return reclaimed, false, nil
		}

		for i := range msgs {
			msg := msgs[i]
			msgCtx, cancel := context.WithTimeout(ctx, streamProcessTimeout)
			err := processReclaimedMessageFn(msgCtx, msg)
			cancel()
			if err != nil {
				slog.Error("Error processing reclaimed message", "message_id", msg.ID, "error", err)
			}
			pelReclaimedMessagesTotal.Inc()
			reclaimed++
			if reclaimed >= pelReclaimMaxPerCycle {
				return reclaimed, true, nil
			}
		}

		start = nextStart
		if len(msgs) < count {
			return reclaimed, false, nil
		}
	}

	return reclaimed, reclaimed >= pelReclaimMaxPerCycle, nil
}

// reclaimStalePendingMessages periodically uses XAUTOCLAIM to take ownership of
// messages that have been pending in the Redis PEL for longer than minIdle (e.g.
// because the consumer that originally received them crashed). The cycle is
// bounded by pelReclaimMaxPerCycle to avoid recovery-induced self-DDoS bursts.
func reclaimStalePendingMessages(ctx context.Context, consumerID string) {
	ticker := newJitteredTicker(ctx, pelReclaimInterval)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker:
			reclaimed, capped, err := reclaimStalePendingOnce(ctx, consumerID)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return
				}
				pelReclaimErrorsTotal.Inc()
				pelReclaimCyclesTotal.WithLabelValues("error").Inc()
				slog.Error("XAUTOCLAIM cycle error", "error", err)
				continue
			}
			if capped {
				pelReclaimCyclesTotal.WithLabelValues("capped").Inc()
				slog.Warn("Stale PEL reclaim cycle reached max-per-cycle cap", "reclaimed", reclaimed, "max_per_cycle", pelReclaimMaxPerCycle)
			} else {
				pelReclaimCyclesTotal.WithLabelValues("completed").Inc()
			}
		}
	}
}

func readStreamMessages(ctx context.Context, consumerID string, streamID string, block time.Duration, count int64) ([]redis.XMessage, error) {
	streams, err := redisClient.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    forwarderGroup,
		Consumer: consumerID,
		Streams:  []string{streamName, streamID},
		Count:    count,
		Block:    block,
	}).Result()
	if err != nil {
		if err == redis.Nil {
			return nil, nil
		}
		return nil, err
	}
	if len(streams) == 0 {
		return nil, nil
	}
	messages := make([]redis.XMessage, 0, len(streams)*int(count))
	for _, stream := range streams {
		messages = append(messages, stream.Messages...)
	}
	return messages, nil
}

func processStreamBatch(ctx context.Context, messages []redis.XMessage) {
	if len(messages) == 0 {
		return
	}

	concurrency := streamConcurrency
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range messages {
		msg := messages[i]
		sem <- struct{}{}
		wg.Add(1)
		go func(message redis.XMessage) {
			defer wg.Done()
			defer func() { <-sem }()

			messageCtx, cancel := context.WithTimeout(ctx, streamProcessTimeout)
			defer cancel()

			if err := processMessageWithTransientBackoff(messageCtx, message); err != nil {
				slog.Error("Error processing stream message", "message_id", message.ID, "error", err)
			}
		}(msg)
	}
	wg.Wait()
}

func checkForwarderReadiness(ctx context.Context) error {
	if !forwarderReady.Load() {
		return errors.New("forwarder is not ready")
	}
	if err := redisReadinessPingFn(ctx); err != nil {
		return fmt.Errorf("redis readiness ping failed: %w", err)
	}
	if err := dbReadinessPingFn(ctx); err != nil {
		return fmt.Errorf("database readiness ping failed: %w", err)
	}
	return nil
}

func main() {
	initServices()
	defer db.Close()

	slog.Info("Forwarder Worker started")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	initAlertNotifier(ctx)

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		slog.Info("Shutting down forwarder")
		forwarderReady.Store(false)
		cancel()
	}()

	// Expose Prometheus metrics on a dedicated port so the main worker loop
	// is not affected by scrape traffic.
	metricsPort := os.Getenv("METRICS_PORT")
	if metricsPort == "" {
		metricsPort = "9090"
	}
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	metricsMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		readyCtx, readyCancel := context.WithTimeout(context.Background(), 1*time.Second)
		defer readyCancel()
		if err := checkForwarderReadiness(readyCtx); err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	metricsServer := &http.Server{
		Addr:         ":" + metricsPort,
		Handler:      metricsMux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go func() {
		slog.Info("Metrics server starting", "port", metricsPort)
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Metrics server error", "error", err)
		}
	}()
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		metricsServer.Shutdown(shutdownCtx) //nolint:errcheck
	}()

	// Consumer ID: prefer an explicit CONSUMER_ID env-var so operators can
	// assign stable names.  When the variable is absent (the common case when
	// scaling with container orchestrators), derive a unique ID from the
	// hostname and a random UUID suffix so that each replica registers as a
	// distinct consumer without manual coordination.
	consumerID := os.Getenv("CONSUMER_ID")
	if consumerID == "" {
		hostname, err := os.Hostname()
		if err != nil || hostname == "" {
			hostname = "forwarder"
		}
		consumerID = hostname + "-" + uuid.New().String()
		slog.Info("CONSUMER_ID not set; auto-generated", "consumer_id", consumerID)
	}

	// Reclaim uses a dedicated consumer identity to avoid racing with the main
	// consumer's pending-drain loop (`XREADGROUP ... 0`) on the same PEL entries.
	reclaimConsumerID := consumerID + "-reclaim"

	// Build process-local RNG so periodic loop jitter differs across replicas
	// and avoids synchronized Redis/DB bursts.
	configurePeriodicJitterRNG(consumerID)

	// Start background workers after consumer identity/jitter initialization.
	startForwarderAckBatcher()
	defer stopForwarderAckBatcher()
	go retryWorker(ctx)
	go queueMetricsWorker(ctx)
	go streamTrimWorker(ctx)
	go endpointInflightCleanupWorker(ctx)
	go reclaimStalePendingMessages(ctx, reclaimConsumerID)
	forwarderReady.Store(true)

	for {
		select {
		case <-ctx.Done():
			slog.Info("Forwarder stopped")
			forwarderReady.Store(false)
			redisClient.Close()
			return
		default:
		}

		pendingMessages, err := readStreamMessages(ctx, consumerID, "0", 0, streamReadBatchSize)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Error("Error reading pending messages from stream", "error", err)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		hadPending := len(pendingMessages) > 0
		if hadPending {
			processStreamBatch(ctx, pendingMessages)
		}

		block := streamReadBlock
		if hadPending {
			block = streamPostPendingReadBlock
		}
		newMessages, err := readStreamMessages(ctx, consumerID, ">", block, streamReadBatchSize)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Error("Error reading new messages from stream", "error", err)
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if len(newMessages) > 0 {
			processStreamBatch(ctx, newMessages)
		}
	}
}
