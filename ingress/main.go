package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math"
	mathrand "math/rand"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

const (
	ingressStreamName             = "events_queue"
	forwarderGroupName            = "forwarder_group"
	maxPayloadSizeDefault         = 2 * 1024 * 1024
	maxPayloadSizeUpperBoundBytes = 20 * 1024 * 1024
	encryptionVersion             = "aes-gcm-v1"
	aesGCMNonceSize               = 12
	aesGCMMinCiphertextSize       = 16
	recoveryIntervalDefault       = 30 * time.Second
	recoveryMinAgeDefault         = 60 * time.Second
	recoveryQueryTimeoutDefault   = 2 * time.Second
	recoveryDedupeTTLDefault      = 5 * time.Minute
	recoveryScanLimitDefault      = 500
	perSlugRateLimitDefault       = 100
	perIPRateLimitDefault         = 200
	waitTimeoutDefault            = 1 * time.Second
	// Keep Redis limiter lookup fail-fast so ingress can quickly fall back to
	// local limiter instead of blocking request goroutines on Redis stalls.
	redisRateLimitTimeoutDefault   = 75 * time.Millisecond
	localRateEntryTTL              = 120 // seconds
	redisRateLimiterTTL            = 2 * time.Second
	streamBacklogPollDefault       = 250 * time.Millisecond
	streamBacklogPollJitterDefault = 20
	streamBacklogStaleFactor       = 5
	backlogGuardFailOpenDefault    = true
	backlogGuardHysteresisDefault  = 20
	backlogAdaptiveSoftPressure    = 90
	backlogAdaptiveHardPressure    = 95
	backlogAdaptiveSoftFactor      = 50
	backlogAdaptiveHardFactor      = 25
	defaultIngressSignatureHeader  = "X-HookGuard-Signature-256"
	endpointPolicyLookupTimeoutDef = 500 * time.Millisecond
	endpointPolicyCacheTTLDefault  = 1 * time.Second
)

const localRateMaxEntriesDefault = 200000
const endpointPolicyCacheMaxEntriesDefault = 200000

var redisClient *redis.Client
var dbClient *sql.DB

// ingressRateLimiterScript atomically increments slug/IP limiter keys and sets
// their TTL to keep request hot-path to a single Redis RTT.
var ingressRateLimiterScript = redis.NewScript(`
local slugKey = KEYS[1]
local ipKey = KEYS[2]
local ttl_ms = tonumber(ARGV[1])
if ttl_ms == nil or ttl_ms < 1 then
  ttl_ms = 2000
end

local slugCount = redis.call('INCR', slugKey)
if slugCount == 1 then
  redis.call('PEXPIRE', slugKey, ttl_ms)
end
local ipCount = redis.call('INCR', ipKey)
if ipCount == 1 then
  redis.call('PEXPIRE', ipKey, ttl_ms)
end

return {slugCount, ipCount}
`)

// trustedProxyNets holds CIDRs from TRUSTED_PROXY_CIDR env var.
// X-Forwarded-For is trusted only when the direct connection comes from one
// of these ranges.  When unset, ingress falls back to r.RemoteAddr.
var trustedProxyNets []*net.IPNet

// encryptionKey is optional. If configured, ingress stores payload/headers in
// Redis as AES-GCM encrypted blobs so downstream storage can remain encrypted.
var encryptionKey []byte

// redisWaitReplicas controls how many replicas must acknowledge stream writes
// before ingress returns 202. 0 disables WAIT and keeps single-node behavior.
var redisWaitReplicas int

// redisWaitTimeout controls WAIT timeout for replica acknowledgements.
var redisWaitTimeout = waitTimeoutDefault

// redisRateLimitTimeout bounds Redis limiter script latency before local
// fallback is used.
var redisRateLimitTimeout = redisRateLimitTimeoutDefault

// maxPayloadSizeBytes is configurable upper payload limit for ingress.
var maxPayloadSizeBytes int64 = maxPayloadSizeDefault

type localRateWindow struct {
	second int64
	count  int64
}

type ingressEndpointPolicy struct {
	endpointActive        bool
	endpointID            string
	provider              string
	timestampToleranceSec int
	dedupeWindowSec       int
	hmacSecret            string
	hmacSecrets           []string
	signatureHeader       string
	canonicalSigHeader    string
	preparedSecrets       [][]byte
	preparedEd25519       []ed25519.PublicKey
	preparedGitLabDigests [][32]byte
	ipAllowlist           []*net.IPNet
	contentTypeAllowlist  []string
	methodAllowlist       []string
	maxPayloadBytes       int64
	rateLimitRPS          int
}

type endpointPolicyCacheEntry struct {
	found     bool
	policy    ingressEndpointPolicy
	expiresAt time.Time
}

var (
	localRateMu           sync.Mutex
	localRateWindows      = map[string]localRateWindow{}
	localRateLastCleanup  int64
	localRateMaxEntries   = localRateMaxEntriesDefault
	perSlugRateLimit      = perSlugRateLimitDefault
	perIPRateLimit        = perIPRateLimitDefault
	maxStreamBacklog      int64
	streamBacklogPoll     = streamBacklogPollDefault
	streamBacklogPollJ    = streamBacklogPollJitterDefault
	backlogGuardFailOpen  = backlogGuardFailOpenDefault
	backlogGuardHystP     = backlogGuardHysteresisDefault
	backlogAdaptiveMem    bool
	backlogAdaptiveSoftP  = backlogAdaptiveSoftPressure
	backlogAdaptiveHardP  = backlogAdaptiveHardPressure
	backlogAdaptiveSoftF  = backlogAdaptiveSoftFactor
	backlogAdaptiveHardF  = backlogAdaptiveHardFactor
	streamBacklogMu       sync.RWMutex
	streamBacklogDepth    int64
	streamBacklogLag      int64
	streamBacklogPending  int64
	streamBacklogHasLag   bool
	streamMemoryPressure  float64
	streamHasMemory       bool
	streamBacklogUpdated  time.Time
	backlogGuardStateMu   sync.Mutex
	backlogGuardShedding  bool
	endpointPolicyTTL     = endpointPolicyCacheTTLDefault
	endpointPolicyMaxEnt  = endpointPolicyCacheMaxEntriesDefault
	endpointPolicyFailOp  bool
	endpointPolicyCacheMu sync.RWMutex
	endpointPolicyCache   = map[string]endpointPolicyCacheEntry{}
	endpointPolicyLastGC  time.Time
	endpointPolicyRateMu  sync.Mutex
	endpointPolicyRateWin = map[string]localRateWindow{}
	endpointPolicyRateGC  int64
	endpointPolicyRateMax = endpointPolicyCacheMaxEntriesDefault
	endpointLookupTimeout = endpointPolicyLookupTimeoutDef
	ingressAccessLog      = true
	recoveryEnabled       = true
	recoveryInterval      = recoveryIntervalDefault
	recoveryMinAge        = recoveryMinAgeDefault
	recoveryQueryTimeout  = recoveryQueryTimeoutDefault
	recoveryScanLimit     = recoveryScanLimitDefault
	recoveryDedupeTTL     = recoveryDedupeTTLDefault
)

var runRateLimitCountersFn = runRedisRateLimitCounters
var enqueueEventFn = enqueueEvent
var persistIngressEventFn = persistIngressEvent
var listRecoverableEventsFn = listRecoverableEvents
var resolveIngressPolicyFn = resolveIngressEndpointPolicy
var streamBacklogPollJitterInt63nFn = func(n int64) int64 {
	if n <= 1 {
		return 0
	}
	return mathrand.Int63n(n)
}

// ingressQueueBaseCtx isolates queue durability path from per-request
// cancellation while still allowing process shutdown to stop enqueue attempts.
var ingressQueueBaseCtx context.Context = context.Background()

// initTrustedProxies parses the TRUSTED_PROXY_CIDR environment variable
// (comma-separated list of CIDRs) and stores the resulting networks.
func initTrustedProxies() {
	cidrEnv := os.Getenv("TRUSTED_PROXY_CIDR")
	if cidrEnv == "" {
		return
	}
	for _, cidr := range strings.Split(cidrEnv, ",") {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			slog.Warn("Invalid TRUSTED_PROXY_CIDR entry; skipping", "cidr", cidr, "error", err)
			continue
		}
		trustedProxyNets = append(trustedProxyNets, network)
	}
}

// Prometheus metrics for the ingress service.
var (
	webhooksReceived = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_webhooks_total",
			Help: "Total webhook requests received, labeled by outcome.",
		},
		[]string{"outcome"},
	)
	webhooksDeduplicatedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_deduplicated_total",
			Help: "Total duplicate inbound webhooks suppressed by edge idempotency checks.",
		},
	)
	webhookPayloadBytes = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "hookguard_ingress_payload_bytes",
			Help:    "Size of accepted webhook payloads in bytes.",
			Buckets: prometheus.ExponentialBuckets(256, 4, 10), // 256 B → ~256 KB
		},
	)
	rateLimiterFallbackTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_rate_limiter_fallback_total",
			Help: "Total number of requests handled by local rate limiter fallback, labeled by reason.",
		},
		[]string{"reason"},
	)
	rateLimiterLocalOverflowTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_rate_limiter_local_overflow_total",
			Help: "Total number of requests rejected because local limiter keyspace cap was reached.",
		},
	)
	endpointPolicyCacheHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_endpoint_policy_cache_hits_total",
			Help: "Total number of endpoint ingress policy cache hits.",
		},
	)
	endpointPolicyCacheMissesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_endpoint_policy_cache_misses_total",
			Help: "Total number of endpoint ingress policy cache misses.",
		},
	)
	endpointPolicyLookupErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_endpoint_policy_lookup_errors_total",
			Help: "Total number of endpoint ingress policy lookup errors.",
		},
	)
	endpointPolicyRejectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_endpoint_policy_rejections_total",
			Help: "Total number of requests rejected by endpoint ingress policy checks.",
		},
		[]string{"reason"},
	)
	mainStreamDepthGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_main_stream_depth",
			Help: "Current depth of ingress Redis main stream (events_queue) as seen by ingress poller.",
		},
	)
	mainStreamLagGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_forwarder_group_lag",
			Help: "Current consumer group lag for forwarder_group on events_queue as seen by ingress poller.",
		},
	)
	mainStreamPendingGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_forwarder_group_pending",
			Help: "Current consumer group pending count for forwarder_group on events_queue as seen by ingress poller.",
		},
	)
	mainStreamLagAvailableGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_forwarder_group_lag_available",
			Help: "Whether ingress backlog guard has fresh forwarder_group lag snapshot (1=yes, 0=no).",
		},
	)
	redisMemoryPressureRatioGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_redis_memory_pressure_ratio",
			Help: "Redis used_memory/maxmemory ratio as seen by ingress backlog poller.",
		},
	)
	redisMemoryPressureAvailableGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_redis_memory_pressure_available",
			Help: "Whether ingress has a fresh Redis memory-pressure snapshot (1=yes, 0=no).",
		},
	)
	backlogGuardEffectiveThresholdGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_backlog_guard_effective_threshold",
			Help: "Current effective ingress backlog threshold after adaptive shedding factors.",
		},
	)
	streamBacklogRejectionsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_stream_backlog_rejections_total",
			Help: "Total number of ingress requests rejected due to configured Redis stream backlog limit.",
		},
	)
	streamBacklogPollErrorsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_stream_backlog_poll_errors_total",
			Help: "Total number of Redis stream depth poll errors in ingress backlog guard.",
		},
	)
	streamBacklogGuardBypassTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_stream_backlog_guard_bypass_total",
			Help: "Total number of ingress requests where backlog guard was bypassed due to unavailable backlog signal.",
		},
		[]string{"reason"},
	)
	streamBacklogGuardUnavailableRejectionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_stream_backlog_guard_unavailable_rejections_total",
			Help: "Total number of ingress requests rejected because backlog guard signal was unavailable and fail-open was disabled.",
		},
		[]string{"reason"},
	)
	streamBacklogGuardSheddingModeGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "hookguard_ingress_stream_backlog_guard_shedding_mode",
			Help: "Whether ingress backlog guard is currently in shedding mode (1=yes, 0=no) with hysteresis applied.",
		},
	)
	streamBacklogGuardTransitionsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_stream_backlog_guard_transitions_total",
			Help: "Total number of ingress backlog guard shedding-mode transitions, labeled by action.",
		},
		[]string{"action"},
	)
	recoveryScannedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_recovery_scanned_events_total",
			Help: "Total number of persisted ingress events scanned by recovery worker for missing delivery rows.",
		},
	)
	recoveryEnqueuedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_recovery_enqueued_events_total",
			Help: "Total number of recovered ingress events re-enqueued to Redis stream.",
		},
	)
	recoveryErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_ingress_recovery_errors_total",
			Help: "Total number of ingress recovery worker errors by stage.",
		},
		[]string{"stage"},
	)
)

// slugRegex validates that slugs contain only safe alphanumeric characters.
var slugRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

// isValidSlug matches slugRegex using a zero-allocation ASCII loop.
func isValidSlug(slug string) bool {
	n := len(slug)
	if n == 0 || n > 32 {
		return false
	}
	for i := 0; i < n; i++ {
		c := slug[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func extractIngressSlug(urlPath string) (string, bool) {
	if !strings.HasPrefix(urlPath, "/i/") {
		return "", false
	}
	rest := urlPath[3:]
	if rest == "" {
		return "", false
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[:slash], true
	}
	return rest, true
}

var bodyBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 8192))
	},
}

func init() {
	uuid.EnableRandPool()
}

// hopByHopHeaders are headers that should not be forwarded downstream.
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

type encryptedBlob struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type encryptedHeadersEnvelope struct {
	HookGuardEncrypted bool   `json:"hookguard_encrypted"`
	Version            string `json:"version"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

type eventStorageRecord struct {
	headersJSON       []byte
	payload           []byte
	payloadNonce      []byte
	encryptionVersion sql.NullString
}

type recoverableEventRef struct {
	EventID     string
	Slug        string
	HTTPMethod  string
	PayloadSize int64
	ReceivedAt  time.Time
}

// EventPayload represents the data captured by the Ingress API.
type EventPayload struct {
	DeliveryID        string              `json:"delivery_id"`
	EventID           string              `json:"event_id,omitempty"`
	IdempotencyKey    string              `json:"idempotency_key,omitempty"`
	Slug              string              `json:"slug"`
	HTTPMethod        string              `json:"http_method"`
	Headers           map[string][]string `json:"headers,omitempty"`
	QueryParams       url.Values          `json:"query_params"`
	Payload           []byte              `json:"payload,omitempty"`
	HeadersEncrypted  *encryptedBlob      `json:"headers_encrypted,omitempty"`
	PayloadEncrypted  *encryptedBlob      `json:"payload_encrypted,omitempty"`
	EncryptionVersion string              `json:"encryption_version,omitempty"`
	PayloadSize       int64               `json:"payload_size_bytes"`
	ReceivedAt        time.Time           `json:"received_at"`
}

// initObservability configures structured JSON logging and registers Prometheus metrics.
func initObservability() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	prometheus.MustRegister(
		webhooksReceived,
		webhooksDeduplicatedTotal,
		webhookPayloadBytes,
		rateLimiterFallbackTotal,
		rateLimiterLocalOverflowTotal,
		endpointPolicyCacheHitsTotal,
		endpointPolicyCacheMissesTotal,
		endpointPolicyLookupErrorsTotal,
		endpointPolicyRejectionsTotal,
		mainStreamDepthGauge,
		mainStreamLagGauge,
		mainStreamPendingGauge,
		mainStreamLagAvailableGauge,
		redisMemoryPressureRatioGauge,
		redisMemoryPressureAvailableGauge,
		backlogGuardEffectiveThresholdGauge,
		streamBacklogRejectionsTotal,
		streamBacklogPollErrorsTotal,
		streamBacklogGuardBypassTotal,
		streamBacklogGuardUnavailableRejectionsTotal,
		streamBacklogGuardSheddingModeGauge,
		streamBacklogGuardTransitionsTotal,
		recoveryScannedTotal,
		recoveryEnqueuedTotal,
		recoveryErrorsTotal,
		batchCommitsTotal,
		batchSizeHistogram,
		batchFlushDurationSeconds,
	)
	streamBacklogGuardSheddingModeGauge.Set(0)
}

func initEncryption() {
	keyB64 := strings.TrimSpace(os.Getenv("HOOKGUARD_ENCRYPTION_KEY"))
	if keyB64 == "" {
		slog.Warn("HOOKGUARD_ENCRYPTION_KEY is not set; ingress will enqueue plaintext payloads")
		return
	}
	key, err := decodeBase64(keyB64)
	if err != nil {
		slog.Error("Failed to decode HOOKGUARD_ENCRYPTION_KEY", "error", err)
		os.Exit(1)
	}
	if len(key) != 32 {
		slog.Error("HOOKGUARD_ENCRYPTION_KEY must decode to 32 bytes for AES-256-GCM", "decoded_len", len(key))
		os.Exit(1)
	}
	encryptionKey = key
	slog.Info("Ingress encryption enabled", "version", encryptionVersion)
}

func decodeBase64(value string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

func decodeEncryptedBlobForStorage(blob *encryptedBlob, field string) ([]byte, []byte, error) {
	if blob == nil {
		return nil, nil, fmt.Errorf("missing encrypted %s", field)
	}
	nonce, err := decodeBase64(blob.Nonce)
	if err != nil {
		return nil, nil, fmt.Errorf("decode encrypted %s nonce: %w", field, err)
	}
	if len(nonce) != aesGCMNonceSize {
		return nil, nil, fmt.Errorf("invalid encrypted %s nonce length: %d", field, len(nonce))
	}
	ciphertext, err := decodeBase64(blob.Ciphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("decode encrypted %s ciphertext: %w", field, err)
	}
	if len(ciphertext) < aesGCMMinCiphertextSize {
		return nil, nil, fmt.Errorf("encrypted %s ciphertext too short", field)
	}
	return ciphertext, nonce, nil
}

func encodeEventForStorage(event EventPayload) (eventStorageRecord, error) {
	if strings.TrimSpace(event.EncryptionVersion) == "" {
		headers := event.Headers
		if headers == nil {
			headers = map[string][]string{}
		}
		headersJSON, err := json.Marshal(headers)
		if err != nil {
			return eventStorageRecord{}, fmt.Errorf("marshal headers: %w", err)
		}
		return eventStorageRecord{
			headersJSON:       headersJSON,
			payload:           event.Payload,
			payloadNonce:      nil,
			encryptionVersion: sql.NullString{},
		}, nil
	}

	if strings.TrimSpace(event.EncryptionVersion) != encryptionVersion {
		return eventStorageRecord{}, fmt.Errorf("unsupported encryption version: %s", event.EncryptionVersion)
	}

	headersCiphertext, headersNonce, err := decodeEncryptedBlobForStorage(event.HeadersEncrypted, "headers")
	if err != nil {
		return eventStorageRecord{}, err
	}
	payloadCiphertext, payloadNonce, err := decodeEncryptedBlobForStorage(event.PayloadEncrypted, "payload")
	if err != nil {
		return eventStorageRecord{}, err
	}

	headersEnvelope := encryptedHeadersEnvelope{
		HookGuardEncrypted: true,
		Version:            event.EncryptionVersion,
		Nonce:              base64.StdEncoding.EncodeToString(headersNonce),
		Ciphertext:         base64.StdEncoding.EncodeToString(headersCiphertext),
	}
	headersJSON, err := json.Marshal(headersEnvelope)
	if err != nil {
		return eventStorageRecord{}, fmt.Errorf("marshal encrypted headers envelope: %w", err)
	}

	return eventStorageRecord{
		headersJSON:       headersJSON,
		payload:           payloadCiphertext,
		payloadNonce:      payloadNonce,
		encryptionVersion: sql.NullString{String: event.EncryptionVersion, Valid: true},
	}, nil
}

func persistIngressEvent(ctx context.Context, endpointID string, event EventPayload) error {
	if dbClient == nil {
		return errors.New("database client is not initialized")
	}
	endpointID = strings.TrimSpace(endpointID)
	if endpointID == "" {
		return errors.New("endpoint_id is required for event persistence")
	}
	if _, err := uuid.Parse(endpointID); err != nil {
		return fmt.Errorf("invalid endpoint_id: %w", err)
	}

	eventID := strings.TrimSpace(event.EventID)
	if eventID == "" {
		eventID = strings.TrimSpace(event.DeliveryID)
	}
	if _, err := uuid.Parse(eventID); err != nil {
		return fmt.Errorf("invalid event_id: %w", err)
	}

	storage, err := encodeEventForStorage(event)
	if err != nil {
		return err
	}

	receivedAt := event.ReceivedAt
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	httpMethod := strings.TrimSpace(event.HTTPMethod)
	if httpMethod == "" {
		httpMethod = "POST"
	}
	queryParams := event.QueryParams
	if queryParams == nil {
		queryParams = url.Values{}
	}
	queryParamsJSON, err := json.Marshal(queryParams)
	if err != nil {
		return fmt.Errorf("marshal query params: %w", err)
	}

	payloadSize := event.PayloadSize
	if payloadSize < 0 {
		payloadSize = 0
	}
	if payloadSize == 0 && !storage.encryptionVersion.Valid {
		payloadSize = int64(len(storage.payload))
	}

	var idempotencyKey sql.NullString
	if cleaned := sanitizeIdempotencyKey(event.IdempotencyKey); cleaned != "" {
		idempotencyKey = sql.NullString{String: cleaned, Valid: true}
	}

	_, err = dbClient.ExecContext(ctx, `
		INSERT INTO events (id, endpoint_id, http_method, headers, query_params, payload, payload_nonce, encryption_version, payload_size_bytes, idempotency_key, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (id) DO NOTHING
	`, eventID, endpointID, httpMethod, storage.headersJSON, queryParamsJSON, storage.payload, storage.payloadNonce, storage.encryptionVersion, payloadSize, idempotencyKey, receivedAt)
	if err != nil {
		return fmt.Errorf("insert event: %w", err)
	}
	return nil
}

func listRecoverableEvents(ctx context.Context, cutoff time.Time, limit int) ([]recoverableEventRef, error) {
	if dbClient == nil {
		return nil, errors.New("database client is not initialized")
	}
	if limit <= 0 {
		return nil, nil
	}
	queryTimeout := recoveryQueryTimeout
	if queryTimeout < 100*time.Millisecond {
		queryTimeout = 100 * time.Millisecond
	}
	queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	rows, err := dbClient.QueryContext(queryCtx, `
		SELECT e.id::text, ep.slug, e.http_method, e.payload_size_bytes, e.created_at
		FROM events e
		JOIN endpoints ep ON ep.id = e.endpoint_id
		LEFT JOIN deliveries d ON d.event_id = e.id
		WHERE d.id IS NULL
		  AND e.created_at <= $1
		ORDER BY e.created_at ASC
		LIMIT $2
	`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]recoverableEventRef, 0, limit)
	for rows.Next() {
		var item recoverableEventRef
		if err := rows.Scan(&item.EventID, &item.Slug, &item.HTTPMethod, &item.PayloadSize, &item.ReceivedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func recoveryDedupKey(eventID string) string {
	return "ingress:recovery:event:" + eventID
}

func acquireRecoveryDedup(ctx context.Context, eventID string) (bool, error) {
	if redisClient == nil {
		return false, errors.New("redis client is not initialized")
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return false, errors.New("event_id is empty")
	}
	ttl := recoveryDedupeTTL
	if ttl < time.Second {
		ttl = time.Second
	}
	markCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	return redisClient.SetNX(markCtx, recoveryDedupKey(eventID), "1", ttl).Result()
}

func clearRecoveryDedup(ctx context.Context, eventID string) {
	if redisClient == nil {
		return
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return
	}
	clearCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := redisClient.Del(clearCtx, recoveryDedupKey(eventID)).Err(); err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("Failed to clear ingress recovery dedup key", "event_id", eventID, "error", err)
	}
}

func recoverPersistedEventsOnce(ctx context.Context, now time.Time) (scanned int, enqueued int, err error) {
	if !recoveryEnabled || dbClient == nil || redisClient == nil {
		return 0, 0, nil
	}
	minAge := recoveryMinAge
	if minAge < 0 {
		minAge = 0
	}
	cutoff := now.UTC().Add(-minAge)
	events, err := listRecoverableEventsFn(ctx, cutoff, recoveryScanLimit)
	if err != nil {
		recoveryErrorsTotal.WithLabelValues("query").Inc()
		return 0, 0, err
	}
	scanned = len(events)
	if scanned > 0 {
		recoveryScannedTotal.Add(float64(scanned))
	}

	queueTimeout := 3*time.Second + redisWaitTimeout
	baseCtx := ingressQueueBaseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	for i := range events {
		item := events[i]
		eventID := strings.TrimSpace(item.EventID)
		if _, parseErr := uuid.Parse(eventID); parseErr != nil {
			recoveryErrorsTotal.WithLabelValues("invalid_event_id").Inc()
			slog.Warn("Skipping ingress recovery for invalid event_id", "event_id", item.EventID, "error", parseErr)
			continue
		}
		if strings.TrimSpace(item.Slug) == "" {
			recoveryErrorsTotal.WithLabelValues("invalid_slug").Inc()
			slog.Warn("Skipping ingress recovery for event with empty slug", "event_id", eventID)
			continue
		}

		acquired, markErr := acquireRecoveryDedup(ctx, eventID)
		if markErr != nil {
			recoveryErrorsTotal.WithLabelValues("dedup_mark").Inc()
			slog.Warn("Failed to mark ingress recovery dedup key", "event_id", eventID, "error", markErr)
			continue
		}
		if !acquired {
			continue
		}

		httpMethod := strings.TrimSpace(item.HTTPMethod)
		if httpMethod == "" {
			httpMethod = http.MethodPost
		}
		receivedAt := item.ReceivedAt
		if receivedAt.IsZero() {
			receivedAt = now.UTC()
		}
		envelope := EventPayload{
			DeliveryID:  eventID,
			EventID:     eventID,
			Slug:        item.Slug,
			HTTPMethod:  httpMethod,
			PayloadSize: item.PayloadSize,
			ReceivedAt:  receivedAt,
		}
		payload, marshalErr := json.Marshal(envelope)
		if marshalErr != nil {
			recoveryErrorsTotal.WithLabelValues("marshal").Inc()
			clearRecoveryDedup(ctx, eventID)
			slog.Warn("Failed to marshal ingress recovery envelope", "event_id", eventID, "error", marshalErr)
			continue
		}

		queueCtx, cancel := context.WithTimeout(baseCtx, queueTimeout)
		queueErr := enqueueEventFn(queueCtx, payload)
		cancel()
		if queueErr != nil {
			recoveryErrorsTotal.WithLabelValues("enqueue").Inc()
			clearRecoveryDedup(ctx, eventID)
			slog.Warn("Failed to enqueue recovered ingress event", "event_id", eventID, "slug", item.Slug, "error", queueErr)
			continue
		}
		enqueued++
		recoveryEnqueuedTotal.Inc()
	}

	return scanned, enqueued, nil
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

func parsePositiveIntEnv(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		slog.Warn("Invalid positive integer env var; using fallback", "env", name, "value", raw, "fallback", fallback)
		return fallback
	}
	return value
}

func parseBoolEnv(name string, fallback bool) bool {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "yes", "y", "on":
		return true
	case "0", "false", "no", "n", "off":
		return false
	default:
		slog.Warn("Invalid boolean env var; using fallback", "env", name, "value", raw, "fallback", fallback)
		return fallback
	}
}

func encryptToBlob(plaintext []byte) (*encryptedBlob, error) {
	return encryptToBlobFast(plaintext)
}

func decryptEndpointHMACSecret(ciphertextWithTag []byte, nonce []byte, version string) (string, error) {
	hasCiphertext := len(ciphertextWithTag) > 0
	hasNonce := len(nonce) > 0
	hasVersion := strings.TrimSpace(version) != ""
	if !hasCiphertext && !hasNonce && !hasVersion {
		return "", nil
	}
	if !hasCiphertext || !hasNonce || !hasVersion {
		return "", errors.New("ingress_hmac_secret encrypted envelope is incomplete")
	}
	if strings.TrimSpace(version) != encryptionVersion {
		return "", fmt.Errorf("unsupported ingress_hmac_secret encryption version: %s", strings.TrimSpace(version))
	}
	if len(encryptionKey) == 0 {
		return "", errors.New("HOOKGUARD_ENCRYPTION_KEY is required to decrypt ingress_hmac_secret")
	}
	gcm, err := getCachedAESGCM()
	if err != nil {
		return "", fmt.Errorf("init gcm for ingress_hmac_secret: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return "", fmt.Errorf("invalid ingress_hmac_secret nonce length: %d", len(nonce))
	}
	if len(ciphertextWithTag) < 16 {
		return "", errors.New("ingress_hmac_secret ciphertext is too short")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertextWithTag, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ingress_hmac_secret: %w", err)
	}
	return string(plaintext), nil
}

func parseContentTypeAllowlist(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		normalized := strings.ToLower(strings.TrimSpace(raw))
		if normalized == "" {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

func isValidMethodToken(method string) bool {
	if len(method) < 1 || len(method) > 16 {
		return false
	}
	for _, r := range method {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func parseMethodAllowlist(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		normalized := strings.ToUpper(strings.TrimSpace(raw))
		if normalized == "" {
			continue
		}
		if !isValidMethodToken(normalized) {
			return nil, fmt.Errorf("invalid HTTP method in allowlist: %q", raw)
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

func parseCIDROrIP(input string) (*net.IPNet, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("empty allowlist entry")
	}
	if strings.Contains(trimmed, "/") {
		_, network, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, err
		}
		return network, nil
	}

	ip := net.ParseIP(trimmed)
	if ip == nil {
		return nil, fmt.Errorf("invalid ip %q", trimmed)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{
			IP:   v4,
			Mask: net.CIDRMask(32, 32),
		}, nil
	}
	return &net.IPNet{
		IP:   ip,
		Mask: net.CIDRMask(128, 128),
	}, nil
}

func parseIPAllowlist(values []string) ([]*net.IPNet, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]*net.IPNet, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		network, err := parseCIDROrIP(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid ip allowlist entry %q: %w", entry, err)
		}
		seen[entry] = struct{}{}
		out = append(out, network)
	}
	return out, nil
}

func getCachedIngressPolicy(slug string, now time.Time) (ingressEndpointPolicy, bool, bool) {
	if endpointPolicyTTL <= 0 || endpointPolicyMaxEnt <= 0 || slug == "" {
		return ingressEndpointPolicy{}, false, false
	}
	endpointPolicyCacheMu.RLock()
	entry, ok := endpointPolicyCache[slug]
	endpointPolicyCacheMu.RUnlock()
	if !ok {
		return ingressEndpointPolicy{}, false, false
	}
	if now.After(entry.expiresAt) {
		endpointPolicyCacheMu.Lock()
		if cur, exists := endpointPolicyCache[slug]; exists && now.After(cur.expiresAt) {
			delete(endpointPolicyCache, slug)
		}
		endpointPolicyCacheMu.Unlock()
		return ingressEndpointPolicy{}, false, false
	}
	return entry.policy, entry.found, true
}

func setCachedIngressPolicy(slug string, policy ingressEndpointPolicy, found bool, now time.Time) {
	if endpointPolicyTTL <= 0 || endpointPolicyMaxEnt <= 0 || slug == "" {
		return
	}
	endpointPolicyCacheMu.Lock()
	defer endpointPolicyCacheMu.Unlock()

	if now.Sub(endpointPolicyLastGC) >= time.Minute || len(endpointPolicyCache) >= endpointPolicyMaxEnt {
		for key, entry := range endpointPolicyCache {
			if now.After(entry.expiresAt) {
				delete(endpointPolicyCache, key)
			}
		}
		endpointPolicyLastGC = now
	}
	if len(endpointPolicyCache) >= endpointPolicyMaxEnt {
		for key := range endpointPolicyCache {
			delete(endpointPolicyCache, key)
			break
		}
	}

	endpointPolicyCache[slug] = endpointPolicyCacheEntry{
		found:     found,
		policy:    policy,
		expiresAt: now.Add(endpointPolicyTTL),
	}
}

func resolveIngressEndpointPolicy(ctx context.Context, slug string) (ingressEndpointPolicy, bool, error) {
	if slug == "" {
		return ingressEndpointPolicy{}, false, errors.New("empty slug")
	}
	// Legacy compatibility: when DATABASE_URL is not configured, ingress keeps
	// accepting traffic without endpoint policy checks.
	if dbClient == nil {
		return ingressEndpointPolicy{
			endpointActive: true,
		}, true, nil
	}
	now := time.Now().UTC()
	if cached, found, ok := getCachedIngressPolicy(slug, now); ok {
		endpointPolicyCacheHitsTotal.Inc()
		return cached, found, nil
	}
	return ingressPolicyFlight.Do(slug, func() (ingressEndpointPolicy, bool, error) {
		nowInner := time.Now().UTC()
		if cached, found, ok := getCachedIngressPolicy(slug, nowInner); ok {
			endpointPolicyCacheHitsTotal.Inc()
			return cached, found, nil
		}
		return loadIngressEndpointPolicyFromDB(ctx, slug, nowInner)
	})
}

func loadIngressEndpointPolicyFromDB(ctx context.Context, slug string, now time.Time) (ingressEndpointPolicy, bool, error) {
	endpointPolicyCacheMissesTotal.Inc()

	lookupTimeout := endpointLookupTimeout
	if lookupTimeout < 50*time.Millisecond {
		lookupTimeout = 50 * time.Millisecond
	}
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	var isActive bool
	var endpointID string
	var hmacSecretPlaintext string
	var hmacSecretEncrypted []byte
	var hmacSecretNonce []byte
	var hmacSecretVersion string
	var hmacSecretPreviousEncrypted []byte
	var hmacSecretPreviousNonce []byte
	var hmacSecretPreviousVersion string
	var hmacSecretPreviousExpiresAt sql.NullTime
	var signatureHeader string
	var ingressProvider string
	var timestampToleranceSec int
	var dedupeWindowSec int
	var ipAllowlist pq.StringArray
	var contentTypeAllowlist pq.StringArray
	var methodAllowlist pq.StringArray
	var endpointMaxPayloadBytes int64
	var endpointRateLimitRPS int

	err := dbClient.QueryRowContext(lookupCtx, `
		SELECT
			id::text,
			is_active,
			COALESCE(ingress_hmac_secret, ''),
			ingress_hmac_secret_encrypted,
			ingress_hmac_secret_nonce,
			COALESCE(ingress_hmac_secret_encryption_version, ''),
			ingress_hmac_secret_previous_encrypted,
			ingress_hmac_secret_previous_nonce,
			COALESCE(ingress_hmac_secret_previous_encryption_version, ''),
			ingress_hmac_secret_previous_expires_at,
			COALESCE(ingress_signature_header, ''),
			COALESCE(ingress_provider, 'generic'),
			COALESCE(ingress_timestamp_tolerance_sec, 300),
			COALESCE(ingress_dedupe_window_sec, 0),
			COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]),
			COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]),
			COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]),
			COALESCE(ingress_max_payload_bytes, 0),
			COALESCE(ingress_rate_limit_rps, 0)
		FROM endpoints
		WHERE slug = $1
	`, slug).Scan(
		&endpointID,
		&isActive,
		&hmacSecretPlaintext,
		&hmacSecretEncrypted,
		&hmacSecretNonce,
		&hmacSecretVersion,
		&hmacSecretPreviousEncrypted,
		&hmacSecretPreviousNonce,
		&hmacSecretPreviousVersion,
		&hmacSecretPreviousExpiresAt,
		&signatureHeader,
		&ingressProvider,
		&timestampToleranceSec,
		&dedupeWindowSec,
		&ipAllowlist,
		&contentTypeAllowlist,
		&methodAllowlist,
		&endpointMaxPayloadBytes,
		&endpointRateLimitRPS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			setCachedIngressPolicy(slug, ingressEndpointPolicy{}, false, now)
			return ingressEndpointPolicy{}, false, nil
		}
		return ingressEndpointPolicy{}, false, err
	}

	hmacSecret := strings.TrimSpace(hmacSecretPlaintext)
	decryptedSecret, err := decryptEndpointHMACSecret(hmacSecretEncrypted, hmacSecretNonce, hmacSecretVersion)
	if err != nil {
		return ingressEndpointPolicy{}, false, err
	}
	if decryptedSecret != "" {
		hmacSecret = decryptedSecret
	}
	var hmacSecretPrevious string
	if hmacSecretPreviousExpiresAt.Valid && hmacSecretPreviousExpiresAt.Time.After(now) {
		hmacSecretPrevious, err = decryptEndpointHMACSecret(
			hmacSecretPreviousEncrypted,
			hmacSecretPreviousNonce,
			hmacSecretPreviousVersion,
		)
		if err != nil {
			return ingressEndpointPolicy{}, false, err
		}
	}
	hmacSecrets := make([]string, 0, 2)
	if trimmedCurrent := strings.TrimSpace(hmacSecret); trimmedCurrent != "" {
		hmacSecrets = append(hmacSecrets, trimmedCurrent)
	}
	if trimmedPrevious := strings.TrimSpace(hmacSecretPrevious); trimmedPrevious != "" {
		hmacSecrets = append(hmacSecrets, trimmedPrevious)
	}

	parsedAllowlist, err := parseIPAllowlist([]string(ipAllowlist))
	if err != nil {
		return ingressEndpointPolicy{}, false, err
	}
	parsedMethodAllowlist, err := parseMethodAllowlist([]string(methodAllowlist))
	if err != nil {
		return ingressEndpointPolicy{}, false, err
	}

	if dedupeWindowSec < 0 {
		dedupeWindowSec = 0
	} else if dedupeWindowSec > maxDedupeWindowSec {
		dedupeWindowSec = maxDedupeWindowSec
	}

	normalizedProvider := normalizeIngressProvider(ingressProvider)
	policy := ingressEndpointPolicy{
		endpointActive:        isActive,
		endpointID:            strings.TrimSpace(endpointID),
		provider:              normalizedProvider,
		timestampToleranceSec: timestampToleranceSec,
		dedupeWindowSec:       dedupeWindowSec,
		hmacSecret:            hmacSecret,
		hmacSecrets:           hmacSecrets,
		signatureHeader:       strings.TrimSpace(signatureHeader),
		ipAllowlist:           parsedAllowlist,
		contentTypeAllowlist:  parseContentTypeAllowlist([]string(contentTypeAllowlist)),
		methodAllowlist:       parsedMethodAllowlist,
		maxPayloadBytes:       endpointMaxPayloadBytes,
		rateLimitRPS:          endpointRateLimitRPS,
	}
	if len(policy.hmacSecrets) > 0 && policy.signatureHeader == "" {
		policy.signatureHeader = defaultSignatureHeaderForProvider(normalizedProvider)
	}
	if policy.maxPayloadBytes < 0 {
		policy.maxPayloadBytes = 0
	}
	if policy.rateLimitRPS < 0 {
		policy.rateLimitRPS = 0
	}
	prepareIngressPolicy(&policy)
	setCachedIngressPolicy(slug, policy, true, now)
	return policy, true, nil
}

func isClientIPAllowed(policy ingressEndpointPolicy, clientIP string) bool {
	if len(policy.ipAllowlist) == 0 {
		return true
	}
	parsedIP := net.ParseIP(strings.TrimSpace(clientIP))
	if parsedIP == nil {
		return false
	}
	for _, network := range policy.ipAllowlist {
		if network != nil && network.Contains(parsedIP) {
			return true
		}
	}
	return false
}

func isRequestContentTypeAllowed(policy ingressEndpointPolicy, contentTypeHeader string) bool {
	if len(policy.contentTypeAllowlist) == 0 {
		return true
	}
	if strings.TrimSpace(contentTypeHeader) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentTypeHeader)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" {
		return false
	}
	for _, allowed := range policy.contentTypeAllowlist {
		if allowed == mediaType {
			return true
		}
		if strings.HasSuffix(allowed, "/*") {
			prefix := strings.TrimSuffix(allowed, "*")
			if strings.HasPrefix(mediaType, prefix) {
				return true
			}
		}
	}
	return false
}

func isRequestMethodAllowed(policy ingressEndpointPolicy, method string) bool {
	if len(policy.methodAllowlist) == 0 {
		return true
	}
	normalized := strings.ToUpper(strings.TrimSpace(method))
	if !isValidMethodToken(normalized) {
		return false
	}
	for _, allowed := range policy.methodAllowlist {
		if allowed == normalized {
			return true
		}
	}
	return false
}

func effectivePayloadLimit(policy ingressEndpointPolicy) int64 {
	limit := maxPayloadSizeBytes
	if policy.maxPayloadBytes > 0 && (limit <= 0 || policy.maxPayloadBytes < limit) {
		limit = policy.maxPayloadBytes
	}
	if limit <= 0 {
		return maxPayloadSizeDefault
	}
	return limit
}

func allowEndpointPolicyRateLimit(slug string, limit int, currentSecond int64) bool {
	if limit <= 0 || slug == "" {
		return true
	}

	endpointPolicyRateMu.Lock()
	defer endpointPolicyRateMu.Unlock()

	if endpointPolicyRateMax > 0 && currentSecond-endpointPolicyRateGC >= 10 {
		for key, window := range endpointPolicyRateWin {
			if currentSecond-window.second > 120 {
				delete(endpointPolicyRateWin, key)
			}
		}
		endpointPolicyRateGC = currentSecond
	}

	window, exists := endpointPolicyRateWin[slug]
	if !exists && endpointPolicyRateMax > 0 && len(endpointPolicyRateWin) >= endpointPolicyRateMax {
		return false
	}
	if window.second != currentSecond {
		window.second = currentSecond
		window.count = 0
	}
	window.count++
	endpointPolicyRateWin[slug] = window
	return window.count <= int64(limit)
}

func decodeSignatureCandidate(candidate string) ([]byte, bool) {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return nil, false
	}
	if idx := strings.Index(trimmed, "="); idx >= 0 {
		trimmed = strings.TrimSpace(trimmed[idx+1:])
	}
	trimmed = strings.Trim(trimmed, "\"")
	if trimmed == "" {
		return nil, false
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil || len(decoded) != sha256.Size {
		return nil, false
	}
	return decoded, true
}

func effectiveHMACSecrets(policy ingressEndpointPolicy) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(policy.hmacSecrets)+1)
	appendSecret := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if _, exists := seen[trimmed]; exists {
			return
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	for _, secret := range policy.hmacSecrets {
		appendSecret(secret)
	}
	appendSecret(policy.hmacSecret)
	return out
}

func verifyHMACSignature(secret string, payload []byte, signatureHeaderValue string) bool {
	return verifyHMACSignatures([]string{secret}, payload, signatureHeaderValue)
}

func verifyHMACSignatures(secrets []string, payload []byte, signatureHeaderValue string) bool {
	normalizedSecrets := make([]string, 0, len(secrets))
	for _, raw := range secrets {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			normalizedSecrets = append(normalizedSecrets, trimmed)
		}
	}
	if len(normalizedSecrets) == 0 {
		return true
	}
	expectedSignatures := make([][]byte, 0, len(normalizedSecrets))
	for _, secret := range normalizedSecrets {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		expectedSignatures = append(expectedSignatures, mac.Sum(nil))
	}
	for _, candidate := range strings.Split(signatureHeaderValue, ",") {
		decoded, ok := decodeSignatureCandidate(candidate)
		if !ok {
			continue
		}
		for _, expected := range expectedSignatures {
			if hmac.Equal(decoded, expected) {
				return true
			}
		}
	}
	return false
}

func initDatabase() {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		slog.Warn("DATABASE_URL is not set; ingress endpoint policy checks are disabled")
		return
	}

	client, err := sql.Open("postgres", dbURL)
	if err != nil {
		slog.Error("Failed to initialize Postgres client for ingress endpoint policy checks", "error", err)
		os.Exit(1)
	}
	dbMaxOpen := parsePositiveIntEnv("INGRESS_DB_MAX_OPEN_CONNS", 50)
	dbMaxIdle := parsePositiveIntEnv("INGRESS_DB_MAX_IDLE_CONNS", 25)
	if dbMaxIdle > dbMaxOpen {
		dbMaxIdle = dbMaxOpen
	}
	client.SetMaxOpenConns(dbMaxOpen)
	client.SetMaxIdleConns(dbMaxIdle)
	client.SetConnMaxIdleTime(5 * time.Minute)
	client.SetConnMaxLifetime(30 * time.Minute)
	dbClient = client

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := dbClient.PingContext(ctx); err != nil {
		slog.Warn("Failed to connect to Postgres for ingress endpoint policy checks; requests may fail or bypass by config", "error", err, "fail_open", endpointPolicyFailOp)
	} else {
		slog.Info("Connected to Postgres for ingress endpoint policy checks")
	}
}

// initRedis connects to Redis based on REDIS_URL environment variable.
// Supports both plain host:port and redis://... URL formats (for cloud providers).
func initRedis() {
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		redisURL = "localhost:6379"
	}

	var opts *redis.Options
	if strings.HasPrefix(redisURL, "redis://") || strings.HasPrefix(redisURL, "rediss://") {
		var err error
		opts, err = redis.ParseURL(redisURL)
		if err != nil {
			slog.Error("Failed to parse REDIS_URL", "error", err)
			os.Exit(1)
		}
	} else {
		opts = &redis.Options{Addr: redisURL}
	}
	redisPoolSize := parsePositiveIntEnv("INGRESS_REDIS_POOL_SIZE", 100)
	opts.PoolSize = redisPoolSize
	opts.MinIdleConns = min(20, redisPoolSize)
	opts.ReadTimeout = 3 * time.Second
	opts.WriteTimeout = 3 * time.Second
	ingressAccessLog = parseBoolEnv("INGRESS_ACCESS_LOG", true)

	redisClient = redis.NewClient(opts)

	// Test connection
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := redisClient.Ping(ctx).Result()
	if err != nil {
		slog.Warn("Failed to connect to Redis initially", "error", err)
	} else {
		slog.Info("Connected to Redis successfully")
		validateRedisDurability(ctx)
	}

	redisWaitReplicas = parseNonNegativeIntEnv("INGRESS_REDIS_WAIT_REPLICAS", 0)
	waitTimeoutMs := parseNonNegativeIntEnv("INGRESS_REDIS_WAIT_TIMEOUT_MS", int(waitTimeoutDefault.Milliseconds()))
	if waitTimeoutMs <= 0 {
		waitTimeoutMs = int(waitTimeoutDefault.Milliseconds())
	}
	redisWaitTimeout = time.Duration(waitTimeoutMs) * time.Millisecond
	rateLimitTimeoutMs := parseNonNegativeIntEnv("INGRESS_RATE_LIMIT_REDIS_TIMEOUT_MS", int(redisRateLimitTimeoutDefault.Milliseconds()))
	if rateLimitTimeoutMs <= 0 {
		rateLimitTimeoutMs = int(redisRateLimitTimeoutDefault.Milliseconds())
	}
	redisRateLimitTimeout = time.Duration(rateLimitTimeoutMs) * time.Millisecond
	localRateMaxEntries = parseNonNegativeIntEnv("INGRESS_LOCAL_LIMITER_MAX_KEYS", localRateMaxEntriesDefault)
	if localRateMaxEntries <= 0 {
		localRateMaxEntries = localRateMaxEntriesDefault
	}
	perSlugRateLimit = parseNonNegativeIntEnv("INGRESS_RATE_LIMIT_PER_SLUG_RPS", perSlugRateLimitDefault)
	perIPRateLimit = parseNonNegativeIntEnv("INGRESS_RATE_LIMIT_PER_IP_RPS", perIPRateLimitDefault)
	configuredMaxPayload := parsePositiveIntEnv("INGRESS_MAX_PAYLOAD_BYTES", maxPayloadSizeDefault)
	if configuredMaxPayload > maxPayloadSizeUpperBoundBytes {
		slog.Warn("INGRESS_MAX_PAYLOAD_BYTES too high; clamping",
			"configured_bytes", configuredMaxPayload,
			"clamped_bytes", maxPayloadSizeUpperBoundBytes,
		)
		configuredMaxPayload = maxPayloadSizeUpperBoundBytes
	}
	maxPayloadSizeBytes = int64(configuredMaxPayload)

	endpointPolicyFailOp = parseBoolEnv("INGRESS_ENDPOINT_POLICY_FAIL_OPEN", false)
	endpointPolicyCacheTTLms := parseNonNegativeIntEnv("INGRESS_ENDPOINT_POLICY_CACHE_TTL_MS", int(endpointPolicyCacheTTLDefault.Milliseconds()))
	if endpointPolicyCacheTTLms > 0 && endpointPolicyCacheTTLms < 50 {
		slog.Warn("INGRESS_ENDPOINT_POLICY_CACHE_TTL_MS too low; clamping", "configured_ms", endpointPolicyCacheTTLms, "clamped_ms", 50)
		endpointPolicyCacheTTLms = 50
	}
	endpointPolicyTTL = time.Duration(endpointPolicyCacheTTLms) * time.Millisecond
	endpointPolicyMaxEnt = parseNonNegativeIntEnv("INGRESS_ENDPOINT_POLICY_CACHE_MAX_ENTRIES", endpointPolicyCacheMaxEntriesDefault)
	if endpointPolicyMaxEnt < 0 {
		endpointPolicyMaxEnt = 0
	}
	endpointLookupMs := parsePositiveIntEnv("INGRESS_ENDPOINT_POLICY_LOOKUP_TIMEOUT_MS", int(endpointPolicyLookupTimeoutDef.Milliseconds()))
	if endpointLookupMs < 50 {
		endpointLookupMs = 50
	}
	if endpointLookupMs > 5000 {
		endpointLookupMs = 5000
	}
	endpointLookupTimeout = time.Duration(endpointLookupMs) * time.Millisecond

	maxStreamBacklog = int64(parseNonNegativeIntEnv("INGRESS_MAX_STREAM_BACKLOG", 0))
	streamBacklogPollMs := parsePositiveIntEnv("INGRESS_STREAM_BACKLOG_POLL_INTERVAL_MS", int(streamBacklogPollDefault.Milliseconds()))
	if streamBacklogPollMs < 50 {
		slog.Warn("INGRESS_STREAM_BACKLOG_POLL_INTERVAL_MS too low; clamping", "configured_ms", streamBacklogPollMs, "clamped_ms", 50)
		streamBacklogPollMs = 50
	}
	if streamBacklogPollMs > 5000 {
		slog.Warn("INGRESS_STREAM_BACKLOG_POLL_INTERVAL_MS too high; clamping", "configured_ms", streamBacklogPollMs, "clamped_ms", 5000)
		streamBacklogPollMs = 5000
	}
	streamBacklogPoll = time.Duration(streamBacklogPollMs) * time.Millisecond
	streamBacklogPollJ = parseNonNegativeIntEnv("INGRESS_STREAM_BACKLOG_POLL_JITTER_PERCENT", streamBacklogPollJitterDefault)
	if streamBacklogPollJ > 90 {
		slog.Warn("INGRESS_STREAM_BACKLOG_POLL_JITTER_PERCENT too high; clamping", "configured_percent", streamBacklogPollJ, "clamped_percent", 90)
		streamBacklogPollJ = 90
	}
	configureStreamBacklogPollJitterRNG()
	backlogGuardFailOpen = parseBoolEnv("INGRESS_BACKLOG_FAIL_OPEN", backlogGuardFailOpenDefault)
	backlogGuardHystP = parseNonNegativeIntEnv("INGRESS_BACKLOG_GUARD_HYSTERESIS_PERCENT", backlogGuardHysteresisDefault)
	if backlogGuardHystP > 90 {
		slog.Warn("INGRESS_BACKLOG_GUARD_HYSTERESIS_PERCENT too high; clamping", "configured_percent", backlogGuardHystP, "clamped_percent", 90)
		backlogGuardHystP = 90
	}
	backlogAdaptiveMem = parseBoolEnv("INGRESS_BACKLOG_ADAPTIVE_MEMORY_ENABLED", false)
	backlogAdaptiveSoftP = parseNonNegativeIntEnv("INGRESS_BACKLOG_ADAPTIVE_SOFT_PRESSURE_PERCENT", backlogAdaptiveSoftPressure)
	if backlogAdaptiveSoftP < 1 {
		backlogAdaptiveSoftP = 1
	}
	if backlogAdaptiveSoftP > 100 {
		backlogAdaptiveSoftP = 100
	}
	backlogAdaptiveHardP = parseNonNegativeIntEnv("INGRESS_BACKLOG_ADAPTIVE_HARD_PRESSURE_PERCENT", backlogAdaptiveHardPressure)
	if backlogAdaptiveHardP < 1 {
		backlogAdaptiveHardP = 1
	}
	if backlogAdaptiveHardP > 100 {
		backlogAdaptiveHardP = 100
	}
	if backlogAdaptiveHardP < backlogAdaptiveSoftP {
		slog.Warn("INGRESS_BACKLOG_ADAPTIVE_HARD_PRESSURE_PERCENT below soft threshold; clamping to soft",
			"soft_percent", backlogAdaptiveSoftP,
			"configured_hard_percent", backlogAdaptiveHardP,
		)
		backlogAdaptiveHardP = backlogAdaptiveSoftP
	}
	backlogAdaptiveSoftF = parseNonNegativeIntEnv("INGRESS_BACKLOG_ADAPTIVE_SOFT_FACTOR_PERCENT", backlogAdaptiveSoftFactor)
	if backlogAdaptiveSoftF < 1 {
		backlogAdaptiveSoftF = 1
	}
	if backlogAdaptiveSoftF > 100 {
		backlogAdaptiveSoftF = 100
	}
	backlogAdaptiveHardF = parseNonNegativeIntEnv("INGRESS_BACKLOG_ADAPTIVE_HARD_FACTOR_PERCENT", backlogAdaptiveHardFactor)
	if backlogAdaptiveHardF < 1 {
		backlogAdaptiveHardF = 1
	}
	if backlogAdaptiveHardF > 100 {
		backlogAdaptiveHardF = 100
	}
	if backlogAdaptiveHardF > backlogAdaptiveSoftF {
		slog.Warn("INGRESS_BACKLOG_ADAPTIVE_HARD_FACTOR_PERCENT above soft factor; clamping to soft factor",
			"soft_factor_percent", backlogAdaptiveSoftF,
			"configured_hard_factor_percent", backlogAdaptiveHardF,
		)
		backlogAdaptiveHardF = backlogAdaptiveSoftF
	}

	recoveryEnabled = parseBoolEnv("INGRESS_RECOVERY_ENABLED", true)
	recoveryIntervalSec := parsePositiveIntEnv("INGRESS_RECOVERY_INTERVAL_SEC", int(recoveryIntervalDefault.Seconds()))
	if recoveryIntervalSec < 5 {
		slog.Warn("INGRESS_RECOVERY_INTERVAL_SEC too low; clamping", "configured_sec", recoveryIntervalSec, "clamped_sec", 5)
		recoveryIntervalSec = 5
	}
	if recoveryIntervalSec > 3600 {
		slog.Warn("INGRESS_RECOVERY_INTERVAL_SEC too high; clamping", "configured_sec", recoveryIntervalSec, "clamped_sec", 3600)
		recoveryIntervalSec = 3600
	}
	recoveryInterval = time.Duration(recoveryIntervalSec) * time.Second

	recoveryMinAgeSec := parseNonNegativeIntEnv("INGRESS_RECOVERY_MIN_AGE_SEC", int(recoveryMinAgeDefault.Seconds()))
	if recoveryMinAgeSec > 3600 {
		slog.Warn("INGRESS_RECOVERY_MIN_AGE_SEC too high; clamping", "configured_sec", recoveryMinAgeSec, "clamped_sec", 3600)
		recoveryMinAgeSec = 3600
	}
	recoveryMinAge = time.Duration(recoveryMinAgeSec) * time.Second

	recoveryScanLimit = parsePositiveIntEnv("INGRESS_RECOVERY_SCAN_LIMIT", recoveryScanLimitDefault)
	if recoveryScanLimit > 5000 {
		slog.Warn("INGRESS_RECOVERY_SCAN_LIMIT too high; clamping", "configured", recoveryScanLimit, "clamped", 5000)
		recoveryScanLimit = 5000
	}
	recoveryQueryTimeoutMs := parsePositiveIntEnv("INGRESS_RECOVERY_QUERY_TIMEOUT_MS", int(recoveryQueryTimeoutDefault.Milliseconds()))
	if recoveryQueryTimeoutMs < 100 {
		recoveryQueryTimeoutMs = 100
	}
	if recoveryQueryTimeoutMs > 10000 {
		recoveryQueryTimeoutMs = 10000
	}
	recoveryQueryTimeout = time.Duration(recoveryQueryTimeoutMs) * time.Millisecond

	recoveryDedupeTTLsec := parsePositiveIntEnv("INGRESS_RECOVERY_DEDUPE_TTL_SEC", int(recoveryDedupeTTLDefault.Seconds()))
	if recoveryDedupeTTLsec < 30 {
		slog.Warn("INGRESS_RECOVERY_DEDUPE_TTL_SEC too low; clamping", "configured_sec", recoveryDedupeTTLsec, "clamped_sec", 30)
		recoveryDedupeTTLsec = 30
	}
	if recoveryDedupeTTLsec > 3600 {
		slog.Warn("INGRESS_RECOVERY_DEDUPE_TTL_SEC too high; clamping", "configured_sec", recoveryDedupeTTLsec, "clamped_sec", 3600)
		recoveryDedupeTTLsec = 3600
	}
	recoveryDedupeTTL = time.Duration(recoveryDedupeTTLsec) * time.Second

	slog.Info("Ingress local limiter key cap configured", "max_keys", localRateMaxEntries)
	slog.Info("Ingress rate limits configured", "per_slug_rps", perSlugRateLimit, "per_ip_rps", perIPRateLimit, "redis_timeout_ms", redisRateLimitTimeout.Milliseconds())
	slog.Info("Ingress payload limit configured", "max_payload_bytes", maxPayloadSizeBytes)
	slog.Info("Ingress endpoint policy config",
		"fail_open", endpointPolicyFailOp,
		"cache_ttl_ms", endpointPolicyTTL.Milliseconds(),
		"cache_max_entries", endpointPolicyMaxEnt,
		"lookup_timeout_ms", endpointLookupTimeout.Milliseconds(),
	)
	if maxStreamBacklog > 0 {
		slog.Info("Ingress stream backlog guard enabled",
			"max_stream_backlog", maxStreamBacklog,
			"poll_interval_ms", streamBacklogPoll.Milliseconds(),
			"poll_jitter_percent", streamBacklogPollJ,
			"fail_open", backlogGuardFailOpen,
			"hysteresis_percent", backlogGuardHystP,
			"adaptive_memory_enabled", backlogAdaptiveMem,
			"adaptive_soft_pressure_percent", backlogAdaptiveSoftP,
			"adaptive_hard_pressure_percent", backlogAdaptiveHardP,
			"adaptive_soft_factor_percent", backlogAdaptiveSoftF,
			"adaptive_hard_factor_percent", backlogAdaptiveHardF,
		)
	}
	slog.Info("Ingress recovery config",
		"enabled", recoveryEnabled,
		"interval_sec", int(recoveryInterval.Seconds()),
		"min_age_sec", int(recoveryMinAge.Seconds()),
		"scan_limit", recoveryScanLimit,
		"query_timeout_ms", recoveryQueryTimeout.Milliseconds(),
		"dedupe_ttl_sec", int(recoveryDedupeTTL.Seconds()),
	)
	if redisWaitReplicas > 0 {
		slog.Info("Ingress Redis durability WAIT enabled", "replicas", redisWaitReplicas, "timeout_ms", waitTimeoutMs)
	}
}

func validateRedisDurability(ctx context.Context) {
	config, err := redisClient.ConfigGet(ctx, "*").Result()
	if err != nil {
		slog.Warn("Unable to read Redis durability settings; continuing", "error", err)
		return
	}
	configMap := redisConfigToMap(config)

	policy := strings.ToLower(strings.TrimSpace(configMap["maxmemory-policy"]))
	if policy == "" {
		slog.Warn("Redis maxmemory-policy is unknown; expected noeviction for zero-loss buffering")
	} else if policy != "noeviction" {
		msg := fmt.Sprintf("unsafe Redis maxmemory-policy %q (expected noeviction)", policy)
		if strings.EqualFold(strings.TrimSpace(os.Getenv("INGRESS_STRICT_REDIS_DURABILITY")), "true") {
			slog.Error(msg + "; refusing to start in strict mode")
			os.Exit(1)
		}
		slog.Warn(msg + "; accepted webhooks may be evicted under memory pressure")
	}

	appendOnly := strings.ToLower(strings.TrimSpace(configMap["appendonly"]))
	if appendOnly != "" && appendOnly != "yes" {
		slog.Warn("Redis appendonly is disabled; a Redis crash can lose recently accepted webhooks")
	}
}

func redisConfigToMap(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for rawKey, rawValue := range values {
		key := strings.TrimSpace(rawKey)
		if key == "" {
			continue
		}
		out[strings.ToLower(key)] = strings.TrimSpace(rawValue)
	}
	return out
}

// handleHealth returns 200 OK for liveness/readiness probes.
func handleHealth(w http.ResponseWriter, r *http.Request) {
	if redisClient == nil {
		http.Error(w, "Redis unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := redisClient.Ping(ctx).Err(); err != nil {
		http.Error(w, "Redis unavailable", http.StatusServiceUnavailable)
		return
	}
	if dbClient != nil {
		dbCtx, dbCancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer dbCancel()
		if err := dbClient.PingContext(dbCtx); err != nil {
			http.Error(w, "Postgres unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func handleLiveness(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func enqueueEvent(ctx context.Context, eventJSON []byte) error {
	if redisClient == nil {
		return errors.New("redis client is not initialized")
	}

	if redisWaitReplicas <= 0 {
		return redisClient.XAdd(ctx, &redis.XAddArgs{
			Stream: ingressStreamName,
			Values: map[string]interface{}{
				"payload": eventJSON,
			},
		}).Err()
	}

	conn := redisClient.Conn()
	defer conn.Close()

	if err := conn.XAdd(ctx, &redis.XAddArgs{
		Stream: ingressStreamName,
		Values: map[string]interface{}{
			"payload": eventJSON,
		},
	}).Err(); err != nil {
		return err
	}

	ackedReplicas, err := conn.Wait(ctx, redisWaitReplicas, redisWaitTimeout).Result()
	if err != nil {
		return fmt.Errorf("redis WAIT failed: %w", err)
	}
	if int(ackedReplicas) < redisWaitReplicas {
		return fmt.Errorf("insufficient replica acks: got %d, required %d", ackedReplicas, redisWaitReplicas)
	}
	return nil
}

func setStreamBacklogSnapshot(depth int64, lag int64, pending int64, hasLag bool, memoryPressure float64, hasMemory bool, updatedAt time.Time) {
	streamBacklogMu.Lock()
	streamBacklogDepth = depth
	streamBacklogLag = lag
	streamBacklogPending = pending
	streamBacklogHasLag = hasLag
	streamMemoryPressure = memoryPressure
	streamHasMemory = hasMemory
	streamBacklogUpdated = updatedAt
	streamBacklogMu.Unlock()
	mainStreamDepthGauge.Set(float64(depth))
	mainStreamLagGauge.Set(float64(lag))
	mainStreamPendingGauge.Set(float64(pending))
	if hasLag {
		mainStreamLagAvailableGauge.Set(1)
	} else {
		mainStreamLagAvailableGauge.Set(0)
	}
	if hasMemory {
		redisMemoryPressureRatioGauge.Set(memoryPressure)
		redisMemoryPressureAvailableGauge.Set(1)
	} else {
		redisMemoryPressureRatioGauge.Set(0)
		redisMemoryPressureAvailableGauge.Set(0)
	}
}

func getStreamBacklogSnapshot() (depth int64, lag int64, pending int64, hasLag bool, memoryPressure float64, hasMemory bool, updatedAt time.Time) {
	streamBacklogMu.RLock()
	defer streamBacklogMu.RUnlock()
	return streamBacklogDepth, streamBacklogLag, streamBacklogPending, streamBacklogHasLag, streamMemoryPressure, streamHasMemory, streamBacklogUpdated
}

func pollMainStreamDepth(ctx context.Context) (int64, error) {
	if redisClient == nil {
		return 0, errors.New("redis client is not initialized")
	}
	pollTimeout := streamBacklogPoll
	if pollTimeout < 100*time.Millisecond {
		pollTimeout = 100 * time.Millisecond
	}
	if pollTimeout > time.Second {
		pollTimeout = time.Second
	}
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	return redisClient.XLen(pollCtx, ingressStreamName).Result()
}

func pollForwarderGroupLag(ctx context.Context) (lag int64, pending int64, ok bool, err error) {
	if redisClient == nil {
		return 0, 0, false, errors.New("redis client is not initialized")
	}
	pollTimeout := streamBacklogPoll
	if pollTimeout < 100*time.Millisecond {
		pollTimeout = 100 * time.Millisecond
	}
	if pollTimeout > time.Second {
		pollTimeout = time.Second
	}
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	groups, err := redisClient.XInfoGroups(pollCtx, ingressStreamName).Result()
	if err != nil {
		if strings.Contains(err.Error(), "no such key") {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}
	for _, group := range groups {
		if group.Name != forwarderGroupName {
			continue
		}
		return group.Lag, group.Pending, true, nil
	}
	return 0, 0, false, nil
}

func parseRedisInfoFieldInt64(info string, key string) (int64, bool) {
	prefix := key + ":"
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, true
	}
	return 0, false
}

func pollRedisMemoryPressure(ctx context.Context) (ratio float64, ok bool, err error) {
	if redisClient == nil {
		return 0, false, errors.New("redis client is not initialized")
	}
	pollTimeout := streamBacklogPoll
	if pollTimeout < 100*time.Millisecond {
		pollTimeout = 100 * time.Millisecond
	}
	if pollTimeout > time.Second {
		pollTimeout = time.Second
	}
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	info, err := redisClient.Info(pollCtx, "memory").Result()
	if err != nil {
		return 0, false, err
	}
	used, okUsed := parseRedisInfoFieldInt64(info, "used_memory")
	maxMem, okMax := parseRedisInfoFieldInt64(info, "maxmemory")
	if !okUsed || !okMax || maxMem <= 0 {
		// maxmemory=0 means "no limit"; adaptive memory mode is not applicable.
		return 0, false, nil
	}
	if used < 0 {
		return 0, false, nil
	}
	ratio = float64(used) / float64(maxMem)
	if ratio < 0 {
		ratio = 0
	}
	return ratio, true, nil
}

func buildStreamBacklogPollJitterSeed() int64 {
	var seedBytes [8]byte
	if _, err := cryptorand.Read(seedBytes[:]); err == nil {
		seed := int64(binary.LittleEndian.Uint64(seedBytes[:]))
		if seed == 0 {
			seed = 1
		}
		return seed
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte("ingress-backlog-poll-jitter"))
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

func configureStreamBacklogPollJitterRNG() {
	seed := buildStreamBacklogPollJitterSeed()
	rng := mathrand.New(mathrand.NewSource(seed))
	var jitterMu sync.Mutex
	streamBacklogPollJitterInt63nFn = func(n int64) int64 {
		if n <= 1 {
			return 0
		}
		jitterMu.Lock()
		v := rng.Int63n(n)
		jitterMu.Unlock()
		return v
	}
}

func computeStreamBacklogPollDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	if streamBacklogPollJ <= 0 {
		return base
	}

	window := (base * time.Duration(streamBacklogPollJ)) / 100
	if window <= 0 {
		return base
	}

	maxJitterNs := int64(window)
	if maxJitterNs > (math.MaxInt64-1)/2 {
		maxJitterNs = (math.MaxInt64 - 1) / 2
	}
	offset := streamBacklogPollJitterInt63nFn(maxJitterNs*2+1) - maxJitterNs
	delay := base + time.Duration(offset)
	minDelay := base / 2
	if minDelay < 50*time.Millisecond {
		minDelay = 50 * time.Millisecond
	}
	if delay < minDelay {
		delay = minDelay
	}
	return delay
}

func startStreamBacklogPoller(ctx context.Context) {
	if maxStreamBacklog <= 0 || redisClient == nil {
		return
	}
	poll := func() {
		depth, err := pollMainStreamDepth(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			streamBacklogPollErrorsTotal.Inc()
			slog.Warn("Failed to poll ingress stream depth", "error", err)
			return
		}
		lag, pending, hasLag, lagErr := pollForwarderGroupLag(ctx)
		if lagErr != nil {
			if errors.Is(lagErr, context.Canceled) {
				return
			}
			streamBacklogPollErrorsTotal.Inc()
			slog.Warn("Failed to poll ingress forwarder group lag", "error", lagErr)
		}
		memoryPressure := 0.0
		hasMemory := false
		if backlogAdaptiveMem {
			pressure, ok, memErr := pollRedisMemoryPressure(ctx)
			if memErr != nil {
				if errors.Is(memErr, context.Canceled) {
					return
				}
				streamBacklogPollErrorsTotal.Inc()
				slog.Warn("Failed to poll ingress Redis memory pressure", "error", memErr)
			} else {
				memoryPressure = pressure
				hasMemory = ok
			}
		}
		setStreamBacklogSnapshot(depth, lag, pending, hasLag, memoryPressure, hasMemory, time.Now().UTC())
	}

	poll()
	go func() {
		for {
			delay := computeStreamBacklogPollDelay(streamBacklogPoll)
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
			case <-timer.C:
				poll()
			}
		}
	}()
}

func computeRecoveryPollDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	return computeStreamBacklogPollDelay(base)
}

func startIngressRecoveryWorker(ctx context.Context) {
	if !recoveryEnabled {
		slog.Info("Ingress recovery worker disabled by config")
		return
	}
	if dbClient == nil {
		slog.Info("Ingress recovery worker disabled because DATABASE_URL is not configured")
		return
	}
	if redisClient == nil {
		slog.Warn("Ingress recovery worker disabled because Redis client is not initialized")
		return
	}
	if recoveryScanLimit <= 0 {
		slog.Info("Ingress recovery worker disabled because scan limit is zero")
		return
	}
	slog.Info("Ingress recovery worker enabled",
		"interval_sec", int(recoveryInterval.Seconds()),
		"min_age_sec", int(recoveryMinAge.Seconds()),
		"scan_limit", recoveryScanLimit,
		"query_timeout_ms", recoveryQueryTimeout.Milliseconds(),
		"dedupe_ttl_sec", int(recoveryDedupeTTL.Seconds()),
	)

	run := func() {
		scanned, enqueued, err := recoverPersistedEventsOnce(ctx, time.Now().UTC())
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Warn("Ingress recovery cycle failed", "error", err)
			return
		}
		if enqueued > 0 {
			slog.Warn("Ingress recovery re-enqueued persisted events", "scanned", scanned, "enqueued", enqueued)
		}
	}

	run()
	go func() {
		for {
			delay := computeRecoveryPollDelay(recoveryInterval)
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
			case <-timer.C:
				run()
			}
		}
	}()
}

func computeEffectiveBacklogThreshold(baseThreshold int64, hasMemory bool, memoryPressure float64) int64 {
	if baseThreshold <= 0 {
		return 0
	}
	effective := baseThreshold
	if backlogAdaptiveMem && hasMemory {
		soft := float64(backlogAdaptiveSoftP) / 100.0
		hard := float64(backlogAdaptiveHardP) / 100.0
		if memoryPressure >= hard {
			effective = int64((baseThreshold * int64(backlogAdaptiveHardF)) / 100)
		} else if memoryPressure >= soft {
			effective = int64((baseThreshold * int64(backlogAdaptiveSoftF)) / 100)
		}
	}
	if effective < 1 {
		effective = 1
	}
	return effective
}

func computeBacklogReleaseThreshold(effectiveThreshold int64) int64 {
	if effectiveThreshold <= 0 {
		return 0
	}
	if backlogGuardHystP <= 0 {
		return effectiveThreshold
	}
	release := int64((effectiveThreshold * int64(100-backlogGuardHystP)) / 100)
	if release < 1 {
		release = 1
	}
	if release > effectiveThreshold {
		release = effectiveThreshold
	}
	return release
}

func evaluateBacklogGuardSignal(signal int64, effectiveThreshold int64) bool {
	releaseThreshold := computeBacklogReleaseThreshold(effectiveThreshold)
	backlogGuardStateMu.Lock()
	defer backlogGuardStateMu.Unlock()

	if backlogGuardShedding {
		if signal < releaseThreshold {
			backlogGuardShedding = false
			streamBacklogGuardTransitionsTotal.WithLabelValues("exit").Inc()
			streamBacklogGuardSheddingModeGauge.Set(0)
			return false
		}
		return true
	}

	if signal >= effectiveThreshold {
		backlogGuardShedding = true
		streamBacklogGuardTransitionsTotal.WithLabelValues("enter").Inc()
		streamBacklogGuardSheddingModeGauge.Set(1)
		return true
	}
	return false
}

func resetBacklogGuardState(action string) {
	backlogGuardStateMu.Lock()
	defer backlogGuardStateMu.Unlock()

	if !backlogGuardShedding {
		return
	}
	backlogGuardShedding = false
	streamBacklogGuardSheddingModeGauge.Set(0)
	if action != "" {
		streamBacklogGuardTransitionsTotal.WithLabelValues(action).Inc()
	}
}

func isBacklogGuardShedding() bool {
	backlogGuardStateMu.Lock()
	defer backlogGuardStateMu.Unlock()
	return backlogGuardShedding
}

func resolveUnavailableBacklogSignal(reason string, lag int64, pending int64, depth int64, effectiveThreshold int64, memoryPressure float64) (exceeded bool, signal int64, unavailableReason string) {
	if backlogGuardFailOpen {
		// Fail-open mode must stop active shedding to avoid stale lock-in when
		// backlog signal is temporarily unavailable.
		resetBacklogGuardState("reset_unavailable")
		streamBacklogGuardBypassTotal.WithLabelValues(reason).Inc()
		return false, 0, reason
	}
	streamBacklogGuardUnavailableRejectionsTotal.WithLabelValues(reason).Inc()
	return true, 0, reason
}

func isStreamBacklogLimitExceeded(now time.Time) (exceeded bool, lag int64, pending int64, signal int64, depth int64, effectiveThreshold int64, memoryPressure float64, unavailableReason string) {
	if maxStreamBacklog <= 0 {
		return false, 0, 0, 0, 0, 0, 0, ""
	}
	depth, lag, pending, hasLag, memoryPressure, hasMemory, updatedAt := getStreamBacklogSnapshot()
	effectiveThreshold = computeEffectiveBacklogThreshold(maxStreamBacklog, hasMemory, memoryPressure)
	backlogGuardEffectiveThresholdGauge.Set(float64(effectiveThreshold))
	if updatedAt.IsZero() {
		exceeded, signal, unavailableReason = resolveUnavailableBacklogSignal("snapshot_unavailable", lag, pending, depth, effectiveThreshold, memoryPressure)
		return exceeded, lag, pending, signal, depth, effectiveThreshold, memoryPressure, unavailableReason
	}
	staleAfter := streamBacklogPoll * streamBacklogStaleFactor
	if staleAfter < 500*time.Millisecond {
		staleAfter = 500 * time.Millisecond
	}
	if now.Sub(updatedAt) > staleAfter {
		exceeded, signal, unavailableReason = resolveUnavailableBacklogSignal("snapshot_stale", lag, pending, depth, effectiveThreshold, memoryPressure)
		return exceeded, lag, pending, signal, depth, effectiveThreshold, memoryPressure, unavailableReason
	}
	if !hasLag {
		// XLEN is historical stream size, not actionable backlog. Backlog guard
		// relies on consumer-group lag and can be configured to fail-open or
		// fail-closed when lag snapshot is unavailable.
		exceeded, signal, unavailableReason = resolveUnavailableBacklogSignal("lag_unavailable", lag, pending, depth, effectiveThreshold, memoryPressure)
		return exceeded, lag, pending, signal, depth, effectiveThreshold, memoryPressure, unavailableReason
	}
	// Actionable backlog is outstanding lag plus pending unacked deliveries.
	backlogSignal := lag
	if pending > 0 && backlogSignal > math.MaxInt64-pending {
		backlogSignal = math.MaxInt64
	} else {
		backlogSignal += pending
	}
	return evaluateBacklogGuardSignal(backlogSignal, effectiveThreshold), lag, pending, backlogSignal, depth, effectiveThreshold, memoryPressure, ""
}

func rejectIfStreamBacklogExceeded(w http.ResponseWriter, slug string) bool {
	exceeded, lag, pending, signal, depth, effectiveThreshold, memoryPressure, unavailableReason := isStreamBacklogLimitExceeded(time.Now().UTC())
	if !exceeded {
		return false
	}
	outcome := "rejected_backlog"
	if unavailableReason != "" {
		outcome = "rejected_backlog_guard_unavailable"
	}
	webhooksReceived.WithLabelValues(outcome).Inc()
	streamBacklogRejectionsTotal.Inc()
	w.Header().Set("Retry-After", "1")
	http.Error(w, "Service Unavailable: ingress backlog limit exceeded", http.StatusServiceUnavailable)
	slog.Warn("Rejected webhook due to ingress stream backlog guard",
		"slug", slug,
		"stream_lag", lag,
		"stream_pending", pending,
		"stream_backlog_signal", signal,
		"stream_depth", depth,
		"max_stream_backlog", maxStreamBacklog,
		"effective_stream_backlog_threshold", effectiveThreshold,
		"release_stream_backlog_threshold", computeBacklogReleaseThreshold(effectiveThreshold),
		"redis_memory_pressure_ratio", memoryPressure,
		"backlog_guard_signal_unavailable_reason", unavailableReason,
		"backlog_guard_fail_open", backlogGuardFailOpen,
		"backlog_guard_hysteresis_percent", backlogGuardHystP,
		"backlog_guard_shedding_mode", isBacklogGuardShedding(),
	)
	return true
}

func writeAcceptedJSON(w http.ResponseWriter, deliveryID string) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	var stack [96]byte
	buf := append(stack[:0], `{"delivery_id":"`...)
	buf = append(buf, deliveryID...)
	buf = append(buf, "\"}\n"...)
	_, err := w.Write(buf)
	return err
}

func writeDeduplicatedJSON(w http.ResponseWriter, existingID string) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	var stack [128]byte
	buf := append(stack[:0], `{"delivery_id":"`...)
	buf = append(buf, existingID...)
	buf = append(buf, `","deduplicated":true}`+"\n"...)
	_, err := w.Write(buf)
	return err
}

// handleIngress captures incoming webhook requests and queues them in Redis.
func handleIngress(w http.ResponseWriter, r *http.Request) {
	// Extract slug from path "/i/{slug}"
	slug, ok := extractIngressSlug(r.URL.Path)
	if !ok {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	// Validate slug format to prevent abuse
	if !isValidSlug(slug) {
		webhooksReceived.WithLabelValues("rejected_invalid_slug").Inc()
		http.Error(w, "Invalid endpoint slug", http.StatusBadRequest)
		return
	}
	if rejectIfStreamBacklogExceeded(w, slug) {
		return
	}

	policy, endpointFound, err := resolveIngressPolicyFn(r.Context(), slug)
	if err != nil {
		endpointPolicyLookupErrorsTotal.Inc()
		if !endpointPolicyFailOp {
			webhooksReceived.WithLabelValues("error_policy_lookup").Inc()
			http.Error(w, "Service Unavailable: endpoint policy lookup failed", http.StatusServiceUnavailable)
			slog.Error("Ingress endpoint policy lookup failed", "slug", slug, "error", err)
			return
		}
		slog.Warn("Ingress endpoint policy lookup failed; bypassing due fail-open mode", "slug", slug, "error", err)
		policy = ingressEndpointPolicy{endpointActive: true}
		endpointFound = true
	}
	if dbClient != nil {
		if !endpointFound {
			webhooksReceived.WithLabelValues("rejected_endpoint_not_found").Inc()
			endpointPolicyRejectionsTotal.WithLabelValues("endpoint_not_found").Inc()
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		if !policy.endpointActive {
			webhooksReceived.WithLabelValues("rejected_endpoint_inactive").Inc()
			endpointPolicyRejectionsTotal.WithLabelValues("endpoint_inactive").Inc()
			http.Error(w, "Endpoint is inactive", http.StatusGone)
			return
		}
		if !isRequestMethodAllowed(policy, r.Method) {
			webhooksReceived.WithLabelValues("rejected_method").Inc()
			endpointPolicyRejectionsTotal.WithLabelValues("method_not_allowed").Inc()
			if len(policy.methodAllowlist) > 0 {
				w.Header().Set("Allow", strings.Join(policy.methodAllowlist, ", "))
			}
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
	}

	clientIP := getClientIP(r)
	if !isClientIPAllowed(policy, clientIP) {
		webhooksReceived.WithLabelValues("rejected_ip_allowlist").Inc()
		endpointPolicyRejectionsTotal.WithLabelValues("ip_not_allowed").Inc()
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if !isRequestContentTypeAllowed(policy, r.Header.Get("Content-Type")) {
		webhooksReceived.WithLabelValues("rejected_content_type").Inc()
		endpointPolicyRejectionsTotal.WithLabelValues("content_type_not_allowed").Inc()
		http.Error(w, "Unsupported Media Type", http.StatusUnsupportedMediaType)
		return
	}

	if !allowEndpointPolicyRateLimit(slug, policy.rateLimitRPS, time.Now().UTC().Unix()) {
		webhooksReceived.WithLabelValues("rejected_rate_limit").Inc()
		endpointPolicyRejectionsTotal.WithLabelValues("policy_rate_limit").Inc()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	// 1. Validate payload size and read body into a pooled buffer.
	payloadLimit := effectivePayloadLimit(policy)
	r.Body = http.MaxBytesReader(w, r.Body, payloadLimit)

	readBuf := bodyBufPool.Get().(*bytes.Buffer)
	readBuf.Reset()
	if r.ContentLength > 0 && r.ContentLength <= payloadLimit && r.ContentLength <= 256*1024 {
		readBuf.Grow(int(r.ContentLength))
	}
	_, err = readBuf.ReadFrom(r.Body)
	if err != nil {
		if readBuf.Cap() <= 256*1024 {
			bodyBufPool.Put(readBuf)
		}
		// Use errors.As for reliable MaxBytesError detection across Go versions
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			webhooksReceived.WithLabelValues("rejected_payload_too_large").Inc()
			endpointPolicyRejectionsTotal.WithLabelValues("payload_too_large").Inc()
			http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		webhooksReceived.WithLabelValues("error").Inc()
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	bodyData := readBuf.Bytes()
	returnBodyBuf := func() {
		if readBuf != nil && readBuf.Cap() <= 256*1024 {
			bodyBufPool.Put(readBuf)
			readBuf = nil
		}
	}
	defer returnBodyBuf()

	payloadSize := int64(len(bodyData))

	nowUTC := time.Now().UTC()
	sigCheck := verifyProviderRequestSignature(policy, r.Header, bodyData, nowUTC)
	if !sigCheck.Valid {
		outcomeLabel := "rejected_signature_invalid"
		if sigCheck.Reason == "signature_missing" {
			outcomeLabel = "rejected_signature_missing"
		} else if sigCheck.Reason == "signature_timestamp_expired" {
			outcomeLabel = "rejected_signature_expired"
		}
		webhooksReceived.WithLabelValues(outcomeLabel).Inc()
		endpointPolicyRejectionsTotal.WithLabelValues(sigCheck.Reason).Inc()
		http.Error(w, sigCheck.Message, http.StatusUnauthorized)
		return
	}

	var idempotencyKey string
	if policy.dedupeWindowSec > 0 {
		idempotencyKey = extractIdempotencyKey(policy.provider, r.Header, bodyData)
		if idempotencyKey != "" && strings.TrimSpace(policy.endpointID) != "" {
			since := nowUTC.Add(-time.Duration(policy.dedupeWindowSec) * time.Second)
			existingID, dupFound, dedupeErr := findDeduplicatedEventIDFn(r.Context(), policy.endpointID, idempotencyKey, since)
			if dedupeErr != nil {
				slog.Warn("Ingress deduplication lookup failed; continuing ingest", "slug", slug, "endpoint_id", policy.endpointID, "error", dedupeErr)
			} else if dupFound && existingID != "" {
				webhooksReceived.WithLabelValues("deduplicated").Inc()
				webhooksDeduplicatedTotal.Inc()
				if ingressAccessLog {
					slog.Info("Webhook deduplicated at edge", "delivery_id", existingID, "slug", slug, "idempotency_key", idempotencyKey)
				}
				_ = writeDeduplicatedJSON(w, existingID)
				return
			}
		}
	}

	// Generate a unique Delivery ID
	deliveryID := uuid.New().String()

	// Capture original headers, filtering out hop-by-hop headers
	headers := make(map[string][]string, len(r.Header))
	for k, v := range r.Header {
		if hopByHopHeaders[k] {
			continue
		}
		headers[k] = v
	}

	// Fast durable group-commit path (when batcher is active in production).
	// Encrypts directly into raw bytes (zero base64 decode round-trip),
	// batches PostgreSQL UNNEST INSERT + Redis pipelined XADD, and strictly
	// awaits durability BEFORE returning 202 Accepted.
	if ingressBatcher != nil && dbClient != nil && strings.TrimSpace(policy.endpointID) != "" {
		item, buildErr := buildDurableBatchItem(
			policy.endpointID,
			deliveryID,
			slug,
			r.Method,
			headers,
			r.URL.Query(),
			bodyData,
			payloadSize,
			idempotencyKey,
			policy.dedupeWindowSec,
			nowUTC,
		)
		if buildErr != nil {
			slog.Error("Failed to prepare durable batch item", "delivery_id", deliveryID, "error", buildErr)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if submitErr := ingressBatcher.Submit(r.Context(), item); submitErr != nil {
			slog.Error("Failed durable group-commit ingest", "delivery_id", deliveryID, "slug", slug, "error", submitErr)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		webhooksReceived.WithLabelValues("accepted").Inc()
		webhookPayloadBytes.Observe(float64(payloadSize))
		if ingressAccessLog {
			slog.Info("Webhook accepted", "delivery_id", deliveryID, "slug", slug, "payload_bytes", payloadSize)
		}
		if err := writeAcceptedJSON(w, deliveryID); err != nil {
			slog.Error("Failed to write response", "delivery_id", deliveryID, "error", err)
		}
		return
	}

	// Detach body bytes from pooled read buffer when storing plaintext in EventPayload.
	var payloadCopy []byte
	if len(encryptionKey) == 0 && len(bodyData) > 0 {
		payloadCopy = make([]byte, len(bodyData))
		copy(payloadCopy, bodyData)
	} else {
		payloadCopy = bodyData
	}

	event := EventPayload{
		DeliveryID:     deliveryID,
		IdempotencyKey: idempotencyKey,
		Slug:           slug,
		HTTPMethod:     r.Method,
		Headers:        headers,
		QueryParams:    r.URL.Query(),
		Payload:        payloadCopy,
		PayloadSize:    payloadSize,
		ReceivedAt:     nowUTC,
	}

	if len(encryptionKey) > 0 {
		headersJSON, err := json.Marshal(headers)
		if err != nil {
			slog.Error("Failed to marshal headers for encryption", "delivery_id", deliveryID, "error", err)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		encHeaders, err := encryptToBlob(headersJSON)
		if err != nil {
			slog.Error("Failed to encrypt headers", "delivery_id", deliveryID, "error", err)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		encPayload, err := encryptToBlob(bodyData)
		if err != nil {
			slog.Error("Failed to encrypt payload", "delivery_id", deliveryID, "error", err)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		event.Headers = nil
		event.Payload = nil
		event.HeadersEncrypted = encHeaders
		event.PayloadEncrypted = encPayload
		event.EncryptionVersion = encryptionVersion
	}

	// Persist full event bytes in Postgres when endpoint policy lookup is
	// available. Redis queue then carries only compact references.
	eventToQueue := event
	if dbClient != nil && strings.TrimSpace(policy.endpointID) != "" {
		event.EventID = deliveryID
		if err := persistIngressEventFn(r.Context(), policy.endpointID, event); err != nil {
			slog.Error("Failed to persist ingress event before queue", "delivery_id", deliveryID, "endpoint_id", policy.endpointID, "error", err)
			webhooksReceived.WithLabelValues("error").Inc()
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		if policy.dedupeWindowSec > 0 && idempotencyKey != "" {
			recordDeduplicatedEventCache(policy.endpointID, idempotencyKey, deliveryID, event.ReceivedAt)
		}
		eventToQueue = EventPayload{
			DeliveryID:  deliveryID,
			EventID:     deliveryID,
			Slug:        slug,
			HTTPMethod:  event.HTTPMethod,
			PayloadSize: event.PayloadSize,
			ReceivedAt:  event.ReceivedAt,
		}
	}

	// Serialize queue envelope
	eventJSON, err := json.Marshal(eventToQueue)
	if err != nil {
		slog.Error("Failed to marshal event", "delivery_id", deliveryID, "error", err)
		webhooksReceived.WithLabelValues("error").Inc()
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// 2. Queue into Redis Stream
	// Note: no MaxLen cap — with Redis noeviction policy, the stream grows until
	// the forwarder catches up.  A MaxLen would silently trim unprocessed messages
	// that were already accepted with 202, causing data loss.
	queueTimeout := 3*time.Second + redisWaitTimeout
	baseCtx := ingressQueueBaseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	queueCtx, cancel := context.WithTimeout(baseCtx, queueTimeout)
	defer cancel()
	err = enqueueEventFn(queueCtx, eventJSON)

	if err != nil {
		slog.Error("Failed to push to Redis", "delivery_id", deliveryID, "slug", slug, "error", err)
		webhooksReceived.WithLabelValues("error").Inc()
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}

	webhooksReceived.WithLabelValues("accepted").Inc()
	webhookPayloadBytes.Observe(float64(payloadSize))
	if ingressAccessLog {
		slog.Info("Webhook accepted", "delivery_id", deliveryID, "slug", slug, "payload_bytes", payloadSize)
	}

	// 3. Respond immediately with 202 Accepted
	if err := writeAcceptedJSON(w, deliveryID); err != nil {
		slog.Error("Failed to write response", "delivery_id", deliveryID, "error", err)
	}
}

// getClientIP returns the real client IP.
// X-Forwarded-For is only trusted when the direct connection originates from
// a TRUSTED_PROXY_CIDR range; otherwise r.RemoteAddr is used directly.
// This prevents rate-limit bypass via X-Forwarded-For spoofing.
func getClientIP(r *http.Request) string {
	peerIP := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerIP); err == nil {
		peerIP = host
	}
	peerIP = strings.Trim(peerIP, "[]") // strip IPv6 brackets if present

	// Only honour X-Forwarded-For when the peer is a trusted proxy.
	if len(trustedProxyNets) > 0 {
		parsed := net.ParseIP(peerIP)
		for _, network := range trustedProxyNets {
			if parsed != nil && network.Contains(parsed) {
				xff := r.Header.Get("X-Forwarded-For")
				if xff != "" {
					parts := strings.SplitN(xff, ",", 2)
					ip := strings.TrimSpace(parts[0])
					if parsedXFF := net.ParseIP(ip); parsedXFF != nil {
						return parsedXFF.String()
					}
				}
				break
			}
		}
	}

	if parsedPeer := net.ParseIP(peerIP); parsedPeer != nil {
		return parsedPeer.String()
	}
	return "unknown"
}

func allowLocalRateLimit(slug string, clientIP string, currentSecond int64) bool {
	localRateMu.Lock()
	defer localRateMu.Unlock()

	if currentSecond-localRateLastCleanup >= 10 {
		for key, window := range localRateWindows {
			if currentSecond-window.second > localRateEntryTTL {
				delete(localRateWindows, key)
			}
		}
		localRateLastCleanup = currentSecond
	}

	slugEnabled := perSlugRateLimit > 0
	ipEnabled := perIPRateLimit > 0
	if !slugEnabled && !ipEnabled {
		return true
	}

	slugKey := ""
	ipKey := ""
	newKeys := 0
	if slugEnabled {
		slugKey = "slug:" + slug
		if _, ok := localRateWindows[slugKey]; !ok {
			newKeys++
		}
	}
	if ipEnabled {
		ipKey = "ip:" + clientIP
		if _, ok := localRateWindows[ipKey]; !ok {
			newKeys++
		}
	}

	if localRateMaxEntries > 0 && len(localRateWindows)+newKeys > localRateMaxEntries {
		rateLimiterLocalOverflowTotal.Inc()
		return false
	}

	slugAllowed := true
	if slugEnabled {
		slugCount := incrementLocalRateKey(slugKey, currentSecond)
		slugAllowed = slugCount <= int64(perSlugRateLimit)
	}
	ipAllowed := true
	if ipEnabled {
		ipCount := incrementLocalRateKey(ipKey, currentSecond)
		ipAllowed = ipCount <= int64(perIPRateLimit)
	}
	return slugAllowed && ipAllowed
}

func canAllocateLocalRateKeys(keys ...string) bool {
	if localRateMaxEntries <= 0 {
		return true
	}
	newKeys := 0
	for _, key := range keys {
		if _, ok := localRateWindows[key]; !ok {
			newKeys++
		}
	}
	return len(localRateWindows)+newKeys <= localRateMaxEntries
}

func incrementLocalRateKey(key string, currentSecond int64) int64 {
	window := localRateWindows[key]
	if window.second != currentSecond {
		window.second = currentSecond
		window.count = 0
	}
	window.count++
	localRateWindows[key] = window
	return window.count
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

func runRedisRateLimitCounters(ctx context.Context, slugKey, ipKey string) (int64, int64, error) {
	result, err := ingressRateLimiterScript.Run(
		ctx,
		redisClient,
		[]string{slugKey, ipKey},
		redisRateLimiterTTL.Milliseconds(),
	).Result()
	if err != nil {
		return 0, 0, err
	}
	values, ok := result.([]interface{})
	if !ok || len(values) < 2 {
		return 0, 0, fmt.Errorf("unexpected limiter script result type %T", result)
	}
	slugCount, err := scriptInt64(values[0])
	if err != nil {
		return 0, 0, fmt.Errorf("parse slug counter: %w", err)
	}
	ipCount, err := scriptInt64(values[1])
	if err != nil {
		return 0, 0, fmt.Errorf("parse ip counter: %w", err)
	}
	return slugCount, ipCount, nil
}

// rateLimitMiddleware enforces two levels of rate limiting:
//  1. Per-slug: configurable via INGRESS_RATE_LIMIT_PER_SLUG_RPS.
//  2. Per-IP:   configurable via INGRESS_RATE_LIMIT_PER_IP_RPS to prevent
//     distributed abuse where many slugs are targeted from the same source IP.
//
// Set either limit to 0 to disable that check.
func rateLimitMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slug, ok := extractIngressSlug(r.URL.Path)
		if !ok {
			next(w, r)
			return
		}
		if !isValidSlug(slug) {
			// Invalid slugs are rejected by handleIngress; skip rate-limit key
			// mutation to avoid high-cardinality abuse on limiter storage.
			next(w, r)
			return
		}
		if rejectIfStreamBacklogExceeded(w, slug) {
			return
		}
		// Fast path: when both limits are disabled, do not mutate Redis/local
		// limiter state and avoid accidental 429s during limiter degradation.
		if perSlugRateLimit <= 0 && perIPRateLimit <= 0 {
			next(w, r)
			return
		}
		clientIP := getClientIP(r)
		currentSecond := time.Now().UTC().Unix()

		if redisClient == nil {
			rateLimiterFallbackTotal.WithLabelValues("redis_unavailable").Inc()
			if !allowLocalRateLimit(slug, clientIP, currentSecond) {
				webhooksReceived.WithLabelValues("rejected_rate_limit").Inc()
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
			next(w, r)
			return
		}

		slugKey := fmt.Sprintf("rl:slug:%s:%d", slug, currentSecond)
		ipKey := fmt.Sprintf("rl:ip:%s:%d", clientIP, currentSecond)

		rateLimitCtx, rateLimitCancel := context.WithTimeout(r.Context(), redisRateLimitTimeout)
		slugCount, ipCount, err := runRateLimitCountersFn(rateLimitCtx, slugKey, ipKey)
		rateLimitCancel()
		if err != nil {
			fallbackReason := "redis_error"
			if errors.Is(err, context.DeadlineExceeded) {
				fallbackReason = "redis_timeout"
			}
			slog.Warn("Redis error during rate limiting script", "error", err, "fallback_reason", fallbackReason)
			rateLimiterFallbackTotal.WithLabelValues(fallbackReason).Inc()
			if !allowLocalRateLimit(slug, clientIP, currentSecond) {
				webhooksReceived.WithLabelValues("rejected_rate_limit").Inc()
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
			next(w, r)
			return
		}

		if (perSlugRateLimit > 0 && slugCount > int64(perSlugRateLimit)) ||
			(perIPRateLimit > 0 && ipCount > int64(perIPRateLimit)) {
			webhooksReceived.WithLabelValues("rejected_rate_limit").Inc()
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		next(w, r)
	}
}

func main() {
	initObservability()
	initTrustedProxies()
	initEncryption()
	initRedis()
	initDatabase()
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	ingressQueueBaseCtx = runCtx
	startIngressBatcher()
	startStreamBacklogPoller(runCtx)
	startIngressRecoveryWorker(runCtx)

	mux := http.NewServeMux()
	mux.HandleFunc("/i/", rateLimitMiddleware(handleIngress))
	mux.HandleFunc("/healthz", handleHealth)
	mux.HandleFunc("/readyz", handleHealth)
	mux.HandleFunc("/livez", handleLiveness)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Expose Prometheus metrics on a dedicated port so metrics are not
	// reachable from the public webhook ingress port.
	metricsPort := os.Getenv("METRICS_PORT")
	if metricsPort == "" {
		metricsPort = "9090"
	}
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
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

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	shutdownDone := make(chan struct{})
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		slog.Info("Shutting down ingress server")
		runCancel()

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			slog.Error("Server shutdown error", "error", err)
		}
		if ingressBatcher != nil {
			ingressBatcher.Close()
		}
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			slog.Error("Metrics server shutdown error", "error", err)
		}
		if redisClient != nil {
			if err := redisClient.Close(); err != nil {
				slog.Error("Redis close error", "error", err)
			}
		}
		if dbClient != nil {
			if err := dbClient.Close(); err != nil {
				slog.Error("Postgres close error", "error", err)
			}
		}
		close(shutdownDone)
	}()

	slog.Info("Ingress API starting", "port", port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("Server failed", "error", err)
		os.Exit(1)
	}
	<-shutdownDone
	slog.Info("Ingress server stopped")
}
