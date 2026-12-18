package devserver

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

//go:embed inspector.html
var inspectorHTML string

const (
	defaultRingCapacity   = 500
	defaultWorkerCount    = 32
	defaultJobQueueSize   = 8192
	dedupeShardCount      = 32
	dedupeShardMask       = dedupeShardCount - 1
	maxDedupeEntriesTotal = 100000
)

// RoutePolicy defines per-slug verification, filtering, deduplication,
// rate-limiting, circuit-breaker, and forwarding behavior for `hookguard serve`.
type RoutePolicy struct {
	Slug                      string
	Targets                   []string
	Provider                  string
	Secret                    string
	OutboundSecret            string
	DedupeWindowSec           int
	FilterEventTypes          []string
	FilterRules               *FilterRules
	CustomHeaders             map[string]string
	RateLimitPerSec           float64
	RateLimitBurst            int
	CircuitBreakerThreshold   int
	CircuitBreakerCooldownSec int
	MaxRetries                int
	TimeoutMs                 int
	Active                    bool
}

type compiledRoute struct {
	policy         RoutePolicy
	verifier       *signing.Verifier
	outboundSigner *signing.OutboundSigner
	filter         *FilterRules
	limiter        *TokenBucket
	breaker        *CircuitBreaker
}

type Config struct {
	IngressPort      int
	UIPort           int
	ConfigPath       string // Optional path for hot reload (SIGHUP / POST /api/reload)
	ForwardURLs      []string
	Routes           map[string][]string
	RoutePolicies    map[string]RoutePolicy
	StrictRoutes     bool // when true (serve mode with config), unknown slugs return 404
	StrictSSRF       bool // when true (serve mode default), blocks private/loopback/metadata targets
	Provider         string
	IngressSecret    string
	OutboundSecret   string
	Tolerance        time.Duration
	MaxRetries       int
	DedupeWindowSec  int
	FilterEventTypes []string
	FilterRules      *FilterRules
	AlertWebhookURL  string
	StorePath        string
	WALDir           string
	WALSyncMode      wal.SyncMode
	WALShards        int
	WALEncryptionKey []byte // Optional 32-byte AES-256-GCM at-rest WAL encryption key
	WALMaxSegBytes   int64
	WALMaxSegments   int
	WorkerCount      int
	RingCapacity     int
	DisableHistory   bool // ultra-fast benchmark mode: skips ring-buffer/header copy
	Quiet            bool // disables per-request terminal logging
	ModeLabel        string
	Output           io.Writer
}

type ReplayOptions struct {
	Payload   *string             `json:"payload,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	TargetURL string              `json:"target_url,omitempty"`
}

type Attempt struct {
	ID           string    `json:"id"`
	TargetURL    string    `json:"target_url"`
	Status       string    `json:"status"`
	StatusCode   int       `json:"status_code,omitempty"`
	LatencyMs    int64     `json:"latency_ms"`
	ResponseBody string    `json:"response_body,omitempty"`
	Error        string    `json:"error,omitempty"`
	IsReplay     bool      `json:"is_replay"`
	At           time.Time `json:"at"`
}

type CapturedEvent struct {
	ID            string              `json:"id"`
	Method        string              `json:"method"`
	Path          string              `json:"path"`
	Slug          string              `json:"slug,omitempty"`
	Headers       map[string][]string `json:"headers"`
	Payload       string              `json:"payload"`
	PayloadBytes  int                 `json:"payload_bytes"`
	Verified      bool                `json:"verified"`
	VerifyReason  string              `json:"verify_reason"`
	VerifyDetails string              `json:"verify_details"`
	Filtered      bool                `json:"filtered,omitempty"`
	FilterReason  string              `json:"filter_reason,omitempty"`
	DeliveryState string              `json:"delivery_state,omitempty"` // PENDING | DELIVERED | FILTERED | DLQ
	ReceivedAt    time.Time           `json:"received_at"`
	Attempts      []Attempt           `json:"attempts"`
}

type deliveryJob struct {
	ev            *CapturedEvent
	targets       []string
	signer        *signing.OutboundSigner
	customHeaders map[string]string
	breaker       *CircuitBreaker
	maxRetries    int
	timeoutMs     int
	isReplay      bool
}

type dedupeEntry struct {
	eventID string
	atUnix  int64
}

type dedupeShard struct {
	mu    sync.RWMutex
	items map[string]dedupeEntry
}

type dlqRecord struct {
	Event     *CapturedEvent `json:"event"`
	Diagnosis DLQDiagnosis   `json:"diagnosis"`
	EnteredAt time.Time      `json:"entered_at"`
}

type Server struct {
	cfg             Config
	startedAt       time.Time
	httpClient      *http.Client
	defaultVerifier *signing.Verifier
	defaultSigner   *signing.OutboundSigner
	defaultFilter   *FilterRules
	defaultBreaker  *CircuitBreaker
	alertSender     *AlertSender
	routeTable      atomic.Pointer[map[string]*compiledRoute]
	walLog          *wal.ShardedWAL
	modeLabel       string

	mu          sync.RWMutex
	ring        []*CapturedEvent
	ringHead    int
	ringCount   int
	ringCap     int
	eventsByID  map[string]*CapturedEvent
	dlqByID     map[string]*dlqRecord
	subscribers map[chan struct{}]struct{}

	dedupeShards [dedupeShardCount]dedupeShard

	jobCh   chan deliveryJob
	stopCh  chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Once

	bodyBufPool   sync.Pool
	walBatchPool  sync.Pool
	recoveredPend atomic.Int64
	configReloads atomic.Int64

	// Live Prometheus metrics counters
	webhooksAccepted     atomic.Int64
	webhooksRejected     atomic.Int64
	webhooksRateLimited  atomic.Int64
	webhooksDeduplicated atomic.Int64
	webhooksFiltered     atomic.Int64
	deliveriesSuccess    atomic.Int64
	deliveriesFailed     atomic.Int64
	deliveriesDLQ        atomic.Int64
	payloadBytesTotal    atomic.Int64
}

type fastBatchScratch struct {
	payloads [128][]byte
	idxs     [128]int
	events   [128]*CapturedEvent
	routes   [128]*compiledRoute
	dedKeys  [128]string
	slugs    [128]string
	filtered [128]bool
}

func New(cfg Config) *Server {
	srv, _ := NewWithError(cfg)
	return srv
}

func NewWithError(cfg Config) (*Server, error) {
	if cfg.IngressPort <= 0 {
		cfg.IngressPort = 8080
	}
	if cfg.UIPort <= 0 {
		cfg.UIPort = 4040
	}
	if cfg.Tolerance <= 0 {
		cfg.Tolerance = 5 * time.Minute
	}
	if cfg.Output == nil {
		cfg.Output = os.Stdout
	}
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = defaultWorkerCount
	}
	if cfg.RingCapacity <= 0 {
		cfg.RingCapacity = defaultRingCapacity
	}
	modeLabel := cfg.ModeLabel
	if modeLabel == "" {
		if cfg.WALDir != "" {
			modeLabel = "standalone-wal"
		} else {
			modeLabel = "local-dev"
		}
	}

	allowLocal := !cfg.StrictSSRF
	transport := &http.Transport{
		DialContext:         NewSSRFProtectedDialer(allowLocal),
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		ReadBufferSize:      16 * 1024,
		WriteBufferSize:     16 * 1024,
	}

	var defaultFilter *FilterRules
	if cfg.FilterRules != nil && !cfg.FilterRules.IsEmpty() {
		defaultFilter = cfg.FilterRules
		defaultFilter.Compile()
	} else if len(cfg.FilterEventTypes) > 0 {
		defaultFilter = &FilterRules{EventTypes: cfg.FilterEventTypes}
		defaultFilter.Compile()
	}

	s := &Server{
		cfg:             cfg,
		startedAt:       time.Now().UTC(),
		httpClient:      &http.Client{Timeout: 10 * time.Second, Transport: transport},
		defaultVerifier: signing.NewVerifier(cfg.Provider, cfg.IngressSecret, cfg.Tolerance),
		defaultSigner:   signing.NewOutboundSigner(cfg.OutboundSecret),
		defaultFilter:   defaultFilter,
		defaultBreaker:  NewCircuitBreaker(5, 30*time.Second),
		alertSender:     NewAlertSender(cfg.AlertWebhookURL, allowLocal),
		modeLabel:       modeLabel,
		ring:            make([]*CapturedEvent, cfg.RingCapacity),
		ringCap:         cfg.RingCapacity,
		eventsByID:      make(map[string]*CapturedEvent, cfg.RingCapacity),
		dlqByID:         make(map[string]*dlqRecord, 64),
		subscribers:     make(map[chan struct{}]struct{}),
		jobCh:           make(chan deliveryJob, defaultJobQueueSize),
		stopCh:          make(chan struct{}),
	}
	s.bodyBufPool.New = func() any {
		return bytes.NewBuffer(make([]byte, 0, 8192))
	}
	s.walBatchPool.New = func() any {
		return &fastBatchScratch{}
	}
	for i := range s.dedupeShards {
		s.dedupeShards[i].items = make(map[string]dedupeEntry, 64)
	}

	initialRoutes := s.compileRouteMap(cfg.Routes, cfg.RoutePolicies)
	s.routeTable.Store(&initialRoutes)

	var pendingToDeliver []*CapturedEvent

	if strings.TrimSpace(cfg.WALDir) != "" {
		sw, err := wal.OpenSharded(cfg.WALDir, wal.ShardedOptions{
			Options: wal.Options{
				SyncMode:        cfg.WALSyncMode,
				MaxSegmentBytes: cfg.WALMaxSegBytes,
				MaxSegments:     cfg.WALMaxSegments,
				EncryptionKey:   cfg.WALEncryptionKey,
			},
			Shards: cfg.WALShards,
		})
		if err != nil {
			return nil, fmt.Errorf("open WAL: %w", err)
		}
		s.walLog = sw

		if !cfg.DisableHistory {
			recState, recErr := sw.RecoverState()
			if recErr != nil {
				_ = sw.Close()
				return nil, fmt.Errorf("recover WAL state: %w", recErr)
			}
			pendingIDs := make(map[string]struct{}, len(recState.PendingEvents))
			for _, pRec := range recState.PendingEvents {
				var ev CapturedEvent
				if err := json.Unmarshal(pRec.Payload, &ev); err == nil && ev.ID != "" {
					pendingIDs[ev.ID] = struct{}{}
				}
			}
			dlqMetaByID := make(map[string]map[string]any, len(recState.DLQEvents))
			for _, dRec := range recState.DLQEvents {
				var m map[string]any
				if err := json.Unmarshal(dRec.Payload, &m); err == nil {
					if id, _ := m["id"].(string); id != "" {
						dlqMetaByID[id] = m
					} else if id, _ := m["event_id"].(string); id != "" {
						dlqMetaByID[id] = m
					}
				}
			}

			for _, eRec := range recState.AllEvents {
				var ev CapturedEvent
				if err := json.Unmarshal(eRec.Payload, &ev); err != nil || ev.ID == "" {
					continue
				}
				evCopy := ev
				if _, isPending := pendingIDs[evCopy.ID]; isPending {
					evCopy.DeliveryState = "PENDING"
					if !evCopy.Filtered {
						pendingToDeliver = append(pendingToDeliver, &evCopy)
					}
				} else if meta, isDLQ := dlqMetaByID[evCopy.ID]; isDLQ {
					evCopy.DeliveryState = "DLQ"
					if len(evCopy.Attempts) == 0 {
						errText, _ := meta["error"].(string)
						tURL, _ := meta["target_url"].(string)
						code := 0
						if c, ok := meta["status_code"].(float64); ok {
							code = int(c)
						}
						evCopy.Attempts = append(evCopy.Attempts, Attempt{
							ID:         "recovered",
							TargetURL:  tURL,
							Status:     "FAILED",
							StatusCode: code,
							Error:      errText,
							At:         evCopy.ReceivedAt,
						})
					}
					s.dlqByID[evCopy.ID] = &dlqRecord{
						Event:     &evCopy,
						Diagnosis: DiagnoseDLQEvent(&evCopy),
						EnteredAt: evCopy.ReceivedAt,
					}
				} else if evCopy.Filtered {
					evCopy.DeliveryState = "FILTERED"
				} else {
					evCopy.DeliveryState = "DELIVERED"
				}
				s.pushRing(&evCopy)
			}
		}
	}

	for i := 0; i < cfg.WorkerCount; i++ {
		s.wg.Add(1)
		go s.deliveryWorker()
	}

	// Crash-recovery auto-redelivery: enqueue every HTTP-202-accepted event that
	// had not yet reached a terminal state before a kill -9 / power loss!
	if len(pendingToDeliver) > 0 {
		routes := s.currentRoutes()
		enqueued := 0
		for _, ev := range pendingToDeliver {
			targets, signer, customHdrs, breaker, maxRetries, timeoutMs := s.resolveDeliveryParams(routes, ev.Slug)
			if len(targets) == 0 {
				continue
			}
			enqueued++
			job := deliveryJob{
				ev:            ev,
				targets:       targets,
				signer:        signer,
				customHeaders: customHdrs,
				breaker:       breaker,
				maxRetries:    maxRetries,
				timeoutMs:     timeoutMs,
				isReplay:      false,
			}
			select {
			case s.jobCh <- job:
			default:
				go s.deliverWithRetries(context.Background(), job)
			}
		}
		s.recoveredPend.Store(int64(enqueued))
	}

	return s, nil
}

func (s *Server) compileRouteMap(simple map[string][]string, policies map[string]RoutePolicy) map[string]*compiledRoute {
	out := make(map[string]*compiledRoute, len(simple)+len(policies))
	for slug, targets := range simple {
		out[slug] = &compiledRoute{
			policy: RoutePolicy{
				Slug:             slug,
				Targets:          targets,
				Provider:         s.cfg.Provider,
				Secret:           s.cfg.IngressSecret,
				OutboundSecret:   s.cfg.OutboundSecret,
				DedupeWindowSec:  s.cfg.DedupeWindowSec,
				FilterEventTypes: s.cfg.FilterEventTypes,
				FilterRules:      s.defaultFilter,
				MaxRetries:       s.cfg.MaxRetries,
				Active:           true,
			},
			verifier:       s.defaultVerifier,
			outboundSigner: s.defaultSigner,
			filter:         s.defaultFilter,
			breaker:        NewCircuitBreaker(5, 30*time.Second),
		}
	}
	for slug, pol := range policies {
		p := pol
		if p.Slug == "" {
			p.Slug = slug
		}
		if p.Provider == "" {
			p.Provider = s.cfg.Provider
		}
		if p.MaxRetries == 0 && s.cfg.MaxRetries > 0 {
			p.MaxRetries = s.cfg.MaxRetries
		}
		v := signing.NewVerifier(p.Provider, p.Secret, s.cfg.Tolerance)
		outSigner := s.defaultSigner
		if strings.TrimSpace(p.OutboundSecret) != "" {
			outSigner = signing.NewOutboundSigner(p.OutboundSecret)
		}
		var fr *FilterRules
		if p.FilterRules != nil && !p.FilterRules.IsEmpty() {
			fr = p.FilterRules
			fr.Compile()
		} else if len(p.FilterEventTypes) > 0 {
			fr = &FilterRules{EventTypes: p.FilterEventTypes}
			fr.Compile()
		}
		cbThresh := p.CircuitBreakerThreshold
		if cbThresh <= 0 {
			cbThresh = 5
		}
		cbCool := time.Duration(p.CircuitBreakerCooldownSec) * time.Second
		if cbCool <= 0 {
			cbCool = 30 * time.Second
		}
		out[slug] = &compiledRoute{
			policy:         p,
			verifier:       v,
			outboundSigner: outSigner,
			filter:         fr,
			limiter:        NewTokenBucket(p.RateLimitPerSec, p.RateLimitBurst),
			breaker:        NewCircuitBreaker(cbThresh, cbCool),
		}
	}
	return out
}

func (s *Server) currentRoutes() map[string]*compiledRoute {
	ptr := s.routeTable.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

func (s *Server) resolveDeliveryParams(routes map[string]*compiledRoute, slug string) (targets []string, signer *signing.OutboundSigner, customHdrs map[string]string, breaker *CircuitBreaker, maxRetries int, timeoutMs int) {
	targets = s.cfg.ForwardURLs
	signer = s.defaultSigner
	breaker = s.defaultBreaker
	maxRetries = s.cfg.MaxRetries
	if route := routes[slug]; route != nil {
		if len(route.policy.Targets) > 0 {
			targets = route.policy.Targets
		}
		signer = route.outboundSigner
		customHdrs = route.policy.CustomHeaders
		breaker = route.breaker
		maxRetries = route.policy.MaxRetries
		timeoutMs = route.policy.TimeoutMs
	}
	return
}

// ReloadConfig atomically reloads the GitOps JSON manifest from cfg.ConfigPath
// without dropping any in-flight connections or webhooks.
func (s *Server) ReloadConfig() (int, error) {
	if strings.TrimSpace(s.cfg.ConfigPath) == "" {
		return 0, errors.New("no --config manifest configured for hot reload")
	}
	loaded, err := LoadManifestFile(s.cfg.ConfigPath, s.cfg.MaxRetries)
	if err != nil {
		return 0, err
	}
	newTable := s.compileRouteMap(s.cfg.Routes, loaded)
	s.routeTable.Store(&newTable)
	s.configReloads.Add(1)
	s.broadcast()
	return len(loaded), nil
}

// RecoveredPendingCount returns the number of crash-interrupted pending events
// automatically re-enqueued from the WAL on startup.
func (s *Server) RecoveredPendingCount() int64 {
	return s.recoveredPend.Load()
}

// Close stops delivery workers and cleanly flushes/closes the WAL.
func (s *Server) Close() error {
	var walErr error
	s.closeMu.Do(func() {
		close(s.stopCh)
		s.wg.Wait()
		if s.walLog != nil {
			walErr = s.walLog.Close()
		}
	})
	return walErr
}

// WALStats returns live sharded WAL statistics when WAL persistence is enabled.
func (s *Server) WALStats() (wal.ShardedStats, bool) {
	if s.walLog == nil {
		return wal.ShardedStats{}, false
	}
	return s.walLog.Stats(), true
}

func (s *Server) IngressHandler() http.Handler {
	return http.HandlerFunc(s.handleIngress)
}

// FastIngressHandler returns a zero-allocation fastedge.BatchHandler that
// processes single keep-alive AND pipelined HTTP/1.1 bursts with batched
// group-commit WAL fsync BEFORE returning HTTP 202.
func (s *Server) FastIngressHandler() fastedge.BatchHandler {
	return s.handleFastBatch
}

func (s *Server) MetricsHandler() http.Handler {
	return http.HandlerFunc(s.handleMetrics)
}

var (
	fastRespHealthOK    = []byte(`{"status":"ok","engine":"fastedge"}`)
	fastRespNotFound    = []byte(`{"error":"not_found"}`)
	fastRespGone        = []byte(`{"error":"endpoint_inactive"}`)
	fastRespRateLimited = []byte(`{"error":"rate_limited"}`)
	fastRespUnauth      = []byte(`{"error":"invalid_signature"}`)
	fastRespWALError    = []byte(`{"error":"wal_durability_error"}`)
)

func (s *Server) handleFastBatch(reqs []fastedge.Request, resps []fastedge.Response) {
	routes := s.currentRoutes()
	now := time.Now().UTC()
	nowUnix := now.Unix()

	// Ultra-fast zero-alloc path when history & downstream targets are disabled
	// (e.g., high-RPS edge-ingest or benchmark mode).
	if s.cfg.DisableHistory && len(s.cfg.ForwardURLs) == 0 && len(routes) == 0 {
		s.handleFastBenchBatch(reqs, resps, now, nowUnix)
		return
	}

	sc := s.walBatchPool.Get().(*fastBatchScratch)
	walCount := 0
	anyHistoryPushed := false

	for i := range reqs {
		req := &reqs[i]
		pathStr := req.PathString()

		if pathStr == "/healthz" || pathStr == "/readyz" {
			resps[i].SetStatic(http.StatusOK, fastRespHealthOK)
			continue
		}
		if pathStr == "/metrics" {
			resps[i].ContentType = "text/plain; version=0.0.4; charset=utf-8"
			resps[i].SetStatic(http.StatusOK, []byte(s.renderMetrics()))
			continue
		}

		slug := extractSlugFromPath(pathStr)
		route := routes[slug]
		if s.cfg.StrictRoutes && route == nil {
			s.webhooksRejected.Add(1)
			resps[i].SetStatic(http.StatusNotFound, fastRespNotFound)
			continue
		}
		if route != nil && !route.policy.Active {
			s.webhooksRejected.Add(1)
			resps[i].SetStatic(http.StatusGone, fastRespGone)
			continue
		}
		if route != nil && route.limiter != nil && !route.limiter.Allow(now) {
			s.webhooksRateLimited.Add(1)
			resps[i].SetStatic(http.StatusTooManyRequests, fastRespRateLimited)
			continue
		}

		verifier := s.defaultVerifier
		dedupeSec := s.cfg.DedupeWindowSec
		filterRules := s.defaultFilter
		targets := s.cfg.ForwardURLs
		if route != nil {
			verifier = route.verifier
			dedupeSec = route.policy.DedupeWindowSec
			filterRules = route.filter
			if len(route.policy.Targets) > 0 {
				targets = route.policy.Targets
			}
		}

		verifyRes := fastedge.VerifyRequest(verifier, req, now)
		if !verifyRes.Valid {
			s.webhooksRejected.Add(1)
			if !s.cfg.DisableHistory {
				ev := makeCapturedEventFromFast(req, slug, verifyRes, now)
				s.pushRing(ev)
				anyHistoryPushed = true
			}
			var errBuf [192]byte
			eb := append(errBuf[:0], `{"error":"`...)
			eb = append(eb, verifyRes.Details...)
			eb = append(eb, `","reason":"`...)
			eb = append(eb, verifyRes.Reason...)
			eb = append(eb, `"}`...)
			resps[i].SetInlineJSON(http.StatusUnauthorized, eb)
			continue
		}

		// Optional edge deduplication
		var dedupeKey string
		if dedupeSec > 0 {
			dedupeKey = extractFastDedupeKeyFromFast(req)
			if dedupeKey != "" {
				if existingID, dup := s.checkDedupe(slug, dedupeKey, nowUnix-int64(dedupeSec)); dup {
					s.webhooksDeduplicated.Add(1)
					var dBuf [128]byte
					db := append(dBuf[:0], `{"delivery_id":"`...)
					db = append(db, existingID...)
					db = append(db, `","deduplicated":true}`...)
					resps[i].SetInlineJSON(http.StatusAccepted, db)
					continue
				}
			}
		}

		// Optional 11-operator JSON dot-path filter
		filtered := false
		filterReason := ""
		if !filterRules.IsEmpty() {
			matched, reason := EvaluateFilterFast(filterRules, req)
			if !matched {
				filtered = true
				filterReason = reason
			}
		}

		// Fast path if no history and no targets on this route.
		if s.cfg.DisableHistory && len(targets) == 0 {
			var idHex [24]byte
			signing.FastRandomHexInto(idHex[:], 12)
			if s.walLog != nil {
				sc.payloads[walCount] = req.Body
				sc.idxs[walCount] = i
				sc.events[walCount] = nil
				sc.routes[walCount] = route
				sc.dedKeys[walCount] = dedupeKey
				sc.slugs[walCount] = slug
				sc.filtered[walCount] = filtered
				walCount++
				var okBuf [128]byte
				ob := append(okBuf[:0], `{"delivery_id":"`...)
				ob = append(ob, idHex[:]...)
				ob = append(ob, `","mode":"`...)
				ob = append(ob, s.modeLabel...)
				ob = append(ob, `"}`...)
				resps[i].SetInlineJSON(http.StatusAccepted, ob)
			} else {
				if dedupeSec > 0 && dedupeKey != "" {
					s.recordDedupe(slug, dedupeKey, string(idHex[:]), nowUnix)
				}
				if filtered {
					s.webhooksFiltered.Add(1)
				} else {
					s.webhooksAccepted.Add(1)
				}
				s.payloadBytesTotal.Add(int64(len(req.Body)))
				var okBuf [128]byte
				ob := append(okBuf[:0], `{"delivery_id":"`...)
				ob = append(ob, idHex[:]...)
				ob = append(ob, `","mode":"`...)
				ob = append(ob, s.modeLabel...)
				ob = append(ob, `"}`...)
				resps[i].SetInlineJSON(http.StatusAccepted, ob)
			}
			continue
		}

		ev := makeCapturedEventFromFast(req, slug, verifyRes, now)
		ev.Filtered = filtered
		ev.FilterReason = filterReason
		if filtered {
			ev.DeliveryState = "FILTERED"
		} else {
			ev.DeliveryState = "PENDING"
		}

		if s.walLog != nil {
			encoded, encErr := json.Marshal(ev)
			if encErr != nil {
				s.webhooksRejected.Add(1)
				resps[i].SetStatic(http.StatusInternalServerError, fastRespWALError)
				continue
			}
			sc.payloads[walCount] = encoded
			sc.idxs[walCount] = i
			sc.events[walCount] = ev
			sc.routes[walCount] = route
			sc.dedKeys[walCount] = dedupeKey
			sc.slugs[walCount] = slug
			sc.filtered[walCount] = filtered
			walCount++
		} else {
			s.finalizeAcceptedEvent(ev, route, dedupeKey, nowUnix)
			if !s.cfg.DisableHistory {
				anyHistoryPushed = true
			}
			var okBuf [128]byte
			ob := append(okBuf[:0], `{"delivery_id":"`...)
			ob = append(ob, ev.ID...)
			ob = append(ob, `","mode":"`...)
			ob = append(ob, s.modeLabel...)
			ob = append(ob, `"}`...)
			resps[i].SetInlineJSON(http.StatusAccepted, ob)
		}
	}

	// Durable-first group commit for the entire pipelined burst BEFORE writing 202!
	if walCount > 0 {
		if err := s.walLog.AppendBatch(wal.RecordEvent, sc.payloads[:walCount]); err != nil {
			for k := 0; k < walCount; k++ {
				s.webhooksRejected.Add(1)
				resps[sc.idxs[k]].SetStatic(http.StatusServiceUnavailable, fastRespWALError)
				sc.events[k] = nil
				sc.payloads[k] = nil
			}
			s.walBatchPool.Put(sc)
			if anyHistoryPushed {
				s.broadcast()
			}
			return
		}
		for k := 0; k < walCount; k++ {
			idx := sc.idxs[k]
			ev := sc.events[k]
			route := sc.routes[k]
			if ev != nil {
				if ev.Filtered {
					s.writeWALStateMarker(ev.ID, wal.RecordFiltered, map[string]any{"id": ev.ID, "reason": ev.FilterReason})
				}
				s.finalizeAcceptedEvent(ev, route, sc.dedKeys[k], nowUnix)
				if !s.cfg.DisableHistory {
					anyHistoryPushed = true
				}
				var okBuf [128]byte
				ob := append(okBuf[:0], `{"delivery_id":"`...)
				ob = append(ob, ev.ID...)
				ob = append(ob, `","mode":"`...)
				ob = append(ob, s.modeLabel...)
				ob = append(ob, `"}`...)
				resps[idx].SetInlineJSON(http.StatusAccepted, ob)
			} else {
				if sc.filtered[k] {
					s.webhooksFiltered.Add(1)
				} else {
					s.webhooksAccepted.Add(1)
				}
				s.payloadBytesTotal.Add(int64(len(reqs[idx].Body)))
			}
			sc.events[k] = nil
			sc.payloads[k] = nil
			sc.routes[k] = nil
		}
	}

	s.walBatchPool.Put(sc)
	if anyHistoryPushed {
		s.broadcast()
	}
}

func (s *Server) handleFastBenchBatch(reqs []fastedge.Request, resps []fastedge.Response, now time.Time, _ int64) {
	verifier := s.defaultVerifier
	filterRules := s.defaultFilter
	hasFilter := !filterRules.IsEmpty()
	hasWAL := s.walLog != nil

	var sc *fastBatchScratch
	if hasWAL {
		sc = s.walBatchPool.Get().(*fastBatchScratch)
	}
	walCount := 0
	var accepted, rejected, filtered int64
	var totalBytes int64

	for i := range reqs {
		req := &reqs[i]
		if !fastedge.VerifyRequest(verifier, req, now).Valid {
			rejected++
			resps[i].SetStatic(http.StatusUnauthorized, fastRespUnauth)
			continue
		}
		if hasFilter {
			if ok, _ := EvaluateFilterFast(filterRules, req); !ok {
				filtered++
				resps[i].SetStatic(http.StatusAccepted, fastRespAcceptedStatic)
				continue
			}
		}
		totalBytes += int64(len(req.Body))
		if hasWAL {
			sc.payloads[walCount] = req.Body
			sc.idxs[walCount] = i
			walCount++
		} else {
			accepted++
			resps[i].SetStatic(http.StatusAccepted, fastRespAcceptedStatic)
		}
	}

	if hasWAL && walCount > 0 {
		if err := s.walLog.AppendBatch(wal.RecordEvent, sc.payloads[:walCount]); err != nil {
			rejected += int64(walCount)
			for k := 0; k < walCount; k++ {
				resps[sc.idxs[k]].SetStatic(http.StatusServiceUnavailable, fastRespWALError)
				sc.payloads[k] = nil
			}
		} else {
			accepted += int64(walCount)
			for k := 0; k < walCount; k++ {
				resps[sc.idxs[k]].SetStatic(http.StatusAccepted, fastRespAcceptedStatic)
				sc.payloads[k] = nil
			}
		}
	}
	if sc != nil {
		s.walBatchPool.Put(sc)
	}

	if accepted > 0 {
		s.webhooksAccepted.Add(accepted)
	}
	if rejected > 0 {
		s.webhooksRejected.Add(rejected)
	}
	if filtered > 0 {
		s.webhooksFiltered.Add(filtered)
	}
	if totalBytes > 0 {
		s.payloadBytesTotal.Add(totalBytes)
	}
}

var fastRespAcceptedStatic = []byte(`{"status":"accepted"}`)

func (s *Server) finalizeAcceptedEvent(ev *CapturedEvent, route *compiledRoute, dedupeKey string, nowUnix int64) {
	dedupeSec := s.cfg.DedupeWindowSec
	targets := s.cfg.ForwardURLs
	outSigner := s.defaultSigner
	var customHdrs map[string]string
	breaker := s.defaultBreaker
	maxRetries := s.cfg.MaxRetries
	timeoutMs := 0
	if route != nil {
		dedupeSec = route.policy.DedupeWindowSec
		if len(route.policy.Targets) > 0 {
			targets = route.policy.Targets
		}
		outSigner = route.outboundSigner
		customHdrs = route.policy.CustomHeaders
		breaker = route.breaker
		maxRetries = route.policy.MaxRetries
		timeoutMs = route.policy.TimeoutMs
	}
	if dedupeSec > 0 && dedupeKey != "" {
		s.recordDedupe(ev.Slug, dedupeKey, ev.ID, nowUnix)
	}
	if !s.cfg.DisableHistory {
		s.pushRing(ev)
		s.persistEventJSONL(ev)
	}
	s.payloadBytesTotal.Add(int64(ev.PayloadBytes))

	if ev.Filtered {
		s.webhooksFiltered.Add(1)
		if !s.cfg.Quiet {
			fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  \x1b[36mFILTERED\x1b[0m (%s)  id=%s\n",
				ev.ReceivedAt.Format("15:04:05"), ev.Method, ev.Path, ev.FilterReason, ev.ID[:min(8, len(ev.ID))])
		}
		return
	}

	s.webhooksAccepted.Add(1)
	if !s.cfg.Quiet {
		sigTag := "\x1b[32mVERIFIED\x1b[0m"
		if ev.VerifyReason == "unconfigured" {
			sigTag = "\x1b[90mOPEN\x1b[0m"
		}
		fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  %s  %dB  id=%s\n",
			ev.ReceivedAt.Format("15:04:05"), ev.Method, ev.Path, sigTag, ev.PayloadBytes, ev.ID[:min(8, len(ev.ID))])
	}

	if len(targets) > 0 {
		job := deliveryJob{
			ev:            ev,
			targets:       targets,
			signer:        outSigner,
			customHeaders: customHdrs,
			breaker:       breaker,
			maxRetries:    maxRetries,
			timeoutMs:     timeoutMs,
			isReplay:      false,
		}
		select {
		case s.jobCh <- job:
		default:
			go s.deliverWithRetries(context.Background(), job)
		}
	}
}

func makeCapturedEventFromFast(req *fastedge.Request, slug string, verifyRes signing.VerifyResult, now time.Time) *CapturedEvent {
	pathStr := string(req.Path)
	if len(req.Query) > 0 {
		pathStr += "?" + string(req.Query)
	}
	return &CapturedEvent{
		ID:            signing.FastRandomHex(12),
		Method:        string(req.Method),
		Path:          pathStr,
		Slug:          slug,
		Headers:       req.CloneHeaders(),
		Payload:       string(req.Body),
		PayloadBytes:  len(req.Body),
		Verified:      verifyRes.Valid,
		VerifyReason:  verifyRes.Reason,
		VerifyDetails: verifyRes.Details,
		ReceivedAt:    now,
		Attempts:      make([]Attempt, 0),
	}
}

func (s *Server) UIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, inspectorHTML)
	})
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"ingress_port":      s.cfg.IngressPort,
			"ui_port":           s.cfg.UIPort,
			"forward_urls":      s.cfg.ForwardURLs,
			"routes":            s.cfg.Routes,
			"provider":          s.cfg.Provider,
			"outbound_signed":   s.defaultSigner.Enabled(),
			"mode":              s.modeLabel,
			"wal_enabled":       s.walLog != nil,
			"strict_ssrf":       s.cfg.StrictSSRF,
			"hot_reload_ready":  strings.TrimSpace(s.cfg.ConfigPath) != "",
			"recovered_pending": s.recoveredPend.Load(),
		}
		if stats, ok := s.WALStats(); ok {
			resp["wal_stats"] = stats
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/routes", s.handleRoutes)
	mux.HandleFunc("/api/dlq", s.handleDLQList)
	mux.HandleFunc("/api/dlq/", s.handleDLQAction)
	mux.HandleFunc("/api/reload", s.handleReload)
	mux.HandleFunc("/api/simulate", s.handleSimulate)
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			s.mu.Lock()
			clear(s.ring)
			s.ringHead = 0
			s.ringCount = 0
			clear(s.eventsByID)
			s.mu.Unlock()
			s.broadcast()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.SnapshotEvents())
	})
	mux.HandleFunc("/api/events/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/replay") {
			http.NotFound(w, r)
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/api/events/")
		eventID := strings.TrimSuffix(trimmed, "/replay")
		var opts ReplayOptions
		if r.Body != nil {
			bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &opts); err != nil {
					http.Error(w, "invalid replay options JSON", http.StatusBadRequest)
					return
				}
			}
		}
		attempts, found := s.ReplayEventWithOptions(r.Context(), eventID, opts)
		if !found {
			http.Error(w, "event not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"event_id": eventID,
			"attempts": attempts,
		})
	})
	mux.HandleFunc("/api/stream", s.handleSSE)
	return mux
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	dlqCount := len(s.dlqByID)
	ringCount := s.ringCount
	s.mu.RUnlock()

	resp := map[string]any{
		"mode":                  s.modeLabel,
		"uptime_sec":            int64(time.Since(s.startedAt).Seconds()),
		"webhooks_accepted":     s.webhooksAccepted.Load(),
		"webhooks_rejected":     s.webhooksRejected.Load(),
		"webhooks_rate_limited": s.webhooksRateLimited.Load(),
		"webhooks_deduplicated": s.webhooksDeduplicated.Load(),
		"webhooks_filtered":     s.webhooksFiltered.Load(),
		"deliveries_success":    s.deliveriesSuccess.Load(),
		"deliveries_failed":     s.deliveriesFailed.Load(),
		"deliveries_dlq":        s.deliveriesDLQ.Load(),
		"dlq_depth":             dlqCount,
		"ring_events":           ringCount,
		"queue_depth":           len(s.jobCh),
		"payload_bytes_total":   s.payloadBytesTotal.Load(),
		"recovered_pending":     s.recoveredPend.Load(),
		"config_reloads":        s.configReloads.Load(),
		"strict_ssrf":           s.cfg.StrictSSRF,
	}
	if st, ok := s.WALStats(); ok {
		resp["wal"] = st
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleRoutes(w http.ResponseWriter, _ *http.Request) {
	routes := s.currentRoutes()
	now := time.Now()
	type routeView struct {
		Slug            string          `json:"slug"`
		Provider        string          `json:"provider"`
		Targets         []string        `json:"targets"`
		Active          bool            `json:"active"`
		HasSecret       bool            `json:"has_secret"`
		OutboundSigned  bool            `json:"outbound_signed"`
		DedupeWindowSec int             `json:"dedupe_window_sec"`
		RateLimitPerSec float64         `json:"rate_limit_per_sec"`
		FilterRules     *FilterRules    `json:"filter_rules,omitempty"`
		Circuit         CircuitSnapshot `json:"circuit"`
	}
	out := make([]routeView, 0, len(routes))
	for _, r := range routes {
		out = append(out, routeView{
			Slug:            r.policy.Slug,
			Provider:        r.policy.Provider,
			Targets:         r.policy.Targets,
			Active:          r.policy.Active,
			HasSecret:       r.verifier != nil && r.verifier.HasSecret(),
			OutboundSigned:  r.outboundSigner != nil && r.outboundSigner.Enabled(),
			DedupeWindowSec: r.policy.DedupeWindowSec,
			RateLimitPerSec: r.policy.RateLimitPerSec,
			FilterRules:     r.filter,
			Circuit:         r.breaker.Snapshot(now),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"routes":           out,
		"default_targets":  s.cfg.ForwardURLs,
		"default_provider": s.cfg.Provider,
		"hot_reload_ready": strings.TrimSpace(s.cfg.ConfigPath) != "",
	})
}

func (s *Server) handleDLQList(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	items := make([]*dlqRecord, 0, len(s.dlqByID))
	for _, item := range s.dlqByID {
		items = append(items, item)
	}
	s.mu.RUnlock()
	sort.Slice(items, func(i, j int) bool {
		return items[i].EnteredAt.After(items[j].EnteredAt)
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(items)
}

func (s *Server) handleDLQAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/dlq/")
	if trimmed == "replay-all" {
		s.mu.RLock()
		ids := make([]string, 0, len(s.dlqByID))
		for id := range s.dlqByID {
			ids = append(ids, id)
		}
		s.mu.RUnlock()
		succeeded := 0
		failed := 0
		for _, id := range ids {
			attempts, ok := s.ReplayEventWithOptions(r.Context(), id, ReplayOptions{})
			if !ok {
				continue
			}
			allOK := len(attempts) > 0
			for _, a := range attempts {
				if a.Status != "SUCCESS" {
					allOK = false
				}
			}
			if allOK {
				succeeded++
			} else {
				failed++
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"total":     len(ids),
			"succeeded": succeeded,
			"failed":    failed,
		})
		return
	}

	if strings.HasSuffix(trimmed, "/diagnose") {
		id := strings.TrimSuffix(trimmed, "/diagnose")
		s.mu.RLock()
		ev := s.eventsByID[id]
		if ev == nil {
			if rec := s.dlqByID[id]; rec != nil {
				ev = rec.Event
			}
		}
		s.mu.RUnlock()
		if ev == nil {
			http.Error(w, "dlq event not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(DiagnoseDLQEvent(ev))
		return
	}

	if strings.HasSuffix(trimmed, "/replay") {
		id := strings.TrimSuffix(trimmed, "/replay")
		attempts, ok := s.ReplayEventWithOptions(r.Context(), id, ReplayOptions{})
		if !ok {
			http.Error(w, "dlq event not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"event_id": id,
			"attempts": attempts,
		})
		return
	}

	http.NotFound(w, r)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	count, err := s.ReloadConfig()
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "reloaded",
		"endpoints_loaded": count,
		"reload_count":     s.configReloads.Load(),
	})
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Rules   FilterRules         `json:"rules"`
		Headers map[string][]string `json:"headers"`
		Payload json.RawMessage     `json:"payload"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1*1024*1024)).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid simulation JSON: " + err.Error()})
		return
	}
	req.Rules.Compile()
	start := time.Now()
	matched, reason := EvaluateFilterRules(&req.Rules, req.Headers, req.Payload)
	durNs := time.Since(start).Nanoseconds()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"matched":     matched,
		"outcome":     map[bool]string{true: "DELIVER", false: "FILTERED"}[matched],
		"reason":      reason,
		"duration_ns": durNs,
	})
}

func (s *Server) renderMetrics() string {
	var b strings.Builder
	b.Grow(1536)
	fmt.Fprintf(&b, "# HELP hookguard_standalone_webhooks_total Total inbound webhooks by outcome.\n")
	fmt.Fprintf(&b, "# TYPE hookguard_standalone_webhooks_total counter\n")
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"accepted\"} %d\n", s.webhooksAccepted.Load())
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"rejected\"} %d\n", s.webhooksRejected.Load())
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"rate_limited\"} %d\n", s.webhooksRateLimited.Load())
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"deduplicated\"} %d\n", s.webhooksDeduplicated.Load())
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"filtered\"} %d\n", s.webhooksFiltered.Load())
	fmt.Fprintf(&b, "# HELP hookguard_standalone_deliveries_total Total outbound deliveries by outcome.\n")
	fmt.Fprintf(&b, "# TYPE hookguard_standalone_deliveries_total counter\n")
	fmt.Fprintf(&b, "hookguard_standalone_deliveries_total{outcome=\"success\"} %d\n", s.deliveriesSuccess.Load())
	fmt.Fprintf(&b, "hookguard_standalone_deliveries_total{outcome=\"failed\"} %d\n", s.deliveriesFailed.Load())
	fmt.Fprintf(&b, "hookguard_standalone_deliveries_total{outcome=\"dlq\"} %d\n", s.deliveriesDLQ.Load())
	fmt.Fprintf(&b, "# HELP hookguard_standalone_payload_bytes_total Total accepted webhook payload bytes.\n")
	fmt.Fprintf(&b, "# TYPE hookguard_standalone_payload_bytes_total counter\n")
	fmt.Fprintf(&b, "hookguard_standalone_payload_bytes_total %d\n", s.payloadBytesTotal.Load())
	fmt.Fprintf(&b, "# HELP hookguard_standalone_recovered_pending_total Pending events auto-recovered from WAL on startup.\n")
	fmt.Fprintf(&b, "# TYPE hookguard_standalone_recovered_pending_total gauge\n")
	fmt.Fprintf(&b, "hookguard_standalone_recovered_pending_total %d\n", s.recoveredPend.Load())
	if stats, ok := s.WALStats(); ok {
		fmt.Fprintf(&b, "# HELP hookguard_standalone_wal_records_total Total CRC32C WAL records committed.\n")
		fmt.Fprintf(&b, "# TYPE hookguard_standalone_wal_records_total counter\n")
		fmt.Fprintf(&b, "hookguard_standalone_wal_records_total %d\n", stats.RecordsWritten)
		fmt.Fprintf(&b, "# HELP hookguard_standalone_wal_fsync_total Total WAL fsync calls.\n")
		fmt.Fprintf(&b, "# TYPE hookguard_standalone_wal_fsync_total counter\n")
		fmt.Fprintf(&b, "hookguard_standalone_wal_fsync_total %d\n", stats.FsyncCount)
		fmt.Fprintf(&b, "# HELP hookguard_standalone_wal_avg_batch_size Average records committed per WAL batch.\n")
		fmt.Fprintf(&b, "# TYPE hookguard_standalone_wal_avg_batch_size gauge\n")
		fmt.Fprintf(&b, "hookguard_standalone_wal_avg_batch_size %.2f\n", stats.AvgBatchSize)
		fmt.Fprintf(&b, "# HELP hookguard_standalone_wal_last_fsync_micros Duration of most recent WAL fsync in microseconds.\n")
		fmt.Fprintf(&b, "# TYPE hookguard_standalone_wal_last_fsync_micros gauge\n")
		fmt.Fprintf(&b, "hookguard_standalone_wal_last_fsync_micros %d\n", stats.LastFsyncMicros)
		fmt.Fprintf(&b, "# HELP hookguard_standalone_wal_shards Number of active WAL lanes.\n")
		fmt.Fprintf(&b, "# TYPE hookguard_standalone_wal_shards gauge\n")
		fmt.Fprintf(&b, "hookguard_standalone_wal_shards %d\n", stats.Shards)
	}
	return b.String()
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, s.renderMetrics())
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan struct{}, 4)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		s.mu.Unlock()
	}()

	_, _ = io.WriteString(w, ": connected\n\n")
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			_, _ = io.WriteString(w, "data: update\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) broadcast() {
	s.mu.RLock()
	if len(s.subscribers) == 0 {
		s.mu.RUnlock()
		return
	}
	for ch := range s.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.RUnlock()
}

// pushRing inserts ev at the head of the O(1) circular ring buffer.
func (s *Server) pushRing(ev *CapturedEvent) {
	s.mu.Lock()
	if s.ringCount == s.ringCap {
		if evicted := s.ring[s.ringHead]; evicted != nil {
			delete(s.eventsByID, evicted.ID)
		}
	} else {
		s.ringCount++
	}
	s.ring[s.ringHead] = ev
	s.eventsByID[ev.ID] = ev
	s.ringHead = (s.ringHead + 1) % s.ringCap
	s.mu.Unlock()
}

// SnapshotEvents returns captured events newest-first from the O(1) ring buffer.
func (s *Server) SnapshotEvents() []*CapturedEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*CapturedEvent, 0, s.ringCount)
	for i := 0; i < s.ringCount; i++ {
		idx := (s.ringHead - 1 - i + s.ringCap) % s.ringCap
		if s.ring[idx] != nil {
			out = append(out, s.ring[idx])
		}
	}
	return out
}

func extractSlugFromPath(path string) string {
	if !strings.HasPrefix(path, "/i/") {
		return ""
	}
	rest := path[3:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[:slash]
	}
	return rest
}

func (s *Server) handleIngress(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","mode":"`+s.modeLabel+`"}`)
		return
	}
	if r.URL.Path == "/metrics" {
		s.handleMetrics(w, r)
		return
	}

	routes := s.currentRoutes()
	slug := extractSlugFromPath(r.URL.Path)
	route := routes[slug]
	if s.cfg.StrictRoutes && route == nil {
		s.webhooksRejected.Add(1)
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if route != nil && !route.policy.Active {
		s.webhooksRejected.Add(1)
		http.Error(w, "Endpoint is inactive", http.StatusGone)
		return
	}

	now := time.Now().UTC()
	if route != nil && route.limiter != nil && !route.limiter.Allow(now) {
		s.webhooksRateLimited.Add(1)
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	buf := s.bodyBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	if r.ContentLength > 0 && r.ContentLength <= 256*1024 {
		buf.Grow(int(r.ContentLength))
	}
	_, err := buf.ReadFrom(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		if buf.Cap() <= 256*1024 {
			s.bodyBufPool.Put(buf)
		}
		s.webhooksRejected.Add(1)
		http.Error(w, "failed reading body", http.StatusBadRequest)
		return
	}
	body := buf.Bytes()
	defer func() {
		if buf != nil && buf.Cap() <= 256*1024 {
			s.bodyBufPool.Put(buf)
		}
	}()

	verifier := s.defaultVerifier
	dedupeSec := s.cfg.DedupeWindowSec
	filterRules := s.defaultFilter
	targets := s.cfg.ForwardURLs
	if route != nil {
		verifier = route.verifier
		dedupeSec = route.policy.DedupeWindowSec
		filterRules = route.filter
		if len(route.policy.Targets) > 0 {
			targets = route.policy.Targets
		}
	}

	verifyRes := verifier.Verify(r.Header, body, now)
	if !verifyRes.Valid {
		s.webhooksRejected.Add(1)
		if !s.cfg.DisableHistory {
			ev := s.makeCapturedEvent(r, slug, body, verifyRes, now)
			s.pushRing(ev)
			s.broadcast()
		}
		if !s.cfg.Quiet {
			fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  \x1b[31m401 %s\x1b[0m (%s)\n",
				now.Format("15:04:05"), r.Method, r.URL.RequestURI(), verifyRes.Reason, verifyRes.Details)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":  verifyRes.Details,
			"reason": verifyRes.Reason,
		})
		return
	}

	var dedupeKey string
	if dedupeSec > 0 {
		dedupeKey = extractFastDedupeKey(r.Header, body)
		if dedupeKey != "" {
			if existingID, dup := s.checkDedupe(slug, dedupeKey, now.Unix()-int64(dedupeSec)); dup {
				s.webhooksDeduplicated.Add(1)
				if !s.cfg.Quiet {
					fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  \x1b[33mDEDUPE\x1b[0m  id=%s\n",
						now.Format("15:04:05"), r.Method, r.URL.RequestURI(), existingID[:min(8, len(existingID))])
				}
				writeFastDedupeAccepted(w, existingID)
				return
			}
		}
	}

	eventID := signing.FastRandomHex(12)

	filtered := false
	filterReason := ""
	if !filterRules.IsEmpty() {
		matched, reason := EvaluateFilterRules(filterRules, r.Header, body)
		if !matched {
			filtered = true
			filterReason = reason
		}
	}

	if s.cfg.DisableHistory && len(targets) == 0 {
		if s.walLog != nil {
			if err := s.walLog.Append(wal.RecordEvent, body); err != nil {
				s.webhooksRejected.Add(1)
				http.Error(w, "WAL durability error", http.StatusServiceUnavailable)
				return
			}
		}
		if dedupeSec > 0 && dedupeKey != "" {
			s.recordDedupe(slug, dedupeKey, eventID, now.Unix())
		}
		if filtered {
			s.webhooksFiltered.Add(1)
		} else {
			s.webhooksAccepted.Add(1)
		}
		s.payloadBytesTotal.Add(int64(len(body)))
		writeFastAccepted(w, eventID, s.modeLabel)
		return
	}

	ev := s.makeCapturedEvent(r, slug, body, verifyRes, now)
	ev.ID = eventID
	ev.Filtered = filtered
	ev.FilterReason = filterReason
	if filtered {
		ev.DeliveryState = "FILTERED"
	} else {
		ev.DeliveryState = "PENDING"
	}

	if s.walLog != nil {
		encoded, encErr := json.Marshal(ev)
		if encErr != nil {
			s.webhooksRejected.Add(1)
			http.Error(w, "failed encoding event for WAL", http.StatusInternalServerError)
			return
		}
		if walErr := s.walLog.AppendKey(ev.ID, wal.RecordEvent, encoded); walErr != nil {
			s.webhooksRejected.Add(1)
			http.Error(w, "WAL durability error", http.StatusServiceUnavailable)
			return
		}
		if filtered {
			s.writeWALStateMarker(ev.ID, wal.RecordFiltered, map[string]any{"id": ev.ID, "reason": filterReason})
		}
	}

	s.finalizeAcceptedEvent(ev, route, dedupeKey, now.Unix())
	if !s.cfg.DisableHistory {
		s.broadcast()
	}
	writeFastAccepted(w, ev.ID, s.modeLabel)
}

func (s *Server) makeCapturedEvent(r *http.Request, slug string, body []byte, verifyRes signing.VerifyResult, now time.Time) *CapturedEvent {
	headersCopy := make(map[string][]string, len(r.Header))
	for k, vals := range r.Header {
		cp := make([]string, len(vals))
		copy(cp, vals)
		headersCopy[k] = cp
	}
	return &CapturedEvent{
		ID:            signing.FastRandomHex(12),
		Method:        r.Method,
		Path:          r.URL.RequestURI(),
		Slug:          slug,
		Headers:       headersCopy,
		Payload:       string(body),
		PayloadBytes:  len(body),
		Verified:      verifyRes.Valid,
		VerifyReason:  verifyRes.Reason,
		VerifyDetails: verifyRes.Details,
		ReceivedAt:    now,
		Attempts:      make([]Attempt, 0),
	}
}

func writeFastAccepted(w http.ResponseWriter, deliveryID string, mode string) {
	w.Header()["Content-Type"] = jsonContentTypeHeader
	w.WriteHeader(http.StatusAccepted)
	var stack [128]byte
	buf := append(stack[:0], `{"delivery_id":"`...)
	buf = append(buf, deliveryID...)
	buf = append(buf, `","mode":"`...)
	buf = append(buf, mode...)
	buf = append(buf, "\"}\n"...)
	_, _ = w.Write(buf)
}

func writeFastDedupeAccepted(w http.ResponseWriter, existingID string) {
	w.Header()["Content-Type"] = jsonContentTypeHeader
	w.WriteHeader(http.StatusAccepted)
	var stack [128]byte
	buf := append(stack[:0], `{"delivery_id":"`...)
	buf = append(buf, existingID...)
	buf = append(buf, `","deduplicated":true}`+"\n"...)
	_, _ = w.Write(buf)
}

var jsonContentTypeHeader = []string{"application/json"}

func (s *Server) persistEventJSONL(ev *CapturedEvent) {
	if strings.TrimSpace(s.cfg.StorePath) == "" {
		return
	}
	f, err := os.OpenFile(s.cfg.StorePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = json.NewEncoder(f).Encode(ev)
}

func (s *Server) writeWALStateMarker(eventID string, recType wal.RecordType, body map[string]any) {
	if s.walLog == nil {
		return
	}
	if b, err := json.Marshal(body); err == nil {
		_ = s.walLog.AppendKey(eventID, recType, b)
	}
}

func (s *Server) targetsForPath(requestURI string) []string {
	cleanPath := requestURI
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	slug := extractSlugFromPath(cleanPath)
	if slug != "" {
		routes := s.currentRoutes()
		if r, ok := routes[slug]; ok && len(r.policy.Targets) > 0 {
			return r.policy.Targets
		}
	}
	return s.cfg.ForwardURLs
}

func (s *Server) ReplayEvent(ctx context.Context, eventID string) ([]Attempt, bool) {
	return s.ReplayEventWithOptions(ctx, eventID, ReplayOptions{})
}

func (s *Server) ReplayEventWithOptions(ctx context.Context, eventID string, opts ReplayOptions) ([]Attempt, bool) {
	s.mu.RLock()
	target := s.eventsByID[eventID]
	if target == nil {
		if rec := s.dlqByID[eventID]; rec != nil {
			target = rec.Event
		}
	}
	s.mu.RUnlock()
	if target == nil {
		return nil, false
	}
	overrideEv := *target
	if opts.Payload != nil {
		overrideEv.Payload = *opts.Payload
		overrideEv.PayloadBytes = len(*opts.Payload)
	}
	if len(opts.Headers) > 0 {
		overrideEv.Headers = opts.Headers
	}
	targets := s.targetsForPath(target.Path)
	if strings.TrimSpace(opts.TargetURL) != "" {
		targets = []string{strings.TrimSpace(opts.TargetURL)}
	}
	routes := s.currentRoutes()
	_, signer, customHdrs, breaker, _, timeoutMs := s.resolveDeliveryParams(routes, target.Slug)

	results := make([]Attempt, 0, len(targets))
	allSuccess := len(targets) > 0
	for _, targetURL := range targets {
		res := s.forwardOne(ctx, &overrideEv, targetURL, signer, customHdrs, timeoutMs, true)
		s.appendAttempt(target, res)
		results = append(results, res)
		if res.Status == "SUCCESS" {
			breaker.RecordSuccess()
			s.deliveriesSuccess.Add(1)
		} else {
			allSuccess = false
			s.deliveriesFailed.Add(1)
		}
	}
	if allSuccess {
		s.mu.Lock()
		target.DeliveryState = "DELIVERED"
		delete(s.dlqByID, target.ID)
		s.mu.Unlock()
		s.writeWALStateMarker(target.ID, wal.RecordDelivered, map[string]any{
			"id":          target.ID,
			"replayed_at": time.Now().UTC().Format(time.RFC3339Nano),
		})
		s.broadcast()
	}
	return results, true
}

func (s *Server) deliveryWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stopCh:
			return
		case job := <-s.jobCh:
			s.deliverWithRetries(context.Background(), job)
		}
	}
}

func (s *Server) deliverWithRetries(ctx context.Context, job deliveryJob) {
	maxAttempts := 1 + job.maxRetries
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	allTargetsOK := true
	var lastFail Attempt

	for _, targetURL := range job.targets {
		delivered := false
		for attempt := 0; attempt < maxAttempts; attempt++ {
			now := time.Now().UTC()
			if !job.breaker.Allow(now) {
				res := Attempt{
					ID:        signing.FastRandomHex(12),
					TargetURL: targetURL,
					Status:    "FAILED",
					Error:     "circuit breaker open for slug " + job.ev.Slug,
					IsReplay:  job.isReplay,
					At:        now,
				}
				s.appendAttempt(job.ev, res)
				s.deliveriesFailed.Add(1)
				lastFail = res
				break
			}

			res := s.forwardOne(ctx, job.ev, targetURL, job.signer, job.customHeaders, job.timeoutMs, job.isReplay)
			s.appendAttempt(job.ev, res)
			if res.Status == "SUCCESS" {
				job.breaker.RecordSuccess()
				s.deliveriesSuccess.Add(1)
				delivered = true
				break
			}

			s.deliveriesFailed.Add(1)
			lastFail = res
			if tripped := job.breaker.RecordFailure(time.Now().UTC()); tripped {
				s.alertSender.NotifyAsync(
					"cb:"+job.ev.Slug,
					"Circuit Breaker OPEN for /i/"+job.ev.Slug,
					fmt.Sprintf("Target %s failed consecutively (last: status=%d err=%s)", targetURL, res.StatusCode, res.Error),
				)
			}

			if attempt == maxAttempts-1 {
				break
			}
			backoff := time.Duration(1<<attempt) * time.Second
			if backoff > 8*time.Second {
				backoff = 8 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-time.After(backoff):
			}
		}

		if !delivered {
			allTargetsOK = false
			s.deliveriesDLQ.Add(1)
			s.mu.Lock()
			job.ev.DeliveryState = "DLQ"
			diag := DiagnoseDLQEvent(job.ev)
			s.dlqByID[job.ev.ID] = &dlqRecord{
				Event:     job.ev,
				Diagnosis: diag,
				EnteredAt: time.Now().UTC(),
			}
			s.mu.Unlock()
			s.broadcast()

			s.writeWALStateMarker(job.ev.ID, wal.RecordDLQ, map[string]any{
				"id":          job.ev.ID,
				"event_id":    job.ev.ID,
				"slug":        job.ev.Slug,
				"target_url":  targetURL,
				"status_code": lastFail.StatusCode,
				"error":       lastFail.Error,
				"failed_at":   time.Now().UTC().Format(time.RFC3339Nano),
			})
			s.alertSender.NotifyAsync(
				"dlq:"+job.ev.Slug,
				"Webhook entered DLQ on /i/"+job.ev.Slug,
				fmt.Sprintf("Event %s -> %s (%s: %s)", job.ev.ID, targetURL, diag.Category, diag.Summary),
			)
		}
	}

	if allTargetsOK {
		s.mu.Lock()
		job.ev.DeliveryState = "DELIVERED"
		delete(s.dlqByID, job.ev.ID)
		s.mu.Unlock()
		s.writeWALStateMarker(job.ev.ID, wal.RecordDelivered, map[string]any{
			"id":           job.ev.ID,
			"delivered_at": time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
}

func (s *Server) appendAttempt(ev *CapturedEvent, res Attempt) {
	if !s.cfg.DisableHistory {
		s.mu.Lock()
		ev.Attempts = append(ev.Attempts, res)
		s.mu.Unlock()
		s.broadcast()
	}

	if !s.cfg.Quiet {
		color := "\x1b[32m"
		if res.Status != "SUCCESS" {
			color = "\x1b[31m"
		}
		replayTag := ""
		if res.IsReplay {
			replayTag = " [REPLAY]"
		}
		fmt.Fprintf(s.cfg.Output, "            -> %s  %s%s %d\x1b[0m (%dms)%s\n",
			res.TargetURL, color, res.Status, res.StatusCode, res.LatencyMs, replayTag)
	}
}

func (s *Server) forwardOne(ctx context.Context, ev *CapturedEvent, targetURL string, signer *signing.OutboundSigner, customHeaders map[string]string, timeoutMs int, isReplay bool) Attempt {
	deliveryID := signing.FastRandomHex(12)
	if err := ValidateOutboundURL(targetURL, !s.cfg.StrictSSRF); err != nil {
		return Attempt{
			ID:        deliveryID,
			TargetURL: targetURL,
			Status:    "FAILED",
			Error:     err.Error(),
			IsReplay:  isReplay,
			At:        time.Now().UTC(),
		}
	}

	payloadBytes := []byte(ev.Payload)
	var body io.Reader
	if ev.Method != http.MethodGet && ev.Method != http.MethodHead {
		body = bytes.NewReader(payloadBytes)
	}
	reqCtx := ctx
	var cancel context.CancelFunc
	if timeoutMs >= 500 && timeoutMs <= 30000 {
		reqCtx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, ev.Method, targetURL, body)
	if err != nil {
		return Attempt{
			ID:        deliveryID,
			TargetURL: targetURL,
			Status:    "FAILED",
			Error:     err.Error(),
			IsReplay:  isReplay,
			At:        time.Now().UTC(),
		}
	}

	for k, vals := range ev.Headers {
		lower := strings.ToLower(k)
		if lower == "host" || lower == "content-length" || lower == "connection" {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	for k, v := range customHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	req.Header["X-Hookguard-Delivery"] = []string{deliveryID}
	req.Header["X-Hookguard-Event"] = []string{ev.ID}
	if isReplay {
		req.Header["X-Hookguard-Replay"] = []string{"true"}
	}
	if signer != nil && signer.Enabled() {
		signer.Apply(req, deliveryID, payloadBytes, time.Now().UTC())
	}

	start := time.Now()
	resp, err := s.httpClient.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return Attempt{
			ID:        deliveryID,
			TargetURL: targetURL,
			Status:    "FAILED",
			LatencyMs: latency,
			Error:     err.Error(),
			IsReplay:  isReplay,
			At:        time.Now().UTC(),
		}
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	status := "SUCCESS"
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status = "FAILED"
	}
	return Attempt{
		ID:           deliveryID,
		TargetURL:    targetURL,
		Status:       status,
		StatusCode:   resp.StatusCode,
		LatencyMs:    latency,
		ResponseBody: string(respBytes),
		IsReplay:     isReplay,
		At:           time.Now().UTC(),
	}
}

// --- Edge Deduplication Helpers ---

func fnv32a(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

func (s *Server) checkDedupe(slug, key string, minUnix int64) (string, bool) {
	composite := slug + "\x00" + key
	shard := &s.dedupeShards[fnv32a(composite)&dedupeShardMask]
	shard.mu.RLock()
	entry, ok := shard.items[composite]
	shard.mu.RUnlock()
	if ok && entry.atUnix >= minUnix && entry.eventID != "" {
		return entry.eventID, true
	}
	return "", false
}

func (s *Server) recordDedupe(slug, key, eventID string, nowUnix int64) {
	composite := slug + "\x00" + key
	shard := &s.dedupeShards[fnv32a(composite)&dedupeShardMask]
	perShardCap := maxDedupeEntriesTotal / dedupeShardCount
	shard.mu.Lock()
	if len(shard.items) >= perShardCap {
		clear(shard.items)
	}
	shard.items[composite] = dedupeEntry{eventID: eventID, atUnix: nowUnix}
	shard.mu.Unlock()
}

var dedupeHeaderKeys = [...]string{
	"Idempotency-Key",
	"X-Hookguard-Idempotency-Key",
	"Webhook-Id",
	"X-Github-Delivery",
	"X-Shopify-Webhook-Id",
	"Linear-Delivery",
	"Twitch-Eventsub-Message-Id",
	"X-Gitlab-Event-Uuid",
}

func extractFastDedupeKey(h http.Header, body []byte) string {
	for _, k := range dedupeHeaderKeys {
		if vals := h[k]; len(vals) > 0 && vals[0] != "" {
			return strings.TrimSpace(vals[0])
		}
	}
	return scanBodyDedupeKey(body)
}

func extractFastDedupeKeyFromFast(req *fastedge.Request) string {
	for _, k := range dedupeHeaderKeys {
		if b := req.HeaderBytes(k); len(b) > 0 {
			return string(bytes.TrimSpace(b))
		}
	}
	return scanBodyDedupeKey(req.Body)
}

func scanBodyDedupeKey(body []byte) string {
	if len(body) > 4 && body[0] == '{' {
		for _, field := range [...]string{`"event_id":"`, `"id":"`} {
			if idx := bytes.Index(body, []byte(field)); idx >= 0 {
				rest := body[idx+len(field):]
				if end := bytes.IndexByte(rest, '"'); end > 0 && end <= 128 {
					return string(rest[:end])
				}
			}
		}
	}
	return ""
}

// ParseSyncMode parses CLI --sync flag values into wal.SyncMode.
func ParseSyncMode(raw string) (wal.SyncMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "group-commit", "sync", "strict":
		return wal.SyncGroupCommit, nil
	case "async", "buffered":
		return wal.SyncAsync, nil
	case "none", "off":
		return wal.SyncNone, nil
	default:
		return wal.SyncGroupCommit, fmt.Errorf("unsupported --sync mode %q (expected group-commit|async|none)", raw)
	}
}

var _ = strconv.Itoa
