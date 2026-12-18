package devserver

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

//go:embed inspector.html
var inspectorHTML string

const (
	defaultRingCapacity   = 500
	defaultWorkerCount    = 32
	defaultJobQueueSize   = 4096
	dedupeShardCount      = 32
	dedupeShardMask       = dedupeShardCount - 1
	maxDedupeEntriesTotal = 100000
)

// RoutePolicy defines per-slug verification, filtering, deduplication, and
// forwarding behavior for single-binary `hookguard serve` deployments.
type RoutePolicy struct {
	Slug             string
	Targets          []string
	Provider         string
	Secret           string
	OutboundSecret   string
	DedupeWindowSec  int
	FilterEventTypes []string
	MaxRetries       int
	TimeoutMs        int
	Active           bool
}

type compiledRoute struct {
	policy         RoutePolicy
	verifier       *signing.Verifier
	outboundSigner *signing.OutboundSigner
	lowerPatterns  []string
}

type Config struct {
	IngressPort      int
	UIPort           int
	ForwardURLs      []string
	Routes           map[string][]string
	RoutePolicies    map[string]RoutePolicy
	StrictRoutes     bool // when true (serve mode with config), unknown slugs return 404
	Provider         string
	IngressSecret    string
	OutboundSecret   string
	Tolerance        time.Duration
	MaxRetries       int
	DedupeWindowSec  int
	FilterEventTypes []string
	StorePath        string
	WALDir           string
	WALSyncMode      wal.SyncMode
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
	ReceivedAt    time.Time           `json:"received_at"`
	Attempts      []Attempt           `json:"attempts"`
}

type deliveryJob struct {
	ev         *CapturedEvent
	targets    []string
	signer     *signing.OutboundSigner
	maxRetries int
	timeoutMs  int
	isReplay   bool
}

type dedupeEntry struct {
	eventID string
	atUnix  int64
}

type dedupeShard struct {
	mu    sync.RWMutex
	items map[string]dedupeEntry
}

type Server struct {
	cfg             Config
	httpClient      *http.Client
	defaultVerifier *signing.Verifier
	defaultSigner   *signing.OutboundSigner
	defaultPatterns []string
	routes          map[string]*compiledRoute
	walLog          *wal.WAL
	modeLabel       string

	mu          sync.RWMutex
	ring        []*CapturedEvent
	ringHead    int
	ringCount   int
	ringCap     int
	eventsByID  map[string]*CapturedEvent
	subscribers map[chan struct{}]struct{}

	dedupeShards [dedupeShardCount]dedupeShard

	jobCh   chan deliveryJob
	stopCh  chan struct{}
	wg      sync.WaitGroup
	closeMu sync.Once

	bodyBufPool sync.Pool

	// Live Prometheus metrics counters
	webhooksAccepted     atomic.Int64
	webhooksRejected     atomic.Int64
	webhooksDeduplicated atomic.Int64
	webhooksFiltered     atomic.Int64
	deliveriesSuccess    atomic.Int64
	deliveriesFailed     atomic.Int64
	deliveriesDLQ        atomic.Int64
	payloadBytesTotal    atomic.Int64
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

	transport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
		ReadBufferSize:      16 * 1024,
		WriteBufferSize:     16 * 1024,
	}

	s := &Server{
		cfg:             cfg,
		httpClient:      &http.Client{Timeout: 10 * time.Second, Transport: transport},
		defaultVerifier: signing.NewVerifier(cfg.Provider, cfg.IngressSecret, cfg.Tolerance),
		defaultSigner:   signing.NewOutboundSigner(cfg.OutboundSecret),
		defaultPatterns: normalizeFilterPatterns(cfg.FilterEventTypes),
		routes:          make(map[string]*compiledRoute),
		modeLabel:       modeLabel,
		ring:            make([]*CapturedEvent, cfg.RingCapacity),
		ringCap:         cfg.RingCapacity,
		eventsByID:      make(map[string]*CapturedEvent, cfg.RingCapacity),
		subscribers:     make(map[chan struct{}]struct{}),
		jobCh:           make(chan deliveryJob, defaultJobQueueSize),
		stopCh:          make(chan struct{}),
	}
	s.bodyBufPool.New = func() any {
		return bytes.NewBuffer(make([]byte, 0, 8192))
	}
	for i := range s.dedupeShards {
		s.dedupeShards[i].items = make(map[string]dedupeEntry, 64)
	}

	// Build compiled route map from simple Routes and rich RoutePolicies.
	for slug, targets := range cfg.Routes {
		s.routes[slug] = &compiledRoute{
			policy: RoutePolicy{
				Slug:             slug,
				Targets:          targets,
				Provider:         cfg.Provider,
				Secret:           cfg.IngressSecret,
				OutboundSecret:   cfg.OutboundSecret,
				DedupeWindowSec:  cfg.DedupeWindowSec,
				FilterEventTypes: cfg.FilterEventTypes,
				MaxRetries:       cfg.MaxRetries,
				Active:           true,
			},
			verifier:       s.defaultVerifier,
			outboundSigner: s.defaultSigner,
			lowerPatterns:  s.defaultPatterns,
		}
	}
	for slug, pol := range cfg.RoutePolicies {
		p := pol
		if p.Slug == "" {
			p.Slug = slug
		}
		if p.Provider == "" {
			p.Provider = cfg.Provider
		}
		if p.MaxRetries == 0 && cfg.MaxRetries > 0 {
			p.MaxRetries = cfg.MaxRetries
		}
		v := signing.NewVerifier(p.Provider, p.Secret, cfg.Tolerance)
		outSigner := s.defaultSigner
		if strings.TrimSpace(p.OutboundSecret) != "" {
			outSigner = signing.NewOutboundSigner(p.OutboundSecret)
		}
		s.routes[slug] = &compiledRoute{
			policy:         p,
			verifier:       v,
			outboundSigner: outSigner,
			lowerPatterns:  normalizeFilterPatterns(p.FilterEventTypes),
		}
	}

	if strings.TrimSpace(cfg.WALDir) != "" {
		w, err := wal.Open(cfg.WALDir, wal.Options{
			SyncMode:        cfg.WALSyncMode,
			MaxSegmentBytes: cfg.WALMaxSegBytes,
			MaxSegments:     cfg.WALMaxSegments,
		})
		if err != nil {
			return nil, fmt.Errorf("open WAL: %w", err)
		}
		s.walLog = w
		// Replay crash-safe persisted records into the ring buffer.
		if !cfg.DisableHistory {
			_ = w.Replay(func(rec wal.Record) error {
				if rec.Type != wal.RecordEvent {
					return nil
				}
				var ev CapturedEvent
				if err := json.Unmarshal(rec.Payload, &ev); err == nil && ev.ID != "" {
					s.pushRing(&ev)
				}
				return nil
			})
		}
	}

	for i := 0; i < cfg.WorkerCount; i++ {
		s.wg.Add(1)
		go s.deliveryWorker()
	}

	return s, nil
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

// WALStats returns live WAL statistics when WAL persistence is enabled.
func (s *Server) WALStats() (wal.Stats, bool) {
	if s.walLog == nil {
		return wal.Stats{}, false
	}
	return s.walLog.Stats(), true
}

func (s *Server) IngressHandler() http.Handler {
	return http.HandlerFunc(s.handleIngress)
}

func (s *Server) MetricsHandler() http.Handler {
	return http.HandlerFunc(s.handleMetrics)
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
			"ingress_port":    s.cfg.IngressPort,
			"ui_port":         s.cfg.UIPort,
			"forward_urls":    s.cfg.ForwardURLs,
			"routes":          s.cfg.Routes,
			"provider":        s.cfg.Provider,
			"outbound_signed": s.defaultSigner.Enabled(),
			"mode":            s.modeLabel,
			"wal_enabled":     s.walLog != nil,
		}
		if stats, ok := s.WALStats(); ok {
			resp["wal_stats"] = stats
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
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

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	b.Grow(1024)
	fmt.Fprintf(&b, "# HELP hookguard_standalone_webhooks_total Total inbound webhooks by outcome.\n")
	fmt.Fprintf(&b, "# TYPE hookguard_standalone_webhooks_total counter\n")
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"accepted\"} %d\n", s.webhooksAccepted.Load())
	fmt.Fprintf(&b, "hookguard_standalone_webhooks_total{outcome=\"rejected\"} %d\n", s.webhooksRejected.Load())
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
	}
	_, _ = io.WriteString(w, b.String())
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

	slug := extractSlugFromPath(r.URL.Path)
	route := s.routes[slug]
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

	// Read body using a sync.Pool buffer to minimize GC churn.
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

	now := time.Now().UTC()
	verifier := s.defaultVerifier
	dedupeSec := s.cfg.DedupeWindowSec
	filterPatterns := s.defaultPatterns
	targets := s.cfg.ForwardURLs
	outSigner := s.defaultSigner
	maxRetries := s.cfg.MaxRetries
	timeoutMs := 0
	if route != nil {
		verifier = route.verifier
		dedupeSec = route.policy.DedupeWindowSec
		filterPatterns = route.lowerPatterns
		if len(route.policy.Targets) > 0 {
			targets = route.policy.Targets
		}
		outSigner = route.outboundSigner
		maxRetries = route.policy.MaxRetries
		timeoutMs = route.policy.TimeoutMs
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

	// Optional edge deduplication window.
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

	// Optional event-type filtering (marks FILTERED with zero downstream traffic).
	filtered := false
	filterReason := ""
	if len(filterPatterns) > 0 {
		evType := extractSimpleEventType(r.Header, body)
		if !matchesAnyWildcard(filterPatterns, evType) {
			filtered = true
			if evType == "" {
				filterReason = "event_type missing"
			} else {
				filterReason = "event_type " + evType + " did not match"
			}
		}
	}

	// Ultra-fast benchmark / WAL-only path when history & forwarding are disabled.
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

	// Durable-first: commit to crash-safe CRC32C WAL BEFORE returning HTTP 202.
	if s.walLog != nil {
		encoded, encErr := json.Marshal(ev)
		if encErr != nil {
			s.webhooksRejected.Add(1)
			http.Error(w, "failed encoding event for WAL", http.StatusInternalServerError)
			return
		}
		if walErr := s.walLog.Append(wal.RecordEvent, encoded); walErr != nil {
			s.webhooksRejected.Add(1)
			http.Error(w, "WAL durability error", http.StatusServiceUnavailable)
			return
		}
	}

	if dedupeSec > 0 && dedupeKey != "" {
		s.recordDedupe(slug, dedupeKey, eventID, now.Unix())
	}

	if !s.cfg.DisableHistory {
		s.pushRing(ev)
		s.persistEventJSONL(ev)
		s.broadcast()
	}

	s.payloadBytesTotal.Add(int64(len(body)))

	if filtered {
		s.webhooksFiltered.Add(1)
		if !s.cfg.Quiet {
			fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  \x1b[36mFILTERED\x1b[0m (%s)  id=%s\n",
				now.Format("15:04:05"), r.Method, ev.Path, filterReason, ev.ID[:8])
		}
		writeFastAccepted(w, ev.ID, s.modeLabel)
		return
	}

	s.webhooksAccepted.Add(1)
	if !s.cfg.Quiet {
		sigTag := "\x1b[32mVERIFIED\x1b[0m"
		if verifyRes.Reason == "unconfigured" {
			sigTag = "\x1b[90mOPEN\x1b[0m"
		}
		fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  %s  %dB  id=%s\n",
			now.Format("15:04:05"), r.Method, ev.Path, sigTag, len(body), ev.ID[:8])
	}

	if len(targets) > 0 {
		job := deliveryJob{
			ev:         ev,
			targets:    targets,
			signer:     outSigner,
			maxRetries: maxRetries,
			timeoutMs:  timeoutMs,
			isReplay:   false,
		}
		select {
		case s.jobCh <- job:
		default:
			go s.deliverWithRetries(context.Background(), job)
		}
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

func (s *Server) targetsForPath(requestURI string) []string {
	cleanPath := requestURI
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	slug := extractSlugFromPath(cleanPath)
	if slug != "" {
		if r, ok := s.routes[slug]; ok && len(r.policy.Targets) > 0 {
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
	signer := s.defaultSigner
	timeoutMs := 0
	if route, ok := s.routes[target.Slug]; ok {
		signer = route.outboundSigner
		timeoutMs = route.policy.TimeoutMs
	}
	results := make([]Attempt, 0, len(targets))
	for _, targetURL := range targets {
		res := s.forwardOne(ctx, &overrideEv, targetURL, signer, timeoutMs, true)
		s.appendAttempt(target, res)
		results = append(results, res)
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
	for _, targetURL := range job.targets {
		delivered := false
		for attempt := 0; attempt < maxAttempts; attempt++ {
			res := s.forwardOne(ctx, job.ev, targetURL, job.signer, job.timeoutMs, job.isReplay)
			s.appendAttempt(job.ev, res)
			if res.Status == "SUCCESS" {
				s.deliveriesSuccess.Add(1)
				delivered = true
				break
			}
			s.deliveriesFailed.Add(1)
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
			s.deliveriesDLQ.Add(1)
			if s.walLog != nil {
				if dlqBytes, err := json.Marshal(map[string]any{
					"event_id":   job.ev.ID,
					"slug":       job.ev.Slug,
					"target_url": targetURL,
					"failed_at":  time.Now().UTC().Format(time.RFC3339Nano),
				}); err == nil {
					_ = s.walLog.Append(wal.RecordDLQ, dlqBytes)
				}
			}
		}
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

func (s *Server) forwardOne(ctx context.Context, ev *CapturedEvent, targetURL string, signer *signing.OutboundSigner, timeoutMs int, isReplay bool) Attempt {
	deliveryID := signing.FastRandomHex(12)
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
	// Drain remainder to keep HTTP/1.1 & HTTP/2 keep-alive connections hot.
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

// --- Edge Deduplication & Event-Type Helpers ---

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

func extractFastDedupeKey(h http.Header, body []byte) string {
	for _, k := range [...]string{"Idempotency-Key", "X-Hookguard-Idempotency-Key", "Webhook-Id", "X-Github-Delivery", "X-Shopify-Webhook-Id", "Linear-Delivery", "Twitch-Eventsub-Message-Id", "X-Gitlab-Event-Uuid"} {
		if vals := h[k]; len(vals) > 0 && vals[0] != "" {
			return strings.TrimSpace(vals[0])
		}
	}
	if len(body) > 4 && body[0] == '{' {
		// Quick scan for `"id":"..."` or `"event_id":"..."`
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

func normalizeFilterPatterns(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func extractSimpleEventType(h http.Header, body []byte) string {
	for _, k := range [...]string{"X-Hookguard-Event", "X-Github-Event", "X-Shopify-Topic", "Linear-Event", "Twitch-Eventsub-Subscription-Type", "X-Gitlab-Event", "Sentry-Hook-Resource", "Stripe-Event-Type"} {
		if vals := h[k]; len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			return strings.TrimSpace(vals[0])
		}
	}
	if len(body) > 8 && body[0] == '{' {
		for _, field := range [...]string{`"type":"`, `"event_type":"`} {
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

func matchesAnyWildcard(lowerPatterns []string, value string) bool {
	if value == "" {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(value))
	for _, p := range lowerPatterns {
		if matchWildcard(p, v) {
			return true
		}
	}
	return false
}

func matchWildcard(p, v string) bool {
	if p == "*" {
		return true
	}
	pi, vi := 0, 0
	star, match := -1, 0
	for vi < len(v) {
		if pi < len(p) && p[pi] == v[vi] {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			star = pi
			match = vi
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			vi = match
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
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

// unused helper anchor for strconv import if extended
var _ = strconv.Itoa
