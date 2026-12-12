package devserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

//go:embed inspector.html
var inspectorHTML string

type Config struct {
	IngressPort    int
	UIPort         int
	ForwardURLs    []string
	Routes         map[string][]string
	Provider       string
	IngressSecret  string
	OutboundSecret string
	Tolerance      time.Duration
	MaxRetries     int
	StorePath      string
	Output         io.Writer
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
	Headers       map[string][]string `json:"headers"`
	Payload       string              `json:"payload"`
	PayloadBytes  int                 `json:"payload_bytes"`
	Verified      bool                `json:"verified"`
	VerifyReason  string              `json:"verify_reason"`
	VerifyDetails string              `json:"verify_details"`
	ReceivedAt    time.Time           `json:"received_at"`
	Attempts      []Attempt           `json:"attempts"`
}

type Server struct {
	cfg        Config
	httpClient *http.Client

	mu          sync.RWMutex
	events      []*CapturedEvent
	subscribers map[chan struct{}]struct{}
}

func New(cfg Config) *Server {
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
	return &Server{
		cfg:         cfg,
		httpClient:  &http.Client{Timeout: 10 * time.Second},
		events:      make([]*CapturedEvent, 0, 64),
		subscribers: make(map[chan struct{}]struct{}),
	}
}

func (s *Server) IngressHandler() http.Handler {
	return http.HandlerFunc(s.handleIngress)
}

func (s *Server) UIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, inspectorHTML)
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ingress_port":    s.cfg.IngressPort,
			"ui_port":         s.cfg.UIPort,
			"forward_urls":    s.cfg.ForwardURLs,
			"routes":          s.cfg.Routes,
			"provider":        s.cfg.Provider,
			"outbound_signed": strings.TrimSpace(s.cfg.OutboundSecret) != "",
		})
	})
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			s.mu.Lock()
			s.events = s.events[:0]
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
	defer s.mu.RUnlock()
	for ch := range s.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *Server) SnapshotEvents() []*CapturedEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*CapturedEvent, len(s.events))
	copy(out, s.events)
	return out
}

func (s *Server) handleIngress(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","mode":"local-dev"}`)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "failed reading body", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	verifyRes := signing.VerifyRequest(s.cfg.Provider, s.cfg.IngressSecret, r.Header, body, now, s.cfg.Tolerance)

	headersCopy := make(map[string][]string, len(r.Header))
	for k, vals := range r.Header {
		cp := make([]string, len(vals))
		copy(cp, vals)
		headersCopy[k] = cp
	}

	ev := &CapturedEvent{
		ID:            signing.RandomHex(12),
		Method:        r.Method,
		Path:          r.URL.RequestURI(),
		Headers:       headersCopy,
		Payload:       string(body),
		PayloadBytes:  len(body),
		Verified:      verifyRes.Valid,
		VerifyReason:  verifyRes.Reason,
		VerifyDetails: verifyRes.Details,
		ReceivedAt:    now,
		Attempts:      make([]Attempt, 0),
	}

	s.recordEvent(ev)

	if !verifyRes.Valid {
		fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  \x1b[31m401 %s\x1b[0m (%s)\n",
			now.Format("15:04:05"), r.Method, ev.Path, verifyRes.Reason, verifyRes.Details)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":  verifyRes.Details,
			"reason": verifyRes.Reason,
		})
		return
	}

	sigTag := "\x1b[32mVERIFIED\x1b[0m"
	if verifyRes.Reason == "unconfigured" {
		sigTag = "\x1b[90mOPEN\x1b[0m"
	}
	fmt.Fprintf(s.cfg.Output, "  %s  %-4s %-24s  %s  %dB  id=%s\n",
		now.Format("15:04:05"), r.Method, ev.Path, sigTag, len(body), ev.ID[:8])

	targets := s.targetsForPath(ev.Path)
	if len(targets) > 0 {
		go s.deliverWithRetries(context.Background(), ev, targets, false)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"delivery_id": ev.ID,
		"mode":        "local-dev",
	})
}

func (s *Server) recordEvent(ev *CapturedEvent) {
	s.mu.Lock()
	s.events = append([]*CapturedEvent{ev}, s.events...)
	if len(s.events) > 500 {
		s.events = s.events[:500]
	}
	s.mu.Unlock()
	s.persistEvent(ev)
	s.broadcast()
}

func (s *Server) persistEvent(ev *CapturedEvent) {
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
	if len(s.cfg.Routes) > 0 {
		cleanPath := requestURI
		if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
			cleanPath = cleanPath[:idx]
		}
		trimmed := strings.TrimPrefix(cleanPath, "/i/")
		if trimmed != cleanPath && trimmed != "" {
			slug := strings.SplitN(trimmed, "/", 2)[0]
			if matched, ok := s.cfg.Routes[slug]; ok && len(matched) > 0 {
				return matched
			}
		}
	}
	return s.cfg.ForwardURLs
}

func (s *Server) ReplayEvent(ctx context.Context, eventID string) ([]Attempt, bool) {
	return s.ReplayEventWithOptions(ctx, eventID, ReplayOptions{})
}

func (s *Server) ReplayEventWithOptions(ctx context.Context, eventID string, opts ReplayOptions) ([]Attempt, bool) {
	s.mu.RLock()
	var target *CapturedEvent
	for _, ev := range s.events {
		if ev.ID == eventID {
			target = ev
			break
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
	results := make([]Attempt, 0, len(targets))
	for _, targetURL := range targets {
		res := s.forwardOne(ctx, &overrideEv, targetURL, true)
		s.appendAttempt(target, res)
		results = append(results, res)
	}
	return results, true
}

func (s *Server) deliverWithRetries(ctx context.Context, ev *CapturedEvent, targets []string, isReplay bool) {
	maxAttempts := 1 + s.cfg.MaxRetries
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	for _, targetURL := range targets {
		for attempt := 0; attempt < maxAttempts; attempt++ {
			res := s.forwardOne(ctx, ev, targetURL, isReplay)
			s.appendAttempt(ev, res)
			if res.Status == "SUCCESS" || attempt == maxAttempts-1 {
				break
			}
			backoff := time.Duration(1<<attempt) * time.Second
			if backoff > 8*time.Second {
				backoff = 8 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
		}
	}
}

func (s *Server) appendAttempt(ev *CapturedEvent, res Attempt) {
	s.mu.Lock()
	ev.Attempts = append(ev.Attempts, res)
	s.mu.Unlock()
	s.broadcast()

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

func (s *Server) forwardOne(ctx context.Context, ev *CapturedEvent, targetURL string, isReplay bool) Attempt {
	deliveryID := signing.RandomHex(12)
	payloadBytes := []byte(ev.Payload)
	var body io.Reader
	if ev.Method != http.MethodGet && ev.Method != http.MethodHead {
		body = bytes.NewReader(payloadBytes)
	}
	req, err := http.NewRequestWithContext(ctx, ev.Method, targetURL, body)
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
	req.Header.Set("X-HookGuard-Delivery", deliveryID)
	req.Header.Set("X-HookGuard-Event", ev.ID)
	if isReplay {
		req.Header.Set("X-HookGuard-Replay", "true")
	}

	if secret := strings.TrimSpace(s.cfg.OutboundSecret); secret != "" {
		if key, keyErr := signing.DecodeStandardWebhookKey(secret); keyErr == nil {
			msgID := "msg_" + deliveryID
			ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(msgID + "." + ts + "." + ev.Payload))
			req.Header.Set("webhook-id", msgID)
			req.Header.Set("webhook-timestamp", ts)
			req.Header.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))

			rawMac := hmac.New(sha256.New, key)
			rawMac.Write(payloadBytes)
			req.Header.Set("X-HookGuard-Signature-256", "sha256="+hex.EncodeToString(rawMac.Sum(nil)))
		}
	}

	start := time.Now()
	resp, err := s.httpClient.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return Attempt{
			ID:        deliveryID,
			TargetURL: targetURL,
			Status:    "FAILED",
			LatencyMs: latencyMs,
			Error:     err.Error(),
			IsReplay:  isReplay,
			At:        time.Now().UTC(),
		}
	}
	defer resp.Body.Close()

	snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1000))
	status := "SUCCESS"
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status = "FAILED"
	}
	return Attempt{
		ID:           deliveryID,
		TargetURL:    targetURL,
		Status:       status,
		StatusCode:   resp.StatusCode,
		LatencyMs:    latencyMs,
		ResponseBody: string(snippetBytes),
		IsReplay:     isReplay,
		At:           time.Now().UTC(),
	}
}
