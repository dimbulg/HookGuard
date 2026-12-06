package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

type flakyTracker struct {
	mu       sync.Mutex
	attempts map[string]int
}

func newFlakyTracker() *flakyTracker {
	return &flakyTracker{attempts: make(map[string]int)}
}

func (t *flakyTracker) increment(key string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.attempts[key]++
	return t.attempts[key]
}

func (t *flakyTracker) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.attempts = make(map[string]int)
}

func writeJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func requestKey(r *http.Request) string {
	if key := r.URL.Query().Get("key"); key != "" {
		return key
	}
	if deliveryID := r.Header.Get("X-HookGuard-Delivery"); deliveryID != "" {
		return deliveryID
	}
	return "default"
}

func parsePositiveIntParam(raw string, fallback int) int {
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return fallback
	}
	return value
}

func parseNonNegativeIntParam(raw string, fallback int) int {
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return fallback
	}
	return value
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "18080"
	}

	tracker := newFlakyTracker()
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mux.HandleFunc("/success", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"path":        r.URL.Path,
			"delivery_id": r.Header.Get("X-HookGuard-Delivery"),
		})
	})

	mux.HandleFunc("/always-400", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"status":      "bad_request",
			"path":        r.URL.Path,
			"delivery_id": r.Header.Get("X-HookGuard-Delivery"),
		})
	})

	mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		failCount := parsePositiveIntParam(r.URL.Query().Get("fail_count"), 1)
		key := requestKey(r)
		attempt := tracker.increment(key)
		if attempt <= failCount {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status":      "temporary_failure",
				"attempt":     attempt,
				"fail_count":  failCount,
				"key":         key,
				"delivery_id": r.Header.Get("X-HookGuard-Delivery"),
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "recovered",
			"attempt":     attempt,
			"fail_count":  failCount,
			"key":         key,
			"delivery_id": r.Header.Get("X-HookGuard-Delivery"),
		})
	})

	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		delayMs := parseNonNegativeIntParam(r.URL.Query().Get("delay_ms"), 3000)
		time.Sleep(time.Duration(delayMs) * time.Millisecond)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "slow_ok",
			"delay_ms":    delayMs,
			"delivery_id": r.Header.Get("X-HookGuard-Delivery"),
		})
	})

	mux.HandleFunc("/admin/reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		tracker.reset()
		writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
	})

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("mock-target listening on :%s", port)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("mock-target server error: %v", err)
	}
}
