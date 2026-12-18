package bench

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/devserver"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

// Options configures a HookGuard HTTP + cryptographic webhook benchmark.
type Options struct {
	TargetURL    string        // Empty = self-contained loopback engine benchmark
	Mode         string        // "all" | "memory" | "wal-sync" | "wal-async"
	Provider     string        // Any of the 12 supported HookGuard providers
	Secret       string        // Signing secret (auto-generated in self-contained mode if empty)
	Concurrency  int           // Number of parallel keep-alive HTTP workers
	Duration     time.Duration // Duration per benchmark scenario
	PayloadBytes int           // Approximate webhook payload size in bytes
	JSONOutput   bool
	Output       io.Writer
}

// ScenarioResult holds measured throughput, latency percentiles, and WAL stats.
type ScenarioResult struct {
	Name          string     `json:"name"`
	Mode          string     `json:"mode"`
	Provider      string     `json:"provider"`
	Concurrency   int        `json:"concurrency"`
	PayloadBytes  int        `json:"payload_bytes"`
	DurationSec   float64    `json:"duration_sec"`
	TotalRequests int64      `json:"total_requests"`
	Accepted2xx   int64      `json:"accepted_2xx"`
	Errors        int64      `json:"errors"`
	ReqPerSec     float64    `json:"req_per_sec"`
	MBPerSec      float64    `json:"mb_per_sec"`
	MinMs         float64    `json:"min_ms"`
	P50Ms         float64    `json:"p50_ms"`
	P95Ms         float64    `json:"p95_ms"`
	P99Ms         float64    `json:"p99_ms"`
	P999Ms        float64    `json:"p999_ms"`
	MaxMs         float64    `json:"max_ms"`
	WALStats      *wal.Stats `json:"wal_stats,omitempty"`
}

// Report aggregates one or more benchmark scenarios.
type Report struct {
	GOOS      string           `json:"goos"`
	GOARCH    string           `json:"goarch"`
	NumCPU    int              `json:"num_cpu"`
	GoVersion string           `json:"go_version"`
	Scenarios []ScenarioResult `json:"scenarios"`
}

// Run executes the configured benchmark(s) and writes formatted output.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Output == nil {
		opts.Output = os.Stdout
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = runtime.NumCPU() * 8
		if opts.Concurrency < 16 {
			opts.Concurrency = 16
		}
		if opts.Concurrency > 128 {
			opts.Concurrency = 128
		}
	}
	if opts.Duration <= 0 {
		opts.Duration = 3 * time.Second
	}
	if opts.PayloadBytes <= 0 {
		opts.PayloadBytes = 512
	}
	provider := signing.NormalizeProvider(opts.Provider)
	if provider == "" {
		return nil, fmt.Errorf("unsupported provider %q", opts.Provider)
	}
	opts.Provider = provider
	if strings.TrimSpace(opts.Secret) == "" && strings.TrimSpace(opts.TargetURL) == "" {
		if provider == signing.ProviderStandardWebhooks {
			opts.Secret = "whsec_" + base64.StdEncoding.EncodeToString([]byte(signing.FastRandomHex(16)))
		} else {
			opts.Secret = "bench_" + signing.FastRandomHex(16)
		}
	}

	report := &Report{
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		NumCPU:    runtime.NumCPU(),
		GoVersion: runtime.Version(),
	}

	if strings.TrimSpace(opts.TargetURL) != "" {
		res, err := runHTTPBench(ctx, "Live Target ("+opts.TargetURL+")", "live", opts.TargetURL, opts, nil)
		if err != nil {
			return nil, err
		}
		report.Scenarios = append(report.Scenarios, res)
	} else {
		mode := strings.ToLower(strings.TrimSpace(opts.Mode))
		if mode == "" {
			mode = "all"
		}
		var modes []string
		switch mode {
		case "all":
			modes = []string{"memory", "wal-sync"}
		case "memory", "wal-sync", "wal-async":
			modes = []string{mode}
		default:
			return nil, fmt.Errorf("unsupported --mode %q (expected all|memory|wal-sync|wal-async)", opts.Mode)
		}

		for _, m := range modes {
			res, err := runSelfContainedScenario(ctx, m, opts)
			if err != nil {
				return nil, err
			}
			report.Scenarios = append(report.Scenarios, res)
		}
	}

	if opts.JSONOutput {
		enc := json.NewEncoder(opts.Output)
		enc.SetIndent("", "  ")
		return report, enc.Encode(report)
	}
	printReport(opts.Output, report)
	return report, nil
}

func runSelfContainedScenario(ctx context.Context, mode string, opts Options) (ScenarioResult, error) {
	cfg := devserver.Config{
		Provider:       opts.Provider,
		IngressSecret:  opts.Secret,
		DisableHistory: true,
		Quiet:          true,
		Output:         io.Discard,
	}

	var tmpDir string
	var label string
	switch mode {
	case "memory":
		label = "Verified Edge Ingress (in-memory)"
	case "wal-sync":
		var err error
		tmpDir, err = os.MkdirTemp("", "hookguard-bench-wal-*")
		if err != nil {
			return ScenarioResult{}, err
		}
		defer os.RemoveAll(tmpDir)
		cfg.WALDir = tmpDir
		cfg.WALSyncMode = wal.SyncGroupCommit
		label = "Verified Edge + Crash-Safe CRC32C WAL (group-commit fsync)"
	case "wal-async":
		var err error
		tmpDir, err = os.MkdirTemp("", "hookguard-bench-wal-*")
		if err != nil {
			return ScenarioResult{}, err
		}
		defer os.RemoveAll(tmpDir)
		cfg.WALDir = tmpDir
		cfg.WALSyncMode = wal.SyncAsync
		label = "Verified Edge + Crash-Safe CRC32C WAL (async fsync)"
	}

	srv, err := devserver.NewWithError(cfg)
	if err != nil {
		return ScenarioResult{}, err
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return ScenarioResult{}, err
	}
	httpSrv := &http.Server{
		Handler:           srv.IngressHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	url := "http://" + ln.Addr().String() + "/i/bench"
	return runHTTPBench(ctx, label, mode, url, opts, srv)
}

func buildSizedPayload(provider string, targetBytes int) []byte {
	base := signing.SamplePayload(provider, time.Now().UTC())
	if len(base) >= targetBytes {
		return base
	}
	padNeeded := targetBytes - len(base)
	if padNeeded > 16 && bytes.HasSuffix(base, []byte("}")) {
		var buf bytes.Buffer
		buf.Grow(targetBytes + 16)
		buf.Write(base[:len(base)-1])
		buf.WriteString(`,"pad":"`)
		buf.Write(bytes.Repeat([]byte("x"), padNeeded-10))
		buf.WriteString(`"}`)
		return buf.Bytes()
	}
	return base
}

func runHTTPBench(ctx context.Context, name string, mode string, targetURL string, opts Options, localSrv *devserver.Server) (ScenarioResult, error) {
	parsedTargetURL, err := url.Parse(targetURL)
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("parse target URL: %w", err)
	}
	payload := buildSizedPayload(opts.Provider, opts.PayloadBytes)
	signed, err := signing.SignRequest(opts.Provider, opts.Secret, payload, time.Now().UTC())
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("sign benchmark payload: %w", err)
	}

	transport := &http.Transport{
		MaxIdleConns:        opts.Concurrency * 2,
		MaxIdleConnsPerHost: opts.Concurrency * 2,
		MaxConnsPerHost:     opts.Concurrency * 2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}
	defer transport.CloseIdleConnections()

	// Warm up connections and pools briefly so JIT/caches reflect steady state.
	for i := 0; i < min(8, opts.Concurrency); i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(signed.Payload))
		for k, vals := range signed.Headers {
			req.Header[k] = vals
		}
		if resp, err := client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	var totalReqs atomic.Int64
	var accepted2xx atomic.Int64
	var errCount atomic.Int64

	// Per-worker bounded latency sample slices (zero contention during hot loop).
	const maxSamplesPerWorker = 4096
	workerSamples := make([][]int64, opts.Concurrency)
	for i := range workerSamples {
		workerSamples[i] = make([]int64, 0, maxSamplesPerWorker)
	}

	benchCtx, cancel := context.WithTimeout(ctx, opts.Duration)
	defer cancel()

	start := time.Now()
	var wg sync.WaitGroup
	for wID := 0; wID < opts.Concurrency; wID++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			samples := workerSamples[id]
			var localTotal int64
			var localOK int64
			var localErr int64
			var reader bytes.Reader
			var bodyCloser = io.NopCloser(&reader)
			reqTemplate := http.Request{
				Method:        http.MethodPost,
				URL:           parsedTargetURL,
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        signed.Headers.Clone(),
				Host:          parsedTargetURL.Host,
				ContentLength: int64(len(signed.Payload)),
			}

			for benchCtx.Err() == nil {
				reader.Reset(signed.Payload)
				req := reqTemplate
				req.Body = bodyCloser
				reqPtr := req.WithContext(benchCtx)
				t0 := time.Now()
				resp, doErr := client.Do(reqPtr)
				latNs := time.Since(t0).Nanoseconds()

				if benchCtx.Err() != nil && doErr != nil {
					break
				}
				localTotal++
				if doErr != nil {
					localErr++
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()

				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					localOK++
				} else {
					localErr++
				}
				if len(samples) < maxSamplesPerWorker {
					samples = append(samples, latNs)
				} else {
					// Uniform reservoir stride replacement to keep percentiles unbiased.
					slot := int(localTotal % maxSamplesPerWorker)
					samples[slot] = latNs
				}
			}
			workerSamples[id] = samples
			totalReqs.Add(localTotal)
			accepted2xx.Add(localOK)
			errCount.Add(localErr)
		}(wID)
	}
	wg.Wait()
	elapsed := time.Since(start)

	// Merge and sort latency samples.
	totalSamples := 0
	for _, s := range workerSamples {
		totalSamples += len(s)
	}
	merged := make([]int64, 0, totalSamples)
	for _, s := range workerSamples {
		merged = append(merged, s...)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i] < merged[j] })

	total := totalReqs.Load()
	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	rps := float64(total) / secs
	mbps := (float64(total) * float64(len(signed.Payload))) / (1024 * 1024) / secs

	res := ScenarioResult{
		Name:          name,
		Mode:          mode,
		Provider:      opts.Provider,
		Concurrency:   opts.Concurrency,
		PayloadBytes:  len(signed.Payload),
		DurationSec:   secs,
		TotalRequests: total,
		Accepted2xx:   accepted2xx.Load(),
		Errors:        errCount.Load(),
		ReqPerSec:     rps,
		MBPerSec:      mbps,
		MinMs:         percentileMs(merged, 0),
		P50Ms:         percentileMs(merged, 0.50),
		P95Ms:         percentileMs(merged, 0.95),
		P99Ms:         percentileMs(merged, 0.99),
		P999Ms:        percentileMs(merged, 0.999),
		MaxMs:         percentileMs(merged, 1.0),
	}
	if localSrv != nil {
		if st, ok := localSrv.WALStats(); ok {
			res.WALStats = &st
		}
	}
	return res, nil
}

func percentileMs(sortedNs []int64, p float64) float64 {
	if len(sortedNs) == 0 {
		return 0
	}
	if p <= 0 {
		return float64(sortedNs[0]) / 1e6
	}
	if p >= 1 {
		return float64(sortedNs[len(sortedNs)-1]) / 1e6
	}
	idx := int(float64(len(sortedNs)-1) * p)
	return float64(sortedNs[idx]) / 1e6
}

func printReport(w io.Writer, r *Report) {
	fmt.Fprintf(w, "\n  \x1b[32;1mHookGuard Engine Benchmark\x1b[0m  (%s/%s · %d CPUs · %s)\n",
		r.GOOS, r.GOARCH, r.NumCPU, r.GoVersion)
	fmt.Fprintf(w, "  %s\n", strings.Repeat("─", 74))

	for _, s := range r.Scenarios {
		fmt.Fprintf(w, "\n  \x1b[1m%s\x1b[0m\n", s.Name)
		fmt.Fprintf(w, "  Provider: %-16s  Payload: %d B  Workers: %d  Duration: %.2fs\n",
			s.Provider, s.PayloadBytes, s.Concurrency, s.DurationSec)
		fmt.Fprintf(w, "  Throughput : \x1b[32;1m%10.0f req/s\x1b[0m  (%.2f MB/s)   Accepted: %d   Errors: %d\n",
			s.ReqPerSec, s.MBPerSec, s.Accepted2xx, s.Errors)
		fmt.Fprintf(w, "  Latency    : min=%.2fms  p50=%.2fms  p95=%.2fms  p99=%.2fms  p99.9=%.2fms  max=%.2fms\n",
			s.MinMs, s.P50Ms, s.P95Ms, s.P99Ms, s.P999Ms, s.MaxMs)
		if s.WALStats != nil {
			fmt.Fprintf(w, "  WAL Group  : records=%d  fsyncs=%d  avg_batch=%.1f recs/fsync  last_fsync=%dµs\n",
				s.WALStats.RecordsWritten, s.WALStats.FsyncCount, s.WALStats.AvgBatchSize, s.WALStats.LastFsyncMicros)
		}
	}
	fmt.Fprintf(w, "\n")
}
