package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

// Options configures a HookGuard HTTP + cryptographic webhook benchmark.
type Options struct {
	TargetURL    string        // Empty = self-contained loopback fastedge engine benchmark
	Mode         string        // "all" | "keepalive" | "pipelined" | "memory" | "wal-sync" | "wal-encrypted" | "wal-async"
	Provider     string        // Any of the 12 supported HookGuard providers
	Secret       string        // Signing secret (auto-generated in self-contained mode if empty)
	Concurrency  int           // Number of parallel keep-alive TCP connections
	Pipeline     int           // Pipelined HTTP/1.1 requests per TCP burst (default 64)
	Shards       int           // WAL shard lanes (0 = auto)
	Duration     time.Duration // Duration per benchmark scenario
	PayloadBytes int           // Approximate webhook payload size in bytes
	Chaos        bool          // Run live SIGKILL (kill -9) crash-recovery zero-loss proof
	ChaosEvents  int           // Number of webhooks for --chaos test (default 200)
	BinaryPath   string        // Optional explicit path to hookguard binary for --chaos
	JSONOutput   bool
	Output       io.Writer
}

// ScenarioResult holds measured throughput, latency percentiles, and WAL stats.
type ScenarioResult struct {
	Name               string            `json:"name"`
	Mode               string            `json:"mode"`
	Provider           string            `json:"provider"`
	Concurrency        int               `json:"concurrency"`
	Pipeline           int               `json:"pipeline"`
	PayloadBytes       int               `json:"payload_bytes"`
	DurationSec        float64           `json:"duration_sec"`
	TotalRequests      int64             `json:"total_requests"`
	Accepted2xx        int64             `json:"accepted_2xx"`
	Errors             int64             `json:"errors"`
	ReqPerSec          float64           `json:"req_per_sec"`
	MBPerSec           float64           `json:"mb_per_sec"`
	MinMs              float64           `json:"min_ms"`
	P50Ms              float64           `json:"p50_ms"`
	P95Ms              float64           `json:"p95_ms"`
	P99Ms              float64           `json:"p99_ms"`
	P999Ms             float64           `json:"p999_ms"`
	MaxMs              float64           `json:"max_ms"`
	CryptoSanityPassed bool              `json:"crypto_sanity_passed"`
	WALStats           *wal.ShardedStats `json:"wal_stats,omitempty"`
}

// ChaosResult records the live SIGKILL (kill -9) crash-recovery durability proof.
type ChaosResult struct {
	TotalSent            int     `json:"total_sent"`
	Accepted202          int     `json:"accepted_202"`
	DeliveredBeforeKill  int     `json:"delivered_before_kill"`
	InFlightAtKill       int     `json:"in_flight_at_kill"`
	KilledPID            int     `json:"killed_pid"`
	DeliveredAfterBoot   int     `json:"delivered_after_recovery"`
	LostEvents           int     `json:"lost_events"`
	RecoveryDurationMs   int64   `json:"recovery_duration_ms"`
	EncryptedWAL         bool    `json:"encrypted_wal"`
	ZeroLossVerified     bool    `json:"zero_loss_verified"`
}

// Report aggregates one or more benchmark scenarios and optional chaos proof.
type Report struct {
	GOOS      string           `json:"goos"`
	GOARCH    string           `json:"goarch"`
	NumCPU    int              `json:"num_cpu"`
	GoVersion string           `json:"go_version"`
	Scenarios []ScenarioResult `json:"scenarios,omitempty"`
	Chaos     *ChaosResult     `json:"chaos,omitempty"`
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
		if opts.Concurrency > 64 {
			opts.Concurrency = 64
		}
	}
	if opts.Pipeline <= 0 {
		opts.Pipeline = 64
	}
	if opts.Pipeline > 128 {
		opts.Pipeline = 128
	}
	if opts.Duration <= 0 {
		opts.Duration = 2 * time.Second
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

	if opts.Chaos {
		chaosRes, err := RunChaos(ctx, opts)
		if err != nil {
			return nil, err
		}
		report.Chaos = chaosRes
		if opts.JSONOutput {
			enc := json.NewEncoder(opts.Output)
			enc.SetIndent("", "  ")
			return report, enc.Encode(report)
		}
		printReport(opts.Output, report)
		return report, nil
	}

	if strings.TrimSpace(opts.TargetURL) != "" {
		res, err := runLiveTargetBench(ctx, opts)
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
			modes = []string{"keepalive", "pipelined", "wal-sync", "wal-encrypted"}
		case "memory", "pipelined":
			modes = []string{"pipelined"}
		case "keepalive":
			modes = []string{"keepalive"}
		case "wal-sync", "wal-encrypted", "wal-async":
			modes = []string{mode}
		default:
			return nil, fmt.Errorf("unsupported --mode %q (expected all|keepalive|pipelined|wal-sync|wal-encrypted|wal-async)", opts.Mode)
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
		WALShards:      opts.Shards,
	}

	pipeline := opts.Pipeline
	var label string
	switch mode {
	case "keepalive":
		pipeline = 1
		label = "Verified Edge (fastedge HTTP/1.1 Keep-Alive, P=1)"
	case "pipelined":
		label = fmt.Sprintf("Verified Edge (fastedge HTTP/1.1 Pipelined, P=%d)", pipeline)
	case "wal-sync":
		tmpDir, err := os.MkdirTemp("", "hookguard-bench-wal-*")
		if err != nil {
			return ScenarioResult{}, err
		}
		defer os.RemoveAll(tmpDir)
		cfg.WALDir = tmpDir
		cfg.WALSyncMode = wal.SyncGroupCommit
		label = fmt.Sprintf("Verified Edge + Hardware-CRC32C WAL (strict fsync before 202, P=%d)", pipeline)
	case "wal-encrypted":
		tmpDir, err := os.MkdirTemp("", "hookguard-bench-ewal-*")
		if err != nil {
			return ScenarioResult{}, err
		}
		defer os.RemoveAll(tmpDir)
		encKey := make([]byte, 32)
		if _, err := rand.Read(encKey); err != nil {
			return ScenarioResult{}, err
		}
		cfg.WALDir = tmpDir
		cfg.WALSyncMode = wal.SyncGroupCommit
		cfg.WALEncryptionKey = encKey
		label = fmt.Sprintf("Verified Edge + AES-256-GCM CRC32C WAL (strict fsync before 202, P=%d)", pipeline)
	case "wal-async":
		tmpDir, err := os.MkdirTemp("", "hookguard-bench-awal-*")
		if err != nil {
			return ScenarioResult{}, err
		}
		defer os.RemoveAll(tmpDir)
		cfg.WALDir = tmpDir
		cfg.WALSyncMode = wal.SyncAsync
		label = fmt.Sprintf("Verified Edge + Hardware-CRC32C WAL (async page-cache, P=%d)", pipeline)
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
	fastSrv := fastedge.NewServer(fastedge.ServerConfig{
		MaxPipelineBatch: max(64, pipeline),
		Handler:          srv.FastIngressHandler(),
	})
	go func() { _ = fastSrv.Serve(ln) }()
	defer fastSrv.Close()

	return runFastEdgeBench(ctx, label, mode, ln.Addr().String(), "/i/bench", pipeline, opts, srv)
}

func runLiveTargetBench(ctx context.Context, opts Options) (ScenarioResult, error) {
	u, err := url.Parse(opts.TargetURL)
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("parse --url: %w", err)
	}
	if u.Scheme == "http" {
		host := u.Host
		if !strings.Contains(host, ":") {
			host += ":80"
		}
		path := u.RequestURI()
		if path == "" {
			path = "/"
		}
		return runFastEdgeBench(ctx, "Live Target ("+opts.TargetURL+")", "live", host, path, opts.Pipeline, opts, nil)
	}
	return runHTTPSFallbackBench(ctx, "Live Target ("+opts.TargetURL+")", "live", opts.TargetURL, opts)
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

func runFastEdgeBench(ctx context.Context, name, mode, addr, path string, pipeline int, opts Options, localSrv *devserver.Server) (ScenarioResult, error) {
	payload := buildSizedPayload(opts.Provider, opts.PayloadBytes)
	signed, err := signing.SignRequest(opts.Provider, opts.Secret, payload, time.Now().UTC())
	if err != nil {
		return ScenarioResult{}, fmt.Errorf("sign benchmark payload: %w", err)
	}
	wireValid := fastedge.BuildWireRequest("POST", path, addr, signed.Headers, signed.Payload)

	// Cryptographic sanity proof: valid signature MUST return 2xx, tampered signature MUST return 401.
	cryptoSanity := false
	if localSrv != nil && strings.TrimSpace(opts.Secret) != "" {
		pc, dErr := fastedge.DialPipe(addr, 3*time.Second)
		if dErr != nil {
			return ScenarioResult{}, fmt.Errorf("sanity dial %s: %w", addr, dErr)
		}
		codeValid, err1 := pc.DoOne(wireValid)
		badHeaders := signed.Headers.Clone()
		badHeaders.Set(signed.SignatureHeader, "t=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000")
		wireTampered := fastedge.BuildWireRequest("POST", path, addr, badHeaders, signed.Payload)
		codeBad, err2 := pc.DoOne(wireTampered)
		_ = pc.Close()
		if err1 != nil || err2 != nil || codeValid != http.StatusAccepted || codeBad != http.StatusUnauthorized {
			return ScenarioResult{}, fmt.Errorf("cryptographic sanity check failed: valid=%d (err=%v), tampered=%d (err=%v)", codeValid, err1, codeBad, err2)
		}
		cryptoSanity = true
	}

	rawBurst := bytes.Repeat(wireValid, pipeline)

	// Pre-dial all TCP connections before starting the benchmark clock.
	conns := make([]*fastedge.PipeConn, opts.Concurrency)
	for i := 0; i < opts.Concurrency; i++ {
		pc, dErr := fastedge.DialPipe(addr, 5*time.Second)
		if dErr != nil {
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			return ScenarioResult{}, fmt.Errorf("dial worker %d: %w", i, dErr)
		}
		// Warm up connection buffers and server pools.
		_, _, _ = pc.DoRaw(rawBurst, pipeline)
		conns[i] = pc
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	var totalReqs atomic.Int64
	var accepted2xx atomic.Int64
	var errCount atomic.Int64
	var stopFlag atomic.Bool

	const maxSamplesPerWorker = 4096
	workerSamples := make([][]int64, opts.Concurrency)
	for i := range workerSamples {
		workerSamples[i] = make([]int64, 0, maxSamplesPerWorker)
	}

	timer := time.AfterFunc(opts.Duration, func() { stopFlag.Store(true) })
	defer timer.Stop()
	go func() {
		<-ctx.Done()
		stopFlag.Store(true)
	}()

	start := time.Now()
	var wg sync.WaitGroup
	for wID := 0; wID < opts.Concurrency; wID++ {
		wg.Add(1)
		go func(id int, pc *fastedge.PipeConn) {
			defer wg.Done()
			samples := workerSamples[id]
			var localTotal, localOK, localErr, iters int64
			for !stopFlag.Load() {
				t0 := time.Now()
				okN, nonN, rErr := pc.DoRaw(rawBurst, pipeline)
				latNs := time.Since(t0).Nanoseconds()
				iters++
				if rErr != nil {
					if stopFlag.Load() {
						break
					}
					localTotal += int64(pipeline)
					localErr += int64(pipeline)
					continue
				}
				localTotal += int64(okN + nonN)
				localOK += int64(okN)
				localErr += int64(nonN)
				if len(samples) < maxSamplesPerWorker {
					samples = append(samples, latNs)
				} else {
					samples[int(iters%maxSamplesPerWorker)] = latNs
				}
			}
			workerSamples[id] = samples
			totalReqs.Add(localTotal)
			accepted2xx.Add(localOK)
			errCount.Add(localErr)
		}(wID, conns[wID])
	}
	wg.Wait()
	elapsed := time.Since(start)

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
		Name:               name,
		Mode:               mode,
		Provider:           opts.Provider,
		Concurrency:        opts.Concurrency,
		Pipeline:           pipeline,
		PayloadBytes:       len(signed.Payload),
		DurationSec:        secs,
		TotalRequests:      total,
		Accepted2xx:        accepted2xx.Load(),
		Errors:             errCount.Load(),
		ReqPerSec:          rps,
		MBPerSec:           mbps,
		MinMs:              percentileMs(merged, 0),
		P50Ms:              percentileMs(merged, 0.50),
		P95Ms:              percentileMs(merged, 0.95),
		P99Ms:              percentileMs(merged, 0.99),
		P999Ms:             percentileMs(merged, 0.999),
		MaxMs:              percentileMs(merged, 1.0),
		CryptoSanityPassed: cryptoSanity,
	}
	if localSrv != nil {
		if st, ok := localSrv.WALStats(); ok {
			res.WALStats = &st
		}
	}
	return res, nil
}

func runHTTPSFallbackBench(ctx context.Context, name, mode, targetURL string, opts Options) (ScenarioResult, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return ScenarioResult{}, err
	}
	payload := buildSizedPayload(opts.Provider, opts.PayloadBytes)
	signed, err := signing.SignRequest(opts.Provider, opts.Secret, payload, time.Now().UTC())
	if err != nil {
		return ScenarioResult{}, err
	}
	transport := &http.Transport{
		MaxIdleConns:        opts.Concurrency * 2,
		MaxIdleConnsPerHost: opts.Concurrency * 2,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	defer transport.CloseIdleConnections()

	var totalReqs, accepted2xx, errCount atomic.Int64
	var stopFlag atomic.Bool
	timer := time.AfterFunc(opts.Duration, func() { stopFlag.Store(true) })
	defer timer.Stop()

	workerSamples := make([][]int64, opts.Concurrency)
	start := time.Now()
	var wg sync.WaitGroup
	for wID := 0; wID < opts.Concurrency; wID++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var samples []int64
			for !stopFlag.Load() && ctx.Err() == nil {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPost, parsedURL.String(), bytes.NewReader(signed.Payload))
				req.Header = signed.Headers.Clone()
				t0 := time.Now()
				resp, doErr := client.Do(req)
				latNs := time.Since(t0).Nanoseconds()
				totalReqs.Add(1)
				if doErr != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					accepted2xx.Add(1)
				} else {
					errCount.Add(1)
				}
				if len(samples) < 2048 {
					samples = append(samples, latNs)
				}
			}
			workerSamples[id] = samples
		}(wID)
	}
	wg.Wait()
	elapsed := time.Since(start)
	var merged []int64
	for _, s := range workerSamples {
		merged = append(merged, s...)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i] < merged[j] })
	total := totalReqs.Load()
	secs := maxFloat(elapsed.Seconds(), 0.001)
	return ScenarioResult{
		Name:          name,
		Mode:          mode,
		Provider:      opts.Provider,
		Concurrency:   opts.Concurrency,
		Pipeline:      1,
		PayloadBytes:  len(signed.Payload),
		DurationSec:   secs,
		TotalRequests: total,
		Accepted2xx:   accepted2xx.Load(),
		Errors:        errCount.Load(),
		ReqPerSec:     float64(total) / secs,
		MBPerSec:      (float64(total) * float64(len(signed.Payload))) / (1024 * 1024) / secs,
		MinMs:         percentileMs(merged, 0),
		P50Ms:         percentileMs(merged, 0.50),
		P95Ms:         percentileMs(merged, 0.95),
		P99Ms:         percentileMs(merged, 0.99),
		P999Ms:        percentileMs(merged, 0.999),
		MaxMs:         percentileMs(merged, 1.0),
	}, nil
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

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func printReport(w io.Writer, r *Report) {
	fmt.Fprintf(w, "\n  \x1b[32;1mHookGuard Engine Benchmark\x1b[0m  (%s/%s · %d CPUs · %s)\n",
		r.GOOS, r.GOARCH, r.NumCPU, r.GoVersion)
	fmt.Fprintf(w, "  %s\n", strings.Repeat("─", 78))

	for _, s := range r.Scenarios {
		fmt.Fprintf(w, "\n  \x1b[1m%s\x1b[0m\n", s.Name)
		sanity := ""
		if s.CryptoSanityPassed {
			sanity = "  \x1b[32m✓ crypto verified (valid=202, tampered=401)\x1b[0m"
		}
		fmt.Fprintf(w, "  Provider: %-12s  Payload: %d B  Conns: %d  Pipeline: %d  Dur: %.2fs%s\n",
			s.Provider, s.PayloadBytes, s.Concurrency, s.Pipeline, s.DurationSec, sanity)
		fmt.Fprintf(w, "  Throughput : \x1b[32;1m%12.0f req/s\x1b[0m  (%.2f MB/s)   Accepted: %d   Errors: %d\n",
			s.ReqPerSec, s.MBPerSec, s.Accepted2xx, s.Errors)
		latKind := "Req Latency"
		if s.Pipeline > 1 {
			latKind = fmt.Sprintf("Burst(%d) ", s.Pipeline)
		}
		fmt.Fprintf(w, "  %-11s: min=%.2fms  p50=%.2fms  p95=%.2fms  p99=%.2fms  p99.9=%.2fms  max=%.2fms\n",
			latKind, s.MinMs, s.P50Ms, s.P95Ms, s.P99Ms, s.P999Ms, s.MaxMs)
		if s.WALStats != nil {
			enc := "CRC32C"
			if s.WALStats.Encrypted {
				enc = "AES-256-GCM + CRC32C"
			}
			unit := "recs/fsync"
			if s.WALStats.SyncMode != "group_commit" {
				unit = "recs/write"
			}
			fmt.Fprintf(w, "  WAL Durable: records=%d  fsyncs=%d  avg_batch=%.1f %s  last_fsync=%dµs  (%s)\n",
				s.WALStats.RecordsWritten, s.WALStats.FsyncCount, s.WALStats.AvgBatchSize, unit, s.WALStats.LastFsyncMicros, enc)
		}
	}

	if r.Chaos != nil {
		c := r.Chaos
		fmt.Fprintf(w, "\n  \x1b[33;1m⚡ CHAOS PROOF — Real SIGKILL (kill -9) Mid-Flight Crash Recovery\x1b[0m\n")
		fmt.Fprintf(w, "  Signed Webhooks Accepted (202) : %d / %d (AES-256-GCM CRC32C WAL, strict fsync)\n", c.Accepted202, c.TotalSent)
		fmt.Fprintf(w, "  Delivered Before SIGKILL       : %d  (%d still in-flight in WAL when PID %d was killed)\n",
			c.DeliveredBeforeKill, c.InFlightAtKill, c.KilledPID)
		fmt.Fprintf(w, "  Delivered After Restart        : %d / %d (recovery completed in %dms)\n",
			c.DeliveredAfterBoot, c.Accepted202, c.RecoveryDurationMs)
		if c.ZeroLossVerified {
			fmt.Fprintf(w, "  Lost Webhooks                  : \x1b[32;1m0  ✓ ZERO-LOSS DURABILITY PROVEN\x1b[0m\n")
		} else {
			fmt.Fprintf(w, "  Lost Webhooks                  : \x1b[31;1m%d  ✗ LOSS DETECTED\x1b[0m\n", c.LostEvents)
		}
	}
	fmt.Fprintf(w, "\n")
}

var _ = errors.New
