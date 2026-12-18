package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/api"
	"github.com/dimbulg/HookGuard/cli/internal/bench"
	"github.com/dimbulg/HookGuard/cli/internal/devserver"
	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

var version = "0.7.0"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootUsage()
		return nil
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("hookguard %s\n", version)
		return nil
	case "dev":
		return runDev(args[1:])
	case "serve":
		return runServe(args[1:])
	case "bench":
		return runBench(args[1:])
	case "trigger":
		return runTrigger(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "status":
		return runStatus(args[1:])
	case "endpoints":
		return runEndpoints(args[1:])
	case "events":
		return runEvents(args[1:])
	case "dlq":
		return runDLQ(args[1:])
	case "test-delivery":
		return runTestDelivery(args[1:])
	case "export":
		return runExport(args[1:])
	case "apply":
		return runApply(args[1:])
	default:
		printRootUsage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printRootUsage() {
	fmt.Print(`HookGuard CLI — Self-hosted webhook gateway & local dev inspector

Usage:
  hookguard <command> [flags]

Local & Single-Binary Commands (zero Docker / Postgres / Redis required):
  serve           Run zero-infra single-binary webhook gateway with crash-safe CRC32C WAL, retries, dedupe, filters & /metrics
  dev             Start local webhook gateway, live inspector UI, multi-route forwarder & Edit-and-Replay server
  bench           Run self-contained or live HTTP + cryptographic webhook throughput & latency benchmark
  trigger         Send a signed webhook (12 providers: stripe, github, shopify, slack, standard_webhooks, linear, discord, paddle, twitch, gitlab, sentry, generic, agent)
  verify          Verify a webhook signature locally (including Ed25519 for Discord)

Control-Plane Commands (uses HOOKGUARD_URL & HOOKGUARD_API_KEY):
  status          Show management health, SLOs, queue lag, and DLQ depth
  endpoints       Manage endpoints (list, get, create, update, pause, resume, delete, rotate-secret)
  events          List or inspect persisted webhook events (list, inspect)
  dlq             Triage and safely replay Dead-Letter Queue items (list, diagnose, replay)
  export          Export endpoints as a declarative GitOps JSON manifest
  apply           Apply a declarative GitOps endpoint manifest (--dry-run supported, expands ${ENV_VAR})
  test-delivery   Queue a synthetic test webhook to an endpoint
  version         Print CLI version

Quick Examples:
  hookguard bench
  hookguard bench --chaos
  hookguard serve --route stripe=http://localhost:4001/billing --provider stripe --secret whsec_prod --data ./hookguard-wal --allow-localhost
  hookguard serve --config hookguard.endpoints.json --data ./hookguard-wal
  hookguard dev --route stripe=http://localhost:4001/billing --route github=http://localhost:4002/ci
  hookguard trigger --url http://localhost:8080/i/stripe --provider stripe --secret whsec_local
  hookguard export -o hookguard.endpoints.json
  hookguard apply -f hookguard.endpoints.json --dry-run
  hookguard dlq diagnose <delivery-id> --mode auto
`)
}

func envOr(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func newControlPlaneClient(baseURL, apiKey string) (*api.Client, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = envOr("HOOKGUARD_URL", "http://localhost:3000")
	}
	if strings.TrimSpace(apiKey) == "" {
		apiKey = envOr("HOOKGUARD_API_KEY", "")
	}
	if apiKey == "" {
		return nil, errors.New("HOOKGUARD_API_KEY (or --api-key) is required for control-plane commands")
	}
	return api.NewClient(baseURL, apiKey), nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runDev(args []string) error {
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	port := fs.Int("port", 8080, "Local webhook ingress port")
	uiPort := fs.Int("ui-port", 4040, "Local live inspector web UI port")
	forward := fs.String("forward", "", "Comma-separated default target URL(s) to forward accepted webhooks to")
	var routeFlags stringSliceFlag
	fs.Var(&routeFlags, "route", "Per-slug local route mapping <slug>=<target_url> (repeatable)")
	provider := fs.String("provider", "generic", "Inbound signature verifier (generic|stripe|github|shopify|slack|standard_webhooks|linear|discord|paddle|twitch|gitlab|sentry)")
	secret := fs.String("secret", "", "Optional inbound signing secret to verify requests")
	outboundSecret := fs.String("outbound-secret", "", "Optional Standard Webhooks secret (whsec_...) to sign forwarded requests")
	toleranceSec := fs.Int("tolerance-sec", 300, "Timestamp replay tolerance in seconds")
	maxRetries := fs.Int("max-retries", 2, "Automatic retry attempts for failed local forwards")
	dedupeWindowSec := fs.Int("dedupe-window", 0, "Optional edge deduplication window in seconds")
	filterEvents := fs.String("filter-events", "", "Optional comma-separated allowed event_type wildcards (e.g. payment_intent.*)")
	storePath := fs.String("store", "", "Optional JSONL file path to persist captured webhooks")
	walDir := fs.String("wal", "", "Optional directory for crash-safe CRC32C WAL persistence")
	if err := fs.Parse(args); err != nil {
		return err
	}

	normProvider := signing.NormalizeProvider(*provider)
	if normProvider == "" {
		return fmt.Errorf("unsupported provider %q", *provider)
	}

	var forwardURLs []string
	if strings.TrimSpace(*forward) != "" {
		for _, part := range strings.Split(*forward, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				forwardURLs = append(forwardURLs, trimmed)
			}
		}
	}

	routes := map[string][]string{}
	for _, rawRoute := range routeFlags {
		parts := strings.SplitN(strings.TrimSpace(rawRoute), "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --route %q (expected <slug>=<target_url>)", rawRoute)
		}
		slugKey := strings.TrimSpace(parts[0])
		for _, target := range strings.Split(parts[1], ",") {
			if t := strings.TrimSpace(target); t != "" {
				routes[slugKey] = append(routes[slugKey], t)
			}
		}
	}

	var filterPatterns []string
	if strings.TrimSpace(*filterEvents) != "" {
		for _, p := range strings.Split(*filterEvents, ",") {
			if t := strings.TrimSpace(p); t != "" {
				filterPatterns = append(filterPatterns, t)
			}
		}
	}

	srv, err := devserver.NewWithError(devserver.Config{
		IngressPort:      *port,
		UIPort:           *uiPort,
		ForwardURLs:      forwardURLs,
		Routes:           routes,
		Provider:         normProvider,
		IngressSecret:    *secret,
		OutboundSecret:   *outboundSecret,
		Tolerance:        time.Duration(*toleranceSec) * time.Second,
		MaxRetries:       *maxRetries,
		DedupeWindowSec:  *dedupeWindowSec,
		FilterEventTypes: filterPatterns,
		StorePath:        *storePath,
		WALDir:           *walDir,
		WALSyncMode:      wal.SyncGroupCommit,
		Output:           os.Stdout,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	ingressHTTP := &http.Server{
		Addr:              fmt.Sprintf(":%d", *port),
		Handler:           srv.IngressHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	uiHTTP := &http.Server{
		Addr:              fmt.Sprintf(":%d", *uiPort),
		Handler:           srv.UIHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("\n  \x1b[32;1mHookGuard Local Dev Gateway\x1b[0m (zero dependencies)\n\n")
	fmt.Printf("  Ingress URL   : http://localhost:%d/i/<any-slug>\n", *port)
	fmt.Printf("  Inspector UI  : http://localhost:%d\n", *uiPort)
	if len(routes) > 0 {
		for rSlug, targets := range routes {
			fmt.Printf("  Route /i/%-10s -> %s\n", rSlug, strings.Join(targets, ", "))
		}
	}
	if len(forwardURLs) > 0 {
		fmt.Printf("  Forwarding to : %s\n", strings.Join(forwardURLs, ", "))
	} else if len(routes) == 0 {
		fmt.Printf("  Forwarding to : (inspect-only mode — pass --forward http://localhost:4000/hook or --route slug=url)\n")
	}
	if strings.TrimSpace(*secret) != "" {
		fmt.Printf("  Verification  : %s (%s)\n", normProvider, signing.DefaultHeader(normProvider))
	} else {
		fmt.Printf("  Verification  : open (pass --provider & --secret to enforce signature checks)\n")
	}
	if strings.TrimSpace(*outboundSecret) != "" {
		fmt.Printf("  Outbound Sign : Standard Webhooks v1 (webhook-id, webhook-timestamp, webhook-signature)\n")
	}
	fmt.Printf("\n  Send a test webhook:\n")
	fmt.Printf("    hookguard trigger --url http://localhost:%d/i/demo --provider %s", *port, normProvider)
	if strings.TrimSpace(*secret) != "" {
		fmt.Printf(" --secret <your-secret>")
	}
	fmt.Printf("\n\n  Waiting for webhooks (Ctrl+C to stop)...\n\n")

	errCh := make(chan error, 2)
	go func() {
		if err := ingressHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("ingress server: %w", err)
		}
	}()
	go func() {
		if err := uiHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("inspector ui server: %w", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case <-sigCh:
		fmt.Println("\nShutting down HookGuard dev server...")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ingressHTTP.Shutdown(ctx)
		_ = uiHTTP.Shutdown(ctx)
		_ = srv.Close()
		return nil
	}
}

func decodeWALKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(trimmed) == 32 {
		return []byte(trimmed), nil
	}
	return nil, errors.New("encryption key must be 32 raw bytes, 64 hex chars, or 44-char base64")
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "", "Path to HookGuard GitOps JSON manifest (same format as `hookguard export`, expands ${ENV_VAR}, supports SIGHUP hot-reload)")
	dataDir := fs.String("data", "./hookguard-wal", "Directory for crash-safe hardware-CRC32C WAL segments")
	syncModeStr := fs.String("sync", "group-commit", "WAL durability mode: group-commit (fsync before 202) | async | none")
	shards := fs.Int("shards", 0, "Number of WAL lanes (0 = auto: 1 unified group-commit lane, or multi-lane for async)")
	encKeyFlag := fs.String("encryption-key", envOr("HOOKGUARD_ENCRYPTION_KEY", ""), "Optional 32-byte (hex/base64) AES-256-GCM key for at-rest WAL encryption")
	port := fs.Int("port", 8080, "Ingress HTTP port")
	uiPort := fs.Int("ui-port", 4040, "Embedded Control Plane UI & Prometheus /metrics port")
	noUI := fs.Bool("no-ui", false, "Disable embedded Control Plane UI server (headless sidecar mode)")
	fastEdgeMode := fs.Bool("fast-edge", true, "Use zero-allocation HTTP/1.1 fast-path edge engine with pipelined WAL group-commit")
	allowLocalhost := fs.Bool("allow-localhost", false, "Allow forwarding to localhost/private IPs (disables strict SSRF guard for local testing)")
	alertWebhook := fs.String("alert-webhook", envOr("HOOKGUARD_ALERT_WEBHOOK", ""), "Optional Slack/Discord/PagerDuty ops alert webhook URL")
	quiet := fs.Bool("quiet", false, "Disable per-request access logs for peak throughput")
	workers := fs.Int("workers", 64, "Concurrent outbound delivery workers")
	forward := fs.String("forward", "", "Comma-separated default target URL(s)")
	var routeFlags stringSliceFlag
	fs.Var(&routeFlags, "route", "Per-slug route mapping <slug>=<target_url> (repeatable)")
	provider := fs.String("provider", "generic", "Default inbound signature verifier (12 built-in providers)")
	secret := fs.String("secret", "", "Default inbound signing secret")
	outboundSecret := fs.String("outbound-secret", "", "Optional Standard Webhooks v1 outbound secret (whsec_...)")
	toleranceSec := fs.Int("tolerance-sec", 300, "Timestamp replay tolerance in seconds")
	maxRetries := fs.Int("max-retries", 5, "Automatic exponential backoff retry attempts")
	dedupeWindowSec := fs.Int("dedupe-window", 300, "Default edge deduplication window in seconds (0 disables)")
	filterEvents := fs.String("filter-events", "", "Optional comma-separated allowed event_type wildcards")
	if err := fs.Parse(args); err != nil {
		return err
	}

	syncMode, err := devserver.ParseSyncMode(*syncModeStr)
	if err != nil {
		return err
	}
	encKey, err := decodeWALKey(*encKeyFlag)
	if err != nil {
		return err
	}
	normProvider := signing.NormalizeProvider(*provider)
	if normProvider == "" {
		return fmt.Errorf("unsupported provider %q", *provider)
	}

	var forwardURLs []string
	if strings.TrimSpace(*forward) != "" {
		for _, part := range strings.Split(*forward, ",") {
			if t := strings.TrimSpace(part); t != "" {
				forwardURLs = append(forwardURLs, t)
			}
		}
	}

	routes := map[string][]string{}
	for _, rawRoute := range routeFlags {
		parts := strings.SplitN(strings.TrimSpace(rawRoute), "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --route %q (expected <slug>=<target_url>)", rawRoute)
		}
		slugKey := strings.TrimSpace(parts[0])
		for _, target := range strings.Split(parts[1], ",") {
			if t := strings.TrimSpace(target); t != "" {
				routes[slugKey] = append(routes[slugKey], t)
			}
		}
	}

	var filterPatterns []string
	if strings.TrimSpace(*filterEvents) != "" {
		for _, p := range strings.Split(*filterEvents, ",") {
			if t := strings.TrimSpace(p); t != "" {
				filterPatterns = append(filterPatterns, t)
			}
		}
	}

	var routePolicies map[string]devserver.RoutePolicy
	strictRoutes := false
	if strings.TrimSpace(*configPath) != "" {
		loaded, loadErr := devserver.LoadManifestFile(*configPath, *maxRetries)
		if loadErr != nil {
			return loadErr
		}
		routePolicies = loaded
		strictRoutes = true
	}

	srv, err := devserver.NewWithError(devserver.Config{
		IngressPort:      *port,
		UIPort:           *uiPort,
		ConfigPath:       *configPath,
		ForwardURLs:      forwardURLs,
		Routes:           routes,
		RoutePolicies:    routePolicies,
		StrictRoutes:     strictRoutes,
		StrictSSRF:       !*allowLocalhost,
		Provider:         normProvider,
		IngressSecret:    *secret,
		OutboundSecret:   *outboundSecret,
		Tolerance:        time.Duration(*toleranceSec) * time.Second,
		MaxRetries:       *maxRetries,
		DedupeWindowSec:  *dedupeWindowSec,
		FilterEventTypes: filterPatterns,
		AlertWebhookURL:  *alertWebhook,
		WALDir:           *dataDir,
		WALSyncMode:      syncMode,
		WALShards:        *shards,
		WALEncryptionKey: encKey,
		WorkerCount:      *workers,
		Quiet:            *quiet,
		ModeLabel:        "standalone-wal",
		Output:           os.Stdout,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	var (
		fastSrv     *fastedge.Server
		ingressHTTP *http.Server
	)
	if *fastEdgeMode {
		fastSrv = fastedge.NewServer(fastedge.ServerConfig{
			Handler: srv.FastIngressHandler(),
		})
	} else {
		ingressHTTP = &http.Server{
			Addr:              fmt.Sprintf(":%d", *port),
			Handler:           srv.IngressHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
	}

	var uiHTTP *http.Server
	if !*noUI {
		uiHTTP = &http.Server{
			Addr:              fmt.Sprintf(":%d", *uiPort),
			Handler:           srv.UIHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	engineLabel := "fastedge HTTP/1.1 (zero-alloc pipelined)"
	if !*fastEdgeMode {
		engineLabel = "net/http stdlib"
	}
	encLabel := "plain CRC32C"
	if len(encKey) == 32 {
		encLabel = "AES-256-GCM + CRC32C"
	}
	ssrfLabel := "strict (RFC1918/loopback/metadata blocked)"
	if *allowLocalhost {
		ssrfLabel = "relaxed (--allow-localhost)"
	}

	fmt.Printf("\n  \x1b[32;1mHookGuard Standalone Gateway\x1b[0m (v%s · single-binary · zero Postgres/Redis)\n\n", version)
	fmt.Printf("  Ingress URL   : http://localhost:%d/i/<slug>  [%s]\n", *port, engineLabel)
	if uiHTTP != nil {
		fmt.Printf("  Control Plane : http://localhost:%d\n", *uiPort)
		fmt.Printf("  Metrics       : http://localhost:%d/metrics\n", *uiPort)
	} else {
		fmt.Printf("  Metrics       : http://localhost:%d/metrics\n", *port)
	}
	if st, ok := srv.WALStats(); ok {
		fmt.Printf("  WAL Storage   : %s (sync=%s, lanes=%d, %s)\n", *dataDir, st.SyncMode, st.Shards, encLabel)
		if st.RecoveredRecords > 0 || st.TruncatedTailBytes > 0 || srv.RecoveredPendingCount() > 0 {
			fmt.Printf("  WAL Recovery  : recovered=%d records, healed_tail=%d bytes, auto_redelivering=%d pending\n",
				st.RecoveredRecords, st.TruncatedTailBytes, srv.RecoveredPendingCount())
		}
	}
	fmt.Printf("  SSRF Guard    : %s\n", ssrfLabel)
	if len(routePolicies) > 0 {
		fmt.Printf("  GitOps Config : %s (%d endpoints, SIGHUP hot-reload enabled)\n", *configPath, len(routePolicies))
	}
	fmt.Printf("  Workers       : %d outbound delivery workers (max_retries=%d)\n\n", *workers, *maxRetries)

	errCh := make(chan error, 2)
	if fastSrv != nil {
		go func() {
			if err := fastSrv.ListenAndServe(fmt.Sprintf(":%d", *port)); err != nil {
				errCh <- fmt.Errorf("fastedge ingress server: %w", err)
			}
		}()
	} else {
		go func() {
			if err := ingressHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("ingress server: %w", err)
			}
		}()
	}
	if uiHTTP != nil {
		go func() {
			if err := uiHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("ui server: %w", err)
			}
		}()
	}

	hupCh := make(chan os.Signal, 2)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	for {
		select {
		case err := <-errCh:
			return err
		case <-hupCh:
			n, rErr := srv.ReloadConfig()
			if rErr != nil {
				fmt.Fprintf(os.Stderr, "  \x1b[31m[RELOAD FAILED]\x1b[0m %v (keeping previous route table)\n", rErr)
			} else {
				fmt.Printf("  \x1b[32m[RELOAD OK]\x1b[0m Hot-reloaded %d endpoints from %s with zero downtime\n", n, *configPath)
			}
		case <-sigCh:
			fmt.Println("\nGracefully shutting down HookGuard standalone gateway...")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if fastSrv != nil {
				_ = fastSrv.Close()
			}
			if ingressHTTP != nil {
				_ = ingressHTTP.Shutdown(ctx)
			}
			if uiHTTP != nil {
				_ = uiHTTP.Shutdown(ctx)
			}
			return srv.Close()
		}
	}
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	targetURL := fs.String("url", "", "Optional live target URL (omit to benchmark HookGuard's built-in fastedge engine locally)")
	mode := fs.String("mode", "all", "Self-contained mode: all (keepalive + pipelined + wal-sync + wal-encrypted) | keepalive | pipelined | wal-sync | wal-encrypted | wal-async")
	provider := fs.String("provider", "stripe", "Webhook signature provider (stripe|standard_webhooks|github|discord|paddle|...)")
	secret := fs.String("secret", "", "Signing secret (auto-generated for self-contained benchmarks)")
	concurrency := fs.Int("concurrency", 0, "Concurrent TCP connections (default: min(64, NumCPU*8))")
	pipeline := fs.Int("pipeline", 64, "Pipelined HTTP/1.1 requests per TCP burst (1..128)")
	shards := fs.Int("shards", 0, "WAL shard lanes (0 = auto)")
	duration := fs.Duration("duration", 2*time.Second, "Duration per benchmark scenario (e.g. 2s, 10s)")
	payloadBytes := fs.Int("payload-bytes", 512, "Approximate JSON webhook payload size in bytes")
	chaos := fs.Bool("chaos", false, "Run live SIGKILL (kill -9) mid-flight crash-recovery zero-loss proof")
	chaosEvents := fs.Int("chaos-events", 200, "Number of signed webhooks to fire during --chaos proof")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, err := bench.Run(context.Background(), bench.Options{
		TargetURL:    *targetURL,
		Mode:         *mode,
		Provider:     *provider,
		Secret:       *secret,
		Concurrency:  *concurrency,
		Pipeline:     *pipeline,
		Shards:       *shards,
		Duration:     *duration,
		PayloadBytes: *payloadBytes,
		Chaos:        *chaos,
		ChaosEvents:  *chaosEvents,
		JSONOutput:   *jsonOut,
		Output:       os.Stdout,
	})
	return err
}

func runTrigger(args []string) error {
	fs := flag.NewFlagSet("trigger", flag.ContinueOnError)
	targetURL := fs.String("url", "", "Target ingress URL (e.g. http://localhost:8080/i/payments)")
	slug := fs.String("slug", "", "Endpoint slug (alternative to --url, uses --ingress-url)")
	ingressBase := fs.String("ingress-url", envOr("HOOKGUARD_INGRESS_URL", "http://localhost:8080"), "Ingress base URL")
	provider := fs.String("provider", "generic", "Provider format (generic|stripe|github|shopify|slack|standard_webhooks|linear|discord|paddle|twitch|gitlab|sentry|agent)")
	secret := fs.String("secret", "", "Signing secret")
	payloadFile := fs.String("payload-file", "", "Path to raw payload file (optional)")
	count := fs.Int("count", 1, "Number of webhooks to send")
	dryRun := fs.Bool("dry-run", false, "Print signed request without sending")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dest := strings.TrimSpace(*targetURL)
	if dest == "" {
		if strings.TrimSpace(*slug) == "" {
			return errors.New("either --url or --slug is required")
		}
		dest = strings.TrimRight(*ingressBase, "/") + "/i/" + strings.TrimSpace(*slug)
	}
	if *count < 1 || *count > 1000 {
		return errors.New("--count must be between 1 and 1000")
	}

	var customPayload []byte
	if *payloadFile != "" {
		raw, err := os.ReadFile(*payloadFile)
		if err != nil {
			return fmt.Errorf("read payload file: %w", err)
		}
		customPayload = raw
	}

	client := &http.Client{Timeout: 15 * time.Second}
	for i := 0; i < *count; i++ {
		now := time.Now().UTC()
		payload := customPayload
		if len(payload) == 0 {
			payload = signing.SamplePayload(*provider, now)
		}
		signed, err := signing.SignRequest(*provider, *secret, payload, now)
		if err != nil {
			return err
		}

		if *dryRun {
			return printJSON(map[string]any{
				"url":      dest,
				"provider": signed.Provider,
				"headers":  signed.Headers,
				"payload":  string(signed.Payload),
			})
		}

		req, err := http.NewRequest(http.MethodPost, dest, bytes.NewReader(signed.Payload))
		if err != nil {
			return err
		}
		req.Header = signed.Headers
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("send webhook #%d: %w", i+1, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("webhook #%d rejected with HTTP %d: %s", i+1, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		fmt.Printf("[%d/%d] HTTP %d  provider=%s  %s\n", i+1, *count, resp.StatusCode, signed.Provider, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	provider := fs.String("provider", "generic", "Provider format (generic|stripe|github|shopify|slack|standard_webhooks|linear|discord|paddle|twitch|gitlab|sentry)")
	secret := fs.String("secret", "", "Signing secret (required)")
	signature := fs.String("signature", "", "Signature header value (required)")
	webhookID := fs.String("webhook-id", "", "Standard Webhooks webhook-id header")
	timestamp := fs.String("timestamp", "", "Timestamp header (for slack or standard_webhooks)")
	payloadFile := fs.String("payload-file", "", "Path to raw payload file (or reads stdin)")
	toleranceSec := fs.Int("tolerance-sec", 300, "Timestamp replay tolerance in seconds")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*secret) == "" || strings.TrimSpace(*signature) == "" {
		return errors.New("--secret and --signature are required")
	}

	var payload []byte
	var err error
	if *payloadFile != "" {
		payload, err = os.ReadFile(*payloadFile)
	} else {
		payload, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		return fmt.Errorf("read payload: %w", err)
	}

	norm := signing.NormalizeProvider(*provider)
	headers := http.Header{}
	headers.Set(signing.DefaultHeader(norm), *signature)
	if *webhookID != "" {
		if norm == signing.ProviderTwitch {
			headers.Set("Twitch-Eventsub-Message-Id", *webhookID)
		} else {
			headers.Set("webhook-id", *webhookID)
		}
	}
	if *timestamp != "" {
		switch norm {
		case signing.ProviderSlack:
			headers.Set("X-Slack-Request-Timestamp", *timestamp)
		case signing.ProviderDiscord:
			headers.Set("X-Signature-Timestamp", *timestamp)
		case signing.ProviderTwitch:
			headers.Set("Twitch-Eventsub-Message-Timestamp", *timestamp)
		default:
			headers.Set("webhook-timestamp", *timestamp)
		}
	}

	res := signing.VerifyRequest(norm, *secret, headers, payload, time.Now().UTC(), time.Duration(*toleranceSec)*time.Second)
	if *asJSON {
		if err := printJSON(res); err != nil {
			return err
		}
	} else if res.Valid {
		fmt.Printf("VALID (%s): %s\n", res.Reason, res.Details)
	} else {
		fmt.Printf("INVALID (%s): %s\n", res.Reason, res.Details)
	}
	if !res.Valid {
		return errors.New("signature verification failed")
	}
	return nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
	apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
	window := fs.Int("window", 60, "Metrics window in minutes")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client, err := newControlPlaneClient(*baseURL, *apiKey)
	if err != nil {
		return err
	}

	ctx := context.Background()
	var summary map[string]any
	q := url.Values{"window_minutes": {fmt.Sprintf("%d", *window)}}
	if err := client.DoJSON(ctx, http.MethodGet, "/api/dashboard/summary", q, nil, &summary); err != nil {
		return err
	}
	var diag map[string]any
	_ = client.DoJSON(ctx, http.MethodGet, "/api/dlq/diagnose", nil, nil, &diag)

	if *asJSON {
		return printJSON(map[string]any{"summary": summary, "ai_diagnostics": diag})
	}

	fmt.Printf("HookGuard Control Plane (%s)\n", client.BaseURL)
	fmt.Printf("  Success Rate (%dm) : %v%%\n", *window, summary["success_rate_percent"])
	fmt.Printf("  Deliveries Total  : %v (ok=%v failed=%v retrying=%v)\n",
		summary["deliveries_total"], summary["deliveries_success"], summary["deliveries_failed"], summary["deliveries_retrying"])
	fmt.Printf("  Latency p95 / p99 : %vms / %vms\n", summary["latency_p95_ms"], summary["latency_p99_ms"])
	fmt.Printf("  Queue Lag / Pend  : %v / %v\n", summary["queue_lag"], summary["queue_pending"])
	fmt.Printf("  Retry / DLQ Depth : %v / %v\n", summary["retry_queue_depth"], summary["dlq_depth"])
	if diag != nil {
		fmt.Printf("  AI DLQ Triage     : enabled=%v provider=%v model=%v\n", diag["enabled"], diag["provider"], diag["model"])
	}
	return nil
}

func runEndpoints(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: hookguard endpoints <list|get|create|update|pause|resume|delete|rotate-secret>")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("endpoints list", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var rows []map[string]any
		if err := client.DoJSON(context.Background(), http.MethodGet, "/api/endpoints", nil, nil, &rows); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(rows)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSLUG\tPROVIDER\tSTATE\tOUTBOUND_SIGN\tTARGET")
		for _, ep := range rows {
			state := "paused"
			if active, ok := ep["is_active"].(bool); ok && active {
				state = "active"
			}
			fmt.Fprintf(tw, "%v\t/%v\t%v\t%s\t%v\t%v\n",
				ep["id"], ep["slug"], ep["ingress_provider"], state, ep["outbound_signing_enabled"], ep["target_url"])
		}
		return tw.Flush()

	case "create":
		fs := flag.NewFlagSet("endpoints create", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		customSlug := fs.String("slug", "", "Optional custom endpoint slug (3-32 chars)")
		targetURL := fs.String("target", "", "Primary downstream target URL (required)")
		provider := fs.String("provider", "generic", "Inbound provider verifier")
		secret := fs.String("secret", "", "Optional inbound signing secret")
		outboundSecret := fs.String("outbound-secret", "", "Optional outbound Standard Webhooks signing secret")
		fanout := fs.String("fanout", "", "Optional comma-separated additional fanout target URLs")
		dedupeWindow := fs.Int("dedupe-window", 0, "Edge deduplication window in seconds (0-86400)")
		filterEvents := fs.String("filter-events", "", "Optional comma-separated allowed event_types glob patterns")
		timeoutMs := fs.Int("timeout-ms", 0, "Optional per-endpoint delivery timeout in ms (500-30000)")
		cbThreshold := fs.Int("cb-threshold", 0, "Circuit breaker consecutive failure threshold")
		cbOpenSec := fs.Int("cb-open-sec", 60, "Circuit breaker open window in seconds")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*targetURL) == "" {
			return errors.New("--target is required")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"target_url":       *targetURL,
			"ingress_provider": *provider,
		}
		if strings.TrimSpace(*customSlug) != "" {
			payload["slug"] = strings.TrimSpace(*customSlug)
		}
		if *secret != "" {
			payload["ingress_hmac_secret"] = *secret
		}
		if *outboundSecret != "" {
			payload["outbound_signing_secret"] = *outboundSecret
		}
		if *dedupeWindow > 0 {
			payload["ingress_dedupe_window_sec"] = *dedupeWindow
		}
		if *timeoutMs > 0 {
			payload["delivery_timeout_ms"] = *timeoutMs
		}
		if strings.TrimSpace(*filterEvents) != "" {
			var evTypes []string
			for _, p := range strings.Split(*filterEvents, ",") {
				if t := strings.TrimSpace(p); t != "" {
					evTypes = append(evTypes, t)
				}
			}
			if len(evTypes) > 0 {
				payload["delivery_filter_rules"] = map[string]any{"event_types": evTypes}
			}
		}
		if strings.TrimSpace(*fanout) != "" {
			var list []string
			for _, u := range strings.Split(*fanout, ",") {
				if t := strings.TrimSpace(u); t != "" {
					list = append(list, t)
				}
			}
			payload["fanout_target_urls"] = list
		}
		if *cbThreshold > 0 {
			payload["delivery_circuit_breaker_threshold"] = *cbThreshold
			payload["delivery_circuit_breaker_open_seconds"] = *cbOpenSec
		}
		var created map[string]any
		if err := client.DoJSON(context.Background(), http.MethodPost, "/api/endpoints", nil, payload, &created); err != nil {
			return err
		}
		return printJSON(created)

	case "get":
		fs := flag.NewFlagSet("endpoints get", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard endpoints get <endpoint-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var ep map[string]any
		if err := client.DoJSON(context.Background(), http.MethodGet, "/api/endpoints/"+url.PathEscape(fs.Arg(0)), nil, nil, &ep); err != nil {
			return err
		}
		return printJSON(ep)

	case "pause", "resume":
		fs := flag.NewFlagSet("endpoints "+sub, flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: hookguard endpoints %s <endpoint-id>", sub)
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var updated map[string]any
		err = client.DoJSON(
			context.Background(),
			http.MethodPatch,
			"/api/endpoints/"+url.PathEscape(fs.Arg(0)),
			nil,
			map[string]any{"is_active": sub == "resume"},
			&updated,
		)
		if err != nil {
			return err
		}
		return printJSON(updated)

	case "update":
		fs := flag.NewFlagSet("endpoints update", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		targetURL := fs.String("target", "", "New primary target URL")
		provider := fs.String("provider", "", "New ingress provider")
		outboundSecret := fs.String("outbound-secret", "", "New outbound Standard Webhooks signing secret")
		dedupeWindow := fs.Int("dedupe-window", -1, "Edge deduplication window in seconds (0-86400)")
		filterEvents := fs.String("filter-events", "", "Comma-separated allowed event_types glob patterns (or 'clear')")
		timeoutMs := fs.Int("timeout-ms", 0, "Per-endpoint delivery timeout in ms (500-30000)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard endpoints update [flags] <endpoint-id>")
		}
		payload := map[string]any{}
		if *targetURL != "" {
			payload["target_url"] = *targetURL
		}
		if *provider != "" {
			payload["ingress_provider"] = *provider
		}
		if *outboundSecret != "" {
			payload["outbound_signing_secret"] = *outboundSecret
		}
		if *dedupeWindow >= 0 {
			payload["ingress_dedupe_window_sec"] = *dedupeWindow
		}
		if *timeoutMs > 0 {
			payload["delivery_timeout_ms"] = *timeoutMs
		}
		if strings.TrimSpace(*filterEvents) != "" {
			if strings.EqualFold(strings.TrimSpace(*filterEvents), "clear") {
				payload["delivery_filter_rules"] = nil
			} else {
				var evTypes []string
				for _, p := range strings.Split(*filterEvents, ",") {
					if t := strings.TrimSpace(p); t != "" {
						evTypes = append(evTypes, t)
					}
				}
				payload["delivery_filter_rules"] = map[string]any{"event_types": evTypes}
			}
		}
		if len(payload) == 0 {
			return errors.New("specify at least one update flag (--target, --provider, --outbound-secret, --dedupe-window, --filter-events, --timeout-ms)")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var updated map[string]any
		if err := client.DoJSON(context.Background(), http.MethodPatch, "/api/endpoints/"+url.PathEscape(fs.Arg(0)), nil, payload, &updated); err != nil {
			return err
		}
		return printJSON(updated)

	case "delete":
		fs := flag.NewFlagSet("endpoints delete", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		yes := fs.Bool("yes", false, "Confirm deletion")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard endpoints delete --yes <endpoint-id>")
		}
		if !*yes {
			return errors.New("refusing to delete endpoint without --yes")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var out map[string]any
		if err := client.DoJSON(context.Background(), http.MethodDelete, "/api/endpoints/"+url.PathEscape(fs.Arg(0)), nil, nil, &out); err != nil {
			return err
		}
		return printJSON(out)

	case "rotate-secret":
		fs := flag.NewFlagSet("endpoints rotate-secret", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		secret := fs.String("secret", "", "New signing secret (required)")
		grace := fs.Int("grace-sec", 900, "Rotation grace window in seconds")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 || strings.TrimSpace(*secret) == "" {
			return errors.New("usage: hookguard endpoints rotate-secret --secret <new> [--grace-sec 900] <endpoint-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var out map[string]any
		err = client.DoJSON(
			context.Background(),
			http.MethodPost,
			"/api/endpoints/"+url.PathEscape(fs.Arg(0))+"/hmac/rotate",
			nil,
			map[string]any{"secret": *secret, "grace_seconds": *grace},
			&out,
		)
		if err != nil {
			return err
		}
		return printJSON(out)

	default:
		return fmt.Errorf("unknown endpoints subcommand %q", sub)
	}
}

func runEvents(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: hookguard events <list|inspect>")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("events list", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		status := fs.String("status", "all", "Status filter (all|failed|pending|successful|filtered|manual)")
		limit := fs.Int("limit", 20, "Page limit")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard events list [--status failed] <endpoint-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		q := url.Values{
			"status": {*status},
			"limit":  {fmt.Sprintf("%d", *limit)},
		}
		var out map[string]any
		if err := client.DoJSON(context.Background(), http.MethodGet, "/api/endpoints/"+url.PathEscape(fs.Arg(0))+"/events", q, nil, &out); err != nil {
			return err
		}
		return printJSON(out)

	case "inspect":
		fs := flag.NewFlagSet("events inspect", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard events inspect <event-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var out map[string]any
		if err := client.DoJSON(context.Background(), http.MethodGet, "/api/events/"+url.PathEscape(fs.Arg(0))+"/details", nil, nil, &out); err != nil {
			return err
		}
		return printJSON(out)

	default:
		return fmt.Errorf("unknown events subcommand %q", sub)
	}
}

func runDLQ(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: hookguard dlq <list|diagnose|replay>")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("dlq list", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		limit := fs.Int("limit", 25, "Max records")
		endpoint := fs.String("endpoint", "", "Filter by endpoint slug")
		replayable := fs.Bool("replayable", false, "Only show replayable deliveries")
		asJSON := fs.Bool("json", false, "Output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		q := url.Values{"limit": {fmt.Sprintf("%d", *limit)}}
		if *endpoint != "" {
			q.Set("endpoint", *endpoint)
		}
		if *replayable {
			q.Set("replayable_only", "true")
		}
		var out struct {
			Items      []map[string]any `json:"items"`
			NextCursor any              `json:"next_cursor"`
		}
		if err := client.DoJSON(context.Background(), http.MethodGet, "/api/dlq", q, nil, &out); err != nil {
			return err
		}
		if *asJSON {
			return printJSON(out)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "FAILED_AT\tSLUG\tREASON\tREPLAYABLE\tDELIVERY_ID")
		for _, item := range out.Items {
			fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\n",
				item["failed_at"], item["slug"], item["reason"], item["replayable"], item["delivery_id"])
		}
		return tw.Flush()

	case "diagnose":
		fs := flag.NewFlagSet("dlq diagnose", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		mode := fs.String("mode", "auto", "Triage engine (auto|ai|heuristic)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard dlq diagnose [--mode auto|ai|heuristic] <delivery-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var out map[string]any
		err = client.DoJSON(
			context.Background(),
			http.MethodPost,
			"/api/dlq/diagnose",
			nil,
			map[string]any{"delivery_id": fs.Arg(0), "mode": *mode},
			&out,
		)
		if err != nil {
			return err
		}
		return printJSON(out)

	case "replay":
		fs := flag.NewFlagSet("dlq replay", flag.ContinueOnError)
		baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
		apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: hookguard dlq replay <delivery-id>")
		}
		client, err := newControlPlaneClient(*baseURL, *apiKey)
		if err != nil {
			return err
		}
		var out map[string]any
		err = client.DoJSON(
			context.Background(),
			http.MethodPost,
			"/api/v1/deliveries/"+url.PathEscape(fs.Arg(0))+"/replay",
			nil,
			nil,
			&out,
		)
		if err != nil {
			return err
		}
		return printJSON(out)

	default:
		return fmt.Errorf("unknown dlq subcommand %q", sub)
	}
}

func runTestDelivery(args []string) error {
	fs := flag.NewFlagSet("test-delivery", flag.ContinueOnError)
	baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
	apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
	method := fs.String("method", "POST", "HTTP method")
	if err := fs.Parse(restOr(args)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: hookguard test-delivery [--method POST] <endpoint-id>")
	}
	client, err := newControlPlaneClient(*baseURL, *apiKey)
	if err != nil {
		return err
	}
	var out map[string]any
	err = client.DoJSON(
		context.Background(),
		http.MethodPost,
		"/api/endpoints/"+url.PathEscape(fs.Arg(0))+"/test-delivery",
		nil,
		map[string]any{
			"http_method": strings.ToUpper(*method),
			"payload": map[string]any{
				"event":     "hookguard.cli.test_delivery",
				"timestamp": time.Now().UTC().Format(time.RFC3339),
			},
		},
		&out,
	)
	if err != nil {
		return err
	}
	return printJSON(out)
}

func restOr(args []string) []string {
	if args == nil {
		return []string{}
	}
	return args
}

func runExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
	apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
	outPath := fs.String("o", "", "Write exported GitOps JSON manifest to file path (default stdout)")
	if err := fs.Parse(restOr(args)); err != nil {
		return err
	}
	client, err := newControlPlaneClient(*baseURL, *apiKey)
	if err != nil {
		return err
	}
	var manifest map[string]any
	if err := client.DoJSON(context.Background(), http.MethodGet, "/api/endpoints/export", nil, nil, &manifest); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(*outPath, encoded, 0o600); err != nil {
			return fmt.Errorf("write manifest: %w", err)
		}
		fmt.Printf("Exported HookGuard GitOps manifest to %s\n", *outPath)
		return nil
	}
	_, err = os.Stdout.Write(encoded)
	return err
}

func expandEnvPlaceholders(v any) any {
	switch node := v.(type) {
	case string:
		return os.Expand(node, func(name string) string {
			if val, ok := os.LookupEnv(name); ok {
				return val
			}
			return "${" + name + "}"
		})
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[k] = expandEnvPlaceholders(val)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, item := range node {
			out[i] = expandEnvPlaceholders(item)
		}
		return out
	default:
		return v
	}
}

func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	baseURL := fs.String("url", envOr("HOOKGUARD_URL", "http://localhost:3000"), "Management API URL")
	apiKey := fs.String("api-key", envOr("HOOKGUARD_API_KEY", ""), "Management API key")
	filePath := fs.String("f", "", "Path to declarative GitOps JSON manifest (required)")
	dryRun := fs.Bool("dry-run", false, "Preview create/update/unchanged diff without applying changes")
	if err := fs.Parse(restOr(args)); err != nil {
		return err
	}
	if strings.TrimSpace(*filePath) == "" {
		return errors.New("usage: hookguard apply -f <manifest.json> [--dry-run]")
	}
	raw, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("parse manifest JSON: %w", err)
	}
	expanded, _ := expandEnvPlaceholders(parsed).(map[string]any)
	expanded["dry_run"] = *dryRun

	client, err := newControlPlaneClient(*baseURL, *apiKey)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := client.DoJSON(context.Background(), http.MethodPost, "/api/endpoints/sync", nil, expanded, &out); err != nil {
		return err
	}
	return printJSON(out)
}
