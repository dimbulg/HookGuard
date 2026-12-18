package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitHealthy(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 300 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	return fmt.Errorf("server at %s did not become healthy within %s", addr, timeout)
}

// TestChaos_SIGKILLZeroEventLoss builds the real hookguard binary, launches
// `hookguard serve` as a child OS process, sends 120 signed Stripe webhooks
// against a slow receiver, kills hookguard mid-flight with SIGKILL (kill -9),
// restarts hookguard on the same WAL directory, and proves 100% of HTTP 202
// accepted webhooks are delivered with zero event loss.
func TestChaos_SIGKILLZeroEventLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real SIGKILL process chaos test in -short mode")
	}

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "hookguard-chaos-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build hookguard binary: %v\n%s", err, string(out))
	}

	walDir := filepath.Join(tmpDir, "wal")
	secret := "chaos-sigkill-" + signing.FastRandomHex(10)
	ingressPort := freeTCPPort(t)
	uiPort := freeTCPPort(t)
	ingressAddr := fmt.Sprintf("127.0.0.1:%d", ingressPort)

	var (
		mu             sync.Mutex
		deliveredIDs   = make(map[string]struct{})
		throttleDelay  atomic.Int64
	)
	throttleDelay.Store(int64(80 * time.Millisecond)) // slow receiver during phase 1 so events sit in-flight when SIGKILL hits

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := time.Duration(throttleDelay.Load()); d > 0 {
			time.Sleep(d)
		}
		evID := r.Header.Get("X-Hookguard-Event")
		body, _ := io.ReadAll(r.Body)
		var doc struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(body, &doc)
		key := evID
		if key == "" {
			key = doc.ID
		}
		if key != "" {
			mu.Lock()
			deliveredIDs[key] = struct{}{}
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	startServe := func() *exec.Cmd {
		cmd := exec.Command(binPath,
			"serve",
			"--port", fmt.Sprintf("%d", ingressPort),
			"--ui-port", fmt.Sprintf("%d", uiPort),
			"--no-ui",
			"--quiet",
			"--allow-localhost",
			"--provider", "stripe",
			"--secret", secret,
			"--forward", receiver.URL,
			"--data", walDir,
			"--sync", "group-commit",
			"--workers", "4",
			"--max-retries", "3",
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatalf("start hookguard serve: %v", err)
		}
		if err := waitHealthy(ingressAddr, 5*time.Second); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("hookguard serve failed to boot: %v (stderr=%s)", err, stderr.String())
		}
		return cmd
	}

	// Phase 1: Start hookguard serve and fire 120 signed Stripe webhooks.
	proc1 := startServe()
	const totalWebhooks = 120
	acceptedIDs := make([]string, 0, totalWebhooks)
	client := &http.Client{Timeout: 3 * time.Second}

	for i := 0; i < totalWebhooks; i++ {
		payload := []byte(fmt.Sprintf(`{"id":"evt_chaos_%04d","type":"payment_intent.succeeded","amount":%d}`, i, 1000+i))
		signed, err := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now().UTC())
		if err != nil {
			t.Fatalf("SignRequest %d: %v", i, err)
		}
		req, _ := http.NewRequest(http.MethodPost, "http://"+ingressAddr+"/i/stripe", bytes.NewReader(payload))
		req.Header = signed.Headers
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %d: %v", i, err)
		}
		var body struct {
			DeliveryID string `json:"delivery_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted || body.DeliveryID == "" {
			t.Fatalf("POST %d expected 202 with delivery_id, got %d %+v", i, resp.StatusCode, body)
		}
		acceptedIDs = append(acceptedIDs, body.DeliveryID)
	}

	// Confirm the majority of webhooks have NOT been delivered yet (sitting in WAL!).
	mu.Lock()
	deliveredBeforeKill := len(deliveredIDs)
	mu.Unlock()
	if deliveredBeforeKill >= totalWebhooks {
		t.Fatalf("expected events still in-flight before SIGKILL, already delivered %d/%d", deliveredBeforeKill, totalWebhooks)
	}

	// HARD CRASH: kill -9 (SIGKILL) right in the middle of delivery!
	if err := proc1.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL proc1: %v", err)
	}
	_ = proc1.Wait()

	t.Logf("SIGKILL struck with %d/%d webhooks already delivered (%d still in-flight in WAL)",
		deliveredBeforeKill, totalWebhooks, totalWebhooks-deliveredBeforeKill)

	// Phase 2: Speed up receiver and restart hookguard serve on the same WAL dir.
	throttleDelay.Store(0)
	proc2 := startServe()
	defer func() {
		_ = proc2.Process.Signal(syscall.SIGTERM)
		_ = proc2.Wait()
	}()

	// Wait for 100% of HTTP-202-accepted IDs to be delivered!
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(deliveredIDs)
		mu.Unlock()
		if got >= totalWebhooks {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	mu.Lock()
	missing := 0
	for _, id := range acceptedIDs {
		if _, ok := deliveredIDs[id]; !ok {
			missing++
		}
	}
	totalDelivered := len(deliveredIDs)
	mu.Unlock()

	if missing != 0 {
		t.Fatalf("SIGKILL data loss detected! missing=%d/%d (delivered=%d)", missing, totalWebhooks, totalDelivered)
	}
	t.Logf("ZERO LOSS VERIFIED: %d/%d HTTP-202-accepted webhooks delivered across SIGKILL crash + WAL recovery", totalWebhooks, totalWebhooks)

	// Sanity check fastedge pipelining works on the live restarted binary too.
	pc, err := fastedge.DialPipe(ingressAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("DialPipe proc2: %v", err)
	}
	defer pc.Close()
	p := []byte(`{"id":"evt_post_recovery","type":"payment_intent.succeeded"}`)
	s, _ := signing.SignRequest(signing.ProviderStripe, secret, p, time.Now().UTC())
	wire := fastedge.BuildWireRequest("POST", "/i/stripe", ingressAddr, s.Headers, p)
	code, err := pc.DoOne(wire)
	if err != nil || code != http.StatusAccepted {
		t.Fatalf("post-recovery fastedge request failed: code=%d err=%v", code, err)
	}
}
