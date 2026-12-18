package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

// RunChaos spawns a real `hookguard serve` OS process backed by an AES-256-GCM
// encrypted hardware-CRC32C WAL, blasts signed Stripe webhooks against a slow
// mock receiver, kills the process mid-flight with SIGKILL (kill -9), restarts
// `hookguard serve` on the same WAL directory, and verifies 0 lost events.
func RunChaos(ctx context.Context, opts Options) (*ChaosResult, error) {
	binPath := opts.BinaryPath
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate hookguard executable: %w", err)
		}
		binPath = exe
	}
	totalEvents := opts.ChaosEvents
	if totalEvents <= 0 {
		totalEvents = 200
	}

	tmpDir, err := os.MkdirTemp("", "hookguard-chaos-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	walDir := filepath.Join(tmpDir, "wal")
	encKey := make([]byte, 32)
	if _, err := rand.Read(encKey); err != nil {
		return nil, err
	}
	encKeyHex := hex.EncodeToString(encKey)
	secret := "chaos_" + signing.FastRandomHex(12)

	ingressPort, err := allocFreePort()
	if err != nil {
		return nil, err
	}
	uiPort, err := allocFreePort()
	if err != nil {
		return nil, err
	}
	ingressAddr := fmt.Sprintf("127.0.0.1:%d", ingressPort)

	var (
		mu            sync.Mutex
		deliveredIDs  = make(map[string]struct{}, totalEvents)
		throttleDelay atomic.Int64
	)
	throttleDelay.Store(int64(50 * time.Millisecond))

	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := time.Duration(throttleDelay.Load()); d > 0 {
			time.Sleep(d)
		}
		evID := r.Header.Get("X-Hookguard-Event")
		_, _ = io.Copy(io.Discard, r.Body)
		if evID != "" {
			mu.Lock()
			deliveredIDs[evID] = struct{}{}
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	startChild := func() (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, binPath,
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
			"--encryption-key", encKeyHex,
			"--workers", "4",
			"--max-retries", "3",
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("start hookguard serve: %w", err)
		}
		if err := waitReady(ingressAddr, 5*time.Second); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, fmt.Errorf("wait for hookguard serve: %w (%s)", err, stderr.String())
		}
		return cmd, nil
	}

	proc1, err := startChild()
	if err != nil {
		return nil, err
	}

	client := &http.Client{Timeout: 3 * time.Second}
	acceptedIDs := make([]string, 0, totalEvents)
	for i := 0; i < totalEvents; i++ {
		payload := fmt.Appendf(nil, `{"id":"evt_chaos_%04d","type":"payment_intent.succeeded","amount":%d}`, i, 1000+i)
		signed, sErr := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now().UTC())
		if sErr != nil {
			_ = proc1.Process.Kill()
			_ = proc1.Wait()
			return nil, sErr
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ingressAddr+"/i/stripe", bytes.NewReader(payload))
		req.Header = signed.Headers
		resp, dErr := client.Do(req)
		if dErr != nil {
			_ = proc1.Process.Kill()
			_ = proc1.Wait()
			return nil, fmt.Errorf("send chaos webhook %d: %w", i, dErr)
		}
		var body struct {
			DeliveryID string `json:"delivery_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted && body.DeliveryID != "" {
			acceptedIDs = append(acceptedIDs, body.DeliveryID)
		}
	}

	mu.Lock()
	deliveredBeforeKill := len(deliveredIDs)
	mu.Unlock()

	killedPID := proc1.Process.Pid
	_ = proc1.Process.Signal(syscall.SIGKILL)
	_ = proc1.Wait()

	// Remove receiver throttle and restart on the exact same encrypted WAL directory.
	throttleDelay.Store(0)
	recStart := time.Now()
	proc2, err := startChild()
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = proc2.Process.Signal(syscall.SIGTERM)
		_ = proc2.Wait()
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := len(deliveredIDs)
		mu.Unlock()
		if got >= len(acceptedIDs) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	recMs := time.Since(recStart).Milliseconds()

	mu.Lock()
	missing := 0
	for _, id := range acceptedIDs {
		if _, ok := deliveredIDs[id]; !ok {
			missing++
		}
	}
	deliveredTotal := len(deliveredIDs)
	mu.Unlock()

	return &ChaosResult{
		TotalSent:           totalEvents,
		Accepted202:         len(acceptedIDs),
		DeliveredBeforeKill: deliveredBeforeKill,
		InFlightAtKill:      len(acceptedIDs) - deliveredBeforeKill,
		KilledPID:           killedPID,
		DeliveredAfterBoot:  deliveredTotal,
		LostEvents:          missing,
		RecoveryDurationMs:  recMs,
		EncryptedWAL:        true,
		ZeroLossVerified:    missing == 0 && len(acceptedIDs) == totalEvents,
	}, nil
}

func allocFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func waitReady(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 300 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", addr)
}
