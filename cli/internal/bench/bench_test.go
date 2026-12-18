package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestBenchSelfContainedAllScenarios(t *testing.T) {
	var out bytes.Buffer
	report, err := Run(context.Background(), Options{
		Mode:         "all",
		Provider:     "stripe",
		Concurrency:  8,
		Pipeline:     16,
		Duration:     250 * time.Millisecond,
		PayloadBytes: 512,
		JSONOutput:   true,
		Output:       &out,
	})
	if err != nil {
		t.Fatalf("bench.Run failed: %v", err)
	}
	if len(report.Scenarios) != 4 {
		t.Fatalf("expected 4 scenarios (keepalive, pipelined, wal-sync, wal-encrypted), got %d", len(report.Scenarios))
	}
	for _, sc := range report.Scenarios {
		if !sc.CryptoSanityPassed {
			t.Fatalf("scenario %s: expected CryptoSanityPassed=true", sc.Mode)
		}
		if sc.Accepted2xx == 0 || sc.Errors != 0 {
			t.Fatalf("scenario %s: expected >0 accepted and 0 errors, got accepted=%d errors=%d", sc.Mode, sc.Accepted2xx, sc.Errors)
		}
		if sc.ReqPerSec <= 0 {
			t.Fatalf("scenario %s: expected positive req/s, got %f", sc.Mode, sc.ReqPerSec)
		}
		if sc.Mode == "wal-sync" && (sc.WALStats == nil || sc.WALStats.FsyncCount == 0) {
			t.Fatalf("expected wal-sync scenario to record fsync stats, got %+v", sc.WALStats)
		}
		if sc.Mode == "wal-encrypted" && (sc.WALStats == nil || !sc.WALStats.Encrypted || sc.WALStats.FsyncCount == 0) {
			t.Fatalf("expected wal-encrypted scenario to record encrypted fsync stats, got %+v", sc.WALStats)
		}
	}

	var decoded Report
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("expected valid JSON output: %v", err)
	}
}
