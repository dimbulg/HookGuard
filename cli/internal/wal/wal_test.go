package wal

import (
	"bytes"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestWALAppendReplayAndCrashRecovery(t *testing.T) {
	dir := t.TempDir()

	w, err := Open(dir, Options{
		SyncMode:        SyncGroupCommit,
		MaxSegmentBytes: 4096,
		MaxSegments:     8,
		MaxBatchSize:    64,
		MaxBatchWait:    500 * time.Microsecond,
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	const total = 150
	var wg sync.WaitGroup
	errCh := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Appendf(nil, `{"id":"evt_%04d","amount":%d}`, idx, idx*100)
			if err := w.Append(RecordEvent, payload); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("Append failed: %v", err)
	}

	stats := w.Stats()
	if stats.RecordsWritten != total {
		t.Fatalf("expected %d records written, got %d", total, stats.RecordsWritten)
	}
	if stats.FsyncCount == 0 {
		t.Fatal("expected at least 1 fsync in SyncGroupCommit mode")
	}
	if stats.SegmentsActive < 2 {
		t.Fatalf("expected segment rotation with 4KB limit, got %d segments", stats.SegmentsActive)
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Simulate a power-loss torn write at the tail of the latest segment.
	segIDs, err := listSegmentIDs(dir)
	if err != nil || len(segIDs) == 0 {
		t.Fatalf("listSegmentIDs failed: %v", err)
	}
	lastSeg := segmentPath(dir, segIDs[len(segIDs)-1])
	f, err := os.OpenFile(lastSeg, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open last segment for corruption test: %v", err)
	}
	corruptTail := []byte{'H', 'G', 1, 1, 0xFF, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3}
	if _, err := f.Write(corruptTail); err != nil {
		t.Fatalf("write corrupt tail: %v", err)
	}
	_ = f.Close()

	// Reopen WAL: torn tail must be healed automatically and all 150 records recovered.
	w2, err := Open(dir, Options{SyncMode: SyncGroupCommit, MaxSegmentBytes: 4096, MaxSegments: 8})
	if err != nil {
		t.Fatalf("Reopen after simulated crash failed: %v", err)
	}
	defer w2.Close()

	if w2.Stats().TruncatedTailBytes != int64(len(corruptTail)) {
		t.Fatalf("expected %d truncated tail bytes, got %d", len(corruptTail), w2.Stats().TruncatedTailBytes)
	}

	var replayed int
	if err := w2.Replay(func(rec Record) error {
		if rec.Type != RecordEvent || !bytes.Contains(rec.Payload, []byte(`"evt_`)) {
			return fmt.Errorf("unexpected record payload: %q", rec.Payload)
		}
		replayed++
		return nil
	}); err != nil {
		t.Fatalf("Replay failed: %v", err)
	}
	if replayed != total {
		t.Fatalf("expected %d replayed records after crash recovery, got %d", total, replayed)
	}
}

func BenchmarkWALAppendGroupCommitParallel_512B(b *testing.B) {
	dir := b.TempDir()
	w, err := Open(dir, Options{
		SyncMode:        SyncGroupCommit,
		MaxSegmentBytes: 128 * 1024 * 1024,
		MaxSegments:     4,
		MaxBatchSize:    256,
		MaxBatchWait:    500 * time.Microsecond,
	})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer w.Close()

	payload := bytes.Repeat([]byte("a"), 512)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := w.Append(RecordEvent, payload); err != nil {
				b.Fatalf("Append: %v", err)
			}
		}
	})
	b.StopTimer()
	st := w.Stats()
	b.ReportMetric(st.AvgBatchSize, "recs/fsync")
}

func BenchmarkWALAppendGroupCommit256Workers_512B(b *testing.B) {
	dir := b.TempDir()
	w, err := Open(dir, Options{
		SyncMode:        SyncGroupCommit,
		MaxSegmentBytes: 256 * 1024 * 1024,
		MaxSegments:     4,
		MaxBatchSize:    256,
		MaxBatchWait:    1 * time.Millisecond,
	})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer w.Close()

	payload := bytes.Repeat([]byte("a"), 512)
	b.SetBytes(int64(len(payload)))
	b.SetParallelism(32) // 32 * 8 = 256 concurrent writers
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := w.Append(RecordEvent, payload); err != nil {
				b.Fatalf("Append: %v", err)
			}
		}
	})
	b.StopTimer()
	st := w.Stats()
	b.ReportMetric(st.AvgBatchSize, "recs/fsync")
}

func BenchmarkWALAppendAsyncParallel_512B(b *testing.B) {
	dir := b.TempDir()
	w, err := Open(dir, Options{
		SyncMode:        SyncAsync,
		MaxSegmentBytes: 128 * 1024 * 1024,
		MaxSegments:     4,
		MaxBatchSize:    256,
	})
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer w.Close()

	payload := bytes.Repeat([]byte("a"), 512)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := w.Append(RecordEvent, payload); err != nil {
				b.Fatalf("Append: %v", err)
			}
		}
	})
}
