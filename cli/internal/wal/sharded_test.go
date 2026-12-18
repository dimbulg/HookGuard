package wal

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestShardedWAL_EncryptedRoundTripAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}

	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{
			SyncMode:      SyncGroupCommit,
			EncryptionKey: key,
			MaxBatchSize:  64,
			MaxBatchWait:  200 * time.Microsecond,
		},
		Shards: 4,
	})
	if err != nil {
		t.Fatalf("OpenSharded: %v", err)
	}

	secretMarker := "super-sensitive-webhook-payload-991827"
	const count = 40
	for i := 0; i < count; i++ {
		p := fmt.Appendf(nil, `{"id":"enc_%03d","secret":"%s"}`, i, secretMarker)
		if err := sw.AppendKey(fmt.Sprintf("enc_%03d", i), RecordEvent, p); err != nil {
			t.Fatalf("AppendKey %d: %v", i, err)
		}
	}
	st := sw.Stats()
	if !st.Encrypted || st.Shards != 4 || st.RecordsWritten != count {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify plaintext marker is NOT present anywhere on disk.
	err = filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			return rErr
		}
		if bytes.Contains(raw, []byte(secretMarker)) {
			return fmt.Errorf("plaintext marker leaked in encrypted WAL file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reopen with correct key -> all 40 records decrypt cleanly.
	swOK, err := OpenSharded(dir, ShardedOptions{
		Options: Options{SyncMode: SyncGroupCommit, EncryptionKey: key},
		Shards:  4,
	})
	if err != nil {
		t.Fatalf("reopen with key: %v", err)
	}
	replayed := 0
	if err := swOK.ReplayAll(func(r Record) error {
		if !bytes.Contains(r.Payload, []byte(secretMarker)) {
			return fmt.Errorf("decrypted record missing marker: %q", r.Payload)
		}
		replayed++
		return nil
	}); err != nil {
		t.Fatalf("ReplayAll with key: %v", err)
	}
	if replayed != count {
		t.Fatalf("expected %d decrypted records, got %d", count, replayed)
	}
	_ = swOK.Close()

	// Reopen with wrong key -> ReplayAll must fail decryption.
	wrongKey := make([]byte, 32)
	copy(wrongKey, key)
	wrongKey[0] ^= 0xFF
	swBad, err := OpenSharded(dir, ShardedOptions{
		Options: Options{SyncMode: SyncGroupCommit, EncryptionKey: wrongKey},
		Shards:  4,
	})
	if err != nil {
		t.Fatalf("reopen with wrong key: %v", err)
	}
	defer swBad.Close()
	if err := swBad.ReplayAll(func(Record) error { return nil }); err == nil {
		t.Fatal("expected decryption failure with wrong key, got nil")
	}

	// Reopen with NO key -> ReplayAll must refuse encrypted frames.
	swNoKey, err := OpenSharded(dir, ShardedOptions{
		Options: Options{SyncMode: SyncGroupCommit},
		Shards:  4,
	})
	if err != nil {
		t.Fatalf("reopen without key: %v", err)
	}
	defer swNoKey.Close()
	if err := swNoKey.ReplayAll(func(Record) error { return nil }); err == nil {
		t.Fatal("expected error replaying encrypted frames without EncryptionKey")
	}
}

func TestShardedWAL_StateMachineRecoveryAndTornTail(t *testing.T) {
	dir := t.TempDir()
	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{
			SyncMode:     SyncGroupCommit,
			MaxBatchSize: 64,
			MaxBatchWait: 200 * time.Microsecond,
		},
		Shards: 4,
	})
	if err != nil {
		t.Fatalf("OpenSharded: %v", err)
	}

	const total = 100
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("evt_%03d", i)
		payload := fmt.Appendf(nil, `{"id":"%s","slug":"stripe","body":"hello"}`, id)
		if err := sw.AppendKey(id, RecordEvent, payload); err != nil {
			t.Fatalf("append event %s: %v", id, err)
		}
		switch {
		case i < 40:
			if err := sw.AppendKey(id, RecordDelivered, fmt.Appendf(nil, `{"id":"%s","status":200}`, id)); err != nil {
				t.Fatalf("append delivered %s: %v", id, err)
			}
		case i < 60:
			if err := sw.AppendKey(id, RecordFiltered, fmt.Appendf(nil, `{"id":"%s","reason":"rule"}`, id)); err != nil {
				t.Fatalf("append filtered %s: %v", id, err)
			}
		case i < 75:
			if err := sw.AppendKey(id, RecordDLQ, fmt.Appendf(nil, `{"id":"%s","error":"503"}`, id)); err != nil {
				t.Fatalf("append dlq %s: %v", id, err)
			}
		}
		// Remaining 25 events (75..99) remain PENDING (simulating crash before delivery!).
	}
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Append torn tail bytes into lane-02.
	lane2Seg := filepath.Join(dir, "lane-02", "0000000001.wal")
	f, err := os.OpenFile(lane2Seg, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open lane-02 segment: %v", err)
	}
	corrupt := []byte{'H', 'G', 1, 1, 0x99, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD}
	if _, err := f.Write(corrupt); err != nil {
		t.Fatalf("write corrupt tail: %v", err)
	}
	_ = f.Close()

	// Reopen with Shards: 2 (fewer than 4) -> must auto-discover all 4 lanes and heal lane-02!
	sw2, err := OpenSharded(dir, ShardedOptions{
		Options: Options{SyncMode: SyncGroupCommit},
		Shards:  2,
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer sw2.Close()

	if sw2.LaneCount() != 4 {
		t.Fatalf("expected auto-discovered 4 lanes, got %d", sw2.LaneCount())
	}

	recState, err := sw2.RecoverState()
	if err != nil {
		t.Fatalf("RecoverState: %v", err)
	}
	if len(recState.AllEvents) != total {
		t.Fatalf("expected %d AllEvents, got %d", total, len(recState.AllEvents))
	}
	if recState.DeliveredCount != 40 {
		t.Fatalf("expected 40 delivered, got %d", recState.DeliveredCount)
	}
	if recState.FilteredCount != 20 {
		t.Fatalf("expected 20 filtered, got %d", recState.FilteredCount)
	}
	if recState.DLQCount != 15 || len(recState.DLQEvents) != 15 {
		t.Fatalf("expected 15 DLQ, got count=%d len=%d", recState.DLQCount, len(recState.DLQEvents))
	}
	if recState.PendingCount != 25 || len(recState.PendingEvents) != 25 {
		t.Fatalf("expected 25 pending events to auto-redeliver, got %d", recState.PendingCount)
	}
	if recState.TruncatedTailBytes != int64(len(corrupt)) {
		t.Fatalf("expected %d truncated bytes healed, got %d", len(corrupt), recState.TruncatedTailBytes)
	}
}

func TestShardedWAL_AppendBatch(t *testing.T) {
	dir := t.TempDir()
	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{SyncMode: SyncGroupCommit, MaxBatchSize: 512, MaxBatchWait: 200 * time.Microsecond},
		Shards:  4,
	})
	if err != nil {
		t.Fatalf("OpenSharded: %v", err)
	}

	var wg sync.WaitGroup
	const batches = 20
	const perBatch = 16
	for b := 0; b < batches; b++ {
		wg.Add(1)
		go func(batchID int) {
			defer wg.Done()
			items := make([][]byte, perBatch)
			for i := 0; i < perBatch; i++ {
				items[i] = fmt.Appendf(nil, `{"id":"b%02d_%02d"}`, batchID, i)
			}
			if err := sw.AppendBatch(RecordEvent, items); err != nil {
				t.Errorf("AppendBatch %d: %v", batchID, err)
			}
		}(b)
	}
	wg.Wait()
	if err := sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	sw2, err := OpenSharded(dir, ShardedOptions{Options: Options{SyncMode: SyncGroupCommit}, Shards: 4})
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer sw2.Close()

	seen := 0
	if err := sw2.ReplayAll(func(Record) error {
		seen++
		return nil
	}); err != nil {
		t.Fatalf("ReplayAll: %v", err)
	}
	if seen != batches*perBatch {
		t.Fatalf("expected %d records, got %d", batches*perBatch, seen)
	}
}

func BenchmarkShardedWAL_GroupCommit_512Workers_512B(b *testing.B) {
	dir := b.TempDir()
	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{
			SyncMode:        SyncGroupCommit,
			MaxSegmentBytes: 256 * 1024 * 1024,
			MaxSegments:     4,
			MaxBatchSize:    4096,
			MaxBatchWait:    250 * time.Microsecond,
		},
		Shards: 1,
	})
	if err != nil {
		b.Fatalf("OpenSharded: %v", err)
	}
	defer sw.Close()

	payload := bytes.Repeat([]byte("a"), 512)
	b.SetBytes(int64(len(payload)))
	b.SetParallelism(64)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := sw.Append(RecordEvent, payload); err != nil {
				b.Fatalf("Append: %v", err)
			}
		}
	})
	b.StopTimer()
	st := sw.Stats()
	b.ReportMetric(st.AvgBatchSize, "recs/fsync")
}

func BenchmarkShardedWAL_GroupCommit_1Shard_Batch16_512B(b *testing.B) {
	benchShardedGroupCommitBatch(b, 1, 16, false)
}

func BenchmarkShardedWAL_GroupCommit_2Shards_Batch16_512B(b *testing.B) {
	benchShardedGroupCommitBatch(b, 2, 16, false)
}

func BenchmarkShardedWAL_GroupCommit_1Shard_Batch32_512B(b *testing.B) {
	benchShardedGroupCommitBatch(b, 1, 32, false)
}

func BenchmarkShardedWAL_EncryptedAESGCM_1Shard_Batch32_512B(b *testing.B) {
	benchShardedGroupCommitBatch(b, 1, 32, true)
}

func benchShardedGroupCommitBatch(b *testing.B, shards, batchLen int, encrypt bool) {
	dir := b.TempDir()
	var key []byte
	if encrypt {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{
			SyncMode:        SyncGroupCommit,
			EncryptionKey:   key,
			MaxSegmentBytes: 256 * 1024 * 1024,
			MaxSegments:     4,
			MaxBatchSize:    4096,
			MaxBatchWait:    250 * time.Microsecond,
		},
		Shards: shards,
	})
	if err != nil {
		b.Fatalf("OpenSharded: %v", err)
	}
	defer sw.Close()

	batch := make([][]byte, batchLen)
	for i := range batch {
		batch[i] = bytes.Repeat([]byte("b"), 512)
	}
	b.SetBytes(int64(batchLen * 512))
	b.SetParallelism(16) // 128 concurrent connections * batchLen = 2048-4096 in-flight records
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := sw.AppendBatch(RecordEvent, batch); err != nil {
				b.Fatalf("AppendBatch: %v", err)
			}
		}
	})
	b.StopTimer()
	st := sw.Stats()
	b.ReportMetric(st.AvgBatchSize, "recs/fsync")
	b.ReportMetric(float64(st.RecordsWritten)/b.Elapsed().Seconds(), "recs/s")
}

func BenchmarkShardedWAL_Async_1Shard_Batch16_512B(b *testing.B) {
	dir := b.TempDir()
	sw, err := OpenSharded(dir, ShardedOptions{
		Options: Options{
			SyncMode:        SyncAsync,
			MaxSegmentBytes: 256 * 1024 * 1024,
			MaxSegments:     4,
			MaxBatchSize:    4096,
		},
		Shards: 1,
	})
	if err != nil {
		b.Fatalf("OpenSharded: %v", err)
	}
	defer sw.Close()

	batch := make([][]byte, 16)
	for i := range batch {
		batch[i] = bytes.Repeat([]byte("c"), 512)
	}
	b.SetBytes(int64(16 * 512))
	b.SetParallelism(16)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := sw.AppendBatch(RecordEvent, batch); err != nil {
				b.Fatalf("AppendBatch: %v", err)
			}
		}
	})
	b.StopTimer()
	st := sw.Stats()
	b.ReportMetric(float64(st.RecordsWritten)/b.Elapsed().Seconds(), "recs/s")
}
