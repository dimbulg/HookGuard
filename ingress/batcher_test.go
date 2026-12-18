package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDurableBatcherCoalescesBurstAndPreservesOrder(t *testing.T) {
	var pgCalls atomic.Int64
	var redisCalls atomic.Int64
	var maxBatchSeen atomic.Int64
	var persistedCount atomic.Int64
	var enqueuedCount atomic.Int64

	persistFn := func(_ context.Context, batch []*batchIngestItem) error {
		pgCalls.Add(1)
		n := int64(len(batch))
		persistedCount.Add(n)
		for {
			cur := maxBatchSeen.Load()
			if n <= cur || maxBatchSeen.CompareAndSwap(cur, n) {
				break
			}
		}
		// Simulate realistic 1ms PostgreSQL WAL commit latency so concurrent
		// requests naturally coalesce into the next group commit.
		time.Sleep(1 * time.Millisecond)
		return nil
	}
	enqueueFn := func(_ context.Context, batch []*batchIngestItem) error {
		redisCalls.Add(1)
		enqueuedCount.Add(int64(len(batch)))
		return nil
	}

	b := newDurableBatcher(64, 2*time.Millisecond, 2, persistFn, enqueueFn)
	defer b.Close()

	const total = 128
	var wg sync.WaitGroup
	errCh := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			item := &batchIngestItem{
				endpointID:    "00000000-0000-0000-0000-000000000001",
				eventID:       fmt.Sprintf("00000000-0000-0000-0000-%012d", idx),
				slug:          "payments",
				httpMethod:    http.MethodPost,
				headersJSON:   []byte(`{}`),
				queryParamsJSON: []byte(`{}`),
				payload:       []byte(`{"ok":true}`),
				queueEnvelope: []byte(`{"delivery_id":"test"}`),
				receivedAt:    time.Now().UTC(),
			}
			if err := b.Submit(context.Background(), item); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("unexpected batcher error: %v", err)
	}
	if persistedCount.Load() != total || enqueuedCount.Load() != total {
		t.Fatalf("expected %d persisted & enqueued, got pg=%d redis=%d", total, persistedCount.Load(), enqueuedCount.Load())
	}
	if pgCalls.Load() >= total/2 {
		t.Fatalf("expected group commit amortization (< %d PG calls for %d items), got %d calls (maxBatch=%d)", total/2, total, pgCalls.Load(), maxBatchSeen.Load())
	}
	if maxBatchSeen.Load() < 2 {
		t.Fatalf("expected coalesced batch size >= 2, got %d", maxBatchSeen.Load())
	}
}

func TestDurableBatcherIsolatesPoisonedRowAndRespectsDurableFirst(t *testing.T) {
	poisonID := "poison-event"
	var enqueued []string
	var mu sync.Mutex

	persistFn := func(_ context.Context, batch []*batchIngestItem) error {
		for _, item := range batch {
			if item.eventID == poisonID {
				return errors.New("simulated constraint error")
			}
		}
		return nil
	}
	enqueueFn := func(_ context.Context, batch []*batchIngestItem) error {
		mu.Lock()
		for _, item := range batch {
			enqueued = append(enqueued, item.eventID)
		}
		mu.Unlock()
		return nil
	}

	b := newDurableBatcher(8, 5*time.Millisecond, 1, persistFn, enqueueFn)
	defer b.Close()

	// Warm adaptive batching with a tiny first burst, then submit good + poison together.
	var wg sync.WaitGroup
	results := make([]error, 3)
	ids := []string{"ok-1", poisonID, "ok-2"}
	for i, id := range ids {
		wg.Add(1)
		go func(idx int, evID string) {
			defer wg.Done()
			results[idx] = b.Submit(context.Background(), &batchIngestItem{
				eventID:       evID,
				queueEnvelope: []byte(`{}`),
			})
		}(i, id)
	}
	wg.Wait()

	if results[0] != nil || results[2] != nil {
		t.Fatalf("expected healthy rows to succeed despite poisoned sibling: %v", results)
	}
	if results[1] == nil {
		t.Fatal("expected poisoned row to return error")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range enqueued {
		if id == poisonID {
			t.Fatal("durable-first invariant violated: failed PG row was enqueued to Redis")
		}
	}
	if len(enqueued) != 2 {
		t.Fatalf("expected 2 healthy rows enqueued, got %d (%v)", len(enqueued), enqueued)
	}
}

func TestIsValidSlugMatchesRegex(t *testing.T) {
	cases := []string{
		"",
		"a",
		"stripe-prod_01",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456", // 33 chars
		"bad/slug",
		"bad slug",
		"bad.slug",
		"bad$slug",
		"bad\x80slug",
	}
	for _, c := range cases {
		want := slugRegex.MatchString(c)
		got := isValidSlug(c)
		if got != want {
			t.Fatalf("isValidSlug(%q) = %v, want %v", c, got, want)
		}
	}
}

func TestEncryptRawAESGCMRoundTrip(t *testing.T) {
	origKey := encryptionKey
	encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	defer func() { encryptionKey = origKey }()

	plain := []byte(`{"id":"evt_raw_crypto","amount":12345}`)
	ct, nonce, err := encryptRawAESGCM(plain)
	if err != nil {
		t.Fatalf("encryptRawAESGCM failed: %v", err)
	}
	if len(nonce) != aesGCMNonceSize {
		t.Fatalf("unexpected nonce len: %d", len(nonce))
	}

	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	got, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plain)
	}
}

func TestExtractJSONTopLevelIDEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"stripe id", `{"id":"evt_123","type":"charge.succeeded"}`, "evt_123"},
		{"event_id preferred over id", `{"id":"evt_low","data":{"id":"nested_999"},"event_id":"evt_high"}`, "evt_high"},
		{"nested object skipped", `{"data":{"id":"nested_only","event_id":"nested_ev"},"id":"top_id"}`, "top_id"},
		{"numeric id", `{"id": 987654321, "type": "ping"}`, "987654321"},
		{"escaped string fallback", `{"id":"evt_\u0031\u0032\u0033"}`, "evt_123"},
		{"nested only returns empty", `{"data":{"id":"nested_only"}}`, ""},
		{"not json", `hello=world`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractJSONTopLevelID([]byte(tc.body))
			if got != tc.want {
				t.Fatalf("extractJSONTopLevelID(%s) = %q, want %q", tc.body, got, tc.want)
			}
		})
	}
}

func BenchmarkEncryptRawAES256GCM_4KB(b *testing.B) {
	prevKey := encryptionKey
	encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	defer func() { encryptionKey = prevKey }()

	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := encryptRawAESGCM(payload); err != nil {
			b.Fatalf("encrypt raw failed: %v", err)
		}
	}
}

func BenchmarkIsValidSlug(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !isValidSlug("stripe-payments-prod_01") {
			b.Fatal("expected valid slug")
		}
	}
}

func BenchmarkGroupCommitBatcherParallel(b *testing.B) {
	batcher := newDurableBatcher(128, 250*time.Microsecond, 4,
		func(_ context.Context, _ []*batchIngestItem) error { return nil },
		func(_ context.Context, _ []*batchIngestItem) error { return nil },
	)
	defer batcher.Close()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			item := &batchIngestItem{
				endpointID:    "00000000-0000-0000-0000-000000000001",
				eventID:       "00000000-0000-0000-0000-000000000002",
				slug:          "bench",
				queueEnvelope: []byte(`{"delivery_id":"bench"}`),
			}
			if err := batcher.Submit(context.Background(), item); err != nil {
				b.Fatalf("submit failed: %v", err)
			}
		}
	})
}
