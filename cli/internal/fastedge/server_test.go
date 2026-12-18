package fastedge

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

func startTestServer(t testing.TB, handler BatchHandler, maxBody int64) (*Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := NewServer(ServerConfig{
		MaxBodyBytes: maxBody,
		Handler:      handler,
	})
	go func() {
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv, ln.Addr().String()
}

func TestFastEdge_StandardHTTPClientAndCryptoVerify(t *testing.T) {
	secret := "test-stripe-secret-" + signing.FastRandomHex(8)
	verifier := signing.NewVerifier(signing.ProviderStripe, secret, 5*time.Minute)

	_, addr := startTestServer(t, func(reqs []Request, resps []Response) {
		now := time.Now()
		for i := range reqs {
			req := &reqs[i]
			if !req.IsMethod("POST") || req.PathString() != "/i/stripe" {
				resps[i].SetStatic(http.StatusNotFound, []byte(`{"error":"not_found"}`))
				continue
			}
			vr := VerifyRequest(verifier, req, now)
			if !vr.Valid {
				resps[i].SetStatic(http.StatusUnauthorized, []byte(`{"error":"invalid_signature"}`))
				continue
			}
			resps[i].SetStatic(http.StatusAccepted, []byte(`{"status":"accepted"}`))
		}
	}, 4096)

	payload := signing.SamplePayload(signing.ProviderStripe, time.Now())
	signed, err := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now())
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Valid Stripe webhook via stdlib net/http.Client -> 202.
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/i/stripe", bytes.NewReader(payload))
	req.Header = signed.Headers.Clone()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST valid: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || !bytes.Contains(body, []byte("accepted")) {
		t.Fatalf("expected 202 accepted, got %d %s", resp.StatusCode, body)
	}

	// 2. Tampered signature -> 401.
	badReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/i/stripe", bytes.NewReader(payload))
	badReq.Header = signed.Headers.Clone()
	badReq.Header.Set("Stripe-Signature", "t=1700000000,v1=0000000000000000000000000000000000000000000000000000000000000000")
	resp2, err := client.Do(badReq)
	if err != nil {
		t.Fatalf("POST bad sig: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", resp2.StatusCode)
	}

	// 3. Chunked Transfer-Encoding (ContentLength = -1 forces chunked in Go net/http.Client).
	chunkReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/i/stripe", io.NopCloser(bytes.NewReader(payload)))
	chunkReq.ContentLength = -1
	chunkReq.Header = signed.Headers.Clone()
	resp3, err := client.Do(chunkReq)
	if err != nil {
		t.Fatalf("POST chunked: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for chunked request, got %d", resp3.StatusCode)
	}

	// 4. Oversized payload -> 413.
	big := bytes.Repeat([]byte("x"), 5000)
	bigReq, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/i/stripe", bytes.NewReader(big))
	resp4, err := client.Do(bigReq)
	if err != nil {
		t.Fatalf("POST oversized: %v", err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", resp4.StatusCode)
	}

	// 5. Unknown path -> 404.
	resp5, err := client.Get("http://" + addr + "/missing")
	if err != nil {
		t.Fatalf("GET missing: %v", err)
	}
	resp5.Body.Close()
	if resp5.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp5.StatusCode)
	}
}

func TestFastEdge_PipeliningAndExpectContinueAndSplitWrites(t *testing.T) {
	secret := "pipe-secret-" + signing.FastRandomHex(8)
	verifier := signing.NewVerifier(signing.ProviderStripe, secret, 5*time.Minute)

	var maxSeenBatch int
	_, addr := startTestServer(t, func(reqs []Request, resps []Response) {
		if len(reqs) > maxSeenBatch {
			maxSeenBatch = len(reqs)
		}
		now := time.Now()
		for i := range reqs {
			vr := VerifyRequest(verifier, &reqs[i], now)
			if vr.Valid {
				resps[i].SetStatic(http.StatusAccepted, []byte(`{"ok":true}`))
			} else {
				resps[i].SetStatic(http.StatusUnauthorized, []byte(`{"ok":false}`))
			}
		}
	}, defaultMaxBodyBytes)

	payload := signing.SamplePayload(signing.ProviderStripe, time.Now())
	signed, err := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now())
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	wire := BuildWireRequest("POST", "/i/stripe", addr, signed.Headers, payload)

	// 1. Pipelined burst of 32 requests in a single TCP flush.
	pc, err := DialPipe(addr, 3*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	defer pc.Close()
	ok2xx, non2xx, err := pc.DoPipeline(wire, 32)
	if err != nil {
		t.Fatalf("DoPipeline: %v", err)
	}
	if ok2xx != 32 || non2xx != 0 {
		t.Fatalf("expected 32/0, got %d/%d", ok2xx, non2xx)
	}
	if maxSeenBatch < 2 {
		t.Fatalf("expected server to coalesce pipelined burst, maxSeenBatch=%d", maxSeenBatch)
	}

	// 2. Expect: 100-continue handshake.
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	defer rawConn.Close()
	hdrPart := fmt.Sprintf("POST /i/stripe HTTP/1.1\r\nHost: %s\r\nExpect: 100-continue\r\nStripe-Signature: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		addr, signed.Headers.Get("Stripe-Signature"), len(payload))
	if _, err := rawConn.Write([]byte(hdrPart)); err != nil {
		t.Fatalf("write 100-continue headers: %v", err)
	}
	buf := make([]byte, 256)
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := rawConn.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "100 Continue") {
		t.Fatalf("expected 100 Continue, got %q err=%v", string(buf[:n]), err)
	}
	if _, err := rawConn.Write(payload); err != nil {
		t.Fatalf("write body after 100: %v", err)
	}
	rest, _ := io.ReadAll(rawConn)
	if !strings.Contains(string(rest), "202 Accepted") {
		t.Fatalf("expected 202 Accepted after 100-continue, got %q", string(rest))
	}
}

func BenchmarkFastEdge_VerifiedKeepAlive_P1(b *testing.B) {
	benchFastEdgeThroughput(b, 1, nil)
}

func BenchmarkFastEdge_VerifiedPipelined_P32(b *testing.B) {
	benchFastEdgeThroughput(b, 32, nil)
}

func BenchmarkFastEdge_VerifiedPipelined_P64(b *testing.B) {
	benchFastEdgeThroughput(b, 64, nil)
}

func BenchmarkFastEdge_VerifiedPipelined_WAL_GroupCommit_P64(b *testing.B) {
	sw, err := wal.OpenSharded(b.TempDir(), wal.ShardedOptions{
		Options: wal.Options{
			SyncMode:        wal.SyncGroupCommit,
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
	benchFastEdgeThroughput(b, 64, sw)
}

func benchFastEdgeThroughput(b *testing.B, pipeline int, sw *wal.ShardedWAL) {
	secret := "bench-secret-" + signing.FastRandomHex(12)
	verifier := signing.NewVerifier(signing.ProviderStripe, secret, 5*time.Minute)
	acceptedBody := []byte(`{"status":"accepted"}`)
	unauthBody := []byte(`{"error":"invalid_signature"}`)
	walErrBody := []byte(`{"error":"wal_failed"}`)

	type walScratch struct {
		payloads [128][]byte
		idx      [128]int
	}
	scratchPool := sync.Pool{New: func() any { return &walScratch{} }}

	_, addr := startTestServer(b, func(reqs []Request, resps []Response) {
		now := time.Now()
		if sw == nil {
			for i := range reqs {
				if VerifyRequest(verifier, &reqs[i], now).Valid {
					resps[i].SetStatic(http.StatusAccepted, acceptedBody)
				} else {
					resps[i].SetStatic(http.StatusUnauthorized, unauthBody)
				}
			}
			return
		}

		// WAL durable path: verify every request in the burst, commit them in
		// one CRC32C group-commit fsync, and return 202 ONLY after fsync.
		sc := scratchPool.Get().(*walScratch)
		nValid := 0
		for i := range reqs {
			if !VerifyRequest(verifier, &reqs[i], now).Valid {
				resps[i].SetStatic(http.StatusUnauthorized, unauthBody)
				continue
			}
			sc.payloads[nValid] = reqs[i].Body
			sc.idx[nValid] = i
			nValid++
		}
		if nValid > 0 {
			if err := sw.AppendBatch(wal.RecordEvent, sc.payloads[:nValid]); err != nil {
				for k := 0; k < nValid; k++ {
					resps[sc.idx[k]].SetStatic(http.StatusInternalServerError, walErrBody)
				}
				scratchPool.Put(sc)
				return
			}
			for k := 0; k < nValid; k++ {
				resps[sc.idx[k]].SetStatic(http.StatusAccepted, acceptedBody)
			}
		}
		scratchPool.Put(sc)
	}, defaultMaxBodyBytes)

	payload := signing.SamplePayload(signing.ProviderStripe, time.Now())
	signed, err := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now())
	if err != nil {
		b.Fatalf("SignRequest: %v", err)
	}
	wire := BuildWireRequest("POST", "/i/stripe", addr, signed.Headers, payload)
	burst := bytes.Repeat(wire, pipeline)

	b.SetParallelism(8) // 64 concurrent TCP connections
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		pc, err := DialPipe(addr, 5*time.Second)
		if err != nil {
			b.Errorf("DialPipe: %v", err)
			return
		}
		defer pc.Close()
		for pb.Next() {
			ok2xx, non2xx, err := pc.DoRaw(burst, pipeline)
			if err != nil || ok2xx != pipeline || non2xx != 0 {
				b.Errorf("DoRaw failed: ok=%d non=%d err=%v", ok2xx, non2xx, err)
				return
			}
		}
	})
	b.StopTimer()
	rps := float64(b.N*pipeline) / b.Elapsed().Seconds()
	b.ReportMetric(rps, "req/s")
	if sw != nil {
		b.ReportMetric(sw.Stats().AvgBatchSize, "recs/fsync")
	}
}
