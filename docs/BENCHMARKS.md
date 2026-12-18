# HookGuard Benchmarks & Performance Engineering

Measured on **Apple M2 (`darwin/arm64`, 8 CPUs, Go `1.26.0`)**. Every number below is reproducible on your own machine in 5 seconds using `hookguard bench` or `go test -bench=. -benchmem`.

---

## 1. End-to-End HTTP + Crypto + WAL (`hookguard bench`)

Self-contained loopback HTTP/1.1 keep-alive benchmark (client + server + real Stripe `HMAC-SHA256` signature verification + replay window check + `511 B` JSON payload, **6.4 MB static Go binary**, **0 errors**):

```bash
hookguard bench --duration 3s
```

| Mode | Workers | Throughput | Bandwidth | p50 Latency | p99 Latency | WAL Group Commit | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Verified Edge Ingress (in-memory)** | 64 | **84,289 req/s** | 41.08 MB/s | `0.56 ms` | `2.70 ms` | — | 0 |
| **Verified Edge + CRC32C WAL (`async` fsync)** | 64 | **60,780 req/s** | 29.62 MB/s | `0.76 ms` | `5.31 ms` | 100ms periodic sync | 0 |
| **Verified Edge + CRC32C WAL (`group-commit` `fsync` before HTTP `202`)** | 128 | **19,989 req/s** | 9.74 MB/s | `6.37 ms` | `12.40 ms` | **77.3 recs / fsync** | 0 |

> Note: macOS APFS `f.Sync()` executes hardware `F_FULLFSYNC` (~2.7 ms per flush). Linux `fdatasync` on NVMe typically delivers 3–5× higher strict group-commit throughput.

---

## 2. Embedded Crash-Safe Binary WAL Engine (`cli/internal/wal`)

Pure Go stdlib, zero CGo, 20-byte binary frames protected by hardware-accelerated **CRC32C (Castagnoli)** (`CRC32CX` on ARM64 / `SSE4.2` on x86_64) with automatic torn-tail crash healing and segment rotation (`512 B` payload):

| Benchmark | Latency | Throughput | Bandwidth | Batch Factor | Allocations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkWALAppendAsyncParallel_512B` | `1,759–2,181 ns/op` | **458K–568K recs/sec** | **235–291 MB/s** | — | **`0 allocs/op`** |
| `BenchmarkWALAppendGroupCommit256Workers_512B` (strict `F_FULLFSYNC`) | `12,560–12,894 ns/op` | **77.6K–79.6K recs/sec** | **40.8 MB/s** | **250.5–254.5 recs/fsync** | **`0 allocs/op`** |

---

## 3. Hot-Path Microbenchmarks — `v0.3.0` → `v0.4.0`

| Component | Operation | `v0.3.0` | `v0.4.0` | Speedup / Alloc Drop |
| --- | --- | ---: | ---: | --- |
| `forwarder` | SSRF host guard (`isBlockedHost`, public host) | `157.7 ns` (96 B / 2 allocs) | **`12.9 ns`** (**0 B / 0 allocs**) | **12.2× faster · ZERO allocs** |
| `ingress` | Edge idempotency key extraction (JSON `evt_*`) | `936.8 ns` (376 B / 11 allocs) | **`148.7 ns`** (**16 B / 1 alloc**) | **6.3× faster · 23.5× less RAM** |
| `ingress` | AES-256-GCM durable encryption (4 KiB payload) | `4,774 ns` (858 MB/s · 8 allocs) | **`1,137–1,529 ns`** (**2.68–3.60 GB/s · 1 alloc**) | **3.1–4.2× faster · 8× fewer allocs** |
| `forwarder` | Declarative event-type + JSON dot-path filter | `2,051 ns` (1,560 B / 34 allocs) | **`824 ns`** (**0 B / 0 allocs**) | **2.5× faster · ZERO allocs** |
| `ingress` | Standard Webhooks v1 verify (`whsec_` + replay) | `883.8 ns` (848 B / 15 allocs) | **`438.4 ns`** (**0 B / 0 allocs**) | **2.0× faster · ZERO allocs** |
| `ingress` | Stripe signature verify (`t=...,v1=...` + replay) | `711.3 ns` (848 B / 13 allocs) | **`486.3 ns`** (**0 B / 0 allocs**) | **1.5× faster · ZERO allocs** |
| `ingress` | Paddle signature verify (`ts=...;h1=...` + replay) | `678.7 ns` (768 B / 13 allocs) | **`453.1 ns`** (**0 B / 0 allocs**) | **1.5× faster · ZERO allocs** |
| `ingress` | Discord asymmetric Ed25519 verify | `41.4 µs` (192 B / 4 allocs) | **`40.9–47.1 µs`** (**0 B / 0 allocs**) | **ZERO allocs** |
| `forwarder` | Outbound Standard Webhooks v1 signing | `857.5 ns` (1,536 B / 21 allocs) | **`451–639 ns`** (**128 B / 2 allocs**) | **12× less RAM · 10.5× fewer allocs** |
| `ingress` | Endpoint slug validation (`isValidSlug`) | regexp match | **`16.9 ns`** (**0 B / 0 allocs**) | **~59M ops/sec · ZERO allocs** |

---

## 4. Why HookGuard Is Fast (Architecture Notes)

1. **Zero-copy streaming HMAC & pooled keyed states:** All 12 provider verifiers feed timestamp/separator/payload slices directly into pooled `hmac.Hash` instances without copying webhook payloads or allocating `strings.Split` slices.
2. **Cached `cipher.AEAD` + buffered CSPRNG nonces:** AES-256-GCM cipher states are cached in an `atomic.Pointer` and 12-byte nonces are drawn from a pooled 4 KiB `crypto/rand` buffer (1 syscall per 341 nonces), eliminating base64 encode/decode round-trips on the durable PostgreSQL write path.
3. **Zero-allocation byte-level JSON path filter:** `forwarder/filter.go` precompiles rules once per endpoint cache load and walks nested JSON objects, arrays, numbers, booleans, and strings directly on raw `[]byte` without `json.Unmarshal` or `map[string]any`.
4. **Adaptive Group-Commit Batching (both PostgreSQL and Embedded WAL):** Isolated single requests flush with **0 ms** artificial delay; concurrent bursts automatically coalesce into a single PostgreSQL `UNNEST` multi-row `INSERT` + pipelined Redis `XADD` (or a single contiguous WAL `write` + `fsync`) — strictly **before** returning `202 Accepted`.
5. **Lock-free / `RWMutex` + Singleflight + Keep-Alive Discipline:** Endpoint metadata, fanout targets, DNS SSRF checks, and deduplication caches use read-optimized sharded locks and singleflight deduplication; outbound `forwarder` drains bounded HTTP response bodies so TCP/TLS keep-alive pools (`512` idle / `128` per host, HTTP/2 enabled) stay hot, and batches Redis `XACK` calls.

---

## Reproduce Locally

```bash
# 1. End-to-end HTTP + crypto + crash-safe WAL benchmark (takes ~6 seconds)
hookguard bench

# 2. Benchmark any live HookGuard ingress or third-party webhook receiver
hookguard bench --url http://localhost:8080/i/payments --provider stripe --secret whsec_local --concurrency 64 --duration 10s

# 3. Go microbenchmarks (ingress, forwarder, embedded WAL)
(cd ingress && go test -bench=. -benchmem -run=^$ ./...)
(cd forwarder && go test -bench=. -benchmem -run=^$ ./...)
(cd cli && go test -bench=. -benchmem -run=^$ ./internal/wal/...)
```

## Full-Stack Multi-Container Load Suite

For multi-container burst ingress, flaky downstream recovery, fanout amplification, and replay-storm load testing against PostgreSQL + Redis, see [Load Testing Guide](LOAD_TESTING.md) and run:

```bash
./scripts/load/run_scenarios.sh
./scripts/load/assert_thresholds.sh
```
