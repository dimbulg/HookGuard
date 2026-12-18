# HookGuard Benchmarks & Performance Engineering

Measured on **Apple M2 (`darwin/arm64`, 8 CPUs, Go `1.26.0`)**. Every single number below is reproducible on your own hardware in seconds using `hookguard bench`, `hookguard bench --chaos`, or `go test -bench=. -benchmem`.

---

## 1. End-to-End TCP HTTP/1.1 + Crypto + WAL (`hookguard bench`)

Self-contained loopback TCP benchmark (client + server + real Stripe `HMAC-SHA256` signature verification + replay window check + `511 B` JSON payload, **6.8 MB zero-dependency Go binary**, **0 errors**). Before every scenario starts, `hookguard bench` runs a cryptographic sanity assertion (`valid=202`, `tampered=401`) to guarantee signature verification is active on every request.

```bash
hookguard bench
hookguard bench --mode wal-async
hookguard bench --chaos
```

### Evolution: `v0.4.0` (`net/http`) → `v0.5.0` (`fastedge` + Batched Group-Commit WAL)

| Scenario | `v0.4.0` (`net/http`) | `v0.5.0` (`fastedge`) | Bandwidth | Latency | WAL Batching | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Verified Edge (Keep-Alive, `P=1`)** | `84,289 req/s` | **151,644 req/s** | `73.90 MB/s` | `p50=0.39ms` · `p99=1.22ms` | — | **1.8× faster** |
| **Verified Edge (Pipelined, `P=64`)** | `84,289 req/s` | **2,856,151 req/s** | **`1,391.88 MB/s`** | `p50=1.14ms` · `p99=6.03ms` (burst 64) | — | **33.9× faster** |
| **Verified Edge + CRC32C WAL (`async` page-cache)** | `60,780 req/s` | **736,292 req/s** | **`358.82 MB/s`** | `p50=1.74ms` (burst 64) | `50ms` periodic sync | **12.1× faster** |
| **Verified Edge + CRC32C WAL (`strict fsync` before `202`)** | `19,989 req/s` | **463,247 req/s** | **`225.75 MB/s`** | `p50=8.92ms` · `p99=13.08ms` (burst 64) | **1,797.6 recs / fsync** | **23.2× faster** |
| **Verified Edge + AES-256-GCM WAL (`strict fsync` before `202`)** | — | **430,793 req/s** | **`209.94 MB/s`** | `p50=9.27ms` · `p99=14.78ms` (burst 64) | **1,781.8 recs / fsync** | **Only 7.0% crypto overhead** |

### Live `SIGKILL` (`kill -9`) Chaos Proof (`hookguard bench --chaos`)

Spawns a real `hookguard serve` OS process backed by an AES-256-GCM encrypted hardware-CRC32C WAL (`--sync group-commit`), blasts 200 signed Stripe webhooks against a throttled receiver, kills the process mid-flight with `syscall.SIGKILL`, restarts `hookguard serve` on the same WAL directory, and verifies zero lost events:

- **Accepted (`HTTP 202`):** `200 / 200`
- **Delivered before `SIGKILL`:** `40` (`160` still in-flight inside encrypted WAL at moment of `kill -9`)
- **Delivered after WAL recovery restart:** **`200 / 200` (`131 ms` recovery time)**
- **Lost webhooks:** **`0`**

---

## 2. Embedded Crash-Safe Binary WAL Engine (`cli/internal/wal`)

Pure Go stdlib, zero CGo, 20-byte binary frames protected by hardware-accelerated **CRC32C (Castagnoli)** (`CRC32CX` on ARM64 / `SSE4.2` on x86_64) + optional **AES-256-GCM** frame encryption, crash-recovery state machine (`RecordEvent` / `RecordDelivered` / `RecordFiltered` / `RecordDLQ`), automatic torn-tail crash healing, and segment rotation (`512 B` frames):

| Benchmark | Throughput | Bandwidth | Batch Factor | Allocations |
| --- | ---: | ---: | ---: | ---: |
| `BenchmarkShardedWAL_Async_1Shard_Batch16_512B` | **1,220,730 recs/s** | **625.01 MB/s** | — | **`0 allocs/op`** |
| `BenchmarkShardedWAL_GroupCommit_1Shard_Batch32_512B` (strict `fsync`) | **488,936 recs/s** | **250.34 MB/s** | **2,320 recs / fsync** | **`0 allocs/op`** |
| `BenchmarkShardedWAL_EncryptedAESGCM_1Shard_Batch32_512B` (strict `fsync` + AES-256-GCM) | **438,621 recs/s** | **224.57 MB/s** | **2,399 recs / fsync** | **`0 allocs/op`** |
| `BenchmarkShardedWAL_GroupCommit_1Shard_Batch16_512B` (strict `fsync`) | **323,483 recs/s** | **165.62 MB/s** | **1,243 recs / fsync** | **`0 allocs/op`** |

> Engineering note on WAL sharding physics: on single-NVMe filesystems (such as Apple APFS or a single-disk ext4 volume), `fsync` barriers serialize on the filesystem journal lock. Empirical benchmarking proved that 1 unified group-commit lane (`2,320 recs/fsync`, `489K recs/s`) outperforms 8 concurrent fsync lanes (`109K recs/s`) by **4.5×** on single-disk storage. `OpenSharded` therefore defaults to 1 unified lane for `SyncGroupCommit` and multi-lane sharding for `SyncAsync`, while honoring explicit `--shards N` (`1..32`) for striped / multi-NVMe deployments.

---

## 3. Zero-Allocation `fastedge` HTTP/1.1 TCP Engine (`cli/internal/fastedge`)

| Benchmark (`go test -bench=BenchmarkFastEdge -benchmem`) | Throughput | Allocations |
| --- | ---: | ---: |
| `BenchmarkFastEdge_VerifiedPipelined_P64` (TCP + Stripe HMAC-SHA256) | **2,382,040 req/s** | **`0 allocs/op`** |
| `BenchmarkFastEdge_VerifiedPipelined_P32` (TCP + Stripe HMAC-SHA256) | **1,714,796 req/s** | **`0 allocs/op`** |
| `BenchmarkFastEdge_VerifiedPipelined_WAL_GroupCommit_P64` (TCP + HMAC + `fsync` before `202`) | **537,662 req/s** (`2,041 recs/fsync`) | **`0 allocs/op`** |
| `BenchmarkFastEdge_VerifiedKeepAlive_P1` (TCP + Stripe HMAC-SHA256) | **98,404 req/s** (`93%` kernel syscall bound) | **`0 allocs/op`** |

---

## 4. Hot-Path Microbenchmarks — `v0.3.0` → `v0.5.0`

| Component | Operation | `v0.3.0` | `v0.5.0` | Speedup / Alloc Drop |
| --- | --- | ---: | ---: | --- |
| `forwarder` | SSRF host guard (`isBlockedHost`, public host) | `157.7 ns` (96 B / 2 allocs) | **`12.9 ns`** (**0 B / 0 allocs**) | **12.2× faster · ZERO allocs** |
| `ingress` | Edge idempotency key extraction (JSON `evt_*`) | `936.8 ns` (376 B / 11 allocs) | **`148.7 ns`** (**16 B / 1 alloc**) | **6.3× faster · 23.5× less RAM** |
| `ingress` | AES-256-GCM durable encryption (4 KiB payload) | `4,774 ns` (858 MB/s · 8 allocs) | **`1,137–1,529 ns`** (**2.68–3.60 GB/s · 1 alloc**) | **3.1–4.2× faster · 8× fewer allocs** |
| `forwarder` | Declarative 11-op event-type + JSON dot-path filter | `2,051 ns` (1,560 B / 34 allocs) | **`824 ns`** (**0 B / 0 allocs**) | **2.5× faster · ZERO allocs** |
| `ingress` | Standard Webhooks v1 verify (`whsec_` + replay) | `883.8 ns` (848 B / 15 allocs) | **`438.4 ns`** (**0 B / 0 allocs**) | **2.0× faster · ZERO allocs** |
| `ingress` | Stripe signature verify (`t=...,v1=...` + replay) | `711.3 ns` (848 B / 13 allocs) | **`486.3 ns`** (**0 B / 0 allocs**) | **1.5× faster · ZERO allocs** |
| `ingress` | Paddle signature verify (`ts=...;h1=...` + replay) | `678.7 ns` (768 B / 13 allocs) | **`453.1 ns`** (**0 B / 0 allocs**) | **1.5× faster · ZERO allocs** |
| `ingress` | Discord asymmetric Ed25519 verify | `41.4 µs` (192 B / 4 allocs) | **`40.9–47.1 µs`** (**0 B / 0 allocs**) | **ZERO allocs** |
| `forwarder` | Outbound Standard Webhooks v1 signing | `857.5 ns` (1,536 B / 21 allocs) | **`451–639 ns`** (**128 B / 2 allocs**) | **12× less RAM · 10.5× fewer allocs** |
| `ingress` | Endpoint slug validation (`isValidSlug`) | regexp match | **`16.9 ns`** (**0 B / 0 allocs**) | **~59M ops/sec · ZERO allocs** |

---

## 5. Why HookGuard Is Fast (Architecture Notes)

1. **Zero-Allocation `fastedge` HTTP/1.1 Engine (`cli/internal/fastedge`):** Replaces `net/http`'s per-request `http.Request` / `http.Header` / `textproto.Reader` heap allocations (~45 allocs/req) with pooled per-connection 128 KiB read/write buffers, flat byte arenas, `TCP_NODELAY`, once-per-second deadline updates, full chunked & `Expect: 100-continue` support, and automatic HTTP/1.1 pipelined batching — spending **< 1% of CPU** in application code.
2. **Pipelined Group-Commit WAL (`cli/internal/wal`):** Coalesces pipelined bursts (`AppendBatch`) and concurrent connections into a single contiguous `write()` + `f.Sync()` (~1,800–2,400 hardware-CRC32C frames per fsync), returning HTTP `202` **strictly after** stable storage commit. Optional AES-256-GCM frame encryption amortizes CSPRNG syscalls across a 4 KiB nonce pool (1 syscall per 341 frames) for just ~7% overhead.
3. **Zero-Copy Streaming Cryptography (`cli/internal/signing/fast.go` & `ingress/providers.go`):** All 12 provider verifiers read raw header byte views directly into pooled keyed `hmac.Hash` states with stack-allocated hex/base64 decoding and **0 heap allocations**.
4. **Zero-Allocation Byte-Level JSON Path Filter (`forwarder/filter.go` & `cli/internal/devserver/filter.go`):** Precompiles all 11 filter operators once per route and walks nested objects/arrays directly on raw `[]byte` without `json.Unmarshal`.
5. **Adaptive PostgreSQL `UNNEST` + Redis Pipelined `XADD` Batcher (`ingress/batcher.go`):** Applies the exact same zero-delay-on-idle, adaptive group-commit batching principle to horizontal PostgreSQL + Redis Streams deployments.

---

## Reproduce Locally

```bash
# 1. End-to-end TCP HTTP/1.1 + Stripe crypto + strict fsync WAL + AES-256-GCM WAL benchmark
hookguard bench

# 2. Live SIGKILL (kill -9) mid-flight crash-recovery zero-loss proof
hookguard bench --chaos

# 3. Benchmark any live HookGuard ingress or third-party webhook receiver
hookguard bench --url http://localhost:8080/i/payments --provider stripe --secret your_secret --concurrency 64 --duration 10s

# 4. Go microbenchmarks (fastedge, embedded WAL, ingress, forwarder)
(cd cli && go test -bench=. -benchmem -run=^$ ./internal/fastedge/... ./internal/wal/...)
(cd ingress && go test -bench=. -benchmem -run=^$ ./...)
(cd forwarder && go test -bench=. -benchmem -run=^$ ./...)
```

## Full-Stack Multi-Container Load Suite

For multi-container burst ingress, flaky downstream recovery, fanout amplification, and replay-storm load testing against PostgreSQL + Redis, see [Load Testing Guide](LOAD_TESTING.md) and run:

```bash
./scripts/load/run_scenarios.sh
./scripts/load/assert_thresholds.sh
```
