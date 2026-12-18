# HookGuard Benchmarks & Performance Engineering

Measured on **Apple M2 (`macos/aarch64`, 8 CPUs)** comparing **`v0.4.0` (Go `net/http`)**, **`v0.5.0` (Go `fastedge`)**, and **`v0.6.0` (Zero-GC Rust `hookguard-core` + `hookguard-edge`)**. Every single number below is reproducible on your own hardware in seconds using `hookguard bench`, `hookguard bench --mode wal-fullfsync`, `hookguard bench --mode wal-async`, and `hookguard bench --chaos`.

---

## 1. End-to-End TCP HTTP/1.1 + Crypto + WAL (`hookguard bench`)

Self-contained loopback TCP benchmark (multi-reactor client + server + real Stripe `HMAC-SHA256` signature verification + replay window check + `511 B` JSON payload, **2.6 MB Zero-GC Rust binary**, **0 errors**). Before every scenario starts, `hookguard bench` runs a cryptographic sanity assertion (`valid=202`, `tampered=401`) to prove signature verification is active on every request.

```bash
hookguard bench
hookguard bench --mode wal-fullfsync
hookguard bench --mode wal-async
hookguard bench --chaos
```

### Evolution: `v0.4.0` (`net/http`) → `v0.5.0` (Go `fastedge`) → `v0.6.0` (Zero-GC Rust)

| Scenario (Apple M2 · 8 CPUs · 0 Errors) | `v0.4.0` (Go `net/http`) | `v0.5.0` (Go `fastedge`, 6.8 MB) | **`v0.6.0` (Rust Zero-GC, 2.6 MB)** | Bandwidth (`v0.6.0`) | Latency (`v0.6.0`) | WAL Batching (`v0.6.0`) | Speedup (`v0.6.0`) |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: |
| **Verified Edge (Keep-Alive, `P=1`)** | `84,289 req/s` | `151,644 req/s` | **`147,459 req/s`** | `71.86 MB/s` | **`p50=0.40ms · p99=0.59ms · p99.9=0.73ms · max=0.98ms`** | — | **Sub-1ms max · Zero GC** |
| **Verified Edge (Pipelined, `P=64`)** | `84,289 req/s` | `2,856,151 req/s` | **`3,701,021 req/s`** | **`1,803.61 MB/s`** | `p50=0.89ms · p99=6.45ms` (burst 64) | — | **43.9× vs v0.4 · +30% vs Go** |
| **CRC32C WAL (`strict fsync` before `202`)** | `19,989 req/s` | `463,247 req/s` | **`1,221,859 req/s`** | **`595.45 MB/s`** | `p50=2.94ms · p95=4.87ms` (burst 64) | **2,361.5 recs / fsync** | **61.1× vs v0.4 · 2.64× vs Go** |
| **AES-256-GCM WAL (`strict fsync` before `202`)** | — | `430,793 req/s` | **`1,364,391 req/s`** | **`664.91 MB/s`** | `p50=2.67ms · p95=4.60ms` (burst 64) | **2,322.2 recs / fsync** | **3.17× vs Go · HW AES-GCM** |
| **CRC32C WAL (`Apple F_FULLFSYNC` / `sync_all`)** | — | — | **`599,191 req/s`** | **`292.00 MB/s`** | `p50=7.55ms · p99=11.80ms · max=15.14ms` | **2,149.5 recs / fsync** | **Full SSD DRAM barrier (+29% faster than Go `fsync`)** |
| **CRC32C WAL (`async` page-cache)** | `60,780 req/s` | `736,292 req/s` | **`993,937 req/s`** | **`484.37 MB/s`** | `p50=1.23ms · p95=5.45ms` (burst 64) | `50ms` periodic sync | **16.4× vs v0.4 · +35% vs Go** |

> **Full Disclosure on macOS `fsync(2)` vs `F_FULLFSYNC`:**
> On Linux, `--sync group-commit` calls `fdatasync(2)`, which flushes written WAL frames to persistent storage without extra `mtime` metadata writes. On macOS, POSIX `fsync(2)` (the exact syscall used by Go's `os.File.Sync()` and PostgreSQL default on macOS) flushes to the NVMe drive controller (**1.22M–1.36M req/s** in `v0.6.0` vs **430K–463K req/s** in Go `v0.5.0`), whereas Apple's `fcntl(fd, F_FULLFSYNC)` (`File::sync_all`) adds a full SSD controller DRAM-cache barrier. HookGuard `v0.6.0` exposes **both** explicitly (`--sync group-commit` and `--sync full-fsync`) — and even under Apple's strictest **`F_FULLFSYNC`** barrier, HookGuard's non-blocking Rust reactor sustains **`599,191 req/s` (`292 MB/s`, `max=15.14ms`)**, outperforming Go `v0.5.0`'s standard `fsync` by **29%**.

### Live `SIGKILL` (`kill -9`) Chaos Proof (`hookguard bench --chaos`)

Spawns a real `hookguard serve` OS process backed by an **AES-256-GCM encrypted hardware-CRC32C WAL** (`--sync group-commit`), blasts 200 signed Stripe webhooks against a throttled receiver, kills the process mid-flight with `SIGKILL` (`kill -9`), restarts `hookguard serve` on the exact same WAL directory, and verifies zero lost events:

- **Accepted (`HTTP 202`):** `200 / 200`
- **Delivered before `SIGKILL`:** `12` (`188` still in-flight inside encrypted WAL at moment of `kill -9`)
- **Delivered after WAL recovery restart:** **`200 / 200` (`55 ms` recovery time — 2.38× faster than Go `v0.5.0`'s `131 ms`)**
- **Lost webhooks:** **`0`**

---

## 2. Why `v0.6.0` Rust Zero-GC Beats Go `v0.5.0` by up to 3.17×

1. **Non-Blocking Reactor-Level WAL Commits (`hookguard-edge` + `hookguard-core/src/wal.rs`):**
   Unlike synchronous thread-per-connection servers where worker goroutines/threads park on `fsync()`, HookGuard's thread-per-core `mio` (`kqueue`/`epoll`/`IOCP`) reactors **never block on disk I/O**. Each reactor parses and cryptographically verifies all ready connections on its core in a cross-connection super-batch, performs parallel hardware AES-256-GCM + Castagnoli CRC32C frame encoding on the reactor core, submits the pre-encoded buffer to the vectored `writev` + `fsync` flusher with a `CommitPermit`, and immediately services the remaining connections on that core. Zero bytes of `HTTP 202 Accepted` leave TCP until `fsync` succeeds and wakes the reactor via `mio::Waker`.
2. **Zero Garbage Collector Tail Latencies (`max = 0.98 ms` across 442,855 `P=1` requests):**
   With zero GC stop-the-world pauses, O(1) connection slabs (zero `HashMap` hashing on `kqueue`/`epoll` events), L1-stack fast-path request views (`total_reqs <= 8`), and SIMD `memchr` (`NEON`/`AVX2`) header scanning, `P=1` Keep-Alive `p99.9` drops to **`0.73 ms`** and `max` stays under **`1 ms`** (`0.98 ms`).
3. **Hardware-Assembly Cryptography (`ring`):**
   All 12 provider verifiers (`HMAC-SHA256` and asymmetric `Ed25519`) and WAL `AES-256-GCM` encryption compile to hand-tuned ARMv8 AES/SHA2 and x86-64 AES-NI/SHA-NI assembly via `ring`, making at-rest AES-256-GCM encryption effectively free under group-commit batching.
4. **2.6 MB Stripped Native Binary (`lto = "thin"`, `panic = "abort"`, `strip = "symbols"`):**
   62% smaller than the 6.8 MB Go binary while packing `serve`, `dev --public`, `bench --chaos`, `trigger`, `verify`, `export`/`apply`, 11-op filter, declarative edge payload transforms, and the embedded Obsidian Control Plane UI.

---

## 3. Go Horizontal Cluster & Embedded Go Engine Reference (`v0.5.0` Baseline)

The Go horizontal cluster services (`ingress/`, `forwarder/`, `cron/`) and Go companion CLI (`cli/`) retain all zero-allocation optimizations introduced in `v0.4.0`–`v0.5.0`:

### Go Embedded WAL & `fastedge` Benchmarks (`cli/internal/wal`, `cli/internal/fastedge`)

| Benchmark | Throughput | Bandwidth | Batch Factor | Allocations |
| --- | ---: | ---: | ---: | ---: |
| `BenchmarkFastEdge_VerifiedPipelined_P64` (TCP + Stripe HMAC-SHA256) | **2,382,040 req/s** | — | — | **`0 allocs/op`** |
| `BenchmarkFastEdge_VerifiedPipelined_WAL_GroupCommit_P64` | **537,662 req/s** | — | `2,041 recs/fsync` | **`0 allocs/op`** |
| `BenchmarkShardedWAL_Async_1Shard_Batch16_512B` | **1,220,730 recs/s** | **625.01 MB/s** | — | **`0 allocs/op`** |
| `BenchmarkShardedWAL_GroupCommit_1Shard_Batch32_512B` (strict `fsync`) | **488,936 recs/s** | **250.34 MB/s** | `2,320 recs/fsync` | **`0 allocs/op`** |
| `BenchmarkShardedWAL_EncryptedAESGCM_1Shard_Batch32_512B` | **438,621 recs/s** | **224.57 MB/s** | `2,399 recs/fsync` | **`0 allocs/op`** |

### Go Cluster Hot-Path Microbenchmarks (`ingress/` & `forwarder/`)

| Component | Operation | `v0.3.0` | `v0.5.0`–`v0.6.0` | Speedup / Alloc Drop |
| --- | --- | ---: | ---: | --- |
| `forwarder` | SSRF host guard (`isBlockedHost`, public host) | `157.7 ns` (96 B / 2 allocs) | **`12.9 ns`** (**0 B / 0 allocs**) | **12.2× faster · ZERO allocs** |
| `ingress` | Edge idempotency key extraction (JSON `evt_*`) | `936.8 ns` (376 B / 11 allocs) | **`148.7 ns`** (**16 B / 1 alloc**) | **6.3× faster · 23.5× less RAM** |
| `ingress` | AES-256-GCM durable encryption (4 KiB payload) | `4,774 ns` (858 MB/s · 8 allocs) | **`1,137–1,529 ns`** (**2.68–3.60 GB/s · 1 alloc**) | **3.1–4.2× faster · 8× fewer allocs** |
| `forwarder` | Declarative 11-op event-type + JSON dot-path filter | `2,051 ns` (1,560 B / 34 allocs) | **`824 ns`** (**0 B / 0 allocs**) | **2.5× faster · ZERO allocs** |
| `ingress` | Standard Webhooks v1 / Paddle / Stripe verify | `678–884 ns` (13–15 allocs) | **`438–486 ns`** (**0 B / 0 allocs**) | **1.5–2.0× faster · ZERO allocs** |
| `ingress` | Discord asymmetric Ed25519 verify | `41.4 µs` (192 B / 4 allocs) | **`40.9–47.1 µs`** (**0 B / 0 allocs**) | **ZERO allocs** |
| `ingress` | Endpoint slug validation (`isValidSlug`) | regexp match | **`16.9 ns`** (**0 B / 0 allocs**) | **~59M ops/sec · ZERO allocs** |

---

## 4. Reproducing Everything Locally

```bash
# 1. Install or build the 2.6 MB Zero-GC Rust flagship binary
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh
# Or build from source: (cd rust && cargo build --release --bin hookguard)

# 2. Run all 4 default scenarios (Keep-Alive P=1, Pipelined P=64, strict fsync WAL, AES-256-GCM fsync WAL)
hookguard bench --duration 3s

# 3. Benchmark Apple F_FULLFSYNC / sync_all and async page-cache WAL modes
hookguard bench --mode wal-fullfsync --duration 2s
hookguard bench --mode wal-async --duration 3s

# 4. Run the live SIGKILL (kill -9) crash-recovery zero-loss proof
hookguard bench --chaos

# 5. Run Go cluster microbenchmarks
(cd ingress && go test -run=^$ -bench='Benchmark(Verify|DurableEncrypt|ExtractIdempotency|Slug)' -benchmem ./...)
(cd forwarder && go test -run=^$ -bench='Benchmark(SSRF|Filter|OutboundSign)' -benchmem ./...)
```
