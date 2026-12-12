# HookGuard Hot-Path Benchmarks

Measured on Apple M2 (`darwin/arm64`), Go `1.26.0`, single-node micro-benchmarks (`go test -bench=. -benchmem -run=^$ ./...`).

## Measured Hot-Path Performance

| Component | Operation | Latency (ns/op) | Throughput / Core | Allocations |
| --- | --- | ---: | ---: | ---: |
| `ingress` | Stripe signature verification (`t=...,v1=...` + replay check) | `682 ns` | ~1.47M ops/sec | 848 B / 13 allocs |
| `ingress` | Paddle signature verification (`ts=...;h1=...` + replay check) | `688 ns` | ~1.45M ops/sec | 768 B / 13 allocs |
| `ingress` | Standard Webhooks v1 verification (`whsec_` + replay check) | `880 ns` | ~1.14M ops/sec | 848 B / 15 allocs |
| `ingress` | Discord asymmetric Ed25519 verification (`crypto/ed25519` + replay) | `42,327 ns` | ~23.6K ops/sec | 192 B / 4 allocs |
| `ingress` | Edge idempotency key extraction (JSON `evt_*`) | `922 ns` | ~1.08M ops/sec | 376 B / 11 allocs |
| `ingress` | AES-256-GCM payload encryption (4 KiB JSON) | `4,782 ns` | **856.6 MB/s** | 18.5 KB / 8 allocs |
| `ingress` | Local fallback rate limiter (per-slug + per-IP) | `95 ns` | ~10.5M ops/sec | 40 B / 2 allocs |
| `forwarder` | Outbound Standard Webhooks v1 signing (`webhook-signature`) | `874 ns` | ~1.14M ops/sec | 1,536 B / 21 allocs |
| `forwarder` | Full outbound HTTP signing header attachment | `2,338 ns` | ~428K ops/sec | 7,498 B / 44 allocs |
| `forwarder` | Declarative event-type + JSON-path filter evaluation | `2,162 ns` | ~463K ops/sec | 1,560 B / 34 allocs |
| `forwarder` | SSRF host guard check (public hostname) | `159 ns` | ~6.31M ops/sec | 96 B / 2 allocs |

## Reproduce Locally

```bash
(cd ingress && go test -bench=. -benchmem -run=^$ ./...)
(cd forwarder && go test -bench=. -benchmem -run=^$ ./...)
```

## Full-Stack End-to-End Load Suite

For multi-container burst ingress, flaky downstream recovery, fanout amplification, and replay-storm load testing against PostgreSQL + Redis, see [Load Testing Guide](LOAD_TESTING.md) and run:

```bash
./scripts/load/run_scenarios.sh
./scripts/load/assert_thresholds.sh
```
