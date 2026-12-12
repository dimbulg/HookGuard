# HookGuard Hot-Path Benchmarks

Measured on Apple M2 (`darwin/arm64`), Go `1.26.0`, single-node micro-benchmarks (`go test -bench=. -benchmem -run=^$ ./...`).

## Measured Hot-Path Performance

| Component | Operation | Latency (ns/op) | Throughput / Core | Allocations |
| --- | --- | ---: | ---: | ---: |
| `ingress` | Stripe signature verification (`t=...,v1=...` + replay check) | `724 ns` | ~1.38M ops/sec | 848 B / 13 allocs |
| `ingress` | Standard Webhooks v1 verification (`whsec_` + replay check) | `871 ns` | ~1.15M ops/sec | 848 B / 15 allocs |
| `ingress` | AES-256-GCM payload encryption (4 KiB JSON) | `4,798 ns` | **853.7 MB/s** | 18.5 KB / 8 allocs |
| `ingress` | Local fallback rate limiter (per-slug + per-IP) | `102 ns` | ~9.83M ops/sec | 40 B / 2 allocs |
| `forwarder` | Outbound Standard Webhooks v1 signing (`webhook-signature`) | `876 ns` | ~1.14M ops/sec | 1,536 B / 21 allocs |
| `forwarder` | Full outbound HTTP signing header attachment | `2,336 ns` | ~428K ops/sec | 7,498 B / 44 allocs |
| `forwarder` | SSRF host guard check (public hostname) | `153 ns` | ~6.53M ops/sec | 96 B / 2 allocs |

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
