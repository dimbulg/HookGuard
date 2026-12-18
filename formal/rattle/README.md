# Formal Verification Specifications (Anthropic Rattle / AnTT Contracts)

This directory contains formal specification modules expressing HookGuard's three most critical security and durability invariants using **`requires` / `ensures` pre/post-condition contracts** inspired by [Anthropic Rattle (`anthropics/rattle`)](https://github.com/anthropics/rattle) / AnTT refinement types.

> **Production Engineering Note:** Anthropic Rattle is an unmaintained x86-64 Linux research preview whose own README explicitly warns against using it on production or untrusted network traffic. HookGuard therefore compiles all production edge, cryptographic, WAL, and CLI binaries with **audited Zero-GC Rust** ([rust/crates/hookguard-core](../../rust/crates/hookguard-core/)) and keeps these Rattle contracts as auditable, human- and theorem-prover-readable formal specifications of the exact invariants enforced in runtime code.

## Specification Modules

| Spec File | Production Implementation | Invariant Formally Specified |
| --- | --- | --- |
| [`ssrf_guard.rt`](./ssrf_guard.rt) | `rust/crates/hookguard-core/src/ssrf.rs` & `forwarder/perf_fast.go` | Every private, loopback, link-local, CGNAT, cloud-metadata (`169.254.169.254`), and reserved IPv4 range is unconditionally rejected before socket connect (`is_blocked_ipv4(ip) == false ==> is_public_routable_ipv4(ip)`). |
| [`wal_frame.rt`](./wal_frame.rt) | `rust/crates/hookguard-core/src/wal.rs` & `cli/internal/wal/wal.go` | Binary 20-byte WAL frame header layout (`"HG"` magic, format version `1 | 2`, record type `1..=5`, payload bound `<= 16 MiB`), Castagnoli CRC32C coverage, and safe torn-tail truncation bounds after `SIGKILL`. |
| [`stripe_sig.rt`](./stripe_sig.rt) | `rust/crates/hookguard-core/src/crypto.rs` & `ingress/providers.go` | Replay-window enforcement (`|now_unix - ts| <= tolerance_sec`), constant-time 32-byte digest comparison with zero early-exit branching, and multi-`v1` key-rotation acceptance semantics. |

## Design Philosophy

1. **Zero-GC Rust for execution, formal contracts for invariants:** Production binaries must run everywhere (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`) with battle-tested hardware crypto (`ring`) and non-blocking OS reactors (`mio`).
2. **Every contract mirrors a runtime unit test:** Every `requires` / `ensures` property in `formal/rattle/*.rt` has a corresponding executable test in `rust/crates/hookguard-core/src/` verified in CI on every commit.
