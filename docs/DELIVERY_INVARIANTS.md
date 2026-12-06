# HookGuard Delivery Invariants

This document is the source-of-truth for ingress -> queue -> forwarder -> retry -> DLQ -> replay behavior.

## End-to-end Flow
1. `ingress` accepts `POST /i/{slug}` and validates endpoint admission policies (active endpoint, optional HMAC, optional IP allowlist, optional content-type allowlist).
2. Event is persisted to Postgres first (`events`, optional `event_payloads` partition storage).
3. Compact envelope (`event_id`, `delivery_id`, metadata) is pushed to Redis Stream `events_queue`.
4. `forwarder` consumes `events_queue`, resolves payload+target, attempts delivery, and updates `deliveries` state.
5. Retryable failures are moved to `PENDING_RETRY` and scheduled in `deliveries_retry_zset`.
6. Retry worker claims due retries, forwards again, and either succeeds or moves to terminal `FAILED` + DLQ.
7. Replay (`/api/v1/deliveries/{id}/replay` or bulk replay) writes a new queued event and reuses the same forwarder/retry path.

## Durable Points and ACK Semantics

### Ingress durability point
- `accepted` means both conditions are satisfied:
  1. Event persisted in Postgres.
  2. Envelope enqueue attempt to `events_queue` succeeded.
- If DB persistence succeeds but queue publish fails, ingress recovery worker re-enqueues the orphaned event.

### Forwarder ACK point
- Stream message is ACKed only after processing reaches a stable terminal/intermediate state:
  - `SUCCESS` recorded,
  - or retry scheduling persisted,
  - or strict DLQ-first terminal invalid handling succeeded.
- If DLQ write fails for terminal-invalid message, message is intentionally left unacked to avoid silent loss.

### Retry claim point
- Retry attempt is claim-based (`RETRY_IN_PROGRESS` + lease id).
- Lease-protected transitions prevent duplicate workers from committing conflicting final states.

## Duplicate Handling
- Duplicate stream deliveries are expected under Redis consumer-group semantics.
- Idempotency is enforced by deterministic delivery/event IDs and state transitions guarded by status + lease checks.
- Failed ACKs are cached to avoid hot-loop reprocessing storms.

## Retry and DLQ Invariants
- Retry attempts are bounded by `FORWARDER_MAX_RETRIES`.
- Backoff uses base delay + jitter.
- Non-claimable retries (inactive endpoint) are deferred with dedicated requeue delay.
- Terminal failures emit DLQ entries with machine-readable reason.

## Replay Invariants
- Replay is queue-first only (never direct target fetch from management API).
- Replay traffic is controlled by admission checks (rate + backlog guard).
- Replay records preserve `is_manual=true` across retry chain.
- Replay is rejected when payload retention/integrity checks fail.

## Safety Invariants for Payload/Headers
- Secrets are encrypted at rest when encryption key is configured.
- UI/event APIs redact sensitive headers by name patterns.
- Non-UTF8/binary payload preview is represented safely (base64).
- Full payload download is explicit, tenant-scoped, and permission-gated.

## Operational Invariants
- Readiness probes must reflect dependency reachability (`ingress`, `forwarder`, `management`).
- Queue lag/pending/retry depth/DLQ depth are primary SLO signals.
- Stream trimming must only remove ACK-safe ranges.
