# Active-Active Multi-Node HA Clustering & Enterprise TLS

Starting in **HookGuard `v0.8.0`**, the same ~3 MB Zero-GC Rust `hookguard` binary scales smoothly from a single developer laptop (`hookguard dev --public`) to a single-node WAL server (`hookguard serve`) to an **Active-Active Multi-Node High-Availability (HA) Kubernetes cluster** — with **100% feature parity** across all 16 inbound providers, Outbound WaaS (`/o/publish`), the White-Label Embeddable Customer Portal (`/portal`), all **12 Native Event Sinks**, OpenTelemetry OTLP, Downstream Pacing, Poison Auto-Disable, and Enterprise mTLS.

---

## Architecture Overview

When `--cluster-redis` (or `HOOKGUARD_CLUSTER_REDIS`) is set, HookGuard activates its zero-dependency native RESP2 Redis Streams HA coordinator (`hookguard-core/src/cluster.rs`):

1. **Shared Durable Delivery Queue (`XADD` + `XGROUP` + `XREADGROUP` + `XACK`):**
   - Any `all` or `ingress` pod verifies provider signatures at edge speed, writes its local WAL record (if `--data` is enabled), and enqueues the delivery envelope to `hookguard:cluster:events`.
   - Every `all` or `worker` pod pulls batches via Redis Consumer Group (`hookguard-workers`), runs deliveries across any of the 12 Event Sinks (enforcing pacing, retries, circuit breakers, and auto-disable), and issues `XACK`.
2. **Automatic Dead-Pod Crash Failover (`XAUTOCLAIM`):**
   - If a Kubernetes pod receives `SIGKILL` / OOMKill mid-delivery, surviving peer pods automatically claim its idle un-acked stream messages after `--cluster-claim-idle-ms` (default `30000` ms) and finish delivery with **zero lost webhooks**.
3. **Cluster-Wide Atomic Deduplication (`SET ... NX EX`):**
   - Duplicate Stripe/GitHub/Shopify retries landing on Pod A and Pod B behind a load balancer are deduplicated globally across the entire cluster inside `ingress_dedupe_window_sec`.
4. **Live Portal & Route Table Convergence (`hookguard:cluster:routes`):**
   - Whenever a SaaS customer creates an endpoint, rotates a `whsec_` secret, toggles active status, or deletes a subscription in `/portal` (or an operator runs `SIGHUP` reload) on Pod A, the updated route revision is published to Redis and applied automatically across all sibling pods within 2 seconds.
5. **Node Discovery & Graceful Drain (`/api/cluster/nodes`):**
   - Each pod sends a 5-second heartbeat (`HSET hookguard:cluster:nodes <node_id>`) and cleanly unregisters on `SIGTERM`/`SIGINT` while draining in-flight worker deliveries and flushing OTLP spans and WAL buffers.

---

## Quick Start: 3-Node Active-Active HA Cluster

### Docker / Bare Metal

```bash
# Node 1 (Active-Active hybrid node)
hookguard serve \
  --port 8080 --ui-port 4040 \
  --cluster-redis redis://redis.internal:6379 \
  --cluster-mode all \
  --node-id hg-node-1 \
  --config hookguard.endpoints.json \
  --otlp-endpoint http://otel-collector:4318/v1/traces

# Node 2 (Active-Active hybrid node)
hookguard serve \
  --port 8081 --ui-port 4041 \
  --cluster-redis redis://redis.internal:6379 \
  --cluster-mode all \
  --node-id hg-node-2 \
  --config hookguard.endpoints.json

# Optional: Dedicated ingress-only or worker-only split
hookguard serve --cluster-redis redis://redis.internal:6379 --cluster-mode ingress --node-id hg-edge-1
hookguard serve --cluster-redis redis://redis.internal:6379 --cluster-mode worker  --node-id hg-worker-1
```

Inspect live peers at any time:

```bash
curl -s http://localhost:4040/api/cluster/nodes | jq
```

### Kubernetes (Turnkey Helm 3-Replica Rust HA Profile)

```bash
kubectl create secret generic hookguard-secrets \
  --from-literal=HOOKGUARD_CLUSTER_REDIS=redis://redis:6379 \
  --from-literal=HOOKGUARD_ENCRYPTION_KEY=$(openssl rand -hex 32) \
  --from-literal=HOOKGUARD_PUBLISH_KEY=$(openssl rand -hex 24) \
  --from-literal=HOOKGUARD_PORTAL_SECRET=$(openssl rand -hex 32) \
  --from-literal=HOOKGUARD_PORTAL_ADMIN_KEY=$(openssl rand -hex 24)

helm upgrade --install hookguard ./deploy/helm/hookguard \
  -f ./deploy/helm/hookguard/values-rust-ha.yaml
```

Or deploy declaratively with Terraform / OpenTofu using [`deploy/terraform/hookguard-ha-k8s`](../deploy/terraform/README.md).

---

## Enterprise Outbound Security: mTLS, Custom Root CA & Corporate Proxy

Enterprise targets behind internal PKI, service meshes, or egress proxies are supported natively via `rustls` + `ring` (zero OpenSSL dynamic linking issues):

| Flag | Environment Variable | Purpose |
| --- | --- | --- |
| `--ca-cert <path>` | `HOOKGUARD_CA_CERT` | Append internal enterprise Root CA PEM bundle to trusted WebPKI roots |
| `--mtls-cert <path>` | `HOOKGUARD_MTLS_CERT` | Client certificate chain PEM for Mutual TLS (mTLS) outbound delivery |
| `--mtls-key <path>` | `HOOKGUARD_MTLS_KEY` | Client private key PEM (PKCS#8 / PKCS#1 / SEC1 EC) paired with `--mtls-cert` |
| `--outbound-proxy <url>` | `HOOKGUARD_OUTBOUND_PROXY` | Route outbound HTTP/HTTPS webhook & cloud-sink traffic through a corporate egress proxy |

```bash
hookguard serve \
  --config hookguard.endpoints.json \
  --ca-cert /etc/hookguard/certs/corp-root-ca.pem \
  --mtls-cert /etc/hookguard/certs/client-cert.pem \
  --mtls-key /etc/hookguard/certs/client-key.pem \
  --outbound-proxy http://egress-proxy.corp.internal:3128
```

Prometheus `/metrics` exposes `hookguard_standalone_mtls_enabled`, `hookguard_standalone_custom_ca_certs`, `hookguard_cluster_enabled`, `hookguard_cluster_enqueued_total`, `hookguard_cluster_consumed_total`, `hookguard_cluster_xautoclaim_total`, and `hookguard_standalone_sink_deliveries_total{sink="..."}`.
