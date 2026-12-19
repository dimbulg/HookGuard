# HookGuard Terraform / OpenTofu Modules

Manage HookGuard infrastructure and webhook routes declaratively with **Terraform >= 1.5** or **OpenTofu**:

## 1. Active-Active Zero-GC Rust HA Cluster on Kubernetes (`hookguard-ha-k8s`)

Deploys a 3-node (autoscaling up to 20) Active-Active Zero-GC Rust HA cluster backed by Redis Streams (`XREADGROUP` + `XAUTOCLAIM` dead-pod failover), `PodDisruptionBudget`, Prometheus `/metrics`, OpenTelemetry OTLP, Embeddable Customer Portal, Outbound WaaS, and all 12 Event Sinks.

```hcl
module "hookguard_ha" {
  source = "git::https://github.com/dimbulg/HookGuard.git//deploy/terraform/hookguard-ha-k8s?ref=v0.8.0"

  namespace          = "hookguard"
  replicas           = 3
  cluster_redis_url  = var.redis_url
  wal_encryption_key = var.wal_encryption_key
  publish_api_key    = var.publish_api_key
  portal_secret      = var.portal_secret
  portal_admin_key   = var.portal_admin_key
  otlp_endpoint      = "http://otel-collector.monitoring:4318/v1/traces"
}
```

## 2. Declarative Webhook Routes GitOps (`hookguard-gitops`)

Render and sync HookGuard inbound routes, outbound tenant subscriptions, 12 Event Sinks, 11-op filters, edge transforms, pacing, and auto-disable policies directly from HCL via `hookguard apply` (or mounted into Kubernetes ConfigMaps for `SIGHUP` zero-downtime hot reload).

```hcl
module "hookguard_routes" {
  source = "git::https://github.com/dimbulg/HookGuard.git//deploy/terraform/hookguard-gitops?ref=v0.8.0"

  output_manifest_path = "${path.module}/hookguard.endpoints.json"
  endpoints = [
    {
      slug                 = "stripe-prod"
      ingress_provider     = "stripe"
      ingress_hmac_secret  = "$${STRIPE_WEBHOOK_SECRET}"
      target_url           = "kafka://redpanda:9092/billing.stripe"
      fanout_target_urls   = ["https://api.acme.internal/billing/hooks"]
      delivery_rate_per_sec = 200
      max_in_flight        = 16
    }
  ]
}
```
