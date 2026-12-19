variable "release_name" {
  type        = string
  default     = "hookguard"
  description = "Helm release name"
}

variable "namespace" {
  type        = string
  default     = "hookguard"
  description = "Target Kubernetes namespace"
}

variable "create_namespace" {
  type        = bool
  default     = true
  description = "Create the Kubernetes namespace if it does not exist"
}

variable "secret_name" {
  type        = string
  default     = "hookguard-secrets"
  description = "Kubernetes Secret name injected into HookGuard HA pods"
}

variable "image_registry" {
  type        = string
  default     = "ghcr.io/dimbulg"
  description = "Container image registry"
}

variable "image_tag" {
  type        = string
  default     = "0.8.0"
  description = "HookGuard standalone Rust image tag"
}

variable "replicas" {
  type        = number
  default     = 3
  description = "Initial / minimum number of Active-Active Rust HA pods"
}

variable "max_replicas" {
  type        = number
  default     = 20
  description = "Maximum pods for HPA autoscaling"
}

variable "hpa_enabled" {
  type        = bool
  default     = true
  description = "Enable HorizontalPodAutoscaler"
}

variable "cluster_mode" {
  type        = string
  default     = "all"
  description = "Cluster node role: all, ingress, or worker"
}

variable "claim_idle_ms" {
  type        = number
  default     = 30000
  description = "Redis XAUTOCLAIM idle threshold (ms) for dead-pod failover"
}

variable "wal_sync_mode" {
  type        = string
  default     = "group-commit"
  description = "WAL fsync mode: group-commit, full-fsync, or async"
}

variable "workers" {
  type        = number
  default     = 64
  description = "Concurrent delivery workers per pod"
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OpenTelemetry OTLP/HTTP endpoint (e.g. http://otel-collector:4318/v1/traces)"
}

variable "cluster_redis_url" {
  type        = string
  sensitive   = true
  description = "Shared Redis URL for Active-Active HA streams, dedupe, and route sync"
}

variable "wal_encryption_key" {
  type        = string
  sensitive   = true
  description = "64-hex-char (32-byte) AES-256-GCM key for WAL at-rest encryption"
}

variable "publish_api_key" {
  type        = string
  sensitive   = true
  description = "Bearer API key protecting POST /o/publish"
}

variable "portal_secret" {
  type        = string
  sensitive   = true
  description = "HMAC-SHA256 signing secret for white-label /portal customer sessions"
}

variable "portal_admin_key" {
  type        = string
  sensitive   = true
  description = "Bearer API key protecting POST /api/portal-sessions"
}

variable "extra_secret_env" {
  type        = map(string)
  default     = {}
  sensitive   = true
  description = "Additional secret env vars (e.g. AWS_ACCESS_KEY_ID, GCP_PUBSUB_TOKEN, AZURE_SERVICEBUS_KEY)"
}
