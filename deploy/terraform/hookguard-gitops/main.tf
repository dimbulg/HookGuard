terraform {
  required_version = ">= 1.5.0"
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = ">= 2.4.0"
    }
  }
}

variable "output_manifest_path" {
  type        = string
  default     = "hookguard.endpoints.json"
  description = "Path where the declarative GitOps manifest will be rendered"
}

variable "endpoints" {
  type = list(object({
    slug                  = string
    target_url            = string
    fanout_target_urls    = optional(list(string), [])
    is_active             = optional(bool, true)
    ingress_provider      = optional(string, "generic")
    ingress_hmac_secret   = optional(string, "")
    outbound_signing_secret = optional(string, "")
    tenant_id             = optional(string, "")
    direction             = optional(string, "inbound")
    delivery_rate_per_sec = optional(number, 0)
    max_in_flight         = optional(number, 0)
    auto_disable_after    = optional(number, 0)
    delivery_timeout_ms   = optional(number, 5000)
  }))
  description = "Declarative HookGuard inbound and outbound route definitions"
}

locals {
  manifest = {
    version   = "0.8.0"
    endpoints = var.endpoints
  }
}

resource "local_file" "hookguard_manifest" {
  filename        = var.output_manifest_path
  content         = jsonencode(local.manifest)
  file_permission = "0600"
}

output "manifest_path" {
  value       = local_file.hookguard_manifest.filename
  description = "Path to rendered GitOps manifest (apply via `hookguard apply` or `hookguard serve --config`)"
}

output "manifest_sha256" {
  value       = local_file.hookguard_manifest.content_sha256
  description = "SHA-256 digest of the rendered manifest for rollouts and SIGHUP triggers"
}
