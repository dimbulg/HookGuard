terraform {
  required_version = ">= 1.5.0"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = ">= 2.12.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = ">= 2.25.0"
    }
  }
}

resource "kubernetes_namespace" "hookguard" {
  count = var.create_namespace ? 1 : 0
  metadata {
    name = var.namespace
  }
}

resource "kubernetes_secret" "hookguard_secrets" {
  metadata {
    name      = var.secret_name
    namespace = var.namespace
  }

  data = merge(
    {
      HOOKGUARD_CLUSTER_REDIS    = var.cluster_redis_url
      HOOKGUARD_ENCRYPTION_KEY   = var.wal_encryption_key
      HOOKGUARD_PUBLISH_KEY      = var.publish_api_key
      HOOKGUARD_PORTAL_SECRET    = var.portal_secret
      HOOKGUARD_PORTAL_ADMIN_KEY = var.portal_admin_key
    },
    var.extra_secret_env
  )

  depends_on = [kubernetes_namespace.hookguard]
}

resource "helm_release" "hookguard_ha" {
  name       = var.release_name
  namespace  = var.namespace
  chart      = "${path.module}/../../helm/hookguard"
  wait       = true
  atomic     = true
  timeout    = 300

  values = [
    yamlencode({
      image = {
        registry = var.image_registry
        tag      = var.image_tag
      }
      existingSecret = kubernetes_secret.hookguard_secrets.metadata[0].name
      rustHaCluster = {
        enabled      = true
        replicas     = var.replicas
        clusterMode  = var.cluster_mode
        claimIdleMs  = tostring(var.claim_idle_ms)
        walSyncMode  = var.wal_sync_mode
        workers      = tostring(var.workers)
        otlpEndpoint = var.otlp_endpoint
        autoscaling = {
          enabled                        = var.hpa_enabled
          minReplicas                    = var.replicas
          maxReplicas                    = var.max_replicas
          targetCPUUtilizationPercentage = 70
        }
        podDisruptionBudget = {
          enabled      = true
          minAvailable = 1
        }
      }
      ingressService = {
        replicas    = 0
        autoscaling = { enabled = false }
      }
      forwarder = {
        replicas    = 0
        autoscaling = { enabled = false }
      }
      management = {
        replicas = 0
      }
      cron = {
        enabled = false
      }
    })
  ]

  depends_on = [kubernetes_secret.hookguard_secrets]
}
