output "ingress_service_url" {
  description = "In-cluster ingress and outbound publish URL"
  value       = "http://${var.release_name}-hookguard-rust-ha.${var.namespace}.svc.cluster.local:8080"
}

output "control_plane_service_url" {
  description = "In-cluster control plane, white-label portal, and Prometheus metrics URL"
  value       = "http://${var.release_name}-hookguard-rust-ha.${var.namespace}.svc.cluster.local:4040"
}

output "helm_release_status" {
  description = "Helm release status"
  value       = helm_release.hookguard_ha.status
}
