output "instance_name" {
  description = "Name of the Compute Engine instance."
  value       = google_compute_instance.vault.name
}

output "instance_internal_ip" {
  description = "Internal IP of the instance. The vault listens on port 8080."
  value       = google_compute_instance.vault.network_interface[0].network_ip
}

output "instance_nat_ip" {
  description = "External IP of the instance, empty when assign_public_ip is false."
  value       = try(google_compute_instance.vault.network_interface[0].access_config[0].nat_ip, "")
}

output "vault_endpoint" {
  description = "Base URL of the vault: http or https depending on the TLS secrets, followed by the internal IP and port 8080."
  value       = "${local.tls_enabled ? "https" : "http"}://${google_compute_instance.vault.network_interface[0].network_ip}:8080"
}

output "backup_bucket_name" {
  description = "Name of the GCS bucket that receives the backups."
  value       = google_storage_bucket.backup.name
}

output "backup_bucket_url" {
  description = "URL of the GCS bucket that receives the backups."
  value       = google_storage_bucket.backup.url
}

output "backup_url" {
  description = "Value of VAULT_BACKUP_URL the instance uses."
  value       = local.backup_url
}

output "service_account_email" {
  description = "Email of the service account the instance uses to read the secrets and write the backups."
  value       = google_service_account.vault.email
}
