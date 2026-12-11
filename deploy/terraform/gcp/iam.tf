resource "google_service_account" "vault" {
  account_id   = var.name
  display_name = "Idunio Vault instance"
}

resource "google_storage_bucket_iam_member" "vault" {
  bucket = google_storage_bucket.backup.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.vault.email}"
}

resource "google_kms_crypto_key_iam_member" "vault" {
  count = var.backup_kms_key == null ? 0 : 1

  crypto_key_id = var.backup_kms_key
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_service_account.vault.email}"
}

resource "google_secret_manager_secret_iam_member" "master_keys" {
  project   = var.project_id
  secret_id = var.master_keys_secret_name
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.vault.email}"
}

resource "google_secret_manager_secret_iam_member" "access_tokens" {
  project   = var.project_id
  secret_id = var.access_tokens_secret_name
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.vault.email}"
}

resource "google_secret_manager_secret_iam_member" "tls" {
  for_each = local.tls_enabled ? toset([var.tls_certificate_secret_name, var.tls_private_key_secret_name]) : toset([])

  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.vault.email}"
}
