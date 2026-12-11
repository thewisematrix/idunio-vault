data "google_project_service_account" "gcs" {
  project = var.project_id
}

resource "google_project_iam_custom_role" "vault_backup_writer" {
  project     = var.project_id
  role_id     = "${replace(var.name, "-", "_")}_backup_writer"
  title       = "Idunio Vault backup writer"
  description = "Read, create, update, list and delete the live objects of the vault backup prefix. Cannot change bucket settings or IAM and cannot delete versions."

  permissions = [
    "storage.objects.create",
    "storage.objects.delete",
    "storage.objects.get",
    "storage.objects.list",
    "storage.objects.update",
  ]

  stage = "GA"
}

resource "time_sleep" "wait_for_vault_backup_writer_role" {
  create_duration = "30s"

  depends_on = [google_project_iam_custom_role.vault_backup_writer]
}

resource "google_service_account" "vault" {
  account_id   = var.name
  display_name = "Idunio Vault instance"
}

resource "google_storage_bucket_iam_member" "vault" {
  bucket = google_storage_bucket.backup.name
  role   = "projects/${var.project_id}/roles/${google_project_iam_custom_role.vault_backup_writer.role_id}"
  member = "serviceAccount:${google_service_account.vault.email}"

  dynamic "condition" {
    for_each = local.backup_prefix == "" ? [] : [1]

    content {
      title       = "idunio_vault_backup_prefix"
      description = "Only the objects under the vault backup prefix"
      expression  = "(resource.type == \"storage.googleapis.com/Object\" && resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.backup.name}/objects/${local.backup_prefix}\")) || resource.type == \"storage.googleapis.com/Bucket\""
    }
  }

  depends_on = [time_sleep.wait_for_vault_backup_writer_role]
}

resource "google_kms_crypto_key_iam_member" "vault" {
  count = var.backup_kms_key == null ? 0 : 1

  crypto_key_id = var.backup_kms_key
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_service_account.vault.email}"
}

resource "google_kms_crypto_key_iam_member" "gcs" {
  count = var.backup_kms_key == null ? 0 : 1

  crypto_key_id = var.backup_kms_key
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_project_service_account.gcs.email}"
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
  for_each = local.provided_tls ? toset([var.tls_certificate_secret_name, var.tls_private_key_secret_name]) : toset([])

  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.vault.email}"
}
