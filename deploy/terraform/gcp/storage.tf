resource "google_storage_bucket" "backup" {
  name                        = var.backup_bucket_name
  location                    = var.bucket_location
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  soft_delete_policy {
    retention_duration_seconds = var.soft_delete_retention_days * 86400
  }

  dynamic "encryption" {
    for_each = var.backup_kms_key == null ? [] : [1]

    content {
      default_kms_key_name = var.backup_kms_key
    }
  }

  lifecycle_rule {
    action {
      type = "AbortIncompleteMultipartUpload"
    }
    condition {
      age = 7
    }
  }

  lifecycle_rule {
    action {
      type = "DeleteObject"
    }
    condition {
      age       = var.noncurrent_version_expiration_days
      with_state = ["ARCHIVED"]
    }
  }
}
