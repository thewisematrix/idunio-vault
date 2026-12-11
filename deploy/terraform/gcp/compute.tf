locals {
  startup_script = templatefile("${path.module}/user-data.tftpl", {
    fetch_secrets_script   = file("${path.module}/scripts/fetch-secrets.sh")
    mount_data_disk_script = file("${path.module}/scripts/mount-data-disk.sh")
    generate_tls_script    = file("${path.module}/scripts/generate-tls.sh")
    systemd_unit           = templatefile("${path.module}/idunio-vault.service.tftpl", {
      image                         = var.image
      data_disk_attached            = local.data_disk_attached
      generated_tls                 = local.generated_tls
      master_keys_secret_id         = local.secret_ids.master_keys
      access_tokens_secret_id       = local.secret_ids.access_tokens
      access_token_scopes           = var.access_token_scopes
      tls_certificate_secret_id     = local.secret_ids.tls_certificate
      tls_private_key_secret_id     = local.secret_ids.tls_private_key
      tls_subject_alternative_names = join(" ", var.tls_subject_alternative_names)
      backup_url                    = local.backup_url
      rate_limit_per_second         = var.rate_limit_per_second
      access_log_retention_days     = var.access_log_retention_days
      backup_request_timeout        = var.backup_request_timeout
      container_memory_limit        = var.container_memory_limit
    })
    data_disk_device = local.data_disk_attached ? "/dev/disk/by-id/google-${var.name}-data" : ""
  })
}

resource "google_compute_disk" "data" {
  count = local.data_disk_attached ? 1 : 0

  name = "${var.name}-data"
  type = "pd-balanced"
  zone = var.gcp_zone
  size = var.data_disk_size_gb

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_compute_instance" "vault" {
  name         = var.name
  machine_type = var.machine_type
  zone         = var.gcp_zone
  labels       = { name = var.name }
  tags         = [var.name]

  boot_disk {
    initialize_params {
      image = data.google_compute_image.machine.self_link
      size  = var.boot_disk_size_gb
      type  = "pd-balanced"
    }
  }

  dynamic "attached_disk" {
    for_each = local.data_disk_attached ? [google_compute_disk.data[0].id] : []

    content {
      source = attached_disk.value
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.vault.id

    dynamic "access_config" {
      for_each = var.assign_public_ip ? [1] : []

      content {
        network_tier = "STANDARD"
      }
    }
  }

  service_account {
    email  = google_service_account.vault.email
    scopes = ["cloud-platform"]
  }

  metadata_startup_script = local.startup_script

  metadata = {
    enable-oslogin             = var.allow_iap_ssh ? "TRUE" : "FALSE"
    block-project-ssh-keys     = "TRUE"
    serial-port-logging-enable = "FALSE"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  lifecycle {
    ignore_changes = [
      metadata_startup_script,
      boot_disk[0].initialize_params[0].image,
    ]
  }

  depends_on = [
    google_storage_bucket_iam_member.vault,
    google_secret_manager_secret_iam_member.master_keys,
    google_secret_manager_secret_iam_member.access_tokens,
    google_secret_manager_secret_iam_member.tls,
    google_kms_crypto_key_iam_member.vault,
    google_kms_crypto_key_iam_member.gcs,
  ]
}
