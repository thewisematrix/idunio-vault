locals {
  user_data = templatefile("${path.module}/user-data.tftpl", {
    fetch_secrets_script   = file("${path.module}/scripts/fetch-secrets.sh")
    mount_data_disk_script = file("${path.module}/scripts/mount-data-disk.sh")
    systemd_unit           = templatefile("${path.module}/idunio-vault.service.tftpl", {
      image                     = local.image
      tls_enabled               = local.tls_enabled
      master_keys_secret_id     = local.secret_ids.master_keys
      access_tokens_secret_id   = local.secret_ids.access_tokens
      tls_certificate_secret_id = local.secret_ids.tls_certificate
      tls_private_key_secret_id = local.secret_ids.tls_private_key
      backup_url                = local.backup_url
    })
    data_disk_device = var.data_disk_size_gb > 0 ? "/dev/disk/by-id/google-${var.name}-data" : null
  })
}

resource "google_compute_disk" "data" {
  count = var.data_disk_size_gb > 0 ? 1 : 0

  name = "${var.name}-data"
  type = "pd-balanced"
  zone = var.gcp_zone
  size = var.data_disk_size_gb
}

resource "google_compute_instance" "vault" {
  name         = var.name
  machine_type = var.machine_type
  zone         = var.gcp_zone
  labels       = { name = var.name }
  tags         = [var.name]

  boot_disk {
    initialize_params {
      image = data.google_compute_image.debian.self_link
      size  = var.boot_disk_size_gb
      type  = "pd-balanced"
    }
  }

  dynamic "attached_disk" {
    for_each = var.data_disk_size_gb > 0 ? [google_compute_disk.data[0].id] : []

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

    metadata = {
      user-data                  = local.user_data
      enable-oslogin             = var.allow_iap_ssh ? "TRUE" : "FALSE"
      block-project-ssh-keys     = "TRUE"
      serial-port-logging-enable = "FALSE"
    }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  depends_on = [
    google_storage_bucket_iam_member.vault,
    google_secret_manager_secret_iam_member.master_keys,
    google_secret_manager_secret_iam_member.access_tokens,
    google_secret_manager_secret_iam_member.tls,
    google_kms_crypto_key_iam_member.vault,
  ]
}
