locals {
  public_path = var.assign_public_ip

  data_disk_attached = var.data_disk_size_gb > 0
  provided_tls       = var.tls_certificate_secret_name != null
  generated_tls      = !local.provided_tls

  backup_prefix = var.backup_prefix == "" ? "" : "${trimsuffix(var.backup_prefix, "/")}/"
  backup_url    = "gs://${google_storage_bucket.backup.name}/${trimsuffix(var.backup_prefix, "/")}"

  secret_ids = {
    access_tokens   = "projects/${var.project_id}/secrets/${var.access_tokens_secret_name}"
    master_keys     = "projects/${var.project_id}/secrets/${var.master_keys_secret_name}"
    tls_certificate = var.tls_certificate_secret_name == null ? "" : "projects/${var.project_id}/secrets/${var.tls_certificate_secret_name}"
    tls_private_key = var.tls_private_key_secret_name == null ? "" : "projects/${var.project_id}/secrets/${var.tls_private_key_secret_name}"
  }
}

data "google_compute_image" "machine" {
  name    = var.machine_image_name
  project = var.machine_image_project
}

data "google_project" "current" {
  project_id = var.project_id
}

resource "google_compute_network" "vault" {
  name                    = var.name
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "vault" {
  name          = var.name
  network       = google_compute_network.vault.id
  region        = var.gcp_region
  ip_cidr_range = var.network_cidr
}

resource "google_compute_router" "vault" {
  count = var.assign_public_ip ? 0 : 1

  name    = var.name
  network = google_compute_network.vault.id
}

resource "google_compute_router_nat" "vault" {
  count = var.assign_public_ip ? 0 : 1

  name                               = var.name
  router                             = google_compute_router.vault[0].name
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}

resource "google_compute_firewall" "vault_https" {
  name          = "${var.name}-allow-8080"
  network       = google_compute_network.vault.id
  direction     = "INGRESS"
  source_ranges = var.allowed_cidrs
  target_tags   = [var.name]

  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
}

resource "google_compute_firewall" "vault_iap_ssh" {
  count = var.allow_iap_ssh ? 1 : 0

  name          = "${var.name}-allow-iap-ssh"
  network       = google_compute_network.vault.id
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = [var.name]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
