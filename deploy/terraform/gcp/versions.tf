terraform {
  required_version = ">= 1.9.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.13"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.gcp_region
  zone    = var.gcp_zone

  default_labels = {
    managed_by       = "terraform"
    repository       = "thewisematrix/idunio-vault"
    terraform_module = "deploy/terraform/gcp"
  }
}
