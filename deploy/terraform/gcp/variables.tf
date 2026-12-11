variable "project_id" {
  description = "Google Cloud project ID for every resource, including the Secret Manager secrets read at boot."
  type        = string
}

variable "gcp_region" {
  description = "Google Cloud region."
  type        = string
  default     = "us-central1"
}

variable "gcp_zone" {
  description = "Google Cloud zone for the instance and its disks."
  type        = string
  default     = "us-central1-a"
}

variable "name" {
  description = "Name prefix for the bucket, the instance, the service account and the firewall rule."
  type        = string
  default     = "idunio-vault"
}

variable "image_tag" {
  description = "Tag of ghcr.io/thewisematrix/idunio-vault the instance runs."
  type        = string
  default     = "latest"
}

variable "machine_type" {
  description = "Machine type of the Compute Engine instance."
  type        = string
  default     = "e2-small"
}

variable "network_cidr" {
  description = "CIDR block of the VPC subnet created for the instance."
  type        = string
  default     = "10.40.1.0/24"
}

variable "allowed_cidrs" {
  description = "CIDR blocks allowed to reach the vault port. Nothing else can reach the instance."
  type        = list(string)
  default     = ["10.0.0.0/8"]
}

variable "assign_public_ip" {
  description = "Give the instance an external IP. Use only with TLS."
  type        = bool
  default     = false
}

variable "allow_iap_ssh" {
  description = "Allow SSH from Identity-Aware Proxy on port 22 and turn on OS Login. The caller needs roles/compute.osAdminLogin or roles/compute.osLogin."
  type        = bool
  default     = false
}

variable "master_keys_secret_name" {
  description = "Name of an existing Secret Manager secret whose latest version is the value of VAULT_MASTER_KEYS. Created outside Terraform."
  type        = string

  validation {
    condition     = length(trimspace(var.master_keys_secret_name)) > 0
    error_message = "master_keys_secret_name must be the name of a Secret Manager secret."
  }
}

variable "access_tokens_secret_name" {
  description = "Name of an existing Secret Manager secret whose latest version is the value of VAULT_ACCESS_TOKENS. Created outside Terraform."
  type        = string

  validation {
    condition     = length(trimspace(var.access_tokens_secret_name)) > 0
    error_message = "access_tokens_secret_name must be the name of a Secret Manager secret."
  }
}

variable "tls_certificate_secret_name" {
  description = "Name of a Secret Manager secret whose latest version is the PEM certificate chain. When set together with tls_private_key_secret_name, the vault serves HTTPS."
  type        = string
  default     = null
}

variable "tls_private_key_secret_name" {
  description = "Name of a Secret Manager secret whose latest version is the PEM private key of tls_certificate_secret_name."
  type        = string
  default     = null

  validation {
    condition = (var.tls_private_key_secret_name == null) == (var.tls_certificate_secret_name == null)
    error_message = "Set tls_certificate_secret_name and tls_private_key_secret_name together."
  }
}

variable "backup_bucket_name" {
  description = "Name of the GCS bucket the module creates for the vault backups. Must be globally unique."
  type        = string
}

variable "bucket_location" {
  description = "Location of the GCS bucket, for example US, EU or us-central1."
  type        = string
  default     = "US"
}

variable "backup_prefix" {
  description = "Prefix inside the bucket. The instance can only access objects under it."
  type        = string
  default     = ""
}

variable "backup_kms_key" {
  description = "Fully qualified name of a Cloud KMS key encrypting the bucket. Leave null for Google-managed encryption."
  type        = string
  default     = null
}

variable "data_disk_size_gb" {
  description = "Size of the persistent disk mounted on /data. Set 0 to keep the database on the boot disk."
  type        = number
  default     = 20
}

variable "boot_disk_size_gb" {
  description = "Size of the boot disk."
  type        = number
  default     = 20
}
