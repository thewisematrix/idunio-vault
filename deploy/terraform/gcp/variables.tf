variable "project_id" {
  description = "Google Cloud project ID for every resource, including the Secret Manager secrets read at boot."
  type        = string
}

variable "gcp_region" {
  description = "Google Cloud region."
  type        = string
}

variable "gcp_zone" {
  description = "Google Cloud zone for the instance and its disks."
  type        = string
}

variable "name" {
  description = "Name prefix for the bucket, the instance, the service account and the firewall rule."
  type        = string
}

variable "image" {
  description = "Image the instance runs, pinned by digest: ghcr.io/thewisematrix/idunio-vault@sha256:<digest>."
  type        = string

  validation {
    condition     = can(regex("^ghcr\\.io/thewisematrix/idunio-vault@sha256:[0-9a-f]{64}$", var.image))
    error_message = "image must be ghcr.io/thewisematrix/idunio-vault@sha256: followed by the 64 hexadecimal characters of the digest."
  }
}

variable "machine_image_name" {
  description = "Name of one specific Debian 12 image in machine_image_project. A family would resolve to the newest image and replace the instance on the next apply."
  type        = string

  validation {
    condition     = length(trimspace(var.machine_image_name)) > 0
    error_message = "machine_image_name must be the name of one specific image."
  }
}

variable "machine_image_project" {
  description = "Project that publishes machine_image_name."
  type        = string
  default     = "debian-cloud"
}

variable "machine_type" {
  description = "Machine type of the Compute Engine instance."
  type        = string
}

variable "network_cidr" {
  description = "CIDR block of the VPC subnet created for the instance."
  type        = string
}

variable "allowed_cidrs" {
  description = "CIDR blocks allowed to reach the vault port. Nothing else can reach the instance."
  type        = list(string)

  validation {
    condition     = length(var.allowed_cidrs) > 0
    error_message = "allowed_cidrs must contain at least one CIDR block."
  }
}

variable "assign_public_ip" {
  description = "Give the instance an external IP. The vault always serves TLS."
  type        = bool

  validation {
    condition     = !var.assign_public_ip || !contains(var.allowed_cidrs, "0.0.0.0/0")
    error_message = "Do not combine assign_public_ip with 0.0.0.0/0 in allowed_cidrs."
  }
}

variable "allow_iap_ssh" {
  description = "Allow SSH from Identity-Aware Proxy on port 22 and turn on OS Login. Whoever logs in becomes root on the instance and reads the secrets the vault runs with. The caller needs roles/compute.osAdminLogin or roles/compute.osLogin."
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

variable "client_public_keys" {
  description = "Value of VAULT_CLIENT_PUBLIC_KEYS: id=<public key>@*;id2=<public key>@tenant-a|tenant-b. Entries are read-only unless they end in :write, which only the operator key that provisions tenants needs. Public keys only, so it is plain configuration. Each caller is one Ed25519 signing key and one X25519 key; the key format is in the README of the repository."
  type        = string

  validation {
    condition     = can(regex("^[^=;[:space:]]+=[^;[:space:]]+(;[^=;[:space:]]+=[^;[:space:]]+)*$", var.client_public_keys))
    error_message = "client_public_keys must be a semicolon-separated list of id=<public key> entries without spaces or newlines."
  }
}

variable "tls_certificate_secret_name" {
  description = "Name of a Secret Manager secret whose latest version is the PEM certificate chain. When null, the instance generates a private certificate authority and a server certificate signed by it at every boot."
  type        = string
  default     = null
}

variable "tls_private_key_secret_name" {
  description = "Name of a Secret Manager secret whose latest version is the PEM private key of tls_certificate_secret_name."
  type        = string
  default     = null

  validation {
    condition     = (var.tls_private_key_secret_name == null) == (var.tls_certificate_secret_name == null)
    error_message = "Set tls_certificate_secret_name and tls_private_key_secret_name together."
  }
}

variable "tls_subject_alternative_names" {
  description = "Extra subject alternative names of the generated server certificate, each already typed, for example DNS:vault.internal or IP:10.0.0.10. The internal IP of the instance is always included."
  type        = list(string)
  default     = []
}

variable "backup_bucket_name" {
  description = "Name of the GCS bucket the module creates for the vault backups. Must be globally unique."
  type        = string
}

variable "backup_prefix" {
  description = "Prefix inside the bucket. The service account can only access objects under it."
  type        = string
  default     = ""
}

variable "bucket_location" {
  description = "Location of the GCS bucket, for example US, EU or us-central1."
  type        = string
}

variable "backup_kms_key" {
  description = "Fully qualified name of a Cloud KMS key encrypting the bucket. Leave null for Google-managed encryption."
  type        = string
  default     = null
}

variable "noncurrent_version_expiration_days" {
  description = "Days a non-current object version (archived generation) is kept before the bucket deletes it. Old versions keep tenant keys wrapped by a retired master key. Soft delete keeps a deleted generation recoverable for soft_delete_retention_days."
  type        = number
  default     = 30

  validation {
    condition     = var.noncurrent_version_expiration_days >= 1
    error_message = "noncurrent_version_expiration_days must be at least 1."
  }
}

variable "soft_delete_retention_days" {
  description = "Days a deleted object or generation stays recoverable in the bucket. Protects the backup against deletion by the instance identity. 1 to 365."
  type        = number
  default     = 90

  validation {
    condition     = var.soft_delete_retention_days >= 1 && var.soft_delete_retention_days <= 365
    error_message = "soft_delete_retention_days must be between 1 and 365."
  }
}

variable "data_disk_size_gb" {
  description = "Size in GB of the persistent disk mounted on /data. Set 0 to keep the database on the boot disk."
  type        = number
}

variable "boot_disk_size_gb" {
  description = "Size in GB of the boot disk."
  type        = number
}

variable "rate_limit_per_second" {
  description = "Value of VAULT_RATE_LIMIT_PER_SECOND."
  type        = number
  default     = 50

  validation {
    condition     = var.rate_limit_per_second >= 1
    error_message = "rate_limit_per_second must be at least 1."
  }
}

variable "access_log_retention_days" {
  description = "Value of VAULT_ACCESS_LOG_RETENTION_DAYS."
  type        = number
  default     = 400

  validation {
    condition     = var.access_log_retention_days >= 1
    error_message = "access_log_retention_days must be at least 1."
  }
}

variable "backup_request_timeout" {
  description = "Value of VAULT_BACKUP_REQUEST_TIMEOUT, a Go duration."
  type        = string
  default     = "10s"

  validation {
    condition     = can(regex("^[0-9]+(ns|us|ms|s|m|h)$", var.backup_request_timeout))
    error_message = "backup_request_timeout must be a duration such as 10s or 1m."
  }
}

variable "access_log_anchor_interval" {
  description = "Value of VAULT_ACCESS_LOG_ANCHOR_INTERVAL, a Go duration from 10s to 24h: how often the hash of the newest access log entry is written to the bucket."
  type        = string
  default     = "5m"

  validation {
    condition     = can(regex("^[0-9]+(s|m|h)$", var.access_log_anchor_interval))
    error_message = "access_log_anchor_interval must be a duration such as 5m, from 10s to 24h."
  }
}

variable "container_memory_limit" {
  description = "Memory limit of the container, in the format docker run accepts, for example 1g."
  type        = string
  default     = "1g"
}
