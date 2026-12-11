variable "aws_region" {
  description = "AWS region for every resource, including the Secrets Manager secrets read at boot."
  type        = string
}

variable "name" {
  description = "Name prefix for the bucket, the instance, the security group and the IAM role."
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

variable "ami_id" {
  description = "ID of a specific Amazon Linux 2023 arm64 AMI. A data source that picks the newest AMI would replace the instance on the next apply."
  type        = string

  validation {
    condition     = can(regex("^ami-[0-9a-f]{8,}$", var.ami_id))
    error_message = "ami_id must be the ID of one specific AMI."
  }
}

variable "instance_type" {
  description = "EC2 instance type. It must match the architecture of ami_id (arm64 for Amazon Linux 2023)."
  type        = string
}

variable "create_vpc" {
  description = "Create a dedicated VPC. When false, the instance goes into the default VPC of the region."
  type        = bool
}

variable "vpc_cidr" {
  description = "CIDR block of the created VPC. Only used when create_vpc is true."
  type        = string
}

variable "private_subnet_cidr" {
  description = "CIDR block of the created subnet that holds the instance. Only used when create_vpc is true and assign_public_ip is false."
  type        = string
}

variable "public_subnet_cidr" {
  description = "CIDR block of the created subnet with a route to the internet gateway. Only used when create_vpc is true."
  type        = string
}

variable "availability_zone" {
  description = "Availability zone for the instance and the data volume."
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

variable "allowed_egress_cidrs" {
  description = "CIDR blocks the instance may reach over HTTPS (TCP 443): the bucket, Secrets Manager, the image registry and the OS package mirrors. Use a proxy or endpoint CIDR to keep it narrow; 0.0.0.0/0 opens HTTPS to the whole internet. No other outbound port is open."
  type        = list(string)

  validation {
    condition     = length(var.allowed_egress_cidrs) > 0
    error_message = "allowed_egress_cidrs must contain at least one CIDR block."
  }
}

variable "assign_public_ip" {
  description = "Give the instance a public IP. The vault always serves TLS."
  type        = bool
  default     = false

  validation {
    condition     = !var.assign_public_ip || !contains(var.allowed_cidrs, "0.0.0.0/0")
    error_message = "Do not combine assign_public_ip with 0.0.0.0/0 in allowed_cidrs."
  }
}

variable "enable_session_manager" {
  description = "Attach AmazonSSMManagedInstanceCore. Whoever can start a session on the instance becomes root on it and can read the secrets the vault runs with. Off by default."
  type        = bool
  default     = false
}

variable "master_keys_secret_arn" {
  description = "ARN of an existing Secrets Manager secret whose string is the value of VAULT_MASTER_KEYS. Created outside Terraform."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:secretsmanager:", var.master_keys_secret_arn))
    error_message = "master_keys_secret_arn must be the ARN of a Secrets Manager secret."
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

variable "tls_certificate_secret_arn" {
  description = "ARN of a Secrets Manager secret whose string is the PEM certificate chain. When null, the instance generates a private certificate authority and a server certificate signed by it at every boot."
  type        = string
  default     = null
}

variable "tls_private_key_secret_arn" {
  description = "ARN of a Secrets Manager secret whose string is the PEM private key of tls_certificate_secret_arn."
  type        = string
  default     = null

  validation {
    condition     = (var.tls_private_key_secret_arn == null) == (var.tls_certificate_secret_arn == null)
    error_message = "Set tls_certificate_secret_arn and tls_private_key_secret_arn together."
  }
}

variable "tls_subject_alternative_names" {
  description = "Extra subject alternative names of the generated server certificate, each already typed, for example DNS:vault.internal or IP:10.0.0.10. The private IP of the instance is always included."
  type        = list(string)
  default     = []
}

variable "secrets_kms_key_arn" {
  description = "ARN of the customer managed KMS key that encrypts the secrets. Only needed when they do not use the default aws/secretsmanager key."
  type        = string
  default     = null
}

variable "backup_bucket_name" {
  description = "Name of the S3 bucket the module creates for the vault backups."
  type        = string
}

variable "backup_prefix" {
  description = "Prefix inside the bucket. The instance can only access objects under it."
  type        = string
  default     = ""
}

variable "backup_kms_key_arn" {
  description = "ARN of a customer managed KMS key for the bucket. When null, the bucket uses SSE-S3."
  type        = string
  default     = null
}

variable "noncurrent_version_expiration_days" {
  description = "Days a non-current object version is kept before the bucket deletes it. Old versions keep tenant keys wrapped by a retired master key."
  type        = number
  default     = 30

  validation {
    condition     = var.noncurrent_version_expiration_days >= 1
    error_message = "noncurrent_version_expiration_days must be at least 1."
  }
}

variable "object_lock_retention_days" {
  description = "Days nobody can delete or overwrite object versions, in governance mode. 0 turns Object Lock off. With it on, the lifecycle rule and the vault cleanup only delete versions past the retention."
  type        = number
  default     = 0

  validation {
    condition     = var.object_lock_retention_days >= 0
    error_message = "object_lock_retention_days cannot be negative."
  }
}

variable "data_disk_size_gb" {
  description = "Size in GB of the encrypted EBS volume mounted on /data. Set 0 to keep the database on the root volume."
  type        = number
}

variable "root_volume_size_gb" {
  description = "Size in GB of the encrypted root EBS volume."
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
