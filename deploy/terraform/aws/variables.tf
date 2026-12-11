variable "aws_region" {
  description = "AWS region for every resource, including the Secrets Manager secrets read at boot."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Name prefix for the bucket, the instance, the security group and the IAM role."
  type        = string
  default     = "idunio-vault"
}

variable "image_tag" {
  description = "Tag of ghcr.io/thewisematrix/idunio-vault the instance runs."
  type        = string
  default     = "latest"
}

variable "instance_type" {
  description = "EC2 instance type."
  type        = string
  default     = "t4g.small"
}

variable "create_vpc" {
  description = "Create a dedicated VPC. When false, the instance goes into the default VPC of the region."
  type        = bool
  default     = false
}

variable "vpc_cidr" {
  description = "CIDR block of the created VPC. Only used when create_vpc is true."
  type        = string
  default     = "10.40.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block of the created subnet. Only used when create_vpc is true."
  type        = string
  default     = "10.40.1.0/24"
}

variable "availability_zone" {
  description = "Availability zone for the instance. When null, the first zone of the region is used."
  type        = string
  default     = null
}

variable "allowed_cidrs" {
  description = "CIDR blocks allowed to reach the vault port. Nothing else can reach the instance."
  type        = list(string)
  default     = ["10.0.0.0/8"]
}

variable "assign_public_ip" {
  description = "Give the instance a public IP. Requires a route to the internet gateway. Use only with TLS."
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

variable "access_tokens_secret_arn" {
  description = "ARN of an existing Secrets Manager secret whose string is the value of VAULT_ACCESS_TOKENS. Created outside Terraform."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:secretsmanager:", var.access_tokens_secret_arn))
    error_message = "access_tokens_secret_arn must be the ARN of a Secrets Manager secret."
  }
}

variable "tls_certificate_secret_arn" {
  description = "ARN of a Secrets Manager secret whose string is the PEM certificate chain. When set together with tls_private_key_secret_arn, the vault serves HTTPS."
  type        = string
  default     = null
}

variable "tls_private_key_secret_arn" {
  description = "ARN of a Secrets Manager secret whose string is the PEM private key of tls_certificate_secret_arn."
  type        = string
  default     = null

  validation {
    condition = (var.tls_private_key_secret_arn == null) == (var.tls_certificate_secret_arn == null)
    error_message = "Set tls_certificate_secret_arn and tls_private_key_secret_arn together."
  }
}

variable "secrets_kms_key_arn" {
  description = "ARN of the customer managed KMS key that encrypts the four secrets. Only needed when they do not use the default aws/secretsmanager key."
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

variable "data_disk_size_gb" {
  description = "Size of the encrypted EBS volume mounted on /data. Set 0 to keep the database on the root volume."
  type        = number
  default     = 20
}

variable "data_disk_device" {
  description = "Device name of the data disk as seen by Amazon Linux 2023."
  type        = string
  default     = "/dev/nvme1n1"
}

variable "root_volume_size_gb" {
  description = "Size of the encrypted root EBS volume."
  type        = number
  default     = 20
}

