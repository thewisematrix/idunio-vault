data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  region            = var.aws_region
  availability_zone = coalesce(var.availability_zone, data.aws_availability_zones.available.names[0])

  public_path = var.assign_public_ip

  data_disk_attached = var.data_disk_size_gb > 0
  provided_tls       = var.tls_certificate_secret_arn != null
  generated_tls      = !local.provided_tls

  backup_prefix = var.backup_prefix == "" ? "" : "${trimsuffix(var.backup_prefix, "/")}/"
  backup_url    = "s3://${aws_s3_bucket.backup.bucket}/${trimsuffix(var.backup_prefix, "/")}"
}

data "aws_vpc" "default" {
  count = var.create_vpc ? 0 : 1

  default = true
}
