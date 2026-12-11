data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  region            = var.aws_region
  availability_zone = coalesce(var.availability_zone, data.aws_availability_zones.available.names[0])

  image = "ghcr.io/thewisematrix/idunio-vault:${var.image_tag}"

  backup_prefix = trimsuffix(trimsuffix(var.backup_prefix, "/"), "") == "" ? "" : "${trimsuffix(var.backup_prefix, "/")}/"
  backup_url    = "s3://${aws_s3_bucket.backup.bucket}/${trimsuffix(var.backup_prefix, "/")}"
}

data "aws_vpc" "default" {
  count = var.create_vpc ? 0 : 1

  default = true
}
