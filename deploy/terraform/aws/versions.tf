terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      "managed-by"        = "terraform"
      "repository"        = "thewisematrix/idunio-vault"
      "terraform-module"  = "deploy/terraform/aws"
    }
  }
}
