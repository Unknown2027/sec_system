terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project     = "fcf"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}

locals {
  name = "fcf-${var.environment}"
}

module "vpc" {
  source                 = "./modules/vpc"
  vpc_cidr               = var.vpc_cidr
  subnet_public_cidrs    = var.subnet_public_cidrs
  subnet_private_cidrs   = var.subnet_private_cidrs
  tags_common            = local.tags_common
}