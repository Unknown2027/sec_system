# Módulo WORM/Object Lock — S3 bucket com Object Lock habilitado.
variable "bucket_name" { type = string }
variable "object_lock_mode" { type = string default = "GOVERNANCE" }
variable "retention_days" { type = number default = 2555 }
variable "enable_object_lock" { type = bool default = true }
variable "tags_common" { type = map(string) default = {} }

resource "aws_s3_bucket" "forensics" {
  bucket = var.bucket_name
  object_lock_enabled = var.enable_object_lock
  lifecycle {
    prevent_destroy = true
  }
  tags = var.tags_common
}

resource "aws_s3_bucket_object_lock_configuration" "forensics" {
  bucket = aws_s3_bucket.forensics.bucket
  rule {
    default_retention {
      mode  = var.object_lock_mode
      days  = var.retention_days
    }
  }
}

resource "aws_s3_bucket_versioning" "forensics" {
  bucket = aws_s3_bucket.forensics.bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "forensics" {
  bucket = aws_s3_bucket.forensics.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "forensics" {
  bucket = aws_s3_bucket.forensics.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

output "bucket_arn" { value = aws_s3_bucket.forensics.arn }