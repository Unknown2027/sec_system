# Módulo Secrets Manager — segredos FCF (JWT, HMAC, chaves Ed25519, tokens).
variable "environment" { type = string }
variable "secret_names" {
  type = map(string)
  default = {
    jwt_secret        = "fcf/jwt-secret"
    decision_hmac_key = "fcf/decision-hmac-key"
    legal_ed25519_seed = "fcf/legal-ed25519-seed"
    auth_token        = "fcf/auth-token"
    forensics_byok    = "fcf/forensics-byok-key"
    kafka_password    = "fcf/kafka-password"
  }
}
variable "replication_regions" {
  type        = list(string)
  default     = []
}

variable "tags_common" { type = map(string) default = {} }

resource "aws_secretsmanager_secret" "secrets" {
  for_each = var.secret_names
  name = each.value
  tags = var.tags_common
}

resource "aws_secretsmanager_secret_version" "secrets" {
  for_each = var.secret_names
  secret_id = aws_secretsmanager_secret.secrets[each.key].id
  secret_string = random_password.secrets[each.key].result
}

resource "random_password" "secrets" {
  for_each = var.secret_names
  length  = 64
  special = false
  override_special = "_"
}

output "secret_arns" {
  value = { for k, v in aws_secretsmanager_secret.secrets : k => v.arn }
}