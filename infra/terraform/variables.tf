variable "environment" {
  description = "Ambiente de alvo (dev | staging | prod)"
  type        = string
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment deve ser dev, staging ou prod."
  }
}

variable "aws_region" {
  description = "Região AWS"
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "CIDR da VPC"
  type        = string
  default     = "10.0.0.0/16"
}

variable "subnet_public_cidrs" {
  description = "CIDRs das subnets públicas"
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
}

variable "subnet_private_cidrs" {
  description = "CIDRs das subnets privadas"
  type        = list(string)
  default     = ["10.0.10.0/24", "10.0.11.0/24", "10.0.12.0/24"]
}

variable "k8s_version" {
  description = "Versão do EKS"
  type        = string
  default     = "1.29"
}

variable "node_instance_type" {
  description = "Tipo de instância dos worker nodes"
  type        = string
  default     = "t3.medium"
}

variable "desired_capacity" {
  description = "Capacidade desejada de nodes"
  type        = number
  default     = 2
}

variable "min_size" {
  description = "Número mínimo de nodes"
  type        = number
  default     = 1
}

variable "max_size" {
  description = "Número máximo de nodes"
  type        = number
  default     = 5
}

variable "postgres_instance_class" {
  description = "Classe da instância RDS"
  type        = string
  default     = "db.t3.medium"
}

variable "postgres_allocated_storage" {
  description = "Armazenamento RDS (GB)"
  type        = number
  default     = 100
}

variable "postgres_major_version" {
  description = "Versão major do PostgreSQL"
  type        = number
  default     = 16
}

variable "forensics_bucket_name" {
  description = "Nome do bucket WORM/Object Lock para forensics"
  type        = string
  default     = "fcf-forensics-worm"
}

variable "retention_days" {
  description = "Retenção do bucket forensics (dias)"
  type        = number
  default     = 2555
}

variable "object_lock_mode" {
  description = "Modo do Object Lock (GOVERNANCE | COMPLIANCE)"
  type        = string
  default     = "GOVERNANCE"
}

variable "enable_object_lock" {
  description = "Habilitar Object Lock (WORM)"
  type        = bool
  default     = true
}

variable "secrets_manager_replication" {
  description = "Habilitar replicação cross-region de segredos"
  type        = bool
  default     = false
}

tags_common = {
  managed_by = "terraform"
  project    = "fcf"
}