# Módulo PostgreSQL gerenciado via RDS.
variable "aws_region" { type = string default = "us-east-1" }
variable "postgres_instance_class" { type = string default = "db.t3.medium" }
variable "postgres_allocated_storage" { type = number default = 100 }
variable "postgres_major_version" { type = number default = 16 }
variable "postgres_username" { type = string default = "fcf" }
variable "postgres_password" { type = string }
variable "postgres_dbname" { type = string default = "fcf" }
variable "tags_common" { type = map(string) default = {} }

resource "aws_db_subnet_group" "subnet" {
  name       = "${var.project}-db-subnet"
  subnet_ids = flatten([for s in var.private_subnet_ids : s])
  tags = var.tags_common
}

resource "aws_db_instance" "primary" {
  identifier             = "${var.project}-postgres"
  engine                 = "postgres"
  engine_version         = var.postgres_major_version
  instance_class         = var.postgres_instance_class
  allocated_storage      = var.postgres_allocated_storage
  name                   = var.postgres_dbname
  username               = var.postgres_username
  password               = var.postgres_password
  db_subnet_group_name   = aws_db_subnet_group.subnet.name
  skip_final_snapshot    = true
  publicly_accessible    = false
  storage_type           = "gp2"
  backup_retention_period = 7
  tags = var.tags_common
}

output "endpoint" { value = aws_db_instance.primary.endpoint }
output "port" { value = aws_db_instance.primary.port }