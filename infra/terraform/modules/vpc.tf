# Módulo VPC — gerencia VPC, subnets, route tables e IGW.
variable "aws_region" { type = string default = "us-east-1" }
variable "vpc_cidr" { type = string default = "10.0.0.0/16" }
variable "subnet_public_cidrs" { type = list(string) default = ["10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"] }
variable "subnet_private_cidrs" { type = list(string) default = ["10.0.10.0/24", "10.0.11.0/24", "10.0.12.0/24"] }

variable "tags_common" {
  type = map(string)
  default = {}
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags = merge(var.tags_common, { Name = "${var.project}-vpc" })
}

resource "aws_subnet" "public" {
  for_each = toset(var.subnet_public_cidrs)
  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value
  map_public_ip_on_launch = true
  tags = merge(var.tags_common, { Name = "${var.project}-public-subnet-${each.value}" })
}

resource "aws_subnet" "private" {
  for_each = toset(var.subnet_private_cidrs)
  vpc_id = aws_vpc.main.id
  cidr_block = each.value
  tags = merge(var.tags_common, { Name = "${var.project}-private-subnet-${each.value}" })
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
  tags = merge(var.tags_common, { Name = "${var.project}-igw" })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = merge(var.tags_common, { Name = "${var.project}-rt-public" })
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public
  subnet_id = each.value.id
  route_table_id = aws_route_table.public.id
}

output "vpc_id" { value = aws_vpc.main.id }
output "private_subnet_ids" { value = [for s in aws_subnet.private : s.id] }