resource "aws_vpc" "vault" {
  count = var.create_vpc ? 1 : 0

  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = var.name
  }
}

resource "aws_subnet" "vault" {
  count = var.create_vpc ? 1 : 0

  vpc_id                  = aws_vpc.vault[0].id
  cidr_block              = var.subnet_cidr
  availability_zone       = local.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name}"
  }
}

resource "aws_internet_gateway" "vault" {
  count = var.create_vpc ? 1 : 0

  vpc_id = aws_vpc.vault[0].id

  tags = {
    Name = var.name
  }
}

resource "aws_route_table" "vault" {
  count = var.create_vpc ? 1 : 0

  vpc_id = aws_vpc.vault[0].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.vault[0].id
  }

  tags = {
    Name = var.name
  }
}

resource "aws_route_table_association" "vault" {
  count = var.create_vpc ? 1 : 0

  subnet_id      = aws_subnet.vault[0].id
  route_table_id = aws_route_table.vault[0].id
}

resource "aws_security_group" "vault" {
  name        = var.name
  description = "Idunio Vault: only the vault port from the allowed CIDRs"
  vpc_id      = var.create_vpc ? aws_vpc.vault[0].id : data.aws_vpc.default[0].id

  dynamic "ingress" {
    for_each = var.allowed_cidrs

    content {
      description = "Idunio Vault HTTP"
      from_port   = 8080
      to_port     = 8080
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    description = "Outbound to S3 and Secrets Manager"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = var.name
  }
}
