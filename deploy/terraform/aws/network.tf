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
  cidr_block              = local.public_path ? var.public_subnet_cidr : var.private_subnet_cidr
  availability_zone       = local.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = var.name
  }
}

resource "aws_subnet" "nat" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  vpc_id                  = aws_vpc.vault[0].id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = local.availability_zone
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name}-nat"
  }
}

resource "aws_internet_gateway" "vault" {
  count = var.create_vpc ? 1 : 0

  vpc_id = aws_vpc.vault[0].id

  tags = {
    Name = var.name
  }
}

resource "aws_eip" "nat" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  domain = "vpc"

  tags = {
    Name = "${var.name}-nat"
  }
}

resource "aws_nat_gateway" "vault" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.nat[0].id

  tags = {
    Name = var.name
  }
}

resource "aws_route_table" "internet" {
  count = var.create_vpc ? 1 : 0

  vpc_id = aws_vpc.vault[0].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.vault[0].id
  }

  tags = {
    Name = "${var.name}-internet"
  }
}

resource "aws_route_table" "nat" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  vpc_id = aws_vpc.vault[0].id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.vault[0].id
  }

  tags = {
    Name = "${var.name}-nat"
  }
}

resource "aws_route_table_association" "internet" {
  count = var.create_vpc ? 1 : 0

  subnet_id      = local.public_path ? aws_subnet.vault[0].id : aws_subnet.nat[0].id
  route_table_id = aws_route_table.internet[0].id
}

resource "aws_route_table_association" "nat" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  subnet_id      = aws_subnet.vault[0].id
  route_table_id = aws_route_table.nat[0].id
}

resource "aws_vpc_endpoint" "s3" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  vpc_id            = aws_vpc.vault[0].id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.nat[0].id]

  tags = {
    Name = "${var.name}-s3"
  }
}

resource "aws_security_group" "secrets_manager_endpoint" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  name        = "${var.name}-secrets-manager-endpoint"
  description = "Idunio Vault: Secrets Manager interface endpoint, reachable from the VPC on 443"
  vpc_id      = aws_vpc.vault[0].id

  ingress {
    description = "Secrets Manager API from the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Responses to the VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = {
    Name = "${var.name}-secrets-manager-endpoint"
  }
}

resource "aws_vpc_endpoint" "secrets_manager" {
  count = var.create_vpc && !local.public_path ? 1 : 0

  vpc_id              = aws_vpc.vault[0].id
  service_name        = "com.amazonaws.${local.region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.vault[0].id]
  security_group_ids  = [aws_security_group.secrets_manager_endpoint[0].id]
  private_dns_enabled = true

  tags = {
    Name = "${var.name}-secrets-manager"
  }
}

resource "aws_security_group" "vault" {
  name        = var.name
  description = "Idunio Vault: the vault port from the allowed CIDRs, HTTPS out to the allowed egress CIDRs"
  vpc_id      = var.create_vpc ? aws_vpc.vault[0].id : data.aws_vpc.default[0].id

  dynamic "ingress" {
    for_each = var.allowed_cidrs

    content {
      description = "Idunio Vault HTTPS"
      from_port   = 8080
      to_port     = 8080
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    description = "HTTPS to the bucket, Secrets Manager and the image registry"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_egress_cidrs
  }

  tags = {
    Name = var.name
  }
}
