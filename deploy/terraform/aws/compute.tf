locals {
  tls_enabled = var.tls_certificate_secret_arn != null

  user_data = templatefile("${path.module}/user-data.tftpl", {
    fetch_secrets_script  = file("${path.module}/scripts/fetch-secrets.sh")
    mount_data_disk_script = file("${path.module}/scripts/mount-data-disk.sh")
    data_disk_device      = var.data_disk_size_gb > 0 ? var.data_disk_device : null
    systemd_unit          = templatefile("${path.module}/idunio-vault.service.tftpl", {
      aws_region                 = local.region
      image                      = local.image
      tls_enabled                = local.tls_enabled
      master_keys_secret_arn     = var.master_keys_secret_arn
      access_tokens_secret_arn   = var.access_tokens_secret_arn
      tls_certificate_secret_arn = var.tls_certificate_secret_arn
      tls_private_key_secret_arn = var.tls_private_key_secret_arn
      backup_url                 = local.backup_url
      backup_prefix              = local.backup_prefix
    })
  })
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-arm64"]
  }

  filter {
    name   = "architecture"
    values = ["arm64"]
  }
}

resource "aws_instance" "vault" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  subnet_id                   = var.create_vpc ? aws_subnet.vault[0].id : null
  availability_zone           = var.create_vpc ? null : local.availability_zone
  vpc_security_group_ids      = [aws_security_group.vault.id]
  associate_public_ip_address = var.assign_public_ip
  user_data                   = local.user_data
  user_data_replace_on_change = true
  monitoring                  = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = var.root_volume_size_gb
    encrypted   = true
  }

  tags = {
    Name = var.name
  }
}

resource "aws_ebs_volume" "data" {
  count = var.data_disk_size_gb > 0 ? 1 : 0

  availability_zone = local.availability_zone
  type              = "gp3"
  size              = var.data_disk_size_gb
  encrypted         = true

  tags = {
    Name = "${var.name}-data"
  }
}

resource "aws_volume_attachment" "data" {
  count = var.data_disk_size_gb > 0 ? 1 : 0

  device_name = "/dev/sdf"
  instance_id = aws_instance.vault.id
  volume_id   = aws_ebs_volume.data[0].id
}
