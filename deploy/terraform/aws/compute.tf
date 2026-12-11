locals {
  user_data = templatefile("${path.module}/user-data.tftpl", {
    fetch_secrets_script   = file("${path.module}/scripts/fetch-secrets.sh")
    mount_data_disk_script = file("${path.module}/scripts/mount-data-disk.sh")
    generate_tls_script    = file("${path.module}/scripts/generate-tls.sh")
    systemd_unit = templatefile("${path.module}/idunio-vault.service.tftpl", {
      image                         = var.image
      data_disk_attached            = local.data_disk_attached
      generated_tls                 = local.generated_tls
      aws_region                    = local.region
      master_keys_secret_arn        = var.master_keys_secret_arn
      client_public_keys            = var.client_public_keys
      tls_certificate_secret_arn    = var.tls_certificate_secret_arn
      tls_private_key_secret_arn    = var.tls_private_key_secret_arn
      tls_subject_alternative_names = join(" ", var.tls_subject_alternative_names)
      backup_url                    = local.backup_url
      rate_limit_per_second         = var.rate_limit_per_second
      access_log_retention_days     = var.access_log_retention_days
      access_log_anchor_interval    = var.access_log_anchor_interval
      backup_request_timeout        = var.backup_request_timeout
      container_memory_limit        = var.container_memory_limit
    })
  })
}

resource "aws_instance" "vault" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  subnet_id                   = var.create_vpc ? aws_subnet.vault[0].id : null
  availability_zone           = var.create_vpc ? null : local.availability_zone
  vpc_security_group_ids      = [aws_security_group.vault.id]
  associate_public_ip_address = var.assign_public_ip
  user_data                   = local.user_data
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

  lifecycle {
    ignore_changes = [
      ami,
      user_data,
    ]
  }

  tags = {
    Name = var.name
  }
}

resource "aws_ebs_volume" "data" {
  count = local.data_disk_attached ? 1 : 0

  availability_zone = local.availability_zone
  type              = "gp3"
  size              = var.data_disk_size_gb
  encrypted         = true

  lifecycle {
    prevent_destroy = true
  }

  tags = {
    Name = "${var.name}-data"
  }
}

resource "aws_volume_attachment" "data" {
  count = local.data_disk_attached ? 1 : 0

  device_name = "/dev/sdf"
  instance_id = aws_instance.vault.id
  volume_id   = aws_ebs_volume.data[0].id

  stop_instance_before_detaching = true
}
