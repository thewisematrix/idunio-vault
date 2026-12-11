data "aws_iam_policy_document" "instance_assume_role" {
  statement {
    sid     = "EC2AssumeRole"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = var.name
  description        = "Idunio Vault EC2 instance: read its own secrets and use its own backup prefix"
  assume_role_policy = data.aws_iam_policy_document.instance_assume_role.json
}

resource "aws_iam_instance_profile" "instance" {
  name = var.name

  role = aws_iam_role.instance.name
}

resource "aws_iam_role_policy_attachment" "session_manager" {
  count = var.enable_session_manager ? 1 : 0

  role = aws_iam_role.instance.name

  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "instance" {
  statement {
    sid = "ReadVaultSecrets"
    actions = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
    ]

    resources = compact([
      var.master_keys_secret_arn,
      var.access_tokens_secret_arn,
      var.tls_certificate_secret_arn,
      var.tls_private_key_secret_arn,
    ])
  }

  dynamic "statement" {
    for_each = var.secrets_kms_key_arn == null ? [] : [1]

    content {
      sid = "DecryptVaultSecrets"
      actions = [
        "kms:Decrypt",
      ]

      resources = [var.secrets_kms_key_arn]
    }
  }

  dynamic "statement" {
    for_each = var.backup_kms_key_arn == null ? [] : [1]

    content {
      sid = "UseVaultBackupKey"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]

      resources = [var.backup_kms_key_arn]
    }
  }

  statement {
    sid = "LocateVaultBackupBucket"
    actions = [
      "s3:GetBucketLocation",
    ]

    resources = [aws_s3_bucket.backup.arn]
  }

  statement {
    sid = "ListVaultBackupPrefix"
    actions = [
      "s3:ListBucket",
    ]

    resources = [aws_s3_bucket.backup.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${local.backup_prefix}*"]
    }
  }

  statement {
    sid = "UseVaultBackupPrefix"
    actions = [
      "s3:DeleteObject",
      "s3:GetObject",
      "s3:PutObject",
    ]

    resources = ["${aws_s3_bucket.backup.arn}/${local.backup_prefix}*"]
  }
}

resource "aws_iam_role_policy" "instance" {
  name = "${var.name}-instance"

  role   = aws_iam_role.instance.id
  policy = data.aws_iam_policy_document.instance.json
}
