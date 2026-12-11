output "instance_id" {
  description = "ID of the EC2 instance."
  value       = aws_instance.vault.id
}

output "instance_private_ip" {
  description = "Private IP of the EC2 instance. The vault listens on port 8080."
  value       = aws_instance.vault.private_ip
}

output "instance_public_ip" {
  description = "Public IP of the EC2 instance, empty when assign_public_ip is false."
  value       = try(aws_instance.vault.public_ip, "")
}

output "vault_endpoint" {
  description = "Base URL of the vault: http or https depending on the TLS secrets, followed by the private IP and port 8080."
  value       = "${local.tls_enabled ? "https" : "http"}://${aws_instance.vault.private_ip}:8080"
}

output "backup_bucket_name" {
  description = "Name of the S3 bucket that receives the backups."
  value       = aws_s3_bucket.backup.id
}

output "backup_bucket_arn" {
  description = "ARN of the S3 bucket that receives the backups."
  value       = aws_s3_bucket.backup.arn
}

output "backup_url" {
  description = "Value of VAULT_BACKUP_URL the instance uses."
  value       = local.backup_url
}

output "security_group_id" {
  description = "ID of the security group that only opens port 8080 to allowed_cidrs."
  value       = aws_security_group.vault.id
}

output "instance_role_arn" {
  description = "ARN of the IAM role the instance uses to read the secrets and write the backups."
  value       = aws_iam_role.instance.arn
}
