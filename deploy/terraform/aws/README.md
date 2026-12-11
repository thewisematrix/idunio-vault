# Terraform: Idunio Vault on AWS

Creates one EC2 instance running the vault image with Docker, an S3 bucket for
the backups and the least IAM access that connects both.

The master key and the access tokens never enter Terraform or its state. They
live in two Secrets Manager secrets that you create outside Terraform; the
module receives only their ARNs. At every boot the instance reads them through
its instance role, writes them to `/etc/idunio-vault/vault.env` (mode `0600`)
and starts the container with that file.

## What it creates

| Resource | Settings |
|---|---|
| S3 bucket | versioning on, default encryption `AES256` (SSE-S3), public access blocked, ACLs disabled, incomplete multipart uploads aborted after 7 days |
| IAM role and instance profile | `secretsmanager:GetSecretValue` on the two secrets only, `s3` on the bucket prefix only, SSM Session Manager access |
| Security group | inbound TCP `8080` from `allowed_cidrs` only, no SSH, all outbound |
| EC2 Amazon Linux 2023 | IMDSv2 required, root EBS encrypted, optional data EBS encrypted on `/data` |
| `idunio-vault.service` | systemd unit that fetches the secrets, runs the container and restarts it when it exits |

## 1. Create the secrets outside Terraform

Generate the values on your machine:

```sh
openssl rand -base64 32
openssl rand -hex 32
```

The secret strings are exactly the values of `VAULT_MASTER_KEYS` and
`VAULT_ACCESS_TOKENS` (`id:value,id:value`). Do not put a trailing newline or
quotes in them.

```sh
aws secretsmanager create-secret \
  --name idunio-vault/master-keys \
  --secret-string "mk-2026-12:$(openssl rand -base64 32)"

aws secretsmanager create-secret \
  --name idunio-vault/access-tokens \
  --secret-string "api-1:$(openssl rand -hex 32)"
```

Create the secrets in the same region as the instance. Save the ARNs the
command prints; they are the two required variables. Keep the master key value
in your password manager too: it is the only copy outside AWS.

## 2. Apply

```sh
cd deploy/terraform/aws
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`: a globally unique `backup_bucket_name`, the two secret
ARNs, and the CIDRs that may call the vault.

```sh
terraform init
terraform plan
terraform apply
terraform output vault_endpoint
```

Wait for the AWS recommendation of 15 minutes between enabling versioning on
a new bucket and the first write before creating the first data key.
https://docs.aws.amazon.com/AmazonS3/latest/userguide/manage-versioning-examples.html

## 3. Check

```sh
INSTANCE_ID=$(terraform output -raw instance_id)
aws ssm start-session --target "$INSTANCE_ID"
```

On the instance:

```sh
systemctl status idunio-vault
docker logs idunio-vault
curl -fsS http://127.0.0.1:8080/readyz
```

There is no SSH. Access goes through Session Manager
(https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html).

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `aws_region` | `us-east-1` | region of every resource |
| `name` | `idunio-vault` | name prefix |
| `image_tag` | `latest` | tag of `ghcr.io/thewisematrix/idunio-vault` |
| `instance_type` | `t4g.small` | EC2 instance type (arm64 image) |
| `create_vpc` | `false` | create a VPC instead of using the default VPC |
| `vpc_cidr`, `subnet_cidr` | `10.40.0.0/16`, `10.40.1.0/24` | CIDRs of the created VPC |
| `availability_zone` | first zone of the region | where the instance and data disk live |
| `allowed_cidrs` | `["10.0.0.0/8"]` | CIDRs allowed on port 8080 |
| `assign_public_ip` | `false` | public IP; use only with the TLS secrets |
| `master_keys_secret_arn` | required | ARN of the secret holding `VAULT_MASTER_KEYS` |
| `access_tokens_secret_arn` | required | ARN of the secret holding `VAULT_ACCESS_TOKENS` |
| `tls_certificate_secret_arn`, `tls_private_key_secret_arn` | none | PEM certificate chain and private key as secret strings; when both are set the vault serves HTTPS |
| `secrets_kms_key_arn` | none | KMS key that encrypts the secrets, when it is not the default `aws/secretsmanager` |
| `backup_bucket_name` | required | globally unique bucket name |
| `backup_prefix` | `""` | prefix the instance may use inside the bucket |
| `data_disk_size_gb` | `20` | encrypted volume on `/data`; `0` keeps the database on the root volume |
| `data_disk_device` | `/dev/nvme1n1` | device name of the data disk on Amazon Linux 2023 |
| `root_volume_size_gb` | `20` | root volume size |

## Network

Without `assign_public_ip` the instance has a private IP only and needs a route
to the internet (NAT gateway, or VPC endpoints for S3 and Secrets Manager) to
reach the bucket and the secrets. Reach it from your network or a private link.
With `create_vpc = false`, the region must have a default VPC; otherwise set
`create_vpc = true`.

The image is public on GHCR, so the instance only needs to pull it.

## Limits

- The instance needs outbound internet to pull the image from GHCR, to install
  Docker and the AWS CLI at first boot, and to reach S3 and Secrets Manager.
- Restoring to a new instance: point `backup_bucket_name` and `backup_prefix`
  at the backup you want and apply into a fresh instance with an empty data
  disk. The vault restores `vault.db` from the bucket when the file is missing.

## Sources

- S3 Block Public Access: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- S3 default encryption: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html
- EBS encryption: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
- IMDSv2 hop limit 2 for containers: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html
- Secrets Manager IAM policies: https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_iam-policies.html
- Amazon Linux 2023 packages `docker` and `aws-cli`: https://docs.aws.amazon.com/linux/al2023/ug/package-management.html
