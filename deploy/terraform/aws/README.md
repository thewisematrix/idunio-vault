# Terraform: Idunio Vault on AWS

Creates one EC2 instance running the vault image with Docker, an S3 bucket for
the backups and the least IAM access that connects both.

The master key and the access tokens never enter Terraform or its state. They
live in two Secrets Manager secrets that you create outside Terraform; the
module receives only their ARNs. At every boot the instance reads them through
its instance role into files on a `tmpfs` mounted on `/etc/idunio-vault`
(mode `0400`, owned by the vault user). The container reads them through
`VAULT_MASTER_KEYS_FILE` and `VAULT_ACCESS_TOKENS_FILE`: they are not
environment variables, so `docker inspect` shows no secret. The `tmpfs` is
empty again at the next boot.

The vault always serves TLS. Give it a certificate (two more secrets) or let
the instance generate a private certificate authority and a server certificate
signed by it, and have the clients pin the CA certificate.

## What it creates

| Resource | Settings |
|---|---|
| S3 bucket | versioning on, public access blocked, ACLs disabled, bucket policy denying requests without TLS, default encryption `AES256` (SSE-S3) or `aws:kms` when `backup_kms_key_arn` is set, incomplete multipart uploads aborted after 7 days, non-current versions expired after `noncurrent_version_expiration_days`, optional Object Lock in governance mode |
| IAM role and instance profile | `secretsmanager:GetSecretValue` on the secrets only, `s3` on the bucket prefix only without `s3:DeleteObjectVersion`, no `kms:*` unless you set a KMS key |
| Security group | inbound TCP `8080` from `allowed_cidrs` only, no SSH, all outbound |
| EC2 Amazon Linux 2023 | IMDSv2 required, root EBS encrypted, optional data EBS encrypted on `/data` with `prevent_destroy` |
| `idunio-vault.service` | systemd unit that fetches the secrets as files, mounts the data disk, prepares TLS and runs the container with `--read-only --cap-drop=ALL --security-opt=no-new-privileges` |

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

Old versions of these secrets stay in Secrets Manager. After replacing a
token, delete the versions that still hold the old value:
`aws secretsmanager list-versions --secret-id <arn>` then
`aws secretsmanager delete-secret-version --secret-id <arn> --version-id <id> --version-stage AWSPREVIOUS`.

## 2. Pick the AMI and the image digest

Both are required and neither is looked up for you: a data source that takes
the newest AMI would replace the instance on the next apply.

```sh
aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text
```

That AMI moves forward over time. Record the ID you got and keep using it; the
instance ignores later changes of `ami_id` until you replace it on purpose.
The image is always `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`, never
a tag.

## 3. TLS

- **Your certificate:** put the PEM chain in one secret and the PEM key in
  another, set `tls_certificate_secret_arn` and `tls_private_key_secret_arn`.
  The names of the certificate must match how callers reach the vault.
- **Generated:** leave both variables unset. The instance creates a CA under
  `/var/lib/idunio-vault-ca/` once, then issues a server certificate for
  `localhost`, `127.0.0.1`, the private IP of the instance and
  `tls_subject_alternative_names` at every boot. Callers must pin
  `ca.crt`: copy it with
  `aws ssm start-session ... --document-name AWS-StartNonInteractiveCommand --parameters command="cat /var/lib/idunio-vault-ca/ca.crt"`
  (needs `enable_session_manager`) or through your own access path. No public
  certificate authority issued it, so browsers and default TLS stacks reject
  it until the CA is trusted.

## 4. Apply

```sh
cd deploy/terraform/aws
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`: `ami_id`, `image`, a globally unique
`backup_bucket_name`, the two secret ARNs, and the CIDRs that may call the
vault.

```sh
terraform init
terraform plan
terraform apply
terraform output vault_endpoint
```

Wait for the AWS recommendation of 15 minutes between enabling versioning on
a new bucket and the first write before creating the first data key.
https://docs.aws.amazon.com/AmazonS3/latest/userguide/manage-versioning-examples.html

`terraform apply` later does not replace the instance when the AMI or the user
data changes (both are in `ignore_changes`) and never deletes the data volume
(`prevent_destroy`). To move to a new AMI or a new user data, `terraform taint
aws_instance.vault` and apply: the data volume is reattached and the vault
continues on the same database.

## 5. Check

With `enable_session_manager = true`:

```sh
INSTANCE_ID=$(terraform output -raw instance_id)
aws ssm start-session --target "$INSTANCE_ID"
```

On the instance:

```sh
systemctl status idunio-vault
docker logs idunio-vault
curl --cacert /var/lib/idunio-vault-ca/ca.crt -fsS https://127.0.0.1:8080/readyz
docker inspect idunio-vault --format '{{json .Config.Env}}'
```

The last command lists the environment of the container: it holds paths and
limits only, never the master key or a token.

Session Manager makes root out of anyone in the account allowed to start a
session on the instance, and root reads the secret files. It is off by
default; when you turn it on, restrict `ssm:StartSession` to the people who
may hold the master key
(https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-access-control.html).

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `aws_region` | `us-east-1` | region of every resource |
| `name` | `idunio-vault` | name prefix |
| `image` | required | `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>` |
| `ami_id` | required | one specific Amazon Linux 2023 arm64 AMI |
| `instance_type` | `t4g.small` | EC2 instance type (arm64 AMI) |
| `create_vpc` | `false` | create a VPC instead of using the default VPC |
| `vpc_cidr` | `10.40.0.0/16` | CIDR of the created VPC |
| `private_subnet_cidr`, `public_subnet_cidr` | `10.40.1.0/24`, `10.40.2.0/24` | subnets of the created VPC |
| `availability_zone` | first zone of the region | where the instance and data volume live |
| `allowed_cidrs` | `["10.0.0.0/8"]` | CIDRs allowed on port 8080 |
| `assign_public_ip` | `false` | public IP; removes the NAT gateway and the VPC endpoints |
| `enable_session_manager` | `false` | attach `AmazonSSMManagedInstanceCore` |
| `master_keys_secret_arn` | required | ARN of the secret holding `VAULT_MASTER_KEYS` |
| `access_tokens_secret_arn` | required | ARN of the secret holding `VAULT_ACCESS_TOKENS` |
| `access_token_scopes` | `""` | value of `VAULT_ACCESS_TOKEN_SCOPES` |
| `tls_certificate_secret_arn`, `tls_private_key_secret_arn` | none | PEM certificate chain and private key as secret strings; when unset, the certificate is generated on the instance |
| `tls_subject_alternative_names` | `["DNS:idunio-vault"]` | extra names of the generated certificate |
| `secrets_kms_key_arn` | none | KMS key that encrypts the secrets, when it is not the default `aws/secretsmanager` |
| `backup_bucket_name` | required | globally unique bucket name |
| `backup_prefix` | `""` | prefix the instance may use inside the bucket |
| `backup_kms_key_arn` | none | KMS key of the bucket (SSE-KMS); the role gets `kms:Decrypt` and `kms:GenerateDataKey` on it |
| `noncurrent_version_expiration_days` | `30` | days a non-current object version is kept |
| `object_lock_retention_days` | `0` | Object Lock governance retention; `0` turns it off; can only be set when the bucket is created |
| `data_disk_size_gb` | `20` | encrypted volume on `/data`; `0` keeps the database on the root volume |
| `root_volume_size_gb` | `20` | root volume size |
| `rate_limit_per_second` | `50` | `VAULT_RATE_LIMIT_PER_SECOND` |
| `access_log_retention_days` | `400` | `VAULT_ACCESS_LOG_RETENTION_DAYS` |
| `backup_request_timeout` | `10s` | `VAULT_BACKUP_REQUEST_TIMEOUT` |
| `container_memory_limit` | `1g` | memory limit passed to `docker run` |

## Network

Without `assign_public_ip` the instance has a private IP only.

- Default VPC (`create_vpc = false`): reach S3 and Secrets Manager through
  whatever the default VPC has (public subnets with a public IP, a NAT
  gateway, or VPC endpoints you add). Without any of them the vault cannot
  start. The region must have a default VPC.
- Created VPC (`create_vpc = true`): the module creates an internet gateway.
  With `assign_public_ip = true` the instance sits in the public subnet. With
  `false` it sits in a private subnet behind a NAT gateway, plus a gateway
  endpoint for S3 and an interface endpoint for Secrets Manager, so the bucket
  and the secrets stay on the AWS network.

The image is public on GHCR, so the instance only needs to pull it.

## Master key rotation and the bucket

A rotation rewraps the current objects, but the previous versions keep the
data keys wrapped by the retired master key. They disappear when
`noncurrent_version_expiration_days` pass. Until then anyone who can read the
bucket and knows the retired key can unwrap them: rotate because a key may
have leaked only buys safety after the old versions are gone. Lower
`noncurrent_version_expiration_days` before such a rotation, or delete the old
versions by hand after it.

## Limits

- Restoring to a new instance: apply with the same `backup_bucket_name` and
  `backup_prefix` and an empty data volume. The vault restores `vault.db` from
  the bucket when the file is missing.
- Changing a secret ARN, the scopes or any value that goes into the unit
  needs `terraform taint aws_instance.vault` to reach the instance.

## Sources

- S3 Block Public Access: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- S3 bucket policy example denying insecure transport: https://docs.aws.amazon.com/AmazonS3/latest/userguide/require-tls.html
- S3 default encryption: https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html
- S3 lifecycle noncurrent version expiration: https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html
- S3 Object Lock: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
- EBS device names on Nitro instances: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nvme-ebs-volumes.html
- EBS encryption: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html
- IMDSv2 hop limit 2 for containers: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html
- Secrets Manager IAM policies: https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_iam-policies.html
- Session Manager access control: https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-access-control.html
- VPC endpoints: https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints.html
- Docker runtime constraints: https://docs.docker.com/engine/containers/run/#runtime-constraints-on-resources
