# Terraform: Idunio Vault on AWS

Creates one EC2 instance running the vault image with Docker, an S3 bucket for
the backups and the least IAM access that connects both.

The master key never enters Terraform or its state. It
lives in one Secrets Manager secret that you create outside Terraform; the
module receives only its ARN. At every boot the instance reads it through its
instance role into a file on a `tmpfs` mounted on `/etc/idunio-vault` (mode
`0400`, owned by the vault user). The container reads it through
`VAULT_MASTER_KEYS_FILE`: it is not an environment variable, so `docker
inspect` shows no secret. The `tmpfs` is
empty again at the next boot.

The vault always serves TLS. Give it a certificate (two more secrets) or let
the instance generate a private certificate authority and a server certificate
signed by it, and have the clients pin the CA certificate.

Nothing is preset. Region, name, network, bucket, allowed CIDRs, image digest
and secret name are required variables: copy `terraform.tfvars.example`, fill
every value between `<` and `>`, and `terraform plan`.

## What it creates

| Resource | Settings |
|---|---|
| S3 bucket | versioning on, public access blocked, ACLs disabled, bucket policy denying requests without TLS, default encryption `AES256` (SSE-S3) or `aws:kms` when `backup_kms_key_arn` is set, incomplete multipart uploads aborted after 7 days, non-current versions expired after `noncurrent_version_expiration_days`, optional Object Lock in governance mode |
| IAM role and instance profile | `secretsmanager:GetSecretValue` on the master keys secret (and the TLS secrets) only, `s3` on the bucket prefix only without `s3:DeleteObjectVersion`, no `kms:*` unless you set a KMS key |
| Security group | inbound TCP `8080` from `allowed_cidrs` only, no SSH; outbound only TCP `443` to `allowed_egress_cidrs` |
| EC2 Amazon Linux 2023 | IMDSv2 required, root EBS encrypted, optional data EBS encrypted on `/data` with `prevent_destroy` |
| `idunio-vault.service` | systemd unit that fetches the secrets as files, mounts the data disk, prepares TLS and runs the container with `--read-only --cap-drop=ALL --security-opt=no-new-privileges` |

## 1. Create the master keys secret outside Terraform

Generate the value on your machine:

```sh
openssl rand -base64 32
```

The secret string is exactly the value of `VAULT_MASTER_KEYS`
(`id:value,id:value`). Do not put a trailing newline or quotes in it.

```sh
aws secretsmanager create-secret \
  --name <name of the master keys secret> \
  --secret-string "mk-2026-12:$(openssl rand -base64 32)"
```

Create the secret in the same region as the instance. Save the ARN the command
prints; it is the required variable. Keep the master key value in your
password manager too: it is the only copy outside AWS.

Callers are not secrets. `client_public_keys` holds the public key of each
caller (`id=<public key>@tenant-a|tenant-b`, separated by `;`) and goes
into the tfvars file like any other setting. Entries are read-only; only the
operator key that provisions tenants and rotates keys (`idunio-vault admin`)
ends in `:write`. Generate a caller key pair with
`idunio-vault generate-client-key` and keep the private half with the caller.

## 2. Pick the AMI and the image digest

Both are required and neither is looked up for you: a data source that takes
the newest AMI would replace the instance on the next apply.

```sh
aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text
```

Record the AMI ID you get and keep using it; the instance ignores later
changes of `ami_id` until you replace it on purpose. The image is always
`ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`, never a tag.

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

Edit `terraform.tfvars`: every value between `<` and `>`.

```sh
terraform init
terraform plan
terraform apply
terraform output vault_endpoint
```

Wait for the AWS recommendation of 15 minutes between enabling versioning on
a new bucket and the first write before provisioning the first tenant.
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

The last command lists the environment of the container: it holds paths,
public keys and limits only, never the master key.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `aws_region` | required | region of every resource |
| `name` | required | name prefix |
| `availability_zone` | required | zone of the instance and the data volume |
| `create_vpc` | required | `true` to create a VPC, `false` to use the default VPC of the region |
| `vpc_cidr`, `private_subnet_cidr`, `public_subnet_cidr` | required | CIDRs of the created VPC and subnets |
| `allowed_cidrs` | required | CIDRs allowed on port 8080 |
| `allowed_egress_cidrs` | required | CIDRs the instance may reach on TCP 443 (bucket, Secrets Manager, image registry, OS mirrors) |
| `assign_public_ip` | required | public IP; removes the NAT gateway and the VPC endpoints |
| `image` | required | `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>` |
| `ami_id` | required | one specific Amazon Linux 2023 arm64 AMI |
| `backup_bucket_name` | required | globally unique bucket name |
| `master_keys_secret_arn` | required | ARN of the secret holding `VAULT_MASTER_KEYS` |
| `client_public_keys` | required | value of `VAULT_CLIENT_PUBLIC_KEYS`, public keys only |
| `instance_type` | required | EC2 instance type (arm64 AMI) |
| `enable_session_manager` | `false` | attach `AmazonSSMManagedInstanceCore` |
| `tls_certificate_secret_arn`, `tls_private_key_secret_arn` | none | PEM certificate chain and private key as secret strings; when unset, the certificate is generated on the instance |
| `tls_subject_alternative_names` | `[]` | extra names of the generated certificate |
| `secrets_kms_key_arn` | none | KMS key that encrypts the secrets, when it is not the default `aws/secretsmanager` |
| `backup_prefix` | `""` | prefix the instance may use inside the bucket |
| `backup_kms_key_arn` | none | KMS key of the bucket (SSE-KMS); the role gets `kms:Decrypt` and `kms:GenerateDataKey` on it |
| `noncurrent_version_expiration_days` | `30` | days a non-current object version is kept |
| `object_lock_retention_days` | `0` | Object Lock governance retention; `0` turns it off; can only be set when the bucket is created |
| `data_disk_size_gb` | required | encrypted volume on `/data`; `0` keeps the database on the root volume |
| `root_volume_size_gb` | required | root volume size |
| `rate_limit_per_second` | `50` | `VAULT_RATE_LIMIT_PER_SECOND` |
| `access_log_retention_days` | `400` | `VAULT_ACCESS_LOG_RETENTION_DAYS` |
| `access_log_anchor_interval` | `5m` | `VAULT_ACCESS_LOG_ANCHOR_INTERVAL` |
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
tenant keys wrapped by the retired master key. They disappear when
`noncurrent_version_expiration_days` pass. Until then anyone who can read the
bucket and knows the retired key can unwrap them: rotate because a key may
have leaked only buys safety after the old versions are gone. Lower
`noncurrent_version_expiration_days` before such a rotation, or delete the old
versions by hand after it.

## Limits

- Restoring to a new instance: apply with the same `backup_bucket_name` and
  `backup_prefix` and an empty data volume. The vault restores `vault.db` from
  the bucket when the file is missing.
- Changing the secret ARN, the caller keys or any value that goes into the unit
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
