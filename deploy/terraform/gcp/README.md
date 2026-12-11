# Terraform: Idunio Vault on Google Cloud

Creates one Compute Engine instance (Debian 12 + Docker) running the vault
image, a GCS bucket for the backups, a service account with access only to that
bucket and to the two secrets, and a firewall rule that opens only the vault
port.

The master key and the access tokens never enter Terraform or its state. They
live in two Secret Manager secrets that you create outside Terraform; the module
receives only their names. At every boot the instance reads them through its
service account, writes them to `/etc/idunio-vault/vault.env` (mode `0600`)
and starts the container with that file.

## What it creates

| Resource | Settings |
|---|---|
| GCS bucket | versioning on, uniform bucket-level access, public access prevention enforced, optional Cloud KMS key, incomplete multipart uploads aborted after 7 days |
| Service account | `roles/storage.objectAdmin` on that bucket only, `roles/secretmanager.secretAccessor` on the two secrets only |
| VPC, subnet, Cloud NAT | dedicated network without public IPs; Cloud NAT gives outbound internet |
| Firewall rules | inbound TCP `8080` from `allowed_cidrs` only; SSH from Identity-Aware Proxy only when `allow_iap_ssh` is true |
| Compute Engine Debian 12 | shielded VM (secure boot, vTPM, integrity monitoring), scope `cloud-platform`, boot disk and optional data disk |

## 1. Create the secrets outside Terraform

Generate the values on your machine:

```sh
openssl rand -base64 32
openssl rand -hex 32
```

The secret payloads are exactly the values of `VAULT_MASTER_KEYS` and
`VAULT_ACCESS_TOKENS` (`id:value,id:value`). Do not add a trailing newline or
quotes.

```sh
printf '%s' "mk-2026-12:$(openssl rand -base64 32)" \
  | gcloud secrets create idunio-vault-master-keys --data-file=-

printf '%s' "api-1:$(openssl rand -hex 32)" \
  | gcloud secrets create idunio-vault-access-tokens --data-file=-
```

Keep the master key value in your password manager too: it is the only copy
outside Google Cloud.

## 2. Apply

```sh
cd deploy/terraform/gcp
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`: `project_id`, a globally unique
`backup_bucket_name`, the two secret names and the CIDRs that may call the
vault.

```sh
gcloud services enable compute.googleapis.com storage.googleapis.com secretmanager.googleapis.com
terraform init
terraform plan
terraform apply
terraform output vault_endpoint
```

## 3. Check

With `allow_iap_ssh = true` and a user holding `roles/compute.osAdminLogin`:

```sh
gcloud compute ssh idunio-vault --zone us-central1-a --tunnel-through-iap
```

On the instance:

```sh
systemctl status idunio-vault
docker logs idunio-vault
curl -fsS http://127.0.0.1:8080/readyz
```

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `project_id` | required | project for every resource |
| `gcp_region`, `gcp_zone` | `us-central1`, `us-central1-a` | region and zone |
| `name` | `idunio-vault` | name prefix |
| `image_tag` | `latest` | tag of `ghcr.io/thewisematrix/idunio-vault` |
| `machine_type` | `e2-small` | machine type |
| `network_cidr` | `10.40.1.0/24` | CIDR of the subnet |
| `allowed_cidrs` | `["10.0.0.0/8"]` | CIDRs allowed on port 8080 |
| `assign_public_ip` | `false` | external IP; replaces Cloud NAT; use only with the TLS secrets |
| `allow_iap_ssh` | `false` | SSH through Identity-Aware Proxy and OS Login |
| `master_keys_secret_name` | required | name of the secret holding `VAULT_MASTER_KEYS` |
| `access_tokens_secret_name` | required | name of the secret holding `VAULT_ACCESS_TOKENS` |
| `tls_certificate_secret_name`, `tls_private_key_secret_name` | none | PEM certificate chain and private key; when both are set the vault serves HTTPS |
| `backup_bucket_name` | required | globally unique bucket name |
| `backup_prefix` | `""` | prefix the vault writes to inside the bucket |
| `bucket_location` | `US` | bucket location |
| `backup_kms_key` | none | Cloud KMS key for the bucket; the service account gets `roles/cloudkms.cryptoKeyEncrypterDecrypter` on it |
| `data_disk_size_gb` | `20` | persistent disk on `/data`; `0` keeps the database on the boot disk |
| `boot_disk_size_gb` | `20` | boot disk size |

## Network

The instance has no external IP by default. Cloud NAT gives it outbound access
to pull the image, install Docker and reach GCS and Secret Manager. Reach it
from your network (Cloud VPN, VLAN attachments, a bastion) or through an
external HTTPS load balancer in front of the vault.

Disks are encrypted at rest by Google
(https://cloud.google.com/compute/docs/disks/disk-encryption). The service
account permissions come from IAM only because the instance uses the
`cloud-platform` scope
(https://cloud.google.com/compute/docs/access/service-accounts#accesscopesiam).

## Limits

- Restoring to a new instance: point `backup_bucket_name` and `backup_prefix`
  at the backup you want and apply into a fresh instance with an empty data
  disk. The vault restores `vault.db` from the bucket when the file is missing.

## Sources

- Docker Engine on Debian: https://docs.docker.com/engine/install/debian/
- GCS bucket versioning: https://cloud.google.com/storage/docs/versioned-objects
- GCS uniform bucket-level access: https://cloud.google.com/storage/docs/uniform-bucket-level-access
- GCS public access prevention: https://cloud.google.com/storage/docs/public-access-prevention
- Secret Manager access control: https://cloud.google.com/secret-manager/docs/access-control
- IAM roles for storage: https://cloud.google.com/storage/docs/access-control/iam-roles
- IAP SSH firewall rule: https://cloud.google.com/iap/docs/using-tcp-forwarding
- Cloud NAT: https://cloud.google.com/nat/docs/set-up-manage-network-address-translation
- Shielded VM: https://cloud.google.com/compute/shielded-vm/docs/shielded-vm
