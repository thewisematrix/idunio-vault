# Terraform: Idunio Vault on Google Cloud

Creates one Compute Engine instance (Debian 12 + Docker) running the vault
image, a GCS bucket for the backups, a service account with the least access
that connects both, and a firewall rule that opens only the vault port.

The master key and the access tokens never enter Terraform or its state. They
live in two Secret Manager secrets that you create outside Terraform; the
module receives only their names. At every boot the instance reads them
through its service account into files on a `tmpfs` mounted on
`/etc/idunio-vault` (mode `0400`, owned by the vault user). The container
reads them through `VAULT_MASTER_KEYS_FILE` and `VAULT_ACCESS_TOKENS_FILE`:
they are not environment variables, so `docker inspect` shows no secret. The
`tmpfs` is empty again at the next boot.

The vault always serves TLS. Give it a certificate (two more secrets) or let
the instance generate a private certificate authority and a server certificate
signed by it, and have the clients pin the CA certificate.

## What it creates

| Resource | Settings |
|---|---|
| GCS bucket | versioning on, uniform bucket-level access, public access prevention enforced, soft delete for `soft_delete_retention_days`, archived generations deleted after `noncurrent_version_expiration_days`, optional Cloud KMS key, incomplete multipart uploads aborted after 7 days |
| Service account | a project custom role on that bucket only: create, get, list, update and delete live objects; an IAM condition limits it to `backup_prefix` when set. It cannot change the bucket, its IAM or its lifecycle, and has no admin role |
| IAM | `roles/secretmanager.secretAccessor` on the two secrets only (plus the TLS secrets); with `backup_kms_key`, the encrypter/decrypter role on the key for the service account and for the Cloud Storage service account of the project |
| VPC, subnet, Cloud NAT | dedicated network without public IPs; Cloud NAT gives outbound internet |
| Firewall rules | inbound TCP `8080` from `allowed_cidrs` only; SSH from Identity-Aware Proxy only when `allow_iap_ssh` is true |
| Compute Engine Debian 12 | shielded VM, scope `cloud-platform`, startup script that runs at every boot and is idempotent, boot disk and optional data disk with `prevent_destroy` |
| `idunio-vault.service` | systemd unit that fetches the secrets as files, mounts the data disk, prepares TLS and runs the container with `--read-only --cap-drop=ALL --security-opt=no-new-privileges` |

GCS serves objects over TLS only on its default configuration; the bucket
keeps the Google default of refusing plain HTTP (`ssl: false` is never set).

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
  | gcloud secrets create idunio-vault-master-keys --replication-policy=automatic --data-file=-

printf '%s' "api-1:$(openssl rand -hex 32)" \
  | gcloud secrets create idunio-vault-access-tokens --replication-policy=automatic --data-file=-
```

Keep the master key value in your password manager too: it is the only copy
outside Google Cloud.

Old versions of these secrets stay in Secret Manager. After replacing a
token, destroy the versions that still hold the old value:
`gcloud secrets versions list idunio-vault-access-tokens` then
`gcloud secrets versions destroy idunio-vault-access-tokens --version=<number>`.

## 2. Pick the image name and the image digest

Both are required and neither is looked up for you: an image family resolves
to the newest image and would replace the instance on the next apply.

```sh
gcloud compute images list --project debian-cloud --no-standard-images \
  --filter="name~^debian-12-" --limit=5
```

Record the image name and keep using it; the instance ignores later changes
of `machine_image_name` until you replace it on purpose. The container image
is always `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`, never a tag.

## 3. TLS

- **Your certificate:** put the PEM chain in one secret and the PEM key in
  another, set `tls_certificate_secret_name` and
  `tls_private_key_secret_name`. The names of the certificate must match how
  callers reach the vault.
- **Generated:** leave both variables unset. The instance creates a CA under
  `/var/lib/idunio-vault-ca/` once, then issues a server certificate for
  `localhost`, `127.0.0.1`, the internal IP of the instance and
  `tls_subject_alternative_names` at every boot. Callers must pin `ca.crt`
  (copy it through IAP SSH or your own access path). No public certificate
  authority issued it, so browsers and default TLS stacks reject it until the
  CA is trusted.

## 4. Apply

```sh
cd deploy/terraform/gcp
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`: `project_id`, `machine_image_name`, `image`, a
globally unique `backup_bucket_name`, the two secret names and the CIDRs that
may call the vault.

```sh
gcloud services enable compute.googleapis.com storage.googleapis.com secretmanager.googleapis.com
terraform init
terraform plan
terraform apply
terraform output vault_endpoint
```

`terraform apply` later does not replace the instance when the machine image
or the startup script changes (both are in `ignore_changes`) and never deletes
the data disk (`prevent_destroy`). To move to a new image or a new startup
script, `terraform taint google_compute_instance.vault` and apply: the data
disk is reattached and the vault continues on the same database.

## 5. Check

With `allow_iap_ssh = true` and a user holding `roles/compute.osAdminLogin`:

```sh
gcloud compute ssh idunio-vault --zone us-central1-a --tunnel-through-iap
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

IAP SSH makes root out of anyone with the OS Login roles on the instance, and
root reads the secret files. It is off by default; when you turn it on, grant
`roles/compute.osLogin` and `roles/compute.osAdminLogin` only to the people
who may hold the master key.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `project_id` | required | project for every resource |
| `gcp_region`, `gcp_zone` | `us-central1`, `us-central1-a` | region and zone |
| `name` | `idunio-vault` | name prefix |
| `image` | required | `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>` |
| `machine_image_name`, `machine_image_project` | required, `debian-cloud` | one specific Debian 12 image |
| `machine_type` | `e2-small` | machine type |
| `network_cidr` | `10.40.1.0/24` | CIDR of the subnet |
| `allowed_cidrs` | `["10.0.0.0/8"]` | CIDRs allowed on port 8080 |
| `assign_public_ip` | `false` | external IP; removes Cloud NAT |
| `allow_iap_ssh` | `false` | SSH through Identity-Aware Proxy and OS Login |
| `master_keys_secret_name` | required | name of the secret holding `VAULT_MASTER_KEYS` |
| `access_tokens_secret_name` | required | name of the secret holding `VAULT_ACCESS_TOKENS` |
| `access_token_scopes` | `""` | value of `VAULT_ACCESS_TOKEN_SCOPES` |
| `tls_certificate_secret_name`, `tls_private_key_secret_name` | none | PEM certificate chain and private key; when unset, the certificate is generated on the instance |
| `tls_subject_alternative_names` | `["DNS:idunio-vault"]` | extra names of the generated certificate |
| `backup_bucket_name` | required | globally unique bucket name |
| `backup_prefix` | `""` | prefix the vault writes to inside the bucket and the only one the service account can use |
| `bucket_location` | `US` | bucket location |
| `backup_kms_key` | none | Cloud KMS key for the bucket |
| `noncurrent_version_expiration_days` | `30` | days an archived generation is kept |
| `soft_delete_retention_days` | `90` | days a deleted object or generation stays recoverable |
| `data_disk_size_gb` | `20` | persistent disk on `/data`; `0` keeps the database on the boot disk |
| `boot_disk_size_gb` | `20` | boot disk size |
| `rate_limit_per_second` | `50` | `VAULT_RATE_LIMIT_PER_SECOND` |
| `access_log_retention_days` | `400` | `VAULT_ACCESS_LOG_RETENTION_DAYS` |
| `backup_request_timeout` | `10s` | `VAULT_BACKUP_REQUEST_TIMEOUT` |
| `container_memory_limit` | `1g` | memory limit passed to `docker run` |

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

## Master key rotation and the bucket

A rotation rewraps the current objects, but the archived generations keep the
data keys wrapped by the retired master key. They are deleted when
`noncurrent_version_expiration_days` pass and stay recoverable through soft
delete for `soft_delete_retention_days` after that. Until both windows are
over, anyone who can read the bucket and knows the retired key can unwrap
them: rotate because a key may have leaked only buys safety afterwards. Lower
`noncurrent_version_expiration_days` before such a rotation, or destroy the
old generations by hand after it.

## Limits

- Restoring to a new instance: apply with the same `backup_bucket_name` and
  `backup_prefix` and an empty data disk. The vault restores `vault.db` from
  the bucket when the file is missing.
- The startup script runs at every boot and repeats its steps; it never
  touches `/var/lib/idunio-vault` or `/var/lib/idunio-vault-ca`.

## Sources

- Startup script on Compute Engine: https://cloud.google.com/compute/docs/instances/startup-script
- Docker Engine on Debian, with the repository key fingerprint: https://docs.docker.com/engine/install/debian/
- GCS bucket versioning: https://cloud.google.com/storage/docs/versioned-objects
- GCS soft delete: https://cloud.google.com/storage/docs/soft-delete
- GCS lifecycle, deleting non-current versions: https://cloud.google.com/storage/docs/lifecycle
- GCS uniform bucket-level access: https://cloud.google.com/storage/docs/uniform-bucket-level-access
- GCS public access prevention: https://cloud.google.com/storage/docs/public-access-prevention
- IAM conditions on object name prefix: https://cloud.google.com/storage/docs/iam-conditions
- GCS CMEK and the Cloud Storage service account: https://cloud.google.com/storage/docs/encryption/customer-managed-keys
- Secret Manager access control: https://cloud.google.com/secret-manager/docs/access-control
- IAP SSH firewall rule: https://cloud.google.com/iap/docs/using-tcp-forwarding
- Cloud NAT: https://cloud.google.com/nat/docs/set-up-manage-network-address-translation
- Shielded VM: https://cloud.google.com/compute/shielded-vm/docs/shielded-vm
- Docker runtime constraints: https://docs.docker.com/engine/containers/run/#runtime-constraints-on-resources
