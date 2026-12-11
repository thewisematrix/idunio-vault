# Deploying the Idunio Vault

The vault is one Go binary in one container. It keeps SQLite in `/data` and
copies every write to a bucket in real time. It is yours to run wherever you
want: this directory gives one way per kind of place, all equal.

| Where | Files | Guide |
|---|---|---|
| Any VM or server with Docker | `deploy/compose/` | [vm.md](vm.md) |
| AWS (EC2 + S3) | `deploy/terraform/aws/` | [deploy/terraform/aws/README.md](../../deploy/terraform/aws/README.md) |
| Google Cloud (GCE + GCS) | `deploy/terraform/gcp/` | [deploy/terraform/gcp/README.md](../../deploy/terraform/gcp/README.md) |

Nothing in these files is preset: every guide asks for the region, the
network, the bucket, the image digest, the machine sizes and the names of your
secrets. No file holds a bucket, an endpoint or an address of anyone's
environment.

Port `8080`. Health: `GET /healthz` (`{"status":"ok"}` while the process runs)
and `GET /readyz` (`200 {"status":"ready"}` only when the instance holds the
lease on the bucket, its database is open and its replication is healthy,
`503 {"status":"not_ready"}` otherwise). Both are public and
return nothing else; the details are in the signed `GET /v1/status`
(`idunio-vault admin status` with a `:write` client key). The
process runs as a non-root user (UID `65532`) and reads and writes only
`/data` and `/tmp`.

## Rules that apply everywhere

- **The master key is the only secret besides the TLS key.** It never goes
  into git, Terraform, a container image or an environment variable of the
  container. Every deployment here hands it over as a file
  (`VAULT_MASTER_KEYS_FILE`), mode `0400`, owned by the vault user, so
  `docker inspect` shows only the path.
- **Callers use key pairs, not shared tokens.** The vault only holds the
  public keys (`VAULT_CLIENT_PUBLIC_KEYS`), which are plain configuration.
  The private half stays with each caller.
- **The vault serves TLS, always.** Without `VAULT_TLS_CERT_FILE` and
  `VAULT_TLS_KEY_FILE` it refuses to start. `VAULT_ALLOW_PLAINTEXT_HTTP=true`
  is only for a vault behind a proxy that terminates TLS; the vault logs a
  warning at every start in that mode.
- **The image is pinned by digest.** `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`.
  No deployment file accepts `latest`.
- **The bucket is still private data.** Backups hold tenant keys wrapped by the
  master key: losing the master key loses every tenant key, and the bucket alone
  gives nothing without it. The replica also carries the access log in clear
  (tenant names, key ids, caller key ids, times).
- **One vault per bucket prefix.** The vault takes a lease in the prefix and
  refuses to start when another live vault holds it.
- **Retired master keys stay dangerous until the old versions are gone.** See
  [Rotate the master key](#rotate-the-master-key).

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `VAULT_MASTER_KEYS_FILE` | one of the two | file with the comma-separated `id:key-base64` list (32 bytes each); the first is the current key |
| `VAULT_MASTER_KEYS` | one of the two | the same list as an environment variable; the deployment files use the file form only |
| `VAULT_CLIENT_PUBLIC_KEYS` | one of the two | semicolon-separated `id=<public key>@tenant1\|tenant2[:read\|:provision\|:write]`; public keys, not secrets |
| `VAULT_CLIENT_PUBLIC_KEYS_FILE` | one of the two | file with the same list |
| `VAULT_LISTEN_ADDR` | no, `:8080` | HTTP listen address |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | yes unless plaintext is allowed | certificate chain and private key, PEM; reloaded when the files change |
| `VAULT_ALLOW_PLAINTEXT_HTTP` | no, `false` | `true` only behind a proxy that terminates TLS |
| `VAULT_DATA_DIR` | no, `/data` | directory of `vault.db` |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix` |
| `VAULT_BACKUP_ENDPOINT` | no | S3-compatible endpoint; `https://` unless it is only reachable from the vault host |
| `VAULT_BACKUP_REGION` | no | S3 region |
| `VAULT_BACKUP_REQUEST_TIMEOUT` | no, `10s` | deadline of every call to the bucket |
| `VAULT_RATE_LIMIT_PER_SECOND` | no, `50` | requests per second and per caller key; above it the vault answers 429 |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no, `400` | how long the access log is kept |
| `VAULT_ACCESS_LOG_ANCHOR_INTERVAL` | no, `5m` | how often the vault writes the hash of the newest access log entry to the bucket (10s to 24h) |

A caller entry is `id=<public key>@<tenants>`, `id=<public key>@<tenants>:provision`
or `id=<public key>@<tenants>:write`. After `@` (required) come the tenants the
caller may use, separated by `|`; `*` is every tenant. Without a suffix the
caller is **read-only**: it reads the keys of its tenants but never creates or
rotates one. `:provision` also creates the first keys of a tenant that lacks
them (Idunio needs it: `idunio=<public key>@*:provision`), but never rotates a
key. `:write` is for the key you rotate keys with (`idunio-vault admin`); keep
it away from the applications. The public key format and the signed request are in the
README of the repository.

Bucket credentials come from the standard variables of each cloud
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, the instance role
on AWS, Application Default Credentials on Google Cloud). Prefer the platform
identity over a static key.

The container image is `distroless/static` and has no shell, so it cannot run a
Docker `HEALTHCHECK` and `docker exec idunio-vault idunio-vault ...` does not
work: use the full path `/idunio-vault`. On a VM the systemd unit restarts the
container when the process exits.

## Rotate the master key

Tenant keys do not change. Only their wrapping changes, so clients keep their
tokens and ciphertexts, and the vault can stop for the rewrap without a
maintenance window: clients keep serving with the keys they already hold (see
"Soft TTL" in the README of the repository).

1. Generate the new key and give it a new id:
   ```sh
   openssl rand -base64 32
   ```
2. Put the new key **first** and keep the old one after it:
   `mk-2027-06:<new>,mk-2026-12:<old>`.
3. Stop the vault and run the rewrap once with the same configuration. It
   needs the instance lease, so it refuses to run while the vault serves:
   `docker compose stop vault && docker compose run --rm vault rewrap-master-key`
   with Compose, `systemctl stop idunio-vault` followed by the same container
   with the command `rewrap-master-key` on a VM.
4. Start the vault and wait for `idunio-vault admin status` to report
   `tenant keys needing rewrap 0`.
5. Remove the old key, restart, and wait for `/readyz`.
6. Retire the old wrapping in the bucket. The previous object versions still
   hold tenant keys wrapped by the old key: the bucket deletes them after the
   non-current version window (`noncurrent_version_expiration_days` in both
   Terraform modules) and, on Google Cloud, keeps them recoverable through
   soft delete for `soft_delete_retention_days` more. Until both windows are
   over, anyone who can read the bucket and knows the old key can unwrap them.
   To shorten that, lower the window before the rotation, or delete the old
   versions by hand after it.
7. Keep the old master key offline only as long as backups from before the
   rotation exist. Destroy it afterwards.

## Onboard a tenant

Applications only read keys. A tenant gets its keys once, from the operator,
with a client key whose entry ends in `:write`:

```sh
docker run --rm -e VAULT_ADMIN_URL=https://<vault address> \
  -e VAULT_ADMIN_CLIENT_KEY_ID=<write client key id> \
  -e VAULT_ADMIN_CLIENT_PRIVATE_KEY_FILE=/run/secrets/admin-private-key \
  -v <file with the private line>:/run/secrets/admin-private-key:ro \
  ghcr.io/thewisematrix/idunio-vault@sha256:<digest> admin provision-tenant <tenant>
```

The same command rotates a key (`admin create-next-generation <tenant>
<index|encryption|quarantine>`) and lists the keys of a tenant (`admin
list-keys <tenant>`). Every admin command is in the README of the repository.

## Replace the key of a caller

1. Generate a new key pair for the caller and add its public key with a new
   id to `VAULT_CLIENT_PUBLIC_KEYS`, keeping the old entry. Restart the vault.
2. Switch the caller to the new private key.
3. Remove the old entry. Restart the vault.

No secret store is involved: the old public key is harmless once removed.

The restart is `docker compose up -d` with Compose and
`systemctl restart idunio-vault` on AWS and Google Cloud. There the caller
keys are the Terraform variable `client_public_keys`; the service unit is part
of the user data, so change the tfvars file, apply, then `terraform taint` the
instance (`aws_instance.vault` or `google_compute_instance.vault`) and apply
again: the instance is replaced, the data volume is kept.

## Restore a backup

The vault restores by itself when it starts and `vault.db` does not exist in
`VAULT_DATA_DIR`, and it reconciles with the bucket at every start. To force a
restore, stop the vault, delete the database and start again with the same
`VAULT_BACKUP_URL`:

- Compose: `docker compose down`, `docker volume rm idunio-vault_vault-data`,
  `docker compose up -d`.
- AWS and Google Cloud: apply into a new instance with an empty data disk and
  the same bucket and prefix. Where the data disk failed to mount, the vault
  does not start: the unit refuses to run on the root disk.

The vault restores from `VAULT_BACKUP_URL` and then keeps writing to it. To
create a second environment from a backup, copy the objects to a new prefix
first (`aws s3 sync`, `gcloud storage cp -r`) and point the new environment at
the copy.

## Validate the deployment files

```sh
terraform -chdir=deploy/terraform/aws fmt -check -recursive
terraform -chdir=deploy/terraform/gcp fmt -check -recursive

terraform -chdir=deploy/terraform/aws init -backend=false && terraform -chdir=deploy/terraform/aws validate
terraform -chdir=deploy/terraform/gcp init -backend=false && terraform -chdir=deploy/terraform/gcp validate

bash deploy/terraform/aws/scripts/smoke-test-vm-scripts.sh
bash deploy/terraform/gcp/scripts/smoke-test-vm-scripts.sh

docker build -t idunio-vault:check .
```
