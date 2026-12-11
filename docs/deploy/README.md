# Deploying the Idunio Vault

The vault is one Go binary in one container. It keeps SQLite in `/data` and
copies every write to a bucket in real time. Everything in this directory
starts that same container in a different place:

| Where | Files | Guide |
|---|---|---|
| Any VM with Docker | `deploy/compose/` | [vm.md](vm.md) |
| AWS (EC2 + S3) | `deploy/terraform/aws/` | [deploy/terraform/aws/README.md](../../deploy/terraform/aws/README.md) |
| Google Cloud (GCE + GCS) | `deploy/terraform/gcp/` | [deploy/terraform/gcp/README.md](../../deploy/terraform/gcp/README.md) |
| Kubernetes (Helm) | `deploy/helm/idunio-vault/` | [Kubernetes](#kubernetes) below |

Image: `ghcr.io/thewisematrix/idunio-vault`. Port `8080`. Health: `GET /healthz`
(alive) and `GET /readyz` (database open and backup configured). The process
runs as a non-root user (UID `65532`) and reads and writes only `/data`.

## Rules that apply everywhere

- **The master key and the access tokens are secrets.** They never go into
  git, Terraform, the Helm values, a container image or a command line that
  ends up in a shell history file. Each guide creates them outside the
  deployment and passes only a reference.
- **No secret in a backup makes the backup dangerous.** Backups hold data keys
  wrapped by the master key. Losing the master key loses every data key.
  Losing the bucket alone gives nothing without the master key.
- **TLS is mandatory outside localhost.** The token travels in every request.
  Serve TLS with the vault (`VAULT_TLS_CERT_FILE`, `VAULT_TLS_KEY_FILE`) or put
  a TLS proxy in front.
- **The SQLite file is the source of truth while the vault runs.** The bucket
  is the copy. Do not mount the same `/data` volume or the same bucket prefix
  into two running vaults.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `VAULT_MASTER_KEYS` | yes | comma-separated `id:key-base64` (32 bytes each); the first is the current key |
| `VAULT_ACCESS_TOKENS` | yes | comma-separated `id:token`; several entries allow replacing a token without downtime |
| `VAULT_LISTEN_ADDR` | no, `:8080` | HTTP listen address |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | no | when set, the vault serves HTTPS |
| `VAULT_DATA_DIR` | no, `/data` | directory of `vault.db` |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix` |
| `VAULT_BACKUP_ENDPOINT` | no | S3-compatible endpoint (MinIO, R2, ...) |
| `VAULT_BACKUP_REGION` | no | S3 region |

Bucket credentials come from the standard variables of each cloud
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, the instance role
on AWS, Application Default Credentials on Google Cloud).

The container image is `distroless/static` and has no shell, so it cannot run a
Docker `HEALTHCHECK`. On Kubernetes the probes call `/healthz` and `/readyz`;
on a VM the systemd unit restarts the container when the process exits.

## Kubernetes

The chart runs a StatefulSet with one replica, a `PersistentVolumeClaim` for
`/data`, a `ClusterIP` Service and a `NetworkPolicy`. The pod runs as a
non-root user with a read-only root filesystem, no capabilities, the
`RuntimeDefault` seccomp profile and no service account token.

### 1. Create the secrets

The chart never renders a `Secret` and has no value that accepts a key or a
token. Create two secrets yourself; the chart reads their names.

```sh
openssl rand -base64 32
openssl rand -hex 32

kubectl -n vault create secret generic idunio-vault \
  --from-literal=VAULT_MASTER_KEYS='mk-2026-12:<openssl rand -base64 32>' \
  --from-literal=VAULT_ACCESS_TOKENS='api-1:<openssl rand -hex 32>'
```

Bucket credentials go into a second secret. Its keys are the environment
variable names (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, or the Google
ones):

```sh
kubectl -n vault create secret generic idunio-vault-backup-credentials \
  --from-literal=AWS_ACCESS_KEY_ID='<access key id>' \
  --from-literal=AWS_SECRET_ACCESS_KEY='<secret access key>'
```

Keep the master key value in your password manager too.

### 2. Install

```sh
helm upgrade --install idunio-vault deploy/helm/idunio-vault \
  --namespace vault --create-namespace \
  -f deploy/helm/idunio-vault/values-staging.yaml

kubectl -n vault rollout status statefulset/idunio-vault
kubectl -n vault port-forward svc/idunio-vault 8080:8080
curl -fsS http://127.0.0.1:8080/readyz
```

`values-staging.yaml` is the configuration of the Idunio staging cluster (k3s,
namespace `vault`, S3-compatible bucket on MinIO). Adjust
`backup.url`, `backup.endpoint`, `backup.region` and `persistence.storageClass`.

With Argo CD, point an `Application` at the chart path of this repository and
set the two secret names in the values. Do not pass keys or tokens as Argo CD
parameters: they would be stored in the `Application` object.

### 3. Who can call the vault

The `NetworkPolicy` accepts TCP `8080` only from the sources listed in
`values.yaml`:

```yaml
networkPolicy:
  enabled: true
  allowNamespaces:
    - idunio
  allowWorkloads:
    - namespace: idunio
      podSelector:
        app.kubernetes.io/name: idunio-api
  allowCidrs:
    - cidr: 10.20.0.0/16
```

With every list empty the vault receives no traffic at all. `allowCidrs` is
for callers outside the cluster; the chart needs a network plugin that
enforces `NetworkPolicy` (k3s does).

### Values

| Value | Meaning |
|---|---|
| `image.repository`, `image.tag` | image to run; `tag` defaults to the chart `appVersion` |
| `existingSecret.name` | secret holding `VAULT_MASTER_KEYS` and `VAULT_ACCESS_TOKENS` |
| `existingSecret.masterKeysKey`, `existingSecret.accessTokensKey` | key names inside that secret |
| `vault.listenAddr`, `vault.dataDir` | `VAULT_LISTEN_ADDR`, `VAULT_DATA_DIR` |
| `backup.url`, `backup.endpoint`, `backup.region` | `VAULT_BACKUP_URL`, `VAULT_BACKUP_ENDPOINT`, `VAULT_BACKUP_REGION` |
| `backupCredentials.existingSecretName` | secret whose keys are bucket credential variables, loaded with `envFrom` |
| `tls.enabled`, `tls.existingSecretName` | TLS certificate and key of type `kubernetes.io/tls` |
| `persistence.storageClass`, `persistence.size` | the claim for `/data` |
| `resources` | requests and limits of the container |
| `networkPolicy.*` | who may call the vault |
| `serviceAccount.create` | the chart's `ServiceAccount` never mounts a token |
| `rewrapMasterKey.enabled` | creates the [master key rotation](#rotate-the-master-key) Job |

## Rotate the master key

Data keys do not change. Only their wrapping changes.

1. Generate the new key and give it a new id:
   ```sh
   openssl rand -base64 32
   ```
2. Put the new key **first** and keep the old one after it:
   `VAULT_MASTER_KEYS=mk-2027-06:<new>,mk-2026-12:<old>`.
3. Restart the vault so it loads both keys, and wait for `/readyz`.
4. Rewrap every data key with the current (first) key:
   - VM: `docker exec idunio-vault /idunio-vault rewrap-master-key`
   - AWS and Google Cloud: the same command through Session Manager or IAP SSH
   - Kubernetes: scale the StatefulSet to `0`, install with
     `--set rewrapMasterKey.enabled=true`, wait for the Job
     `idunio-vault-rewrap-master-key` to complete, read its log with
     `kubectl -n vault logs job/idunio-vault-rewrap-master-key`, install with
     `--set rewrapMasterKey.enabled=false` and scale back to `1`
5. Remove the old key, restart, and wait for `/readyz`.
6. Keep the old master key offline as long as backups from before the rotation
   exist (bucket versioning keeps the previously wrapped objects).

## Replace an access token

1. Add the new token next to the current one:
   `VAULT_ACCESS_TOKENS=api-2:<new>,api-1:<old>`. Restart the vault.
2. Switch every caller to the new token.
3. Remove the old token: `VAULT_ACCESS_TOKENS=api-2:<new>`. Restart the vault.
4. Delete the old value where it was stored: the previous version of the
   Secrets Manager or Secret Manager secret, or the previous Kubernetes
   `Secret` object.

On AWS and Google Cloud the restart is `systemctl restart idunio-vault` on the
instance. On Kubernetes replace the `Secret` and restart the StatefulSet:
`kubectl -n vault rollout restart statefulset/idunio-vault`.

## Restore a backup

The vault restores by itself when it starts and `vault.db` does not exist in
`VAULT_DATA_DIR`. To force a restore, stop the vault, delete the database and
start again with the same `VAULT_BACKUP_URL`:

- Compose: `docker compose down`, `docker volume rm idunio-vault_vault-data`,
  `docker compose up -d`.
- AWS and Google Cloud: apply into a new instance with an empty data disk and
  the same bucket and prefix.
- Kubernetes: `kubectl -n vault scale statefulset/idunio-vault --replicas=0`,
  delete the `PersistentVolumeClaim` `idunio-vault-data-0`, scale back
  to `1`.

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

helm lint deploy/helm/idunio-vault -f deploy/helm/idunio-vault/values-staging.yaml
helm template idunio-vault deploy/helm/idunio-vault --namespace vault -f deploy/helm/idunio-vault/values-staging.yaml
helm template idunio-vault deploy/helm/idunio-vault --namespace vault -f deploy/helm/idunio-vault/values-staging.yaml --set tls.enabled=true --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace vault -f deploy/helm/idunio-vault/values-staging.yaml --set rewrapMasterKey.enabled=true

docker build -t idunio-vault:check .
```
