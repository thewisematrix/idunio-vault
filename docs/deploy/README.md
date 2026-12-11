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

Port `8080`. Health: `GET /healthz` (alive) and `GET /readyz` (ready: the
database is open, the restore finished and the backup is configured). The
process runs as a non-root user (UID `65532`) and reads and writes only
`/data` and `/tmp`.

## Rules that apply everywhere

- **The master key and the access tokens are secrets.** They never go into
  git, Terraform, the Helm values, a container image or an environment
  variable of the container. Every deployment here hands them over as files
  (`VAULT_MASTER_KEYS_FILE`, `VAULT_ACCESS_TOKENS_FILE`), mode `0400`, owned by
  the vault user: a `tmpfs` on the VMs, a Kubernetes `Secret` volume in the
  chart. `docker inspect` and `kubectl get pod -o yaml` show only the path.
- **The vault serves TLS, always.** Without `VAULT_TLS_CERT_FILE` and
  `VAULT_TLS_KEY_FILE` it refuses to start. `VAULT_ALLOW_PLAINTEXT_HTTP=true`
  is only for a vault behind a proxy or service mesh that terminates TLS; the
  vault logs a warning at every start in that mode. The chart refuses to
  render that combination unless you ask for it explicitly.
- **The image is pinned by digest.** `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`.
  No deployment file accepts `latest`.
- **No secret in a backup makes the backup harmless, but the master key is
  everything.** Backups hold data keys wrapped by the master key. Losing the
  master key loses every data key. Losing the bucket alone gives nothing
  without the master key. The replica also carries the access log in clear
  (tenant names, key ids, token ids, times), so the bucket is still private
  data.
- **One vault per bucket prefix.** The vault takes a lease in the prefix and
  refuses to start when another live vault holds it. Never point two
  environments at the same prefix.
- **Retired master keys stay dangerous until the old versions are gone.** A
  rotation rewraps the current objects; the previous object versions keep the
  data keys wrapped by the retired key until the bucket deletes them. See
  [Rotate the master key](#rotate-the-master-key).

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `VAULT_MASTER_KEYS_FILE` | one of the two | file with the comma-separated `id:key-base64` list (32 bytes each); the first is the current key |
| `VAULT_MASTER_KEYS` | one of the two | the same list as an environment variable; the deployment files use the file form only |
| `VAULT_ACCESS_TOKENS_FILE` | one of the two | file with the comma-separated `id:token` list; several entries allow replacing a token without downtime |
| `VAULT_ACCESS_TOKENS` | one of the two | the same list as an environment variable |
| `VAULT_ACCESS_TOKEN_SCOPES` | no | `id=tenant1\|tenant2;id2=*`: tenants each token may use; a token without an entry can use every tenant; `id=...:read` cannot create keys |
| `VAULT_LISTEN_ADDR` | no, `:8080` | HTTP listen address |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | yes unless plaintext is allowed | certificate chain and private key, PEM; the certificate is reloaded when the files change |
| `VAULT_ALLOW_PLAINTEXT_HTTP` | no, `false` | `true` only behind a proxy or service mesh that terminates TLS |
| `VAULT_DATA_DIR` | no, `/data` | directory of `vault.db` |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix` |
| `VAULT_BACKUP_ENDPOINT` | no | S3-compatible endpoint (MinIO, R2, ...); `https://` unless it is only reachable from the vault host |
| `VAULT_BACKUP_REGION` | no | S3 region |
| `VAULT_BACKUP_REQUEST_TIMEOUT` | no, `10s` | deadline of every call to the bucket |
| `VAULT_RATE_LIMIT_PER_SECOND` | no, `50` | requests per second and per token; above it the vault answers 429 |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no, `400` | how long the access log is kept |

Bucket credentials come from the standard variables of each cloud
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, the instance role
on AWS, Application Default Credentials on Google Cloud, the pod identity on
Kubernetes). Prefer the platform identity over a static key: the Compose file
on a cloud VM can take the instance role too.

The container image is `distroless/static` and has no shell, so it cannot run a
Docker `HEALTHCHECK` and `docker exec idunio-vault idunio-vault ...` does not
work: use the full path `/idunio-vault`.

## Kubernetes

The chart runs a StatefulSet with one replica, a `PersistentVolumeClaim` for
`/data`, a `ClusterIP` Service and a `NetworkPolicy` for ingress and egress.
The pod runs as a non-root user with a read-only root filesystem, no
capabilities, the `RuntimeDefault` seccomp profile, an in-memory `/tmp` and no
service account token. A `startupProbe` on `/healthz` gives the restore up to
10 minutes before the liveness probe starts.

### 1. Create the secrets

The chart never renders a `Secret` for keys or tokens and has no value that
accepts a key or a token. Create the secret yourself; the chart mounts its
two keys as files.

```sh
openssl rand -base64 32
openssl rand -hex 32

kubectl -n vault create secret generic idunio-vault \
  --from-literal=VAULT_MASTER_KEYS='mk-2026-12:<openssl rand -base64 32>' \
  --from-literal=VAULT_ACCESS_TOKENS='api-1:<openssl rand -hex 32>'
```

Bucket credentials go into a second secret. Its keys are the environment
variable names (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, or the Google
ones). On a cloud cluster, give the pod its platform identity instead
(workload identity, IRSA) and leave `backupCredentials.existingSecretName`
empty.

```sh
kubectl -n vault create secret generic idunio-vault-backup-credentials \
  --from-literal=AWS_ACCESS_KEY_ID='<access key id>' \
  --from-literal=AWS_SECRET_ACCESS_KEY='<secret access key>'
```

Keep the master key value in your password manager too.

### 2. TLS

The vault needs a certificate. Two ways:

- **cert-manager** (the path for the Idunio staging on k3s): set
  `tls.certManager.enabled=true`, `tls.certManager.issuerRef` and
  `tls.certManager.dnsNames`, and `tls.existingSecretName` to the name of the
  `Secret` cert-manager must create. The chart renders the `Certificate`; the
  vault reloads the certificate when cert-manager renews it.
  ```yaml
  tls:
    enabled: true
    existingSecretName: idunio-vault-tls
    certManager:
      enabled: true
      issuerRef:
        group: cert-manager.io
        kind: ClusterIssuer
        name: letsencrypt-dns
      dnsNames:
        - vault.staging.idunio.internal
  ```
  With a private cluster use an internal issuer (for example `step-issuer`
  or a `CA` `Issuer`) so the name resolves inside the cluster.
- **Your own `Secret`** of type `kubernetes.io/tls`: set
  `tls.existingSecretName` to its name.

### 3. Install

```sh
helm upgrade --install idunio-vault deploy/helm/idunio-vault \
  --namespace vault --create-namespace \
  -f deploy/helm/idunio-vault/values-staging.yaml \
  --set image.digest=sha256:<digest of the release> \
  --set tls.existingSecretName=idunio-vault-tls \
  --set tls.certManager.enabled=true \
  --set tls.certManager.issuerRef.name=ca-issuer \
  --set tls.certManager.dnsNames='vault.vault.svc'
```

The digest wins over any tag in the values. `values-staging.yaml` holds the
staging backup settings and is the file to edit when the staging backup
target changes; it must never hold a key or a token.

```sh
kubectl -n vault rollout status statefulset/idunio-vault
kubectl -n vault port-forward svc/idunio-vault 8443:8080
curl --cacert ca.crt -fsS https://127.0.0.1:8443/readyz
```

With Argo CD, point an `Application` at the chart path of this repository and
set the secret names in the values. Do not pass keys or tokens as Argo CD
parameters: they would be stored in the `Application` object.

### 4. Who can call the vault, and what the vault can reach

The `NetworkPolicy` accepts TCP `8080` only from the sources listed in
`values.yaml`, and limits what the pod can reach to DNS plus the CIDRs you
list:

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
  egress:
    enabled: true
    allowDns: true
    allowedCidrs:
      - cidr: 10.0.0.0/8
```

With every ingress list empty the vault receives no traffic at all. With
egress enabled and `allowedCidrs` empty the pod reaches DNS and nothing else,
so it cannot reach the bucket: list the CIDRs of the S3 endpoint, the VPC
endpoints or the S3-compatible service. `allowCidrs` is for callers outside
the cluster. The chart needs a network plugin that enforces `NetworkPolicy`
(k3s does).

### Values

| Value | Meaning |
|---|---|
| `image.repository`, `image.digest` | image to run, always by digest; `image.tag` with `image.allowTagWithoutDigest` is for a throwaway cluster |
| `existingSecret.name` | secret holding `VAULT_MASTER_KEYS` and `VAULT_ACCESS_TOKENS`, mounted as files |
| `existingSecret.masterKeysKey`, `existingSecret.accessTokensKey` | key names inside that secret |
| `accessTokenScopes` | `VAULT_ACCESS_TOKEN_SCOPES` |
| `vault.listenAddr`, `vault.dataDir` | `VAULT_LISTEN_ADDR`, `VAULT_DATA_DIR` |
| `vault.allowPlaintextHttp` | only behind a proxy or service mesh that terminates TLS |
| `rateLimitPerSecond`, `accessLogRetentionDays`, `backupRequestTimeout` | `VAULT_RATE_LIMIT_PER_SECOND`, `VAULT_ACCESS_LOG_RETENTION_DAYS`, `VAULT_BACKUP_REQUEST_TIMEOUT` |
| `backup.url`, `backup.endpoint`, `backup.region` | `VAULT_BACKUP_URL`, `VAULT_BACKUP_ENDPOINT`, `VAULT_BACKUP_REGION` |
| `backupCredentials.existingSecretName` | secret whose keys are bucket credential variables, loaded with `envFrom` |
| `tls.enabled`, `tls.existingSecretName` | TLS `Secret` of type `kubernetes.io/tls` |
| `tls.certManager.*` | renders a cert-manager `Certificate` into that `Secret` |
| `persistence.storageClass`, `persistence.size` | the claim for `/data` |
| `startupProbe` | `/healthz`, 10 s period, 60 failures: 10 minutes for a long restore |
| `resources` | requests and limits of the container |
| `tmpVolume.sizeLimit` | in-memory `/tmp` |
| `networkPolicy.*` | who may call the vault and what the vault may reach |
| `serviceAccount.create` | the chart's `ServiceAccount` never mounts a token |
| `rewrapMasterKey.*` | the [master key rotation](#rotate-the-master-key) Job; renders only with `statefulSetStopped: true` |

## Rotate the master key

Data keys do not change. Only their wrapping changes.

1. Generate the new key and give it a new id:
   ```sh
   openssl rand -base64 32
   ```
2. Put the new key **first** and keep the old one after it:
   `mk-2027-06:<new>,mk-2026-12:<old>`. Restart the vault so it loads both
   keys, and wait for `/readyz`. From now on new data keys are wrapped by the
   new key.
3. Rewrap every existing data key with the current (first) key:
   - VM: `docker exec idunio-vault /idunio-vault rewrap-master-key`
   - AWS and Google Cloud: the same command on the instance
   - Kubernetes: `kubectl -n vault scale statefulset/idunio-vault --replicas=0`,
     wait for the pod to disappear, install with `--set rewrapMasterKey.enabled=true --set rewrapMasterKey.statefulSetStopped=true`,
     wait for the Job `idunio-vault-rewrap-master-key` to complete, read its
     log with `kubectl -n vault logs job/idunio-vault-rewrap-master-key`, then
     install with `rewrapMasterKey.enabled=false` and scale back to `1`. The
     chart refuses to render the Job without `statefulSetStopped: true`.
4. Remove the old key, restart, and wait for `/readyz`.
5. Retire the old wrapping in the bucket. The previous object versions still
   hold data keys wrapped by the old key: the bucket deletes them after the
   non-current version window (`noncurrent_version_expiration_days` in both
   Terraform modules) and, on Google Cloud, keeps them recoverable through
   soft delete for `soft_delete_retention_days` more. Until both windows are
   over, anyone who can read the bucket and knows the old key can unwrap them.
   To shorten that, lower the window before the rotation, or delete the old
   versions by hand after it.
6. Keep the old master key offline only as long as backups from before the
   rotation exist. Destroy it afterwards.

## Replace an access token

1. Add the new token next to the current one:
   `api-2:<new>,api-1:<old>`. Restart the vault.
2. Switch every caller to the new token.
3. Remove the old token: `api-2:<new>`. Restart the vault.
4. Destroy the old value where it was stored: the previous version of the
   Secrets Manager or Secret Manager secret, the previous Kubernetes `Secret`
   revision (the old object stays in the etcd history until compaction), or
   the old secret file.

On AWS and Google Cloud the restart is `systemctl restart idunio-vault` on the
instance. On Kubernetes replace the `Secret` and restart the StatefulSet:
`kubectl -n vault rollout restart statefulset/idunio-vault`.

## Restore a backup

The vault restores by itself when it starts and `vault.db` does not exist in
`VAULT_DATA_DIR`, and it reconciles with the bucket at every start. To force a
restore, stop the vault, delete the database and start again with the same
`VAULT_BACKUP_URL`:

- Compose: `docker compose down`, `docker volume rm idunio-vault_vault-data`,
  `docker compose up -d`.
- AWS and Google Cloud: apply into a new instance with an empty data disk and
  the same bucket and prefix. On Kubernetes, where the data disk failed to
  mount, the vault does not start: the unit refuses to run on the root disk.
- Kubernetes: `kubectl -n vault scale statefulset/idunio-vault --replicas=0`,
  delete the `PersistentVolumeClaim` `idunio-vault-data-0`, scale back to `1`.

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

helm lint deploy/helm/idunio-vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set tls.certManager.enabled=true --set tls.certManager.issuerRef.name=ca-issuer --set tls.certManager.dnsNames='vault.vault.svc'
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set rewrapMasterKey.enabled=true --set rewrapMasterKey.statefulSetStopped=true

docker build -t idunio-vault:check .
```

Each of these must fail with the message of its rule:

```sh
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set backup.endpoint=http://minio.example:9000 --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace vault --set existingSecret.name=idunio-vault --set backup.url=s3://bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set rewrapMasterKey.enabled=true
```
