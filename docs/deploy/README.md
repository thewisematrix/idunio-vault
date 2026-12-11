# Deploying the Idunio Vault

The vault is one Go binary in one container. It keeps SQLite in `/data` and
copies every write to a bucket in real time. It is yours to run wherever you
want: this directory gives one way per kind of place, all equal.

| Where | Files | Guide |
|---|---|---|
| Any VM or server with Docker | `deploy/compose/` | [vm.md](vm.md) |
| AWS (EC2 + S3) | `deploy/terraform/aws/` | [deploy/terraform/aws/README.md](../../deploy/terraform/aws/README.md) |
| Google Cloud (GCE + GCS) | `deploy/terraform/gcp/` | [deploy/terraform/gcp/README.md](../../deploy/terraform/gcp/README.md) |
| Kubernetes (Helm) | `deploy/helm/idunio-vault/` | [Kubernetes](#kubernetes) below |

Nothing in these files is preset: every guide asks for the region, the
network, the bucket, the image digest and the names of your secrets. No file
holds a bucket, an endpoint, an address or a namespace of anyone's
environment.

Port `8080`. Health: `GET /healthz` (alive) and `GET /readyz` (ready: the
database is open, the restore finished and the backup is configured). The
process runs as a non-root user (UID `65532`) and reads and writes only
`/data` and `/tmp`.

## Rules that apply everywhere

- **The master key is the only secret besides the TLS key.** It never goes
  into git, Terraform, the Helm values, a container image or an environment
  variable of the container. Every deployment here hands it over as a file
  (`VAULT_MASTER_KEYS_FILE`), mode `0400`, owned by the vault user: a `tmpfs`
  on the VMs, a Kubernetes `Secret` volume in the chart. `docker inspect` and
  `kubectl get pod -o yaml` show only the path.
- **Callers use key pairs, not shared tokens.** The vault only holds the
  public keys (`VAULT_CLIENT_PUBLIC_KEYS`), which are plain configuration.
  The private half stays with each caller.
- **The vault serves TLS, always.** Without `VAULT_TLS_CERT_FILE` and
  `VAULT_TLS_KEY_FILE` it refuses to start. `VAULT_ALLOW_PLAINTEXT_HTTP=true`
  is only for a vault behind a proxy or service mesh that terminates TLS; the
  vault logs a warning at every start in that mode.
- **The image is pinned by digest.** `ghcr.io/thewisematrix/idunio-vault@sha256:<digest>`.
  No deployment file accepts `latest`.
- **The bucket is still private data.** Backups hold data keys wrapped by the
  master key: losing the master key loses every data key, and the bucket alone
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
| `VAULT_CLIENT_PUBLIC_KEYS` | one of the two | semicolon-separated `id=<public key>@tenant1\|tenant2:read`; public keys, not secrets |
| `VAULT_CLIENT_PUBLIC_KEYS_FILE` | one of the two | file with the same list |
| `VAULT_LISTEN_ADDR` | no, `:8080` | HTTP listen address |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | yes unless plaintext is allowed | certificate chain and private key, PEM; reloaded when the files change |
| `VAULT_ALLOW_PLAINTEXT_HTTP` | no, `false` | `true` only behind a proxy or service mesh that terminates TLS |
| `VAULT_DATA_DIR` | no, `/data` | directory of `vault.db` |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix` |
| `VAULT_BACKUP_ENDPOINT` | no | S3-compatible endpoint; `https://` unless it is only reachable from the vault host |
| `VAULT_BACKUP_REGION` | no | S3 region |
| `VAULT_BACKUP_REQUEST_TIMEOUT` | no, `10s` | deadline of every call to the bucket |
| `VAULT_RATE_LIMIT_PER_SECOND` | no, `50` | requests per second and per caller key; above it the vault answers 429 |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no, `400` | how long the access log is kept |

A caller entry is `id=<public key>@<tenants>:read`. After `@` come the tenants
the caller may use, separated by `|`; `*` is every tenant; without `@` every
tenant. `:read` makes a caller that cannot create keys. The public key format
and the signed request are in the README of the repository.

Bucket credentials come from the standard variables of each cloud
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, the instance role
on AWS, Application Default Credentials on Google Cloud, the pod identity on
Kubernetes). Prefer the platform identity over a static key.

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

### 1. Create the secret

The chart never renders a `Secret` and has no value that accepts a key. Create
the one secret yourself; the chart mounts it as a file.

```sh
openssl rand -base64 32

kubectl -n <namespace> create secret generic idunio-vault \
  --from-literal=VAULT_MASTER_KEYS='mk-2026-12:<openssl rand -base64 32>'
```

Bucket credentials, when the cluster has no pod identity, go into a second
secret whose keys are the environment variable names (`AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY`, or the Google ones). Otherwise leave
`backupCredentials.existingSecretName` empty.

Keep the master key value in your password manager too.

### 2. TLS

The vault needs a certificate. Two ways:

- **cert-manager:** set `tls.certManager.enabled=true`,
  `tls.certManager.issuerRef` and `tls.certManager.dnsNames`, and
  `tls.existingSecretName` to the name of the `Secret` cert-manager must
  create. The chart renders the `Certificate`; the vault reloads the
  certificate when cert-manager renews it.
  ```yaml
  tls:
    enabled: true
    existingSecretName: idunio-vault-tls
    certManager:
      enabled: true
      issuerRef:
        group: cert-manager.io
        kind: ClusterIssuer
        name: <your issuer>
      dnsNames:
        - <name the callers use>
  ```
- **Your own `Secret`** of type `kubernetes.io/tls`: set
  `tls.existingSecretName` to its name.

### 3. Install

Write a values file for your cluster. Everything between `<` and `>` is
yours:

```yaml
image:
  digest: sha256:<digest of the release>
existingSecret:
  name: idunio-vault
clientPublicKeys: "<id>=<public key>@<tenant>|<tenant>"
backup:
  url: <s3://bucket/prefix or gs://bucket/prefix>
  endpoint: <https://endpoint of an S3-compatible service, or leave out>
  region: <S3 region, or leave out>
tls:
  enabled: true
  existingSecretName: idunio-vault-tls
networkPolicy:
  allowNamespaces:
    - <namespace of the callers>
  egress:
    allowedCidrs:
      - cidr: <CIDR the bucket is reachable at>
```

```sh
helm upgrade --install idunio-vault deploy/helm/idunio-vault \
  --namespace <namespace> --create-namespace \
  -f <your values file>

kubectl -n <namespace> rollout status statefulset/idunio-vault
kubectl -n <namespace> port-forward svc/idunio-vault 8443:8080
curl --cacert <ca of the certificate> -fsS https://127.0.0.1:8443/readyz
```

A missing required value stops `helm template` with a message naming it:
`existingSecret.name`, `clientPublicKeys`, `backup.url`, the image digest, the
TLS Secret.

With Argo CD, point an `Application` at the chart path of this repository.
The values hold public keys only; the master key stays in the `Secret`.

### 4. Who can call the vault, and what the vault can reach

The `NetworkPolicy` accepts TCP `8080` only from the sources you list, and
limits what the pod can reach to DNS plus the CIDRs you list:

```yaml
networkPolicy:
  enabled: true
  allowNamespaces:
    - <namespace>
  allowWorkloads:
    - namespace: <namespace>
      podSelector:
        app.kubernetes.io/name: <the caller>
  allowCidrs:
    - cidr: <CIDR of callers outside the cluster>
  egress:
    enabled: true
    allowDns: true
    allowedCidrs:
      - cidr: <CIDR of the S3 endpoint, the VPC endpoints or the S3-compatible service>
```

With every ingress list empty the vault receives no traffic at all. With
egress enabled and `allowedCidrs` empty the pod reaches DNS and nothing else,
so it cannot reach the bucket. The chart needs a network plugin that enforces
`NetworkPolicy`.

### Values

| Value | Meaning |
|---|---|
| `image.repository`, `image.digest` | image to run, always by digest; `image.tag` with `image.allowTagWithoutDigest` is for a throwaway cluster |
| `existingSecret.name` | secret holding `VAULT_MASTER_KEYS`, mounted as a file |
| `existingSecret.masterKeysKey` | key name inside that secret |
| `clientPublicKeys` | `VAULT_CLIENT_PUBLIC_KEYS` |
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
   - Kubernetes: `kubectl -n <namespace> scale statefulset/idunio-vault --replicas=0`,
     wait for the pod to disappear, install with `--set rewrapMasterKey.enabled=true --set rewrapMasterKey.statefulSetStopped=true`,
     wait for the Job `idunio-vault-rewrap-master-key` to complete, read its
     log with `kubectl -n <namespace> logs job/idunio-vault-rewrap-master-key`, then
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

## Replace the key of a caller

1. Generate a new key pair for the caller and add its public key with a new
   id to `VAULT_CLIENT_PUBLIC_KEYS`, keeping the old entry. Restart the vault.
2. Switch the caller to the new private key.
3. Remove the old entry. Restart the vault.

No secret store is involved: the old public key is harmless once removed.

On AWS and Google Cloud the restart is `systemctl restart idunio-vault` on the
instance. On Kubernetes change the values and restart the StatefulSet:
`kubectl -n <namespace> rollout restart statefulset/idunio-vault`.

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
- Kubernetes: `kubectl -n <namespace> scale statefulset/idunio-vault --replicas=0`,
  delete the `PersistentVolumeClaim` `<release>-idunio-vault-data-0`, scale
  back to `1`.

The vault restores from `VAULT_BACKUP_URL` and then keeps writing to it. To
create a second environment from a backup, copy the objects to a new prefix
first (`aws s3 sync`, `gcloud storage cp -r`) and point the new environment at
the copy.

## Validate the deployment files

The all-zero digest below only satisfies the format check; use it nowhere
else.

```sh
terraform -chdir=deploy/terraform/aws fmt -check -recursive
terraform -chdir=deploy/terraform/gcp fmt -check -recursive

terraform -chdir=deploy/terraform/aws init -backend=false && terraform -chdir=deploy/terraform/aws validate
terraform -chdir=deploy/terraform/gcp init -backend=false && terraform -chdir=deploy/terraform/gcp validate

bash deploy/terraform/aws/scripts/smoke-test-vm-scripts.sh
bash deploy/terraform/gcp/scripts/smoke-test-vm-scripts.sh

helm lint deploy/helm/idunio-vault --set --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set tls.certManager.enabled=true --set tls.certManager.issuerRef.name=ca-issuer --set tls.certManager.dnsNames='vault.example.svc'
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set rewrapMasterKey.enabled=true --set rewrapMasterKey.statefulSetStopped=true
docker build -t idunio-vault:check .
```

Each of these must fail with the message of its rule (missing caller keys,
missing secret name, missing image digest, missing TLS Secret, plain `http://`
endpoint, rewrap Job without the StatefulSet stopped):

```sh
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set backup.endpoint=http://s3-compatible.example:9000 --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls
helm template idunio-vault deploy/helm/idunio-vault --namespace example --set 'clientPublicKeys=example=ed25519:dGVzdA@*' --set existingSecret.name=idunio-vault --set backup.url=s3://example-bucket/vault --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 --set tls.existingSecretName=idunio-vault-tls --set rewrapMasterKey.enabled=true
```
