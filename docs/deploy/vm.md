# Run the vault on a VM (Docker Compose)

The vault is a single container. It keeps SQLite in `/data` inside the container
and copies every write to an S3 or GCS bucket in real time. The container:

- runs as UID `65532`, without capabilities, with a read-only root filesystem
  and with `no-new-privileges`;
- reads the master keys from a file in `./secrets`, never from an environment
  variable, so `docker inspect` shows no secret;
- serves HTTPS from the certificate in `./tls`. Without a certificate it
  refuses to start.

Each caller authenticates with its own key pair: it signs every request with
an Ed25519 key and receives each tenant key sealed to its X25519 key. The vault
only knows the public keys, which are plain configuration.

## 0. Pin the release

Pick a released image digest and the commit of this repository you take the
files from. Never use `latest` or a branch name: whatever that points to can
change and ends up holding your master key.

```sh
IDUNIO_VAULT_REF=<tag or full commit SHA>
VAULT_IMAGE=ghcr.io/thewisematrix/idunio-vault@sha256:<digest of that release>
```

## 1. Create the bucket

Create a private, versioned bucket in S3, GCS or any S3-compatible service.
Choose a prefix for the vault, for example `s3://my-company-vault/idunio-vault`.

Create one access key that can only read, write, list and delete objects under
that prefix. On AWS or Google Cloud give the VM its instance identity instead
of a static key.

## 2. Generate the master key and the caller keys

Run on your own machine, not on the VM.

The master key is 32 random bytes:

```sh
openssl rand -base64 32
```

`VAULT_MASTER_KEYS_FILE` points to a file whose content is a comma-separated
list of `id:key`. The key is the base64 value. The id is a short name you
choose, for example `mk-2026-12`. The first entry is the current key. Ids must
not contain `:` or `,`.

Each caller (for example the Idunio) has a key pair. Generate one with the
vault itself and keep the private half with the caller:

```sh
docker run --rm <image> generate-client-key
```

The command prints the private key on standard output only: store it with the
caller and never in this repository, in the `.env` file or in a log. The
public half goes into `VAULT_CLIENT_PUBLIC_KEYS`, a semicolon-separated list:

```text
app=<public key>@tenant-a|tenant-b;idunio=<public key>@*:provision;operator=<public key>@*:write
```

- `id` is a short name you choose and is what the access log records.
- After `@` (required) come the tenants the caller may use, separated by `|`;
  `*` means every tenant.
- Without a suffix the caller is read-only: it reads keys and never creates
  one. The suffix `:provision` also creates the first keys of a tenant that
  lacks them, never a new generation; Idunio needs it. The suffix `:write` is
  for the operator key that rotates keys with `idunio-vault admin`; do not give
  it to applications.
- Several entries allow replacing the key of a caller without downtime.

Public keys are not secrets. Keep the master key in your password manager or
secret manager. Losing it means losing every tenant key: the backups are useless
without it.

## 3. Write the secrets, the certificate and the environment file

```sh
sudo mkdir -p /opt/idunio-vault/secrets /opt/idunio-vault/tls
sudo chown "$USER" /opt/idunio-vault/secrets /opt/idunio-vault/tls
cd /opt/idunio-vault
curl -fsSLo compose.yaml "https://raw.githubusercontent.com/thewisematrix/idunio-vault/$IDUNIO_VAULT_REF/deploy/compose/compose.yaml"
curl -fsSLo vault.env.example "https://raw.githubusercontent.com/thewisematrix/idunio-vault/$IDUNIO_VAULT_REF/deploy/compose/vault.env.example"
curl -fsSLo .env vault.env.example
chmod 600 .env
```

Write the master keys file. The content is exactly the list, on one line:

```sh
printf '%s' 'mk-2026-12:<openssl rand -base64 32>'  > secrets/master-keys
```

TLS certificate and key in `tls/tls.crt` and `tls/tls.key`. Use a certificate
from your CA or from a public certificate authority. For a private network you
can create your own certificate authority and issue the server certificate with
it; clients then pin `ca.crt`:

```sh
cd tls
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=My company vault CA" -out ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out tls.key
openssl req -new -key tls.key -subj "/CN=idunio-vault" -out tls.csr
printf '%s\n' "subjectAltName=DNS:vault.internal,IP:10.0.0.10" > tls.ext
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -sha256 -extfile tls.ext -out tls.crt
rm tls.csr tls.ext ca.srl
cd ..
```

The container runs as UID `65532`, so it has to be able to read those files:

```sh
sudo chown 65532:65532 secrets/master-keys tls/tls.key
sudo chmod 0400 secrets/master-keys tls/tls.key
sudo chmod 0444 tls/tls.crt
```

Edit `.env`:

```dotenv
VAULT_IMAGE=ghcr.io/thewisematrix/idunio-vault@sha256:<digest>
VAULT_MASTER_KEYS_FILE=/etc/idunio-vault/secrets/master-keys
VAULT_CLIENT_PUBLIC_KEYS=app=<public key>@*;operator=<public key>@*:write
VAULT_LISTEN_ADDR=:8080
VAULT_DATA_DIR=/data
VAULT_BACKUP_URL=<s3://bucket/prefix or gs://bucket/prefix>
VAULT_BACKUP_REGION=<S3 region>
VAULT_TLS_CERT_FILE=/etc/idunio-vault/tls/tls.crt
VAULT_TLS_KEY_FILE=/etc/idunio-vault/tls/tls.key
AWS_ACCESS_KEY_ID=<access key id>
AWS_SECRET_ACCESS_KEY=<secret access key>
```

| Variable | Required | Meaning |
|---|---|---|
| `VAULT_MASTER_KEYS_FILE` | one of the two | file with the comma-separated `id:key-base64` list (32 bytes each); the first is the current key |
| `VAULT_MASTER_KEYS` | one of the two | the same list as an environment variable. The deployment files use the file form only. |
| `VAULT_CLIENT_PUBLIC_KEYS` | one of the two | semicolon-separated `id=<public key>@tenant1\|tenant2[:read\|:provision\|:write]`; public keys, not secrets |
| `VAULT_CLIENT_PUBLIC_KEYS_FILE` | one of the two | file with the same list |
| `VAULT_LISTEN_ADDR` | no, `:8080` | HTTP listen address |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | yes | certificate chain and private key; without them the vault refuses to start |
| `VAULT_ALLOW_PLAINTEXT_HTTP` | no, `false` | `true` only behind a proxy or service mesh that terminates TLS |
| `VAULT_DATA_DIR` | no, `/data` | directory of `vault.db` |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix` |
| `VAULT_BACKUP_ENDPOINT` | no | S3-compatible endpoint (MinIO, R2, ...). Use an `https://` endpoint unless it is only reachable from this host. |
| `VAULT_BACKUP_REGION` | no | S3 region |
| `VAULT_BACKUP_REQUEST_TIMEOUT` | no, `10s` | deadline of every call to the bucket |
| `VAULT_RATE_LIMIT_PER_SECOND` | no, `50` | requests per second and per caller key; above it the vault answers 429 |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no, `400` | how long the access log is kept |
| `VAULT_ACCESS_LOG_ANCHOR_INTERVAL` | no, `5m` | how often the hash of the newest access log entry is written to the bucket (10s to 24h) |

Leave out the optional variables you do not use. Do not set them to an empty
value.

`VAULT_PUBLISH_ADDR` (`.env`) is the host address and port Compose publishes
the vault on. The default, `127.0.0.1:8080`, keeps the vault on the host. Set
`VAULT_PUBLISH_ADDR=<private address>:8080` to serve TLS from the vault itself on a
private address.

For GCS the credentials come from Google Application Default Credentials. For
S3 they come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`,
`AWS_SESSION_TOKEN` or, on AWS, from the instance role.

## 4. Behind a TLS proxy

To terminate TLS with Caddy, nginx or a load balancer on the same host, keep
`VAULT_PUBLISH_ADDR=127.0.0.1:8080`, remove `VAULT_TLS_CERT_FILE` and
`VAULT_TLS_KEY_FILE`, and set `VAULT_ALLOW_PLAINTEXT_HTTP=true`. The vault logs
a warning at every start in this mode.

## 5. Start

```sh
docker compose up -d
docker compose logs -f
curl --cacert tls/ca.crt -fsS https://127.0.0.1:8080/readyz
```

`/healthz` answers `{"status":"ok"}` when the process is alive. `/readyz`
answers `{"status":"ready"}` only when the instance holds the lease on the
bucket, the database is open and its replication is healthy,
`503 {"status":"not_ready"}` otherwise. For the details (lease,
replication, rewrap, disk, warnings) run `idunio-vault admin status` with a
`:write` client key.

## 6. Restore

Stop the container, delete the volume and start again:

```sh
docker compose down
docker volume rm idunio-vault_vault-data
docker compose up -d
```

When the vault starts and `vault.db` does not exist in `/data`, it restores the
database from the bucket. The vault restores from `VAULT_BACKUP_URL` and then
keeps writing to it. To create a second environment from a backup, copy the
objects to a new prefix first and point the new environment at the copy.

## 7. Upgrade

Change `VAULT_IMAGE` to the digest of the new release, then:

```sh
docker compose up -d
```

Sources:

- Docker Compose services reference: https://docs.docker.com/reference/compose-file/services/
- Runtime security options: https://docs.docker.com/engine/containers/run/#runtime-constraints-on-resources
- Certificate lifetime limit on Apple systems (825 days for leaf certificates issued by a private CA): https://support.apple.com/en-us/102369
