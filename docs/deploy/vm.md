# Run the vault on a VM (Docker Compose)

The vault is a single container. It keeps SQLite in `/data` inside the container
and copies every write to an S3 or GCS bucket in real time. The container needs:

- the image `ghcr.io/thewisematrix/idunio-vault`;
- a volume for `/data`;
- the environment variables below;
- network access to the bucket.

## 1. Create the bucket

Create a private, versioned bucket in S3, GCS or any S3-compatible service
(MinIO, Cloudflare R2, ...). Choose a prefix for the vault, for example
`s3://my-company-vault/idunio-vault`.

Create one access key that can only read, write, list and delete objects under
that prefix. Nothing else goes into the bucket.

## 2. Generate the master key and the access tokens

Run on your own machine, not on the VM:

```sh
openssl rand -base64 32
openssl rand -hex 32
```

The first value is the master key (32 bytes, base64). The second is an access
token.

- `VAULT_MASTER_KEYS` is a comma-separated list of `id:key`. The key is the
  base64 value. The id is a short name you choose, for example `mk-2026-12`.
  The first entry is the current key.
- `VAULT_ACCESS_TOKENS` is a comma-separated list of `id:token`. The id is a
  short name you choose and is what the access log records.
- Ids must not contain `:` or `,`. Tokens must not contain `,`.

Keep the master key in your password manager or secret manager. Losing it means
losing every data key: the backups are useless without it.

## 3. Write the environment file

```sh
mkdir -p /opt/idunio-vault && cd /opt/idunio-vault
curl -fsSLo compose.yaml https://raw.githubusercontent.com/thewisematrix/idunio-vault/master/deploy/compose/compose.yaml
curl -fsSLo .env https://raw.githubusercontent.com/thewisematrix/idunio-vault/master/deploy/compose/vault.env.example
chmod 600 .env
```

Edit `.env`:

```dotenv
VAULT_MASTER_KEYS=mk-2026-12:<openssl rand -base64 32>
VAULT_ACCESS_TOKENS=api-1:<openssl rand -hex 32>
VAULT_LISTEN_ADDR=:8080
VAULT_DATA_DIR=/data
VAULT_BACKUP_URL=s3://my-company-vault/idunio-vault
VAULT_BACKUP_REGION=us-east-1
AWS_ACCESS_KEY_ID=<access key id>
AWS_SECRET_ACCESS_KEY=<secret access key>
```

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

Leave out the optional variables you do not use. Do not set them to an empty
value.

For GCS the credentials come from Google Application Default Credentials. For
S3 they come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`,
`AWS_SESSION_TOKEN` or, on AWS, from the instance role.

## 4. TLS

The vault refuses nothing by itself, but the token travels in every request, so
run it behind TLS. Either mount a certificate and a key and set
`VAULT_TLS_CERT_FILE` and `VAULT_TLS_KEY_FILE`, or put a TLS proxy in front
(Caddy, nginx, a cloud load balancer) and keep the vault on localhost. With a
proxy, publish the port as `127.0.0.1:8080:8080`.

## 5. Start

```sh
docker compose up -d
docker compose logs -f
curl -fsS http://127.0.0.1:8080/readyz
```

`/healthz` answers when the process is alive. `/readyz` answers when the
database is open and the backup is configured.

## 6. Restore

Stop the container, delete the volume and start again:

```sh
docker compose down
docker volume rm idunio-vault_vault-data
VAULT_BACKUP_URL=s3://my-company-vault/idunio-vault docker compose up -d
```

When the vault starts and `vault.db` does not exist in `/data`, it restores the
database from the bucket. Point `VAULT_BACKUP_URL` at the prefix you want to
restore from (the production one, for a test environment).

## 7. Upgrade

```sh
docker compose pull
docker compose up -d
```

Pin a tag instead of `latest` for anything you rely on.
