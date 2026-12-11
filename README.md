# Idunio Vault

Key service for Idunio. It works like a small KMS: it creates **data keys**, keeps each one wrapped by a **master key** that you hold, and hands them only to authenticated callers. It never receives or stores personal data: Idunio encrypts identifiers (e-mail, phone, document) locally with the data key and prefixes each ciphertext with the data key id.

Licensed under the Apache License 2.0. The code is public so you can audit everything below.

## How it works

- One **active data key per tenant**. Idunio encrypts deterministically (AES-256-SIV, same input gives the same token, which identity resolution depends on), so changing a tenant's data key changes every token of that tenant. Creating a new key is therefore always an explicit call, and older keys stay readable by id.
- A data key is 64 random bytes from `crypto/rand` (AES-256-SIV takes a 64-byte key).
- Every data key is stored in SQLite **wrapped** with AES-256-GCM under the current master key. The associated data binds the wrapped value to its key id and tenant, so a wrapped key copied to another id or tenant does not unwrap.
- The master keys live only in the environment of the process. The database and the bucket hold only wrapped keys.
- **Backup in real time:**
  - each new data key is written as its own object in the bucket (`<prefix>/data-keys/<key_id>.json`, already wrapped) **before** the creation is confirmed; if the bucket write fails, the creation fails and nothing changes;
  - the whole SQLite file (data keys and access log) is replicated continuously to `<prefix>/database` by [Litestream](https://litestream.io), embedded as a library.
- **Automatic restore:** when the process starts and `vault.db` is missing, it restores the database from the bucket, then checks every data key object against the restored database. Keys present only in the bucket are imported (the newest key of each tenant becomes the active one); a key whose tenant, creation time or key material differs between the database and its object stops the start-up with an error.
- At every start the vault unwraps every stored data key once; a missing or wrong master key stops the start-up with an error that names the key ids involved.
- **Access log:** every read and creation of a data key writes who asked (the access token id), which key, which tenant, when, the action and the outcome. It never stores key material.
- **Authentication:** every `/v1` call needs `Authorization: Bearer <token>`. Tokens are compared in constant time against SHA-256 digests of the configured tokens.
- **Nothing secret is logged or returned in errors:** not the master keys, not the data keys, not the access tokens, not request bodies.
- Serve it over TLS: either set `VAULT_TLS_CERT_FILE` and `VAULT_TLS_KEY_FILE`, or put a TLS-terminating proxy in front of it.

Run **one** instance per database: SQLite and Litestream assume a single writer.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `VAULT_MASTER_KEYS` | yes | Comma-separated `id:base64-key` entries, 32 bytes each. The first entry is the current master key; the others are kept only to unwrap keys during a master key rotation. |
| `VAULT_ACCESS_TOKENS` | yes | Comma-separated `id:token` entries, each token at least 32 characters. The id is written to the access log. Several entries let you rotate a token without downtime. |
| `VAULT_LISTEN_ADDR` | no, default `:8080` | HTTP listen address. |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | no | When both are set, the vault serves HTTPS. |
| `VAULT_DATA_DIR` | no, default `/data` | Directory of the SQLite file `vault.db`. |
| `VAULT_BACKUP_URL` | yes | `s3://bucket/prefix` or `gs://bucket/prefix`. |
| `VAULT_BACKUP_ENDPOINT` | no | Endpoint of an S3-compatible store (MinIO, Cloudflare R2, etc.). Path-style addressing is used when it is set. |
| `VAULT_BACKUP_REGION` | no | S3 region. Without it the vault asks the bucket for its region (or uses `us-east-1` with a custom endpoint). |

Bucket credentials come from the standard chain of each cloud: `AWS_*` variables, shared config files, instance or pod roles for S3; Application Default Credentials for Google Cloud Storage. The bucket needs read, write, list and delete on the prefix.

Generate a master key and an access token:

```sh
openssl rand -base64 32   # master key material
openssl rand -hex 32      # access token
```

## Running

The container image is `ghcr.io/thewisematrix/idunio-vault`. It runs as a non-root user, listens on 8080 and keeps SQLite in `/data`.

```sh
docker run -d --name idunio-vault \
  -p 8080:8080 \
  -v idunio-vault-data:/data \
  -e VAULT_MASTER_KEYS="master-2026-12:$(cat master-key.b64)" \
  -e VAULT_ACCESS_TOKENS="idunio:$(cat access-token.txt)" \
  -e VAULT_BACKUP_URL="s3://my-vault-backups/production" \
  -e VAULT_BACKUP_REGION="us-east-1" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  ghcr.io/thewisematrix/idunio-vault serve
```

If the volume is lost, start the same command with an empty volume: the vault restores itself from the bucket.

Subcommands of the `idunio-vault` binary:

- `serve` starts the HTTP API.
- `rewrap-master-key` rewraps every data key with the current master key (see below).

## Health

- `GET /healthz` returns `200 {"status":"alive"}` while the process runs.
- `GET /readyz` returns `200 {"status":"ready"}` when the database answers and the backup is running, otherwise `503 {"status":"not_ready","reason":"..."}`.

Neither needs a token.

## API (v1)

Base URL: `https://vault.example.com`. Every `/v1` call needs `Authorization: Bearer <token>`. Bodies and responses are JSON. Responses carry `Cache-Control: no-store`.

Identifiers:

- `tenant`: 1 to 128 characters from `A-Z a-z 0-9 . _ -`.
- `key_id`: `dk_` followed by 26 characters from `a-z 2-7` (128 random bits). It never contains `:` or `.`, so it can be used as a ciphertext prefix.

A data key in a response:

```json
{
  "key_id": "dk_3x7kq2m5d4n6par2s7t3v5w4yz",
  "tenant": "acme",
  "data_key_base64": "<64 bytes, standard base64>",
  "algorithm": "AES-256-SIV",
  "is_active": true,
  "created_at": "2026-12-11T14:03:22.123456789Z"
}
```

### Get or create the active data key of a tenant

`POST /v1/tenants/{tenant}/data-keys/get-or-create-active`

Returns the tenant's active data key; creates it when the tenant has none yet. Concurrent calls for a tenant without a key create exactly one key. No body.

- `200` with `{"data_key": {...}, "was_created": false}` when the key already existed.
- `201` with `{"data_key": {...}, "was_created": true}` when it was created now.

```sh
curl -sS -X POST https://vault.example.com/v1/tenants/acme/data-keys/get-or-create-active \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

### Create a new data key for a tenant

`POST /v1/tenants/{tenant}/data-keys`

Creates a new data key and makes it the tenant's active key. The previous key stays readable by id with `"is_active": false`. **Every token Idunio produces with the new key differs from the tokens of the previous key.** No body.

- `201` with `{"data_key": {...}}`.

```sh
curl -sS -X POST https://vault.example.com/v1/tenants/acme/data-keys \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

### Get a data key by id

`GET /v1/tenants/{tenant}/data-keys/{key_id}`

Returns the key only when it belongs to `{tenant}`.

- `200` with `{"data_key": {...}}`.
- `404` `data_key_not_found` or `data_key_belongs_to_another_tenant`.

```sh
curl -sS https://vault.example.com/v1/tenants/acme/data-keys/dk_3x7kq2m5d4n6par2s7t3v5w4yz \
  -H "Authorization: Bearer $VAULT_TOKEN"
```

### Get several data keys at once

`POST /v1/data-keys/batch-get`

Returns many keys, of one or many tenants, in one call (for example when Idunio restarts). At most 1000 entries; repeated entries are returned once.

Request:

```json
{"data_keys": [{"tenant": "acme", "key_id": "dk_..."}, {"tenant": "globex", "key_id": "dk_..."}]}
```

Response `200`:

```json
{
  "data_keys": [{"key_id": "dk_...", "tenant": "acme", "data_key_base64": "...", "algorithm": "AES-256-SIV", "is_active": true, "created_at": "..."}],
  "missing_data_keys": [{"tenant": "globex", "key_id": "dk_...", "reason": "data_key_not_found"}]
}
```

`reason` is `data_key_not_found` or `data_key_belongs_to_another_tenant`.

```sh
curl -sS -X POST https://vault.example.com/v1/data-keys/batch-get \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"data_keys":[{"tenant":"acme","key_id":"dk_3x7kq2m5d4n6par2s7t3v5w4yz"}]}'
```

### Errors

Every error has the shape `{"error": {"code": "...", "message": "..."}}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_tenant` | `tenant` does not match the allowed format. |
| 400 | `invalid_key_id` | `key_id` does not match the allowed format. |
| 400 | `invalid_request_body` | The body is not the expected JSON object (unknown fields are rejected). |
| 400 | `batch_empty` | `data_keys` is empty. |
| 400 | `batch_too_large` | More than 1000 entries. |
| 401 | `access_token_missing` | No `Authorization: Bearer` header. |
| 401 | `access_token_invalid` | The token matches no configured token. |
| 404 | `data_key_not_found` | No key with this id. |
| 404 | `data_key_belongs_to_another_tenant` | The key exists but belongs to another tenant. |
| 404 | `route_not_found` | No route for this method and path. |
| 413 | `request_body_too_large` | The body exceeds 1 MiB. |
| 500 | `data_key_unwrap_failed` | The stored key does not unwrap with the configured master keys. |
| 500 | `internal_error` | Unexpected failure; see the vault logs. |
| 503 | `backup_unavailable` | The key was not created because its object could not be written to the bucket. Nothing changed; retry. |

## Rotating the master key

Data keys never change during a master key rotation, so Idunio's tokens stay the same.

1. Generate a new master key and put it **first** in `VAULT_MASTER_KEYS`, keeping the previous one after it: `VAULT_MASTER_KEYS="master-2027-01:<new>,master-2026-12:<old>"`.
2. Restart `serve`. New data keys are wrapped with the new master key; existing ones still unwrap with the old one.
3. Run `idunio-vault rewrap-master-key` with the same environment (for example `docker exec idunio-vault idunio-vault rewrap-master-key` or `kubectl exec`). It unwraps every data key wrapped by an older master key, wraps it with the current one, writes the new object to the bucket, then updates SQLite. It can run while `serve` is running, and running it again is safe.
4. Remove the old master key from `VAULT_MASTER_KEYS` and restart `serve`. The start-up fails with a clear error if any data key still needs the removed master key.

## Rotating an access token

Add a new `id:token` entry to `VAULT_ACCESS_TOKENS`, restart, move the callers to the new token, remove the old entry, restart.

## Development

```sh
go test ./...
go build ./cmd/idunio-vault
```

The SQLite driver is `modernc.org/sqlite` (pure Go), so `CGO_ENABLED=0` builds a static binary.
