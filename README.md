# idunio-vault

A small, self-hosted key service that works like a KMS for applications that encrypt personal identifiers. It creates **data keys**, keeps each one wrapped by a **master key** that only you hold, and hands a data key only to a **client** that signs its request with its own private key. The data key travels back **sealed to that client's public key**, so it is never readable on the wire, in a proxy or in a log.

The vault never receives or stores the identifiers themselves. A client fetches a data key, encrypts locally (for example with AES-256-SIV for deterministic tokens) and stores the key id next to each ciphertext.

Licensed under the Apache License 2.0. The code is public so you can audit everything described here.

## Contents

- [How it works](#how-it-works)
- [Security model and limits](#security-model-and-limits)
- [Configuration](#configuration)
- [Client keys](#client-keys)
- [Signing a request](#signing-a-request)
- [Opening a sealed data key](#opening-a-sealed-data-key)
- [API v1](#api-v1)
- [Health](#health)
- [Running the vault](#running-the-vault)
- [Operations](#operations)
- [Development](#development)

## How it works

- **One active data key per tenant.** A tenant's data keys have increasing **generations** (1, 2, 3...); the highest generation is the active one. Deterministic encryption depends on the key, so creating a new key changes every token a client produces afterwards. Creating a key is therefore always explicit, and older keys stay readable by id.
- A data key is 64 random bytes from `crypto/rand` (the key size of AES-256-SIV).
- Each data key is stored **wrapped** with AES-256-GCM under the current master key. The associated data binds the wrapped value to its key id, tenant, generation and creation time, so a wrapped key moved to another id, tenant or generation does not unwrap.
- **Backup in real time** to S3 (or an S3-compatible store) or Google Cloud Storage:
  - each new data key is written as its own object, `<prefix>/data-keys/<key_id>.json`, **before** it is committed to SQLite; after the commit the object is rewritten with `"committed": true`. If the first write fails, the creation fails and nothing changes;
  - the whole SQLite file (data keys and access log) is replicated continuously to `<prefix>/database` by [Litestream](https://litestream.io), embedded as a library.
- **Reconciliation on every start.** Before serving, the vault compares the database with every data key object in the bucket: keys present only in committed objects are imported (the highest generation of each tenant becomes active), objects that were never committed are ignored and reported, keys missing from the bucket are written again, and any difference in tenant, generation, creation time or key material stops the start-up. The reconciliation is idempotent, so a crash in the middle is resumed by the next start.
- **Automatic restore.** When `vault.db` is missing, the vault restores it from the bucket and then reconciles.
- **One instance per backup prefix.** At start-up the vault takes a lease object, `<prefix>/instance-lease.json`, with a conditional write (S3 `If-None-Match`/`If-Match`, Google Cloud Storage generation preconditions) and renews it every 15 seconds. A second instance on the same prefix waits (`serve`) or refuses (`rewrap-master-key`). If the lease cannot be renewed for 60 seconds, the vault keeps answering reads but pauses key creation and the database replication until the bucket is reachable again; if another instance took the lease meanwhile, the vault stops.
- **Access log:** every read, creation and refusal writes which client key asked, the tenant, the key id, the action, the outcome, the remote address, a request id and the time. Never key material. Entries are chained with HMAC-SHA256 under a key derived from the master key (HKDF), so editing or deleting an entry is detectable with `idunio-vault verify-access-log`. Entries older than `VAULT_ACCESS_LOG_RETENTION_DAYS` are deleted in small batches in the background.

## Security model and limits

What protects the data keys:

- The master keys exist only in the vault process (loaded from a file or environment variable at start-up; the environment variable is removed from the process right after it is read). The database and the bucket hold only wrapped keys.
- Clients authenticate with an Ed25519 signature over the method, path, body hash, timestamp, nonce and client key id. There is no shared secret: the vault stores only public keys. Timestamps more than 5 minutes off and reused nonces are refused.
- Responses carry each data key sealed with HPKE (RFC 9180, base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) to the client's X25519 public key, bound to the client key id, the request nonce, the tenant, the key id, the generation and the creation time. Only the private key of the requesting client opens it, and only for that request.
- HTTPS is required (TLS 1.2 or later, certificate reloaded from disk without restart, optional client certificates). Plain HTTP is accepted only with `VAULT_ALLOW_PLAINTEXT_HTTP=true`, for a proxy or service mesh that terminates TLS in front of the vault; the vault logs a warning on every start in that mode.
- Each client key can be limited to some tenants and to read-only use. Requests are rate-limited per client key, data key creation has its own lower limit, and addresses that keep failing authentication are throttled.
- Errors, logs and responses never include master keys, data keys, private keys or request bodies.

What you must still take care of:

- **The bucket content is sensitive metadata.** Data keys in the bucket are wrapped, but the replicated database also holds the access log in plain form (tenant names, key ids, client key ids, addresses and times). Keep the bucket private, encrypted at rest and reachable only by the vault.
- **Rotating the master key does not protect against a master key that already leaked.** `rewrap-master-key` rewrites every data key with the new master key, but earlier object versions and older Litestream snapshots in the bucket keep copies wrapped by the old one until they expire. Expire noncurrent object versions with a bucket lifecycle rule; Litestream removes old snapshots after its retention (24 hours by default). Only after both expire is the old master key useless to someone holding a copy of the bucket. If a data key itself leaked, create a new data key for that tenant and re-encrypt on the client side.
- The integrity chain of the access log detects edits and deletions in the middle; removing the oldest entries looks the same as retention, and the newest entries can be cut off by someone with write access to the database file. The bucket replica keeps its own copy.
- Run one vault per backup prefix. The lease enforces it, but two prefixes in the same bucket are two independent vaults.

## Configuration

Every setting comes from the environment. Secrets can come from files (`*_FILE`); leading and trailing whitespace and line breaks in these files are ignored.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `VAULT_MASTER_KEYS` / `VAULT_MASTER_KEYS_FILE` | exactly one | | Comma-separated `id:base64-key` entries, 32 bytes each. The first entry is the current master key; the others only unwrap keys during a rotation. Prefer the file form (mode 0400); the vault warns when a secret file is readable by group or others. |
| `VAULT_CLIENT_PUBLIC_KEYS` / `VAULT_CLIENT_PUBLIC_KEYS_FILE` | exactly one | | Semicolon-separated `id=<public key line>@<tenants>[:read]` entries; see [Client keys](#client-keys). Public keys are not secret. The file is re-read every 15 seconds, so keys can be added or revoked without a restart. |
| `VAULT_TLS_CERT_FILE` / `VAULT_TLS_KEY_FILE` | yes, unless plaintext is allowed | | PEM certificate (with chain) and private key. Both files are checked for changes every 30 seconds and reloaded. |
| `VAULT_TLS_CLIENT_CA_FILE` | no | | PEM bundle; when set, clients must also present a TLS certificate signed by it. |
| `VAULT_ALLOW_PLAINTEXT_HTTP` | no | `false` | `true` serves plain HTTP (only behind a proxy or mesh that terminates TLS) and also allows an `http://` backup endpoint. |
| `VAULT_LISTEN_ADDR` | no | `:8080` | Listen address. |
| `VAULT_DATA_DIR` | no | `/data` | Directory of the SQLite file `vault.db`. |
| `VAULT_BACKUP_URL` | yes | | `s3://bucket/prefix` or `gs://bucket/prefix`. |
| `VAULT_BACKUP_ENDPOINT` | no | | Endpoint of an S3-compatible store; path-style addressing is used when set. `http://` requires `VAULT_ALLOW_PLAINTEXT_HTTP=true`. |
| `VAULT_BACKUP_REGION` | for `s3://`, unless `AWS_REGION` is set | | S3 region. There is no default region. |
| `VAULT_BACKUP_EXPECTED_BUCKET_OWNER` | no | | 12-digit AWS account id; S3 requests of the vault fail if the bucket belongs to another account. |
| `VAULT_BACKUP_REQUEST_TIMEOUT` | no | `10s` | Deadline of every call the vault makes to the bucket (Litestream uses its own timeouts). |
| `VAULT_RATE_LIMIT_PER_SECOND` | no | `50` | Requests per second per client key, with bursts of twice that. Data key creation is limited to one tenth of it (at least 0.1 per second) with bursts of 10. A batch costs one extra request per 50 keys. |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no | `400` | Access log entries older than this are deleted. |

Bucket credentials come from the standard chain of each cloud: `AWS_*` variables, shared configuration files or the instance role for S3; Application Default Credentials for Google Cloud Storage. The vault needs to read, write, list and delete objects under the prefix; it never deletes object versions.

Generate a master key:

```sh
openssl rand -base64 32
```

## Client keys

Each client has two key pairs: **Ed25519** to sign requests and **X25519** to receive sealed data keys. The client keeps the private keys; the vault gets one public line:

```
ed25519:<32 bytes, base64url without padding>.x25519:<32 bytes, base64url without padding>
```

The matching private line (kept by the client only) is:

```
ed25519-seed:<32 bytes, base64url without padding>.x25519-private:<32 bytes, base64url without padding>
```

Generate a pair with `idunio-vault generate-client-key` (the private line goes to standard output only, with a warning on standard error) or with any Ed25519 and X25519 implementation.

Register the public line in `VAULT_CLIENT_PUBLIC_KEYS`:

```
billing-2026-12=ed25519:...x25519:...@*;reporting=ed25519:...x25519:...@acme|globex:read
```

- `id` (1 to 64 characters from `A-Z a-z 0-9 . _ -`) is what the client sends in `Vault-Client-Key-Id` and what the access log records.
- `@*` allows every tenant; `@acme|globex` allows only those tenants.
- `:read` makes the key read-only: it reads existing keys (including the active one) but never creates one.
- To rotate a client key without downtime, add a second entry with a new id, move the client to it, then remove the old entry.

## Signing a request

Every `/v1` request carries four headers:

| Header | Value |
|---|---|
| `Vault-Client-Key-Id` | The client key id. |
| `Vault-Timestamp` | Current time in RFC 3339, UTC, ending in `Z` (for example `2026-12-11T10:00:00Z`). Must be within 5 minutes of the vault clock. |
| `Vault-Nonce` | 16 fresh random bytes, base64url without padding. Never reuse one. |
| `Vault-Signature` | Ed25519 signature of the canonical request, base64url without padding. |

The canonical request is these seven lines joined by `\n` (no trailing newline):

```
IDUNIO-VAULT-REQUEST-V1
<HTTP method in upper case>
<path and query exactly as sent, for example /v1/tenants/acme/data-keys/get-or-create-active>
<lowercase hex SHA-256 of the request body; the hash of an empty body when there is none>
<Vault-Timestamp>
<Vault-Nonce>
<Vault-Client-Key-Id>
```

Pseudocode:

```
nonce      = base64url_nopad(random_bytes(16))
timestamp  = utc_now().format("YYYY-MM-DDTHH:MM:SSZ")
canonical  = join("\n", ["IDUNIO-VAULT-REQUEST-V1", method, path_and_query,
                         hex(sha256(body)), timestamp, nonce, client_key_id])
signature  = base64url_nopad(ed25519_sign(signing_private_key, canonical))
send headers Vault-Client-Key-Id, Vault-Timestamp, Vault-Nonce, Vault-Signature
keep nonce: it is needed to open the sealed data keys of the response
```

The signature does not depend on the host name, so it works through proxies that keep the path and body unchanged.

## Opening a sealed data key

Each data key in a response has `sealed_data_key`: base64url without padding of the 32-byte HPKE encapsulated key followed by the AES-256-GCM ciphertext.

- HPKE mode: base (RFC 9180), KEM DHKEM(X25519, HKDF-SHA256) (`0x0020`), KDF HKDF-SHA256 (`0x0001`), AEAD AES-256-GCM (`0x0002`).
- `info`: the ASCII string `idunio-vault/sealed-data-key/v1`.
- `aad`: these seven lines joined by `\n`, using the values of the response and of your request:

```
IDUNIO-VAULT-SEALED-DATA-KEY-V1
<Vault-Client-Key-Id of the request>
<Vault-Nonce of the request>
<tenant>
<key_id>
<generation, in decimal>
<created_at, exactly as in the response>
```

Pseudocode:

```
sealed   = base64url_decode(data_key.sealed_data_key)
enc, ct  = sealed[0:32], sealed[32:]
context  = hpke_setup_base_recipient(DHKEM_X25519_SHA256, HKDF_SHA256, AES_256_GCM,
                                     enc, x25519_private_key, info="idunio-vault/sealed-data-key/v1")
data_key = context.open(aad, ct)        # 64 bytes; fails if anything was altered
```

A complete, runnable client in Go (standard library only) is in [`examples/go-client`](examples/go-client/main.go): it generates a key pair, signs requests and opens sealed data keys. Its test runs it against the real vault.

## API v1

All bodies and responses are JSON. Responses carry `Cache-Control: no-store` and an `X-Request-Id` header; error bodies repeat the request id.

Identifiers:

- `tenant`: 1 to 128 characters from `A-Z a-z 0-9 . _ -`.
- `key_id`: `dk_` followed by 26 characters from `a-z 2-7` (128 random bits). It never contains `:` or `.`, so it is safe as a ciphertext prefix.

A data key in a response:

```json
{
  "key_id": "dk_3x7kq2m5d4n6par2s7t3v5w4yz",
  "tenant": "acme",
  "generation": 2,
  "sealed_data_key": "<base64url>",
  "sealing": "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM",
  "algorithm": "AES-256-SIV",
  "is_active": true,
  "created_at": "2026-12-11T14:03:22.123456789Z"
}
```

`algorithm` names what the data key is meant for; `sealing` names how it is protected in this response.

### Get or create the active data key of a tenant

`POST /v1/tenants/{tenant}/data-keys/get-or-create-active` (no body)

Returns the tenant's active data key and creates the first one when the tenant has none. Concurrent calls for a new tenant create exactly one key.

- `200` `{"data_key": {...}, "was_created": false}`
- `201` `{"data_key": {...}, "was_created": true}`

### Create a new data key for a tenant

`POST /v1/tenants/{tenant}/data-keys` (no body)

Creates the next generation and makes it active. The previous key stays readable by id with `"is_active": false`. **Every token produced with the new key differs from the tokens of the previous key.**

- `201` `{"data_key": {...}}`

### Get a data key by id

`GET /v1/tenants/{tenant}/data-keys/{key_id}`

- `200` `{"data_key": {...}}`
- `404` `data_key_not_found` when the key does not exist **or belongs to another tenant** (the access log records which).

### Get several data keys at once

`POST /v1/data-keys/batch-get`

For example when a client restarts. At most 1000 entries, of one or many tenants; repeated entries are returned once. Every tenant in the batch must be allowed for the client key.

```json
{"data_keys": [{"tenant": "acme", "key_id": "dk_..."}, {"tenant": "globex", "key_id": "dk_..."}]}
```

Response `200`:

```json
{
  "data_keys": [{"key_id": "dk_...", "tenant": "acme", "generation": 1, "sealed_data_key": "...", "sealing": "...", "algorithm": "AES-256-SIV", "is_active": true, "created_at": "..."}],
  "missing_data_keys": [{"tenant": "globex", "key_id": "dk_...", "reason": "data_key_not_found"}]
}
```

### Example with curl and openssl

```sh
BODY=''
METHOD=POST
URI=/v1/tenants/acme/data-keys/get-or-create-active
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
NONCE=$(openssl rand 16 | basenc --base64url | tr -d '=')
HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | awk '{print $NF}')
printf 'IDUNIO-VAULT-REQUEST-V1\n%s\n%s\n%s\n%s\n%s\n%s' "$METHOD" "$URI" "$HASH" "$TS" "$NONCE" "$CLIENT_KEY_ID" > canonical.txt
SIG=$(openssl pkeyutl -sign -inkey client-ed25519.pem -rawin -in canonical.txt | basenc --base64url | tr -d '=')
curl -sS -X "$METHOD" "https://vault.example.com$URI" \
  -H "Vault-Client-Key-Id: $CLIENT_KEY_ID" -H "Vault-Timestamp: $TS" \
  -H "Vault-Nonce: $NONCE" -H "Vault-Signature: $SIG"
```

Opening `sealed_data_key` needs an HPKE library; see the Go example.

### Errors

Every error has the shape `{"error": {"code": "...", "message": "...", "request_id": "..."}}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_tenant`, `invalid_key_id` | Identifier does not match its format. |
| 400 | `invalid_request_body` | The body is not the expected JSON object (unknown fields are rejected). |
| 400 | `batch_empty`, `batch_too_large` | Batch with no entries or more than 1000. |
| 401 | `signature_headers_missing` | No signature headers. |
| 401 | `signed_request_malformed` | A header is missing or has the wrong format. |
| 401 | `client_key_unknown` | `Vault-Client-Key-Id` is not configured. |
| 401 | `signature_invalid` | The signature does not match the canonical request. |
| 401 | `request_timestamp_out_of_range` | The timestamp is more than 5 minutes off. |
| 401 | `request_nonce_reused` | The nonce was already used. |
| 403 | `tenant_not_allowed_for_client_key` | The client key is not allowed to use that tenant. |
| 403 | `client_key_is_read_only` | A read-only client key tried to create a data key. |
| 404 | `data_key_not_found` | No such key for that tenant. |
| 404 | `route_not_found` | No route for this method and path. |
| 413 | `request_body_too_large` | The body exceeds 1 MiB. |
| 429 | `rate_limit_exceeded` | The client key exceeded its request rate (see `Retry-After`). |
| 429 | `data_key_creation_rate_limit_exceeded` | The client key exceeded its creation rate. |
| 429 | `too_many_failed_authentications` | Too many failed authentications from this address. |
| 500 | `data_key_unwrap_failed` | A stored key does not unwrap with the configured master keys. |
| 500 | `internal_error` | Unexpected failure; the logs carry the request id. |
| 503 | `backup_unavailable` | The key was not created because the bucket did not accept its object. Nothing changed. |
| 503 | `data_key_creation_paused` | The instance cannot renew its lease on the bucket; reads still work. |
| 503 | `request_nonce_tracking_full` | Too many recent requests to track; retry. |
| 503 | `vault_starting` | The vault is still restoring or reconciling. |

## Health

The listener opens as soon as the process starts, before the restore and the reconciliation.

- `GET /healthz` returns `200 {"status":"alive"}` while the process runs.
- `GET /readyz` returns `503 {"status":"starting","phase":"..."}` until the start-up finishes, then `200` with details: `instance_lease_held`, `data_key_creation` (`available` or `paused`), `database_replication` (`running`, `healthy`, `last_successful_sync_at`, `seconds_since_last_success`), `data_keys_needing_rewrap`, `pending_commit_markers`, `data_directory_free_bytes` and `warnings`. It returns `503` only when the database is not reachable, so that existing keys stay readable during a bucket outage; monitor `warnings` and `database_replication.healthy`.

Neither endpoint needs a signature.

## Running the vault

The container image is `ghcr.io/thewisematrix/idunio-vault`. It runs as a non-root user, listens on 8080 and keeps SQLite in `/data`. The binary is `/idunio-vault`. Pin the image by digest.

### Docker on any machine

```sh
docker run -d --name idunio-vault \
  --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp \
  -p 8080:8080 \
  -v idunio-vault-data:/data \
  -v /etc/idunio-vault/secrets:/run/secrets:ro \
  -v /etc/idunio-vault/tls:/tls:ro \
  -e VAULT_MASTER_KEYS_FILE=/run/secrets/master-keys \
  -e VAULT_CLIENT_PUBLIC_KEYS_FILE=/run/secrets/client-public-keys \
  -e VAULT_TLS_CERT_FILE=/tls/tls.crt \
  -e VAULT_TLS_KEY_FILE=/tls/tls.key \
  -e VAULT_BACKUP_URL=s3://<your-bucket>/<prefix> \
  -e VAULT_BACKUP_REGION=<your-region> \
  ghcr.io/thewisematrix/idunio-vault@sha256:<digest> serve
```

Bucket credentials come from the machine role, or from `AWS_*` / Application Default Credentials passed the same way. If the volume is lost, start the same command with an empty volume: the vault restores itself from the bucket.

### Other ways to run it

The repository also ships, side by side and with the same contract: a Compose file for a single machine, Terraform for AWS and Terraform for Google Cloud. See the `deploy/` directory and its guide.

## Operations

### Rotating the master key

Data keys do not change, so client tokens stay the same.

1. Generate a new master key and put it **first** in the master keys file, keeping the old one after it: `master-2027-01:<new>,master-2026-12:<old>`.
2. Stop the vault.
3. Run `/idunio-vault rewrap-master-key` once with the same configuration (for example `docker run --rm` with the same volume, files and variables, and the command `rewrap-master-key`). It takes the lease (and refuses while another instance holds it), restores and reconciles like `serve`, rewraps every data key wrapped by an older master key or format (writing the new object first, then SQLite), writes a fresh database snapshot to the bucket and releases the lease. Running it again is safe.
4. Start the vault. `/readyz` reports `data_keys_needing_rewrap: 0`.
5. After the noncurrent object versions and old Litestream snapshots expire (see [Security model and limits](#security-model-and-limits)), remove the old master key and restart. The start-up fails with a clear error if any data key still needs it.

### Checking the access log

`/idunio-vault verify-access-log` (read-only, can run next to `serve`) prints the number of checked, unsigned (written before the chain existed) and unverifiable (signed by a master key no longer configured) entries and the ids of entries that fail the check; it exits with an error when any entry fails.

### Restoring

Start the vault with an empty data directory and the same `VAULT_BACKUP_URL`. It restores the database from the bucket, reconciles it with the data key objects and only then reports ready. If the database exists but the prefix has no data key objects, the start-up stops: this usually means a wrong `VAULT_BACKUP_URL`; if you moved the backup on purpose, copy the `data-keys/` objects to the new prefix first.

### Uncommitted objects

If a creation fails after its object was written, the object stays with `"committed": false` (the vault tries to delete it). Such objects are never imported; the start-up log lists their ids and they can be deleted.

## Development

```sh
go test ./...
go build ./cmd/idunio-vault
```

The SQLite driver is `modernc.org/sqlite` (pure Go), so `CGO_ENABLED=0` builds a static binary. HPKE comes from the Go standard library (`crypto/hpke`, Go 1.26).
