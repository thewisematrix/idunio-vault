# idunio-vault

A small, self-hosted key service that works like a KMS for applications that protect personal identifiers. For every **tenant** it keeps three kinds of keys, each with its own generations:

- an **index key** (HMAC-SHA256) that turns an identifier into a stable token for joins and identity;
- an **encryption key** (AES-256-GCM) that encrypts the identifier so it can be revealed later;
- a **quarantine key pair** (X25519) whose public half lets a client seal data while it cannot reach the vault, and whose private half never leaves the vault.

Every key is wrapped by a **master key** that only you hold, and the vault hands index and encryption keys only to a **client** that signs its request with its own private key. The key travels back **sealed to that client's public key**, so it is never readable on the wire, in a proxy or in a log. Applications only read: tenants are provisioned by a key with provision or write scope, and keys are rotated only by an operator key with write scope.

The vault never receives or stores the identifiers themselves.

Licensed under the Apache License 2.0. The code is public so you can audit everything described here.

## Contents

- [How it works](#how-it-works)
- [Security model and limits](#security-model-and-limits)
- [Configuration](#configuration)
- [Client keys](#client-keys)
- [Onboarding a tenant](#onboarding-a-tenant)
- [Signing a request](#signing-a-request)
- [Opening a sealed key](#opening-a-sealed-key)
- [Recommended value formats](#recommended-value-formats)
- [Caching keys on the client (soft TTL)](#caching-keys-on-the-client-soft-ttl)
- [Quarantine](#quarantine)
- [API v1](#api-v1)
- [Health](#health)
- [Running the vault](#running-the-vault)
- [Operations](#operations)
- [Development](#development)

## How it works

- **Purposes.** Every tenant key has a purpose: `index`, `encryption` or `quarantine`. All three are 32 random bytes from `crypto/rand` (for `quarantine`, the X25519 private key). The key id says the purpose: `ik_` (index), `ek_` (encryption) or `qk_` (quarantine), followed by 26 characters from `a-z 2-7` (128 random bits).
- **Independent generations.** Each (tenant, purpose) pair has generations 1, 2, 3...; the highest one is the active key of that purpose. Rotating the encryption key never touches the index key, and the other way round. Older generations stay readable by id, so old ciphertexts and quarantined batches keep opening.
- **Read-only by default.** Reading the active key **never creates one**: a tenant without keys answers `404 tenant_key_not_provisioned`. Provisioning a tenant is a separate route that needs a client key whose scope ends in `:provision` or `:write`; creating a new generation needs `:write`. An application that is compromised with its read-only key cannot create a key or change the active one, and a `:provision` key can only create the first keys of a tenant, never replace an active one.
- Each key is stored **wrapped** with AES-256-GCM under the current master key. The associated data binds the wrapped value to its key id, tenant, purpose, generation and creation time, so a wrapped key moved to another id, tenant, purpose or generation does not unwrap.
- **Backup in real time** to S3 (or an S3-compatible store) or Google Cloud Storage:
  - each new key is written as its own object, `<prefix>/tenant-keys/<key_id>.json`, **before** it is committed to SQLite; after the commit the object is rewritten with `"committed": true`. If the first write fails, the creation fails and nothing changes. A provisioning writes the objects of its three keys first and commits the three keys in one transaction;
  - the whole SQLite file (keys and access log) is replicated continuously to `<prefix>/database` by [Litestream](https://litestream.io), embedded as a library.
- **Reconciliation on every start.** Before serving, the vault compares the database with every key object in the bucket: keys present only in committed objects are imported (the highest generation of each tenant and purpose becomes active), objects that were never committed are ignored and reported, keys missing from the bucket are written again, and any difference in tenant, purpose, generation, creation time or key material stops the start-up. The reconciliation is idempotent, so a crash in the middle is resumed by the next start.
- **Automatic restore.** When `vault.db` is missing, the vault restores it from the bucket and then reconciles.
- **One instance per backup prefix.** At start-up the vault takes a lease object, `<prefix>/instance-lease.json`, with a conditional write (S3 `If-None-Match`/`If-Match`, Google Cloud Storage generation preconditions) and renews it every 15 seconds. A second instance on the same prefix waits (`serve`) or refuses (`rewrap-master-key`). If the lease cannot be renewed for 60 seconds, the vault keeps answering reads but pauses key creation, access log anchors and the database replication until the bucket is reachable again; if another instance took the lease meanwhile, the vault stops.
- **Access log:** every read, creation, unseal and refusal writes which client key asked and its scope (`read`, `provision`, `write`, or `maintenance_command` for a rewrap), the tenant, the key id, the action (which names the purpose, for example `get_active_index_key`), the outcome, the remote address, a request id and the time. Never key material. Entries are chained with HMAC-SHA256 under a key derived from the master key (HKDF), so editing or deleting an entry in the middle is detectable with `idunio-vault verify-access-log`. Entries older than `VAULT_ACCESS_LOG_RETENTION_DAYS` are deleted in small batches in the background.
- **Access log anchors.** Every `VAULT_ACCESS_LOG_ANCHOR_INTERVAL` (5 minutes by default) and when the process stops, if the log has new entries, the vault writes `<prefix>/access-log-anchors/<UTC timestamp>.json` with the id and the HMAC of the newest entry, its time, the anchor time and an HMAC of the anchor itself. `verify-access-log` checks the database against the newest anchor, which detects the newest entries being cut off.

## Security model and limits

What protects the keys:

- The master keys exist only in the vault process (loaded from a file or environment variable at start-up; the environment variable is removed from the process right after it is read). The database and the bucket hold only wrapped keys.
- Clients authenticate with an Ed25519 signature over the method, path, body hash, timestamp, nonce and client key id. There is no shared secret: the vault stores only public keys. Timestamps more than 5 minutes off and reused nonces are refused.
- **Replay after a restart.** Used nonces are kept in memory, so a restart forgets them. To close that gap the vault refuses every request whose `Vault-Timestamp` is earlier than the moment the process started (`401 request_signed_before_vault_start`); a client signs again with the current time and a new nonce. A request captured before a restart can therefore never be replayed after it.
- Responses carry each key sealed with HPKE (RFC 9180, base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM) to the client's X25519 public key, bound to the client key id, the request nonce, the tenant, the purpose, the key id, the generation and the creation time. Only the private key of the requesting client opens it, and only for that request.
- Quarantine private keys never leave the vault. The unseal route opens a batch key sealed to the tenant's quarantine public key and returns it sealed to the caller, in the same HPKE scheme. The batch key never appears in clear in a response, a log or the access log.
- HTTPS is required (TLS 1.2 or later, certificate reloaded from disk without restart, optional client certificates). Plain HTTP is accepted only with `VAULT_ALLOW_PLAINTEXT_HTTP=true`, for a proxy or service mesh that terminates TLS in front of the vault; the vault logs a warning on every start in that mode.
- Each client key can be limited to some tenants and is read-only unless its scope ends in `:provision` (also provisions tenants) or `:write` (also creates new generations). Requests are rate-limited per client key, key creation has its own lower limit, and addresses that keep failing authentication are throttled.
- Errors, logs and responses never include master keys, tenant keys, batch keys, private keys or request bodies.

What you must still take care of:

- **The bucket content is sensitive metadata.** Keys in the bucket are wrapped, but the replicated database also holds the access log in plain form (tenant names, key ids, client key ids, addresses and times). Keep the bucket private, encrypted at rest and reachable only by the vault.
- **Rotating the master key does not protect against a master key that already leaked.** `rewrap-master-key` rewrites every key with the new master key, but earlier object versions and older Litestream snapshots in the bucket keep copies wrapped by the old one until they expire. Expire noncurrent object versions with a bucket lifecycle rule; Litestream removes old snapshots after its retention (24 hours by default). Only after both expire is the old master key useless to someone holding a copy of the bucket. If a tenant key itself leaked, create the next generation of that purpose and re-encrypt or re-index on the client side.
- **Limits of the access log integrity.** The chain detects edits and deletions in the middle; removing the oldest entries looks the same as retention. The anchors detect the newest entries being cut off **up to the last anchor**: entries written after the newest anchor (at most one interval) can still be cut without trace, and someone who can delete objects in the bucket can delete anchors too. Keep the bucket write access to the vault alone, and consider Object Lock or a retention policy on `access-log-anchors/`.
- A client whose clock lags behind the vault is refused for up to that lag after each restart (`request_signed_before_vault_start`). Keep clocks synchronized.
- Run one vault per backup prefix. The lease enforces it, but two prefixes in the same bucket are two independent vaults.

## Configuration

Every setting comes from the environment. Secrets can come from files (`*_FILE`); leading and trailing whitespace and line breaks in these files are ignored.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `VAULT_MASTER_KEYS` / `VAULT_MASTER_KEYS_FILE` | exactly one | | Comma-separated `id:base64-key` entries, 32 bytes each. The first entry is the current master key; the others only unwrap keys during a rotation. Prefer the file form (mode 0400); the vault warns when a secret file is readable by group or others. |
| `VAULT_CLIENT_PUBLIC_KEYS` / `VAULT_CLIENT_PUBLIC_KEYS_FILE` | exactly one | | Semicolon-separated `id=<public key line>@<tenants>[:read\|:provision\|:write]` entries; see [Client keys](#client-keys). Public keys are not secrets. The file is re-read every 15 seconds, so keys can be added or revoked without a restart. |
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
| `VAULT_RATE_LIMIT_PER_SECOND` | no | `50` | Requests per second per client key, with bursts of twice that. Key creation is limited to one tenth of it (at least 0.1 per second) with bursts of 10; a provisioning counts as one creation. A batch costs one extra request per 50 entries. |
| `VAULT_ACCESS_LOG_RETENTION_DAYS` | no | `400` | Access log entries older than this are deleted. |
| `VAULT_ACCESS_LOG_ANCHOR_INTERVAL` | no | `5m` | How often the vault writes an access log anchor to the bucket when the log changed. A Go duration from `10s` to `24h`. |

Bucket credentials come from the standard chain of each cloud: `AWS_*` variables, shared configuration files or the instance role for S3; Application Default Credentials for Google Cloud Storage. The vault needs to read, write, list and delete objects under the prefix; it never deletes object versions.

Generate a master key:

```sh
openssl rand -base64 32
```

## Client keys

Each client has two key pairs: **Ed25519** to sign requests and **X25519** to receive sealed keys. The client keeps the private keys; the vault gets one public line:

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
app-2026-12=ed25519:...x25519:...@*;reporting=ed25519:...x25519:...@acme|globex;idunio=ed25519:...x25519:...@*:provision;operator=ed25519:...x25519:...@*:write
```

- `id` (1 to 64 characters from `A-Z a-z 0-9 . _ -`) is what the client sends in `Vault-Client-Key-Id` and what the access log records, together with the scope of the key.
- `@*` allows every tenant; `@acme|globex` allows only those tenants. The `@` part is required.
- **Without a suffix the key is read-only**: it reads keys, lists them, reads the quarantine public key and unseals quarantine batches, but never creates or rotates a key. `:read` is accepted and means the same.
- `:provision` allows everything `:read` allows **and** [provisioning a tenant](#provision-a-tenant-provision-or-write): it creates only the index, encryption and quarantine keys the tenant lacks, and repeating it changes nothing. It never creates a new generation, so it cannot replace an active key, and it cannot read `/v1/status`; those answer `403 client_key_is_provision_only`. Give it to an application that onboards its own tenants.
- `:write` allows everything `:provision` allows, plus creating new generations and reading `/v1/status`. Give it only to the operator key you use with `idunio-vault admin`, never to an application.
- To rotate a client key without downtime, add a second entry with a new id, move the client to it, then remove the old entry.

### Connecting Idunio

Idunio creates the keys of a new tenant itself, so its key needs `:provision`, not only `:read`. Idunio generates its key pair and shows you the public line; add it to `VAULT_CLIENT_PUBLIC_KEYS` as one entry:

```
idunio=<public line>@*:provision
```

Replace `*` with `tenant1|tenant2` to limit it to some tenants. With `:provision`, Idunio can read keys and provision the tenants it serves, but rotating a key stays with your operator key (`idunio-vault admin create-next-generation`).

## Onboarding a tenant

The `admin` mode of the same binary is an HTTPS client of the vault that signs with a `:write` client key. Nothing in it is preset: give it the URL and the key.

```sh
export VAULT_ADMIN_URL=https://vault.example.com
export VAULT_ADMIN_CLIENT_KEY_ID=operator
export VAULT_ADMIN_CLIENT_PRIVATE_KEY_FILE=/secure/operator-private-line

idunio-vault admin provision-tenant acme                    # index, encryption and quarantine keys, generation 1
idunio-vault admin list-keys acme                           # metadata only, never key material
idunio-vault admin get-quarantine-public-key acme
idunio-vault admin create-next-generation acme encryption   # rotation of one purpose
idunio-vault admin status                                   # lease, replication, rewrap, disk and warnings
idunio-vault admin provision-tenant acme --json             # the JSON response of the vault
```

| Option | Environment variable | Meaning |
|---|---|---|
| `--vault-url` | `VAULT_ADMIN_URL` | Base URL of the vault. `http://` is refused unless `--allow-plaintext-http` (`VAULT_ADMIN_ALLOW_PLAINTEXT_HTTP=true`). |
| `--client-key-id` | `VAULT_ADMIN_CLIENT_KEY_ID` | Client key id whose entry ends in `:write`. |
| `--private-key-file` | `VAULT_ADMIN_CLIENT_PRIVATE_KEY_FILE` | File with the private line (the output of `generate-client-key` works as is). Or the line itself in `VAULT_ADMIN_CLIENT_PRIVATE_KEY`. |
| `--ca-file` | `VAULT_ADMIN_CA_FILE` | PEM bundle that signs the vault certificate, when it is not publicly trusted. |
| `--tls-client-cert-file`, `--tls-client-key-file` | `VAULT_ADMIN_TLS_CLIENT_CERT_FILE`, `VAULT_ADMIN_TLS_CLIENT_KEY_FILE` | Client certificate when the vault sets `VAULT_TLS_CLIENT_CA_FILE`. |
| `--timeout` | | Deadline of each request, `30s` by default. |
| `--json` | | Print the JSON response of the vault instead of a table. |

`provision-tenant` is safe to repeat: it creates only the purposes the tenant lacks and reports the others with `was_created: false`. An application with a `:provision` key (such as [Idunio](#connecting-idunio)) can call the same route itself instead. The commands exit with `0` on success, `1` when the vault refuses (the error code, message and request id go to standard error) and `2` on a usage error.

## Signing a request

Every `/v1` request carries four headers:

| Header | Value |
|---|---|
| `Vault-Client-Key-Id` | The client key id. |
| `Vault-Timestamp` | Current time in RFC 3339, UTC, ending in `Z` (for example `2026-12-11T10:00:00Z`). Must be within 5 minutes of the vault clock and not earlier than the start of the vault process. |
| `Vault-Nonce` | 16 fresh random bytes, base64url without padding. Never reuse one. |
| `Vault-Signature` | Ed25519 signature of the canonical request, base64url without padding. |

The canonical request is these seven lines joined by `\n` (no trailing newline):

```
IDUNIO-VAULT-REQUEST-V1
<HTTP method in upper case>
<path and query exactly as sent, for example /v1/tenants/acme/keys/index/active>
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
keep nonce: it is needed to open the sealed keys of the response
```

On `401 request_signed_before_vault_start` wait one second and sign the request again; it means the vault restarted after the request was signed. The signature does not depend on the host name, so it works through proxies that keep the path and body unchanged.

## Opening a sealed key

Each index or encryption key in a response has `sealed_key`: base64url without padding of the 32-byte HPKE encapsulated key followed by the AES-256-GCM ciphertext.

- HPKE mode: base (RFC 9180), KEM DHKEM(X25519, HKDF-SHA256) (`0x0020`), KDF HKDF-SHA256 (`0x0001`), AEAD AES-256-GCM (`0x0002`).
- `info`: the ASCII string `idunio-vault/sealed-tenant-key/v1`.
- `aad`: these eight lines joined by `\n`, using the values of the response and of your request:

```
IDUNIO-VAULT-SEALED-TENANT-KEY-V1
<Vault-Client-Key-Id of the request>
<Vault-Nonce of the request>
<tenant>
<purpose>
<key_id>
<generation, in decimal>
<created_at, exactly as in the response>
```

Pseudocode:

```
sealed  = base64url_decode(key.sealed_key)
enc, ct = sealed[0:32], sealed[32:]
context = hpke_setup_base_recipient(DHKEM_X25519_SHA256, HKDF_SHA256, AES_256_GCM,
                                    enc, x25519_private_key, info="idunio-vault/sealed-tenant-key/v1")
key     = context.open(aad, ct)        # 32 bytes; fails if anything was altered
```

A complete, runnable client in Go (standard library only) is in [`examples/go-client`](examples/go-client/main.go): it signs requests, opens sealed keys, builds the value formats below, seals a quarantine batch and unseals it. Its test runs it against the real vault.

## Recommended value formats

The vault only hands out keys; what the client stores is its choice. This is the layout the vault was designed for: every identifier is kept in two columns.

**`idx`, for joins and identity.** Deterministic, so equal identifiers give equal tokens. Never decrypted.

```
idx = "idx1." + index_key_id + "." + base64url_nopad(HMAC-SHA256(index_key,
        "idunio-vault/index-token/v1" || 0x00 || identifier_type || 0x00 || normalized_value))
```

- `identifier_type` (for example `email`, `phone`, `tax_id`) keeps equal values of different kinds apart.
- `normalized_value` must be normalized the same way everywhere before hashing (for example: Unicode NFC, trimmed, e-mail in lower case, phone in E.164). A different normalization is a different identity.
- Look up by computing the token with the **active** index key. Rotating the index key changes every token, so it is the serious operation: compute the new tokens for every row with the new key (reading the old values through `enc`), then switch lookups. Rotate it rarely.

**`enc`, only to reveal.** Randomized AES-256-GCM.

```
nonce = random_bytes(12)
aad   = "idunio-vault/encrypted-value/v1" || 0x00 || identifier_type || 0x00 || encryption_key_id
enc   = "enc1." + encryption_key_id + "." + base64url_nopad(nonce || AES-256-GCM(encryption_key, nonce, value, aad))
```

- Encrypt with the **active** encryption key; decrypt with the key named in the prefix (`GET /v1/tenants/{tenant}/keys/encryption/{key_id}` or the batch route). `key_id` never contains `.` or `:`, so the prefix splits safely.
- Rotating the encryption key is painless: new values use the new key, old values keep opening with their own key, and rows can be re-encrypted in the background at any pace.

Example, for the e-mail `ana@example.com` of tenant `acme`:

```
idx: idx1.ik_7m3q2x5d4n6par2s7t3v5w4yza.Zr3k...Q   (same value every time)
enc: enc1.ek_2b6c4d3f7g3h5j7k2m2n4p6q5r.q1Wz...Lw   (different every time)
```

## Caching keys on the client (soft TTL)

Clients should keep the keys they fetched in memory and refresh them in the background (every few minutes is plenty), with a **soft TTL**:

- **Network error, timeout or `5xx`**: keep using the cached keys and retry later. A vault restart, a rewrap or a bucket outage then never stops the application.
- **`401` or `403`**: drop the cached keys of that tenant **at once**. The client key was revoked or lost access to the tenant, and the cache must not outlive that decision.
- **`404 tenant_key_not_provisioned`**: the tenant has no key of that purpose; do not create data that needs it (quarantine it, see below).

Older generations are immutable, so cache them without expiry and fetch missing ones by id.

## Quarantine

When a client must store data of a tenant but cannot get its keys (the vault is unreachable, or the tenant was not provisioned yet when the quarantine public key is already known), it keeps that data in a quarantine that only the vault can reopen:

1. Fetch and cache the tenant's quarantine public key: `GET /v1/tenants/{tenant}/quarantine-public-key`. It is not secret.
2. For each batch of events, generate a random 32-byte **batch key**, encrypt the events with it (for example AES-256-GCM), choose a `batch_id` (1 to 128 characters from `A-Z a-z 0-9 . _ -`, unique per tenant) and **seal the batch key**:
   - HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, to the quarantine public key;
   - `info`: `idunio-vault/quarantine-batch-key/v1`;
   - `aad`: these four lines joined by `\n`:
     ```
     IDUNIO-VAULT-QUARANTINE-BATCH-KEY-V1
     <tenant>
     <quarantine key_id>
     <batch_id>
     ```
   - `sealed_batch_key` = base64url_nopad(enc || ciphertext).
   Store `batch_id`, `quarantine_key_id` and `sealed_batch_key` next to the encrypted batch, and forget the batch key.
3. When the vault is back, send the sealed batch keys to `POST /v1/tenants/{tenant}/quarantine-keys/unseal`. The vault opens each one with the private key of the generation named by `quarantine_key_id` and returns it sealed to your X25519 key:
   - `info`: `idunio-vault/unsealed-batch-key/v1`;
   - `aad`: these six lines joined by `\n`:
     ```
     IDUNIO-VAULT-UNSEALED-BATCH-KEY-V1
     <Vault-Client-Key-Id of the request>
     <Vault-Nonce of the request>
     <tenant>
     <quarantine_key_id>
     <batch_id>
     ```
4. Decrypt the batch, then process the events normally (compute `idx` and `enc` with the tenant keys).

Because the tenant, the quarantine key id and the batch id are bound into the seal, a sealed batch key does not open for another tenant, another generation or another batch. Rotating the quarantine key (`admin create-next-generation <tenant> quarantine`) only changes the key for new batches: batches sealed to older generations keep opening.

## API v1

All bodies and responses are JSON. Responses carry `Cache-Control: no-store` and an `X-Request-Id` header; error bodies repeat the request id. Every `/v1` route needs a signed request; only `/healthz` and `/readyz` are public (see [Health](#health)). Routes marked **provision** need a client key whose scope ends in `:provision` or `:write`; routes marked **write** need `:write`; all others work with any key, including a read-only one.

Identifiers:

- `tenant`: 1 to 128 characters from `A-Z a-z 0-9 . _ -`.
- `purpose`: `index`, `encryption` or `quarantine`.
- `key_id`: `ik_`, `ek_` or `qk_` (matching the purpose) followed by 26 characters from `a-z 2-7`.

A sealed key (index or encryption) in a response:

```json
{
  "key_id": "ek_3x7kq2m5d4n6par2s7t3v5w4yz",
  "tenant": "acme",
  "purpose": "encryption",
  "generation": 2,
  "sealed_key": "<base64url>",
  "sealing": "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM",
  "algorithm": "AES-256-GCM",
  "is_active": true,
  "created_at": "2026-12-11T14:03:22.123456789Z"
}
```

`algorithm` is `HMAC-SHA256` for index keys, `AES-256-GCM` for encryption keys and `X25519` for quarantine keys; `sealing` names how the key is protected in this response.

Key metadata (no key material) has `key_id`, `tenant`, `purpose`, `generation`, `algorithm`, `is_active`, `created_at`, and for quarantine keys `public_key` (32 bytes, base64url without padding) where the route says so.

| Method and path | Scope | What it does |
|---|---|---|
| `GET /v1/tenants/{tenant}/keys/{purpose}/active` | read | Returns the active `index` or `encryption` key, sealed. Never creates one. |
| `GET /v1/tenants/{tenant}/keys/{purpose}/{key_id}` | read | Returns one `index` or `encryption` key by id, sealed. |
| `POST /v1/keys/batch-get` | read | Returns several keys by id, sealed. |
| `GET /v1/tenants/{tenant}/keys` | read | Lists the metadata of every key of the tenant. |
| `GET /v1/tenants/{tenant}/quarantine-public-key` | read | Returns the active quarantine public key. |
| `POST /v1/tenants/{tenant}/quarantine-keys/unseal` | read | Opens sealed batch keys and returns them sealed to the caller. |
| `POST /v1/tenants/{tenant}/provision-keys` | **provision** | Creates the index, encryption and quarantine keys the tenant lacks. |
| `POST /v1/tenants/{tenant}/keys/{purpose}/create-next-generation` | **write** | Creates the next generation of one purpose and makes it active. |
| `GET /v1/status` | **write** | Returns the detailed status of the instance for operators. |

### Get the active key of a purpose

`GET /v1/tenants/{tenant}/keys/{purpose}/active` with `purpose` `index` or `encryption`.

- `200` `{"key": {<sealed key>}}`
- `404` `tenant_key_not_provisioned` when the tenant has no key of that purpose. Nothing is created.
- `400` `invalid_key_purpose` for `quarantine` (its private key never leaves the vault) or an unknown purpose.

### Get a key by id

`GET /v1/tenants/{tenant}/keys/{purpose}/{key_id}`

- `200` `{"key": {<sealed key>}}`
- `404` `tenant_key_not_found` when the key does not exist **or belongs to another tenant or purpose** (the access log records which).
- `400` `invalid_key_id` when the key id does not have the prefix of the purpose.

### Get several keys at once

`POST /v1/keys/batch-get`

For example when a client restarts. At most 1000 entries, of one or many tenants and of the `index` and `encryption` purposes; repeated entries are returned once. Every tenant in the batch must be allowed for the client key.

```json
{"keys": [{"tenant": "acme", "purpose": "encryption", "key_id": "ek_..."}, {"tenant": "globex", "purpose": "index", "key_id": "ik_..."}]}
```

Response `200`:

```json
{
  "keys": [{<sealed key>}],
  "missing_keys": [{"tenant": "globex", "purpose": "index", "key_id": "ik_...", "reason": "tenant_key_not_found"}]
}
```

### List the keys of a tenant

`GET /v1/tenants/{tenant}/keys`

Response `200`: `{"tenant": "acme", "keys": [{<metadata>}, ...]}`, ordered by purpose and generation. No key material and no public keys.

### Get the quarantine public key

`GET /v1/tenants/{tenant}/quarantine-public-key`

```json
{
  "quarantine_public_key": {
    "key_id": "qk_...",
    "tenant": "acme",
    "generation": 1,
    "public_key": "<32 bytes, base64url>",
    "kem": "DHKEM-X25519-HKDF-SHA256",
    "sealing": "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM",
    "created_at": "..."
  }
}
```

- `404` `tenant_key_not_provisioned` when the tenant has no quarantine key.

### Unseal quarantine batch keys

`POST /v1/tenants/{tenant}/quarantine-keys/unseal`

At most 1000 entries; each `sealed_batch_key` at most 128 characters (a sealed 32-byte key has 107). See [Quarantine](#quarantine) for how to seal.

```json
{"sealed_batch_keys": [{"batch_id": "batch-2026-12-11-0001", "quarantine_key_id": "qk_...", "sealed_batch_key": "<base64url>"}]}
```

Response `200`, with one entry per request entry in either list:

```json
{
  "tenant": "acme",
  "batch_keys": [{"batch_id": "batch-2026-12-11-0001", "quarantine_key_id": "qk_...", "sealed_batch_key_for_client": "<base64url>", "sealing": "HPKE-Base-DHKEM-X25519-HKDF-SHA256-AES-256-GCM"}],
  "failed_batch_keys": [{"batch_id": "...", "quarantine_key_id": "qk_...", "reason": "sealed_batch_key_does_not_open"}]
}
```

`reason` is `quarantine_key_not_found` (no such quarantine key for this tenant) or `sealed_batch_key_does_not_open` (altered, sealed for another tenant, generation or batch id, or not 32 bytes).

### Provision a tenant (provision or write)

`POST /v1/tenants/{tenant}/provision-keys` (no body)

Creates generation 1 of each purpose the tenant lacks, in one transaction. Safe to repeat; concurrent calls create one key per purpose. Works with a `:provision` or `:write` key; it never creates a second generation, so it never changes an active key.

- `201` when at least one key was created, `200` when the tenant already had all three: `{"tenant": "acme", "keys": [{<metadata>, "was_created": true}, ...]}` in the order index, encryption, quarantine. The quarantine entry carries `public_key`. No key material is returned: applications read the keys with a separate signed read.
- `403` `client_key_is_read_only` for a key without `:provision` or `:write`.

### Create the next generation of a purpose (write)

`POST /v1/tenants/{tenant}/keys/{purpose}/create-next-generation` (no body)

Creates the next generation of `index`, `encryption` or `quarantine` and makes it active. The previous key stays readable by id with `"is_active": false`.

- `201` `{"key": {<metadata>}}`; for `quarantine`, with `public_key`.
- `403` `client_key_is_provision_only` for a `:provision` key, `client_key_is_read_only` for a read-only key.

### Get the vault status (write)

`GET /v1/status` (no body)

Answers `200` whether or not the instance is ready, so an operator can see why `/readyz` fails; a read-only key gets `403 client_key_is_read_only` and a `:provision` key `403 client_key_is_provision_only`.

```json
{
  "status": "ready",
  "instance_lease_held": true,
  "tenant_key_creation": "available",
  "database_replication": {
    "running": true,
    "healthy": true,
    "last_successful_sync_at": "2026-12-11T14:03:20Z",
    "seconds_since_last_success": 2.1
  },
  "tenant_keys_needing_rewrap": 0,
  "pending_commit_markers": 0,
  "last_access_log_anchor_at": "2026-12-11T14:00:00Z",
  "data_directory_free_bytes": 52613349376,
  "warnings": []
}
```

- `status`: the same verdict as `/readyz`: `ready`, or `not_ready` with a `reason` (the database is not reachable, this instance does not hold the lease, or the replication is not healthy).
- `tenant_key_creation`: `available`, or `paused` while the instance cannot renew its lease on the bucket.
- `database_replication.healthy` is `false` when the replication to the bucket has not succeeded recently; `last_successful_sync_at` and `last_access_log_anchor_at` are absent until the first success.
- `warnings` lists what needs an operator: lost lease, keys wrapped by an older master key, low disk space, failing replication.

`idunio-vault admin status` prints it as a table, and `idunio-vault admin status --json` prints the JSON.

### Example with curl and openssl

```sh
BODY=''
METHOD=GET
URI=/v1/tenants/acme/keys/index/active
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
NONCE=$(openssl rand 16 | basenc --base64url | tr -d '=')
HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | awk '{print $NF}')
printf 'IDUNIO-VAULT-REQUEST-V1\n%s\n%s\n%s\n%s\n%s\n%s' "$METHOD" "$URI" "$HASH" "$TS" "$NONCE" "$CLIENT_KEY_ID" > canonical.txt
SIG=$(openssl pkeyutl -sign -inkey client-ed25519.pem -rawin -in canonical.txt | basenc --base64url | tr -d '=')
curl -sS -X "$METHOD" "https://vault.example.com$URI" \
  -H "Vault-Client-Key-Id: $CLIENT_KEY_ID" -H "Vault-Timestamp: $TS" \
  -H "Vault-Nonce: $NONCE" -H "Vault-Signature: $SIG"
```

Opening `sealed_key` needs an HPKE library; see the Go example.

### Errors

Every error has the shape `{"error": {"code": "...", "message": "...", "request_id": "..."}}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_tenant`, `invalid_key_id`, `invalid_batch_id` | Identifier does not match its format. |
| 400 | `invalid_key_purpose` | Unknown purpose, or `quarantine` on a route that would reveal the private key. |
| 400 | `invalid_request_body` | The body is not the expected JSON object (unknown fields are rejected). |
| 400 | `batch_empty`, `batch_too_large` | Batch with no entries or more than 1000. |
| 400 | `sealed_batch_key_too_large` | A `sealed_batch_key` is longer than 128 characters. |
| 401 | `signature_headers_missing` | No signature headers. |
| 401 | `signed_request_malformed` | A header is missing or has the wrong format. |
| 401 | `client_key_unknown` | `Vault-Client-Key-Id` is not configured. |
| 401 | `signature_invalid` | The signature does not match the canonical request. |
| 401 | `request_timestamp_out_of_range` | The timestamp is more than 5 minutes off. |
| 401 | `request_signed_before_vault_start` | The timestamp is earlier than the start of the vault process; sign again. |
| 401 | `request_nonce_reused` | The nonce was already used. |
| 403 | `tenant_not_allowed_for_client_key` | The client key is not allowed to use that tenant. |
| 403 | `client_key_is_read_only` | A key without `:provision` or `:write` tried to provision a tenant, or a key without `:write` tried to create a new generation or read `/v1/status`. |
| 403 | `client_key_is_provision_only` | A `:provision` key tried to create a new generation or to read `/v1/status`; those need `:write`. |
| 404 | `tenant_key_not_provisioned` | The tenant has no key of that purpose; provision it with a `:provision` or `:write` key. |
| 404 | `tenant_key_not_found` | No such key for that tenant and purpose. |
| 404 | `route_not_found` | No route for this method and path. |
| 413 | `request_body_too_large` | The body exceeds 1 MiB. |
| 429 | `rate_limit_exceeded` | The client key exceeded its request rate (see `Retry-After`). |
| 429 | `tenant_key_creation_rate_limit_exceeded` | The client key exceeded its creation rate. |
| 429 | `too_many_failed_authentications` | Too many failed authentications from this address. |
| 500 | `tenant_key_unwrap_failed` | A stored key does not unwrap with the configured master keys. |
| 500 | `internal_error` | Unexpected failure; the logs carry the request id. |
| 503 | `backup_unavailable` | No key was created because the bucket did not accept its object. Nothing changed. |
| 503 | `tenant_key_creation_paused` | The instance cannot renew its lease on the bucket; reads still work. |
| 503 | `request_nonce_tracking_full` | Too many recent requests to track; retry. |
| 503 | `vault_starting` | The vault is still restoring or reconciling. |

## Health

The listener opens as soon as the process starts, before the restore and the reconciliation.

| Method and path | Answer |
|---|---|
| `GET /healthz` | `200 {"status":"ok"}` while the process runs. |
| `GET /readyz` | `200 {"status":"ready"}` only when this instance holds the instance lease on the bucket, its database is open and its database replication to the bucket is healthy; `503 {"status":"not_ready"}` otherwise, including while it starts and after it loses the lease. |

Neither endpoint needs a signature, and neither returns anything else: no phase, lease, replication, disk or warning detail, in the body or in a header. Load balancers decide on the status code alone. An instance that is not ready still answers signed reads from its database, so clients that reach it directly keep their keys during a bucket outage. The start-up phase goes to the log. The details are in the signed [`GET /v1/status`](#get-the-vault-status-write) for a `:write` key (`idunio-vault admin status`): monitor its `warnings` and `database_replication.healthy`.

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

### Rotating tenant keys

`idunio-vault admin create-next-generation <tenant> <purpose>`:

- `encryption`: painless. New values use the new key; old values keep opening with the key named in their prefix.
- `index`: every token changes. Recompute the tokens of every row with the new key before switching lookups.
- `quarantine`: new batches use the new public key once clients refresh it; older batches keep opening.

### Rotating the master key

Tenant keys do not change, so client tokens and ciphertexts stay the same. **No maintenance window is needed**: the vault stops for the rewrap, but clients already hold the keys they use in their cache and keep working through the stop (see [soft TTL](#caching-keys-on-the-client-soft-ttl)); only new tenants and rotations wait for the vault to come back.

1. Generate a new master key and put it **first** in the master keys file, keeping the old one after it: `master-2027-01:<new>,master-2026-12:<old>`.
2. Stop the vault.
3. Run `/idunio-vault rewrap-master-key` once with the same configuration (for example `docker run --rm` with the same volume, files and variables, and the command `rewrap-master-key`). It takes the lease (and refuses while another instance holds it), restores and reconciles like `serve`, rewraps every key wrapped by an older master key (writing the new object first, then SQLite), writes a fresh database snapshot to the bucket and releases the lease. Running it again is safe.
4. Start the vault. `idunio-vault admin status` reports `tenant keys needing rewrap 0`.
5. After the noncurrent object versions and old Litestream snapshots expire (see [Security model and limits](#security-model-and-limits)), remove the old master key and restart. The start-up fails with a clear error if any key still needs it.

### Checking the access log

`/idunio-vault verify-access-log` (read-only, can run next to `serve`, needs the same bucket access) prints the number of checked, unsigned (written before the chain existed) and unverifiable (signed by a master key no longer configured) entries and the ids of entries that fail the check, then compares the database with the newest anchor in the bucket:

| `anchor_status` | Meaning |
|---|---|
| `anchored_entry_present` | The anchored entry is in the database with the same HMAC. |
| `anchored_entry_expired_by_retention` | The anchored entry was deleted by retention together with everything older. |
| `anchor_signed_by_unconfigured_master_key` | The entry matches, but the anchor was signed by a master key that is no longer configured. |
| `newest_entries_missing` | The database ends before the anchored entry: the newest entries were cut off. |
| `anchored_entry_missing` | The anchored entry was deleted while older ones remain. |
| `anchored_entry_altered` | An entry with the anchored id exists with another HMAC (entries were removed and rewritten). |
| `anchor_signature_invalid` | The anchor object was edited. |
| `no_anchor_in_bucket` | No anchor yet. |

It exits with an error when any entry fails or the anchor does not match. Restoring the database from the bucket can also lose the last seconds of the log that Litestream had not replicated yet; the anchor reports that as `newest_entries_missing`.

### Restoring

Start the vault with an empty data directory and the same `VAULT_BACKUP_URL`. It restores the database from the bucket, reconciles it with the key objects and only then reports ready. If the database exists but the prefix has no key objects, the start-up stops: this usually means a wrong `VAULT_BACKUP_URL`; if you moved the backup on purpose, copy the `tenant-keys/` objects to the new prefix first.

### Uncommitted objects

If a creation fails after its objects were written, they stay with `"committed": false` (the vault tries to delete them). Such objects are never imported; the start-up log lists their ids and they can be deleted.

### Upgrading from the data key version

Versions before key purposes kept one 64-byte AES-256-SIV "data key" per tenant (`dk_` ids, `data-keys/` objects). This version does **not** convert them: a 64-byte SIV key is neither an HMAC index key nor an AES-256-GCM encryption key, and reinterpreting it would silently change the cryptography of existing tokens. A database with such keys refuses to migrate, and a prefix with `data-keys/` objects refuses to start, both with a clear error. Start from an empty data directory and an empty backup prefix, then provision the tenants.

## Development

```sh
go test ./...
go build ./cmd/idunio-vault
```

The SQLite driver is `modernc.org/sqlite` (pure Go), so `CGO_ENABLED=0` builds a static binary. HPKE comes from the Go standard library (`crypto/hpke`, Go 1.26).
