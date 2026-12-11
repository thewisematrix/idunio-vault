#!/bin/bash
set -euo pipefail

umask 077

config_dir=/etc/idunio-vault
env_file="$config_dir/vault.env"
tmp="$(mktemp "$env_file.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

metadata_token_url="http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
secret_manager_api="https://secretmanager.googleapis.com/v1"

mkdir -p "$config_dir"

fetch() {
  local secret_id="$1"
  local access_token
  access_token="$(curl -fsS -H "Metadata-Flavor: Google" "$metadata_token_url" | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')"
  curl -fsS -H "Authorization: Bearer $access_token" "$secret_manager_api/$secret_id/versions/latest" \
    | python3 -c 'import base64, json, sys; print(base64.b64decode(json.load(sys.stdin)["payload"]["data"]).decode(), end="")'
}

master_keys="$(fetch "$VAULT_MASTER_KEYS_SECRET_ID")"
access_tokens="$(fetch "$VAULT_ACCESS_TOKENS_SECRET_ID")"

if [ -z "$master_keys" ]; then
  echo "idunio-vault: the master keys secret is empty" >&2
  exit 1
fi

if [ -z "$access_tokens" ]; then
  echo "idunio-vault: the access tokens secret is empty" >&2
  exit 1
fi

{
  printf 'VAULT_MASTER_KEYS=%s\n' "$master_keys"
  printf 'VAULT_ACCESS_TOKENS=%s\n' "$access_tokens"
  printf 'VAULT_BACKUP_URL=%s\n' "$VAULT_BACKUP_URL"
} > "$tmp"

if [ -n "$VAULT_TLS_CERTIFICATE_SECRET_ID" ]; then
  tls_dir="$config_dir/tls"
  mkdir -p "$tls_dir"
  chmod 0755 "$tls_dir"
  fetch "$VAULT_TLS_CERTIFICATE_SECRET_ID" > "$tls_dir/tls.crt"
  fetch "$VAULT_TLS_PRIVATE_KEY_SECRET_ID" > "$tls_dir/tls.key"
  chmod 0644 "$tls_dir/tls.crt"
  chown 65532:65532 "$tls_dir/tls.key"
  chmod 0400 "$tls_dir/tls.key"
  printf 'VAULT_TLS_CERT_FILE=/etc/idunio-vault/tls/tls.crt\n' >> "$tmp"
  printf 'VAULT_TLS_KEY_FILE=/etc/idunio-vault/tls/tls.key\n' >> "$tmp"
fi

mv "$tmp" "$env_file"
trap - EXIT
