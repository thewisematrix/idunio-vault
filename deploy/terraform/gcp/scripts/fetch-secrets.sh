#!/bin/bash
set -euo pipefail

umask 077

config_dir=/etc/idunio-vault
secrets_dir="$config_dir/secrets"
tls_dir="$config_dir/tls"
env_file="$config_dir/vault.env"
env_tmp="$(mktemp "$env_file.XXXXXX")"
metadata_token_url="http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
secret_manager_api="https://secretmanager.googleapis.com/v1"

trap 'rm -f "$env_tmp" "$secrets_dir"/.[!.]*.tmp "$tls_dir"/*.tmp 2>/dev/null || true' EXIT

mkdir -p "$secrets_dir"
chmod 0755 "$config_dir" "$secrets_dir"

access_token() {
  curl -fsS -H "Metadata-Flavor: Google" "$metadata_token_url" | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])'
}

fetch() {
  printf 'header = "Authorization: Bearer %s"\n' "$(access_token)" \
    | curl -fsS --config - "$secret_manager_api/$1/versions/latest" \
    | python3 -c 'import base64, json, sys; print(base64.b64decode(json.load(sys.stdin)["payload"]["data"]).decode(), end="")'
}

write_file() {
  local target="$1"
  local mode="$2"
  local owner="$3"
  local content="$4"

  if [ -z "$content" ]; then
    echo "idunio-vault: the secret for $(basename "$target") is empty" >&2
    exit 1
  fi

  printf '%s' "$content" > "$target.tmp"
  chmod "$mode" "$target.tmp"
  chown "$owner" "$target.tmp"
  mv "$target.tmp" "$target"
}

write_file "$secrets_dir/master-keys" 0400 65532:65532 "$(fetch "$VAULT_MASTER_KEYS_SECRET_ID")"
write_file "$secrets_dir/access-tokens" 0400 65532:65532 "$(fetch "$VAULT_ACCESS_TOKENS_SECRET_ID")"

{
  printf 'VAULT_MASTER_KEYS_FILE=%s\n' "$secrets_dir/master-keys"
  printf 'VAULT_ACCESS_TOKENS_FILE=%s\n' "$secrets_dir/access-tokens"
  printf 'VAULT_BACKUP_URL=%s\n' "$VAULT_BACKUP_URL"
  printf 'VAULT_RATE_LIMIT_PER_SECOND=%s\n' "$VAULT_RATE_LIMIT_PER_SECOND"
  printf 'VAULT_ACCESS_LOG_RETENTION_DAYS=%s\n' "$VAULT_ACCESS_LOG_RETENTION_DAYS"
  printf 'VAULT_BACKUP_REQUEST_TIMEOUT=%s\n' "$VAULT_BACKUP_REQUEST_TIMEOUT"
  if [ -n "$VAULT_ACCESS_TOKEN_SCOPES" ]; then
    printf 'VAULT_ACCESS_TOKEN_SCOPES=%s\n' "$VAULT_ACCESS_TOKEN_SCOPES"
  fi
} > "$env_tmp"

if [ -n "$VAULT_TLS_CERTIFICATE_SECRET_ID" ]; then
  mkdir -p "$tls_dir"
  chmod 0755 "$tls_dir"
  write_file "$tls_dir/tls.crt" 0444 root:root "$(fetch "$VAULT_TLS_CERTIFICATE_SECRET_ID")"
  write_file "$tls_dir/tls.key" 0400 65532:65532 "$(fetch "$VAULT_TLS_PRIVATE_KEY_SECRET_ID")"
  printf 'VAULT_TLS_CERT_FILE=%s\n' "$tls_dir/tls.crt" >> "$env_tmp"
  printf 'VAULT_TLS_KEY_FILE=%s\n' "$tls_dir/tls.key" >> "$env_tmp"
fi

chmod 0644 "$env_tmp"
mv "$env_tmp" "$env_file"
trap - EXIT
