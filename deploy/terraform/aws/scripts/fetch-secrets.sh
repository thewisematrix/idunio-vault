#!/bin/bash
set -euo pipefail

umask 077

config_dir=/etc/idunio-vault
secrets_dir="$config_dir/secrets"
tls_dir="$config_dir/tls"
env_file="$config_dir/vault.env"
env_tmp="$(mktemp "$env_file.XXXXXX")"
trap 'rm -f "$env_tmp" "$secrets_dir/.*.tmp" "$tls_dir/*.tmp" 2>/dev/null || true' EXIT

mkdir -p "$secrets_dir"
chmod 0755 "$config_dir" "$secrets_dir"

fetch() {
  aws secretsmanager get-secret-value --region "$AWS_REGION" --secret-id "$1" --query SecretString --output text
}

write_file() {
  local target="$1"
  local mode="$2"
  local owner="$3"
  local content="$4"

  if [ -z "$content" ] || [ "$content" = "None" ]; then
    echo "idunio-vault: the secret for $(basename "$target") is empty" >&2
    exit 1
  fi

  printf '%s' "$content" > "$target.tmp"
  chmod "$mode" "$target.tmp"
  chown "$owner" "$target.tmp"
  mv "$target.tmp" "$target"
}

write_file "$secrets_dir/master-keys" 0400 65532:65532 "$(fetch "${VAULT_MASTER_KEYS_SECRET_ARN:?}")"
write_file "$secrets_dir/access-tokens" 0400 65532:65532 "$(fetch "${VAULT_ACCESS_TOKENS_SECRET_ARN:?}")"

{
  printf 'VAULT_MASTER_KEYS_FILE=%s\n' "$secrets_dir/master-keys"
  printf 'VAULT_ACCESS_TOKENS_FILE=%s\n' "$secrets_dir/access-tokens"
  printf 'VAULT_BACKUP_URL=%s\n' "$VAULT_BACKUP_URL"
  printf 'VAULT_BACKUP_REGION=%s\n' "$AWS_REGION"
  printf 'VAULT_RATE_LIMIT_PER_SECOND=%s\n' "$VAULT_RATE_LIMIT_PER_SECOND"
  printf 'VAULT_ACCESS_LOG_RETENTION_DAYS=%s\n' "$VAULT_ACCESS_LOG_RETENTION_DAYS"
  printf 'VAULT_BACKUP_REQUEST_TIMEOUT=%s\n' "$VAULT_BACKUP_REQUEST_TIMEOUT"
  if [ -n "${VAULT_ACCESS_TOKEN_SCOPES:-}" ]; then
    printf 'VAULT_ACCESS_TOKEN_SCOPES=%s\n' "$VAULT_ACCESS_TOKEN_SCOPES"
  fi
} > "$env_tmp"

if [ -n "${VAULT_TLS_CERTIFICATE_SECRET_ARN:-}" ]; then
  mkdir -p "$tls_dir"
  chmod 0755 "$tls_dir"
  write_file "$tls_dir/tls.crt" 0444 root:root "$(fetch "$VAULT_TLS_CERTIFICATE_SECRET_ARN")"
  write_file "$tls_dir/tls.key" 0400 65532:65532 "$(fetch "${VAULT_TLS_PRIVATE_KEY_SECRET_ARN:?}")"
  printf 'VAULT_TLS_CERT_FILE=%s\n' "$tls_dir/tls.crt" >> "$env_tmp"
  printf 'VAULT_TLS_KEY_FILE=%s\n' "$tls_dir/tls.key" >> "$env_tmp"
fi

chmod 0644 "$env_tmp"
mv "$env_tmp" "$env_file"
trap - EXIT
