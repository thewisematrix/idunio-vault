#!/bin/bash
set -euo pipefail

umask 077

config_dir=/etc/idunio-vault
env_file="$config_dir/vault.env"
tmp="$(mktemp "$env_file.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

mkdir -p "$config_dir"

fetch() {
  aws secretsmanager get-secret-value --region "$AWS_REGION" --secret-id "$1" --query SecretString --output text
}

master_keys="$(fetch "$VAULT_MASTER_KEYS_SECRET_ARN")"
access_tokens="$(fetch "$VAULT_ACCESS_TOKENS_SECRET_ARN")"

if [ -z "$master_keys" ] || [ "$master_keys" = "None" ]; then
  echo "idunio-vault: the master keys secret is empty" >&2
  exit 1
fi

if [ -z "$access_tokens" ] || [ "$access_tokens" = "None" ]; then
  echo "idunio-vault: the access tokens secret is empty" >&2
  exit 1
fi

{
  printf 'VAULT_MASTER_KEYS=%s\n' "$master_keys"
  printf 'VAULT_ACCESS_TOKENS=%s\n' "$access_tokens"
  printf 'VAULT_BACKUP_URL=%s\n' "$VAULT_BACKUP_URL"
} > "$tmp"

if [ -n "$VAULT_TLS_CERTIFICATE_SECRET_ARN" ]; then
  tls_dir="$config_dir/tls"
  mkdir -p "$tls_dir"
  chmod 0755 "$tls_dir"
  fetch "$VAULT_TLS_CERTIFICATE_SECRET_ARN" > "$tls_dir/tls.crt"
  fetch "$VAULT_TLS_PRIVATE_KEY_SECRET_ARN" > "$tls_dir/tls.key"
  chmod 0644 "$tls_dir/tls.crt"
  chown 65532:65532 "$tls_dir/tls.key"
  chmod 0400 "$tls_dir/tls.key"
  printf 'VAULT_TLS_CERT_FILE=/etc/idunio-vault/tls/tls.crt\n' >> "$tmp"
  printf 'VAULT_TLS_KEY_FILE=/etc/idunio-vault/tls/tls.key\n' >> "$tmp"
fi

mv "$tmp" "$env_file"
trap - EXIT
