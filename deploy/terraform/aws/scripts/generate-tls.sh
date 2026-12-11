#!/bin/bash
set -euo pipefail

umask 077

ca_dir=/var/lib/idunio-vault-ca
tls_dir=/etc/idunio-vault/tls
env_file=/etc/idunio-vault/vault.env

mkdir -p "$ca_dir" "$tls_dir"
chmod 0700 "$ca_dir"
chmod 0755 "$tls_dir"

if [ ! -f "$ca_dir/ca.crt" ] || [ ! -f "$ca_dir/ca.key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$ca_dir/ca.key.tmp"
  openssl req -x509 -new -key "$ca_dir/ca.key.tmp" -sha256 -days 3650 -subj "/CN=idunio-vault local CA" -out "$ca_dir/ca.crt.tmp"
  chmod 0600 "$ca_dir/ca.key.tmp"
  chmod 0644 "$ca_dir/ca.crt.tmp"
  mv "$ca_dir/ca.key.tmp" "$ca_dir/ca.key"
  mv "$ca_dir/ca.crt.tmp" "$ca_dir/ca.crt"
fi

if [ ! -f "$tls_dir/tls.crt" ] || [ ! -f "$tls_dir/tls.key" ]; then
  subject_alternative_names="DNS:localhost,IP:127.0.0.1"
  for address in $(hostname -I); do
    subject_alternative_names="$subject_alternative_names,IP:$address"
  done
  for extra_name in ${VAULT_TLS_SUBJECT_ALTERNATIVE_NAMES:-}; do
    subject_alternative_names="$subject_alternative_names,$extra_name"
  done

  openssl ecparam -name prime256v1 -genkey -noout -out "$tls_dir/tls.key.tmp"
  openssl req -new -key "$tls_dir/tls.key.tmp" -subj "/CN=idunio-vault" -out "$tls_dir/tls.csr"
  printf '%s\n' "subjectAltName=$subject_alternative_names" > "$tls_dir/tls.ext"
  openssl x509 -req -in "$tls_dir/tls.csr" -CA "$ca_dir/ca.crt" -CAkey "$ca_dir/ca.key" -CAcreateserial -days 365 -sha256 -extfile "$tls_dir/tls.ext" -out "$tls_dir/tls.crt.tmp"
  rm -f "$tls_dir/tls.csr" "$tls_dir/tls.ext"
  chmod 0644 "$tls_dir/tls.crt.tmp"
  chmod 0400 "$tls_dir/tls.key.tmp"
  chown 65532:65532 "$tls_dir/tls.key.tmp"
  mv "$tls_dir/tls.crt.tmp" "$tls_dir/tls.crt"
  mv "$tls_dir/tls.key.tmp" "$tls_dir/tls.key"
fi

grep -q '^VAULT_TLS_CERT_FILE=' "$env_file" || printf 'VAULT_TLS_CERT_FILE=%s\n' "$tls_dir/tls.crt" >> "$env_file"
grep -q '^VAULT_TLS_KEY_FILE=' "$env_file" || printf 'VAULT_TLS_KEY_FILE=%s\n' "$tls_dir/tls.key" >> "$env_file"

echo "idunio-vault: serving TLS with a certificate issued by the local CA; clients pin $ca_dir/ca.crt" >&2
