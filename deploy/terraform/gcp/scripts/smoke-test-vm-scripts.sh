#!/bin/bash
set -uo pipefail

scripts_dir="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/bin" "$work/etc/idunio-vault" "$work/state"
export PATH="$work/bin:$PATH"
export SMOKE_STATE_DIR="$work/state"

failures=0
skips=0

write_stub() {
  printf '#!/bin/bash\n%s\n' "$2" > "$work/bin/$1"
  chmod +x "$work/bin/$1"
}

prepare() {
  sed \
    -e "s#/etc/idunio-vault#$work/etc/idunio-vault#g" \
    -e "s#/etc/fstab#$work/fstab#g" \
    -e "s#/var/lib/idunio-vault-ca#$work/ca#g" \
    -e "s#/var/lib/idunio-vault#$work/data#g" \
    "$scripts_dir/$1" > "$work/$1"
  chmod +x "$work/$1"
}

mode_of() {
  stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1" 2>/dev/null || echo "missing"
}

pass() {
  echo "ok   $1"
}

failed() {
  echo "FAIL $1"
  failures=$((failures + 1))
}

skip() {
  echo "SKIP $1"
  skips=$((skips + 1))
}

assert_equals() {
  local expected="$1"
  local actual="$2"
  local label="$3"

  if [ "$expected" = "$actual" ]; then
    pass "$label"
  else
    failed "$label (expected [$expected], got [$actual])"
  fi
}

assert_file_contains() {
  if grep -qF -- "$2" "$1" 2>/dev/null; then
    pass "$3"
  else
    failed "$3"
  fi
}

assert_file_lacks() {
  if grep -qF -- "$2" "$1" 2>/dev/null; then
    failed "$3"
  else
    pass "$3"
  fi
}

write_stub chown 'exit 0'
write_stub sleep 'exit 0'

prepare fetch-secrets.sh
prepare mount-data-disk.sh
prepare generate-tls.sh

secrets_dir="$work/etc/idunio-vault/secrets"
tls_dir="$work/etc/idunio-vault/tls"
env_file="$work/etc/idunio-vault/vault.env"

master_value='mk-2026-12:TEST'
client_keys_value='app=ed25519:dGVzdA.x25519:dGVzdA@tenant-a|tenant-b;operator=ed25519:dGVzdDI=@*:write'

write_stub curl 'echo "curl $*" >> "$SMOKE_STATE_DIR/curl.log"
eval "last_arg=\${$#}"
if [ "$#" -ne 4 ]; then exit 2; fi
if [ "${2:-}" != "--config" ]; then
  case "$last_arg" in
    */instance/service-accounts/default/token) printf "%s" "{\"access_token\":\"fake-metadata-token\"}" ;;
    *) exit 2 ;;
  esac
  exit 0
fi
config="$(cat)"
printf "%s\n" "$config" >> "$SMOKE_STATE_DIR/curl.log"
case "$config" in
  *"Authorization: Bearer fake-metadata-token"*) ;;
  *) exit 3 ;;
esac
case "$last_arg" in
  */master-keys/versions/*)
    if [ "${SMOKE_EMPTY_SECRET:-}" = "1" ]; then
      exit 4
    else
      cat <<'"'"'IDUNIO_VAULT_MASTER_KEYS_JSON'"'"'
{"payload":{"data":"bWstMjAyNi0xMjpURVNU"}}
IDUNIO_VAULT_MASTER_KEYS_JSON
    fi
    ;;
  *tls-certificate*)
    cat <<'"'"'IDUNIO_VAULT_CERTIFICATE_JSON'"'"'
{"payload":{"data":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"}}
IDUNIO_VAULT_CERTIFICATE_JSON
    ;;
  *tls-private-key*)
    cat <<'"'"'IDUNIO_VAULT_PRIVATE_KEY_JSON'"'"'
{"payload":{"data":"LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"}}
IDUNIO_VAULT_PRIVATE_KEY_JSON
    ;;
  *) exit 5 ;;
esac'

fetch_env=(
  "VAULT_MASTER_KEYS_SECRET_ID=projects/test-project/secrets/idunio-vault/master-keys"
  "VAULT_CLIENT_PUBLIC_KEYS=$client_keys_value"
  "VAULT_TLS_CERTIFICATE_SECRET_ID="
  "VAULT_TLS_PRIVATE_KEY_SECRET_ID="
  "VAULT_BACKUP_URL=gs://bucket/vault"
  "VAULT_RATE_LIMIT_PER_SECOND=50"
  "VAULT_ACCESS_LOG_RETENTION_DAYS=400"
  "VAULT_ACCESS_LOG_ANCHOR_INTERVAL=5m"
  "VAULT_BACKUP_REQUEST_TIMEOUT=10s"
)

fetch_details() {
  cat "$1" "$SMOKE_STATE_DIR/curl.log" 2>/dev/null
}

if ! command -v python3 >/dev/null 2>&1; then
  skip "fetch-secrets checks: python3 is not installed on this host"
else

  if env "${fetch_env[@]}" bash "$work/fetch-secrets.sh" 2>"$work/fetch.err"; then
    pass "fetch-secrets succeeds with empty TLS secrets under set -u"
  else
    failed "fetch-secrets succeeds with empty TLS secrets under set -u: $(fetch_details "$work/fetch.err")"
  fi

  assert_equals "$master_value" "$(cat "$secrets_dir/master-keys" 2>/dev/null)" "master keys file holds the secret without a trailing newline"
  if [ -e "$secrets_dir/access-tokens" ]; then failed "fetch-secrets writes no access token file"; else pass "fetch-secrets writes no access token file"; fi
  assert_equals "400" "$(mode_of "$secrets_dir/master-keys")" "master keys file is 0400"
  assert_file_contains "$env_file" "VAULT_MASTER_KEYS_FILE=$secrets_dir/master-keys" "environment file points at the master keys file"
  assert_file_contains "$env_file" "VAULT_CLIENT_PUBLIC_KEYS=$client_keys_value" "environment file carries the client public keys"
  assert_file_contains "$env_file" "VAULT_BACKUP_URL=gs://bucket/vault" "environment file carries the backup URL"
  assert_file_contains "$env_file" "VAULT_ACCESS_LOG_ANCHOR_INTERVAL=5m" "environment file carries the access log anchor interval"
  assert_file_lacks "$env_file" "$master_value" "environment file does not contain the master key"
  assert_file_lacks "$env_file" "VAULT_ACCESS_TOKEN" "environment file has no access token variable"
  if grep -qF "$master_value" "$SMOKE_STATE_DIR/curl.log" 2>/dev/null; then failed "curl calls never carry the master key on the command line"; else pass "curl calls never carry the master key on the command line"; fi

  if env "${fetch_env[@]}" \
    "VAULT_TLS_CERTIFICATE_SECRET_ID=projects/test-project/secrets/idunio-vault/tls-certificate" \
    "VAULT_TLS_PRIVATE_KEY_SECRET_ID=projects/test-project/secrets/idunio-vault/tls-private-key" \
    bash "$work/fetch-secrets.sh" 2>"$work/fetch-tls.err"; then
    pass "fetch-secrets succeeds with provided TLS"
  else
    failed "fetch-secrets succeeds with provided TLS: $(fetch_details "$work/fetch-tls.err")"
  fi

  assert_equals "-----BEGIN CERTIFICATE-----" "$(cat "$tls_dir/tls.crt" 2>/dev/null)" "provided certificate is written to the tmpfs"
  assert_equals "-----BEGIN PRIVATE KEY-----" "$(cat "$tls_dir/tls.key" 2>/dev/null)" "provided private key is written to the tmpfs"
  assert_equals "400" "$(mode_of "$tls_dir/tls.key")" "provided private key is 0400"
  assert_file_contains "$env_file" "VAULT_TLS_CERT_FILE=$tls_dir/tls.crt" "environment file points at the certificate"
  assert_file_contains "$env_file" "VAULT_TLS_KEY_FILE=$tls_dir/tls.key" "environment file points at the private key"

  rm -f "$secrets_dir/master-keys" "$env_file"

  if env "${fetch_env[@]}" "SMOKE_EMPTY_SECRET=1" bash "$work/fetch-secrets.sh" 2>"$work/fetch-empty.err"; then
    failed "fetch-secrets fails when the master keys secret is empty"
  else
    pass "fetch-secrets fails when the master keys secret is empty"
  fi

  if [ -e "$secrets_dir/master-keys" ] || [ -e "$env_file" ]; then
    failed "fetch-secrets leaves no secret file behind on failure"
  else
    pass "fetch-secrets leaves no secret file behind on failure"
  fi

fi

write_stub lsblk 'case "$*" in
  *PKNAME*) printf "%s\n" "" ;;
  *NAME,SERIAL,TYPE*)
    if [ "${SMOKE_DISK_NEVER:-}" = "1" ]; then exit 0; fi
    calls_file="$SMOKE_STATE_DIR/lsblk-calls"
    calls=$(( $(cat "$calls_file" 2>/dev/null || echo 0) + 1 ))
    echo "$calls" > "$calls_file"
    if [ "$calls" -ge 3 ]; then printf "%s\n" "nvme1n1 vol0123456789abcdef0 disk"; fi
    ;;
esac'

write_stub findmnt 'if [ "${SMOKE_MOUNTED:-}" = "1" ]; then exit 0; fi
case "$*" in
  *SOURCE*) printf "%s\n" "/dev/nvme0n1p1" ;;
  *) exit 1 ;;
esac'

write_stub blkid 'case "$*" in
  *"-s UUID"*) printf "%s\n" "11111111-2222-3333-4444-555555555555" ;;
  *) exit 1 ;;
esac'

write_stub mkfs.ext4 'echo "mkfs.ext4 $*" >> "$SMOKE_STATE_DIR/actions"
exit 0'

write_stub mount 'echo "mount $*" >> "$SMOKE_STATE_DIR/actions"
exit 0'

: > "$work/fstab"
mkdir -p "$work/data"

if bash "$work/mount-data-disk.sh" auto "$work/data" 5 2>"$work/mount.err"; then
  pass "mount-data-disk waits for the data disk and mounts it"
else
  failed "mount-data-disk waits for the data disk and mounts it: $(cat "$work/mount.err")"
fi

assert_file_contains "$work/state/actions" "mkfs.ext4 -q /dev/nvme1n1" "unformatted data disk is formatted"
assert_file_contains "$work/state/actions" "mount $work/data" "data disk is mounted on the data directory"
assert_file_contains "$work/fstab" "UUID=11111111-2222-3333-4444-555555555555 $work/data ext4 defaults 0 2" "fstab entry is written without nofail"
assert_equals "1" "$(grep -c " $work/data " "$work/fstab")" "fstab has exactly one entry for the data directory"

rm -f "$work/state/actions"
if env "SMOKE_MOUNTED=1" bash "$work/mount-data-disk.sh" auto "$work/data" 5 2>"$work/mounted.err"; then
  pass "mount-data-disk succeeds when the data disk is already mounted"
else
  failed "mount-data-disk succeeds when the data disk is already mounted: $(cat "$work/mounted.err")"
fi

if [ -e "$work/state/actions" ]; then
  failed "mount-data-disk does not mount or format again when already mounted"
else
  pass "mount-data-disk does not mount or format again when already mounted"
fi

: > "$work/fstab"
if env "SMOKE_DISK_NEVER=1" bash "$work/mount-data-disk.sh" auto "$work/data" 2 2>"$work/never.err"; then
  failed "mount-data-disk fails when the data disk never appears"
else
  pass "mount-data-disk fails when the data disk never appears"
fi

if [ -e "$work/state/actions" ]; then
  failed "mount-data-disk touches nothing when the data disk never appears"
else
  pass "mount-data-disk touches nothing when the data disk never appears"
fi

write_stub hostname 'if [ "${1:-}" = "-I" ]; then printf "%s\n" "10.0.0.5"; else exec /bin/hostname "$@"; fi'

rm -rf "$tls_dir" "$work/ca"
: > "$env_file"

if ! command -v openssl >/dev/null 2>&1; then
  skip "generate-tls checks: openssl is not installed on this host"
else

  if env "VAULT_TLS_SUBJECT_ALTERNATIVE_NAMES=DNS:vault.internal" bash "$work/generate-tls.sh" 2>"$work/tls.err"; then
    pass "generate-tls creates the CA and the server certificate"
  else
    failed "generate-tls creates the CA and the server certificate: $(cat "$work/tls.err")"
  fi

  if openssl verify -CAfile "$work/ca/ca.crt" "$tls_dir/tls.crt" >/dev/null 2>&1; then
    pass "generated server certificate verifies against the generated CA"
  else
    failed "generated server certificate verifies against the generated CA"
  fi

  if openssl x509 -in "$tls_dir/tls.crt" -noout -text 2>/dev/null | grep -q "IP Address:10.0.0.5"; then
    pass "generated certificate carries the instance address"
  else
    failed "generated certificate carries the instance address"
  fi

  if openssl x509 -in "$tls_dir/tls.crt" -noout -text 2>/dev/null | grep -q "DNS:vault.internal"; then
    pass "generated certificate carries the extra names"
  else
    failed "generated certificate carries the extra names"
  fi

  assert_equals "400" "$(mode_of "$tls_dir/tls.key")" "generated private key is 0400"
  assert_file_contains "$env_file" "VAULT_TLS_CERT_FILE=$tls_dir/tls.crt" "generate-tls adds the certificate path to the environment file"
  assert_file_contains "$env_file" "VAULT_TLS_KEY_FILE=$tls_dir/tls.key" "generate-tls adds the private key path to the environment file"

  ca_before="$(cat "$work/ca/ca.crt")"

  if env "VAULT_TLS_SUBJECT_ALTERNATIVE_NAMES=DNS:vault.internal" bash "$work/generate-tls.sh" 2>>"$work/tls.err"; then
    pass "generate-tls succeeds on a second run"
  else
    failed "generate-tls succeeds on a second run: $(cat "$work/tls.err")"
  fi

  assert_equals "$ca_before" "$(cat "$work/ca/ca.crt")" "generate-tls keeps the CA on a second run"
  assert_equals "1" "$(grep -c "VAULT_TLS_CERT_FILE=" "$env_file")" "generate-tls adds the certificate path once"

fi

if [ "$skips" -gt 0 ]; then
  echo "$skips check group(s) skipped on this host"
fi

if [ "$failures" -eq 0 ]; then
  echo "all checks passed"
  exit 0
fi

echo "$failures check(s) failed"
exit 1
