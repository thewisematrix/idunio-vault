#!/bin/bash
set -euo pipefail

selection="$1"
mount_point="$2"
wait_seconds="${3:-300}"

deadline=$((SECONDS + wait_seconds))

root_disk_device="$(findmnt -no SOURCE /)"
root_disk="$(lsblk -no PKNAME "$root_disk_device" | head -n 1)"
if [ -z "$root_disk" ]; then
  root_disk="$(basename "$root_disk_device" | sed 's/[0-9]*$//')"
fi

find_device() {
  if [ "$selection" != "auto" ]; then
    if [ -e "$selection" ]; then
      readlink -f "$selection"
    fi
    return
  fi
  lsblk -ndo NAME,SERIAL,TYPE | awk -v root="$root_disk" '$3 == "disk" && tolower($2) ~ /^vol/ && $1 != root { print "/dev/" $1; exit }'
}

while :; do
  device="$(find_device)"
  if [ -n "$device" ]; then
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "idunio-vault: the data disk did not appear within ${wait_seconds}s, refusing to run on the root disk" >&2
    exit 1
  fi
  sleep 5
done

mkdir -p "$mount_point"

if ! findmnt -rn "$mount_point" >/dev/null; then
  if ! blkid "$device"; then
    mkfs.ext4 -q "$device"
  fi
  uuid="$(blkid -s UUID -o value "$device")"
  if ! grep -q " $mount_point " /etc/fstab; then
    printf 'UUID=%s %s ext4 defaults 0 2\n' "$uuid" "$mount_point" >> /etc/fstab
  fi
  mount "$mount_point"
fi

chown 65532:65532 "$mount_point"
