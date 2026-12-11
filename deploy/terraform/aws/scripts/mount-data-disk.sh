#!/bin/bash
set -euo pipefail

device="$1"
mount_point="$2"

mkdir -p "$mount_point"

if findmnt -rn "$mount_point" >/dev/null; then
  exit 0
fi

if ! blkid "$device"; then
  mkfs.ext4 "$device"
fi

if ! grep -q " $mount_point " /etc/fstab; then
  echo "UUID=$(blkid -s UUID -o value "$device") $mount_point ext4 defaults,nofail 0 2" >> /etc/fstab
fi

mount "$mount_point"
