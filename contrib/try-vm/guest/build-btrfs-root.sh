#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Runs as root INSIDE the throwaway builder VM that pezate-trial-vm.sh
# starts. Never run it on your own machine: it repartitions a disk.
#
# It copies the running system (the cloud image booted from the first
# disk) onto the second, empty disk, laid out the way
# docs/prepare-btrfs-ubuntu.md describes:
#   p1  EFI system partition (FAT32, 1 GiB), mounted at /boot/efi
#   p2  btrfs; / is the top-level subvolume (ID 5, the default), /boot is
#       on the same file system, and the subvolumes @var-log and
#       @pezate-exec are mounted at /var/log and /var/lib/pezate-exec by
#       their own lines in /etc/fstab.
# It removes GRUB_FORCE_PARTUUID (pezate refuses it) and installs the
# signed GRUB and shim on the new ESP, also as the removable-media
# fallback (EFI/BOOT), so the disk boots with empty UEFI variables.
#
# Usage: build-btrfs-root.sh <target disk> <expected size in bytes>
# Written from: sgdisk(8), mkfs.btrfs(8), btrfs-subvolume(8), chattr(1),
# rsync(1), fstab(5), grub-install(8), update-initramfs(8),
# cloud-init's "clean" command documentation.
set -eu

T=${1:-}
WANT_SIZE=${2:-}
MARK=/etc/pezate-trial-builder
M=/run/pezate-trial-newroot

fail() { echo "build-btrfs-root: $*" >&2; exit 2; }

# Refuse to run anywhere but the builder VM.
[ "$(id -u)" = 0 ] || fail "must run as root inside the builder VM"
[ -f "$MARK" ] || fail "$MARK is missing: this is not the builder VM; stopping"
[ -n "$T" ] && [ -n "$WANT_SIZE" ] || fail "usage: build-btrfs-root.sh <disk> <size in bytes>"
[ -b "$T" ] || fail "no such block device: $T"
ROOTDEV=$(findmnt -no SOURCE /)
case "$ROOTDEV" in "$T"*) fail "$T holds the running system" ;; esac
[ "$(blockdev --getsize64 "$T")" = "$WANT_SIZE" ] || fail "$T is not the expected size ($WANT_SIZE bytes)"
if lsblk -no FSTYPE,MOUNTPOINT "$T" | grep -q '[^[:space:]]'; then
    fail "$T is not empty (it has a file system or a mount point)"
fi
OSID=$(. /etc/os-release && echo "${ID:-}")
[ -n "$OSID" ] || fail "cannot read ID from /etc/os-release"

export DEBIAN_FRONTEND=noninteractive
echo "step: install the tools this script needs (apt, over the network)"
apt-get -q -o DPkg::Lock::Timeout=600 update
apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confold \
    install --no-install-recommends btrfs-progs gdisk dosfstools rsync gpg gpgv curl

echo "step: partition $T"
sgdisk --zap-all "$T" >/dev/null
sgdisk -n1:0:+1G -t1:ef00 -c1:esp -n2:0:0 -t2:8300 -c2:root "$T" >/dev/null
partprobe "$T" 2>/dev/null || true
udevadm settle
P_ESP="${T}1"
P_ROOT="${T}2"
[ -b "$P_ESP" ] && [ -b "$P_ROOT" ] || fail "partitions did not appear on $T"
mkfs.vfat -F32 -n ESP "$P_ESP" >/dev/null
mkfs.btrfs -q -f -L root "$P_ROOT"

echo "step: create the subvolumes"
mkdir -p "$M"
mount "$P_ROOT" "$M"
btrfs subvolume create "$M/@pezate-exec" >/dev/null
btrfs subvolume create "$M/@var-log" >/dev/null
chmod 700 "$M/@pezate-exec"
# No copy-on-write for the journal directory, set before anything is
# copied into it (rsync does not copy that attribute).
mkdir "$M/@var-log/journal"
chattr +C "$M/@var-log/journal"
mkdir -p "$M/boot/efi" "$M/var/log" "$M/var/lib/pezate-exec"
chmod 700 "$M/var/lib/pezate-exec"
mount "$P_ESP" "$M/boot/efi"
mount -o subvol=@var-log "$P_ROOT" "$M/var/log"
mount -o subvol=@pezate-exec "$P_ROOT" "$M/var/lib/pezate-exec"

echo "step: copy the running system"
rsync -aAXH --numeric-ids --one-file-system / "$M/"
# /boot is a file system of its own in the cloud image; here it lives in /.
rsync -aAXH --numeric-ids --one-file-system /boot/ "$M/boot/"
rsync -aAXH --numeric-ids --one-file-system /var/log/ "$M/var/log/"
rm -rf "$M/tmp/"* "$M/var/tmp/"* "$M/root/.ssh/authorized_keys" "$M$MARK"

U_ROOT=$(blkid -s UUID -o value "$P_ROOT")
U_ESP=$(blkid -s UUID -o value "$P_ESP")
[ -n "$U_ROOT" ] && [ -n "$U_ESP" ] || fail "cannot read the file system UUIDs"
cat >"$M/etc/fstab" <<EOF
# Written by pezate-trial-vm. / is the top-level btrfs subvolume (ID 5);
# no subvol= on the / line. /boot is inside /.
UUID=$U_ROOT / btrfs defaults 0 0
UUID=$U_ESP /boot/efi vfat umask=0077 0 1
# Kept out of snapshots of /, so a rollback does not rewind them.
UUID=$U_ROOT /var/log btrfs subvol=@var-log 0 0
UUID=$U_ROOT /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0
EOF

echo "step: boot configuration"
# pezate refuses GRUB_FORCE_PARTUUID; the cloud image sets it here.
rm -f "$M/etc/default/grub.d/40-force-partuuid.cfg"
if grep -rqs GRUB_FORCE_PARTUUID "$M/etc/default/grub" "$M/etc/default/grub.d"; then
    fail "GRUB_FORCE_PARTUUID is still set in the copied /etc/default/grub*"
fi
mkdir -p "$M/etc/default/grub.d"
cat >"$M/etc/default/grub.d/90-pezate-trial-vm.cfg" <<'EOF'
# Written by pezate-trial-vm: a serial console, so the VM can be watched
# from the host.
GRUB_CMDLINE_LINUX_DEFAULT="console=tty1 console=ttyS0,115200"
GRUB_TERMINAL="serial console"
GRUB_SERIAL_COMMAND="serial --unit=0 --speed=115200"
GRUB_TIMEOUT=1
GRUB_RECORDFAIL_TIMEOUT=1
EOF

for d in dev dev/pts proc sys run; do mount --bind "/$d" "$M/$d"; done
chroot "$M" env OSID="$OSID" sh -eu -c '
    export DEBIAN_FRONTEND=noninteractive
    update-initramfs -u -k all >/dev/null
    for K in $(ls /lib/modules); do
        [ -f "/boot/initrd.img-$K" ] || continue
        grep -q "/btrfs\.ko" "/lib/modules/$K/modules.builtin" 2>/dev/null && continue
        if ! lsinitramfs "/boot/initrd.img-$K" | grep -q "/btrfs\.ko"; then
            grep -qx btrfs /etc/initramfs-tools/modules || echo btrfs >>/etc/initramfs-tools/modules
            update-initramfs -u -k "$K" >/dev/null
            lsinitramfs "/boot/initrd.img-$K" | grep -q "/btrfs\.ko" || { echo "no btrfs in the initramfs of $K" >&2; exit 2; }
        fi
    done
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id="$OSID" --no-nvram
    update-grub
    # The trial VM runs cloud-init again on its first boot, with a new seed.
    cloud-init clean --logs --seed >/dev/null 2>&1 || true
    rm -f /etc/ssh/ssh_host_*
    : >/etc/machine-id
'

# Removable-media fallback: the trial VM starts with empty UEFI variables.
E="$M/boot/efi/EFI"
mkdir -p "$E/BOOT"
cp "$E/$OSID/shimx64.efi" "$E/BOOT/BOOTX64.EFI"
cp "$E/$OSID/grubx64.efi" "$E/BOOT/grubx64.efi"
[ -f "$E/$OSID/mmx64.efi" ] && cp "$E/$OSID/mmx64.efi" "$E/BOOT/mmx64.efi"
for f in "$OSID/shimx64.efi" "$OSID/grubx64.efi" "$OSID/grub.cfg" BOOT/BOOTX64.EFI BOOT/grubx64.efi; do
    [ -f "$E/$f" ] || fail "the ESP has no $f"
done

echo "step: check the layout"
grep -q "$U_ROOT" "$E/$OSID/grub.cfg" || fail "EFI/$OSID/grub.cfg does not point at the btrfs file system"
if grep -n subvol "$M/boot/grub/grub.cfg" "$E/$OSID/grub.cfg"; then fail "a subvolume is named in the boot configuration"; fi
[ "$(btrfs subvolume get-default "$M" | awk '{print $2}')" = 5 ] || fail "the default subvolume is not 5"

sync
for d in run sys proc dev/pts dev; do umount -R "$M/$d" 2>/dev/null || umount -l "$M/$d"; done
umount "$M/var/log" "$M/var/lib/pezate-exec" "$M/boot/efi" "$M"
rmdir "$M"
echo "build-btrfs-root: done"
