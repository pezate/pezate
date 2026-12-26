#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Scenario h11: reports which boot configuration files this process can
# read, one "bootprobe: <name>:<readable|unreadable|not-found>" line
# each, then "bootprobe: done". It only reads; the content is thrown
# away. not-found: the path cannot be seen from here (it is missing, or
# a directory above it cannot be searched).

probe() {
    if cat "$2" > /dev/null 2>&1; then
        s=readable
    elif [ -e "$2" ]; then
        s=unreadable
    else
        s=not-found
    fi
    echo "bootprobe: $1:$s"
}

probe cmdline /proc/cmdline
probe self-mountinfo /proc/self/mountinfo
probe swaps /proc/swaps
probe fstab /etc/fstab
probe default-grub /etc/default/grub
probe os-release /etc/os-release
probe grub.cfg /boot/grub/grub.cfg
probe grubenv /boot/grub/grubenv
probe esp-grub.cfg /boot/efi/EFI/ubuntu/grub.cfg

# The running kernel's module folder (gate 1 checks it exists in the
# root it would roll back to; ProtectKernelModules=yes hides it).
r=$(cat /proc/sys/kernel/osrelease 2>/dev/null)
for m in /lib/modules /usr/lib/modules; do
    if [ -d "$m/$r" ] && ls "$m/$r" > /dev/null 2>&1; then
        s=listable
    elif [ -e "$m/$r" ]; then
        s=unlistable
    else
        s=not-found
    fi
    n=$(echo "${m%/modules}" | tr / -)
    echo "bootprobe: modules-dir$n:$s"
done
probe modules.dep "/lib/modules/$r/modules.dep"
# The dpkg record of the running kernel's modules package (an
# alternative source for gate 1).
probe dpkg-modules-list "/var/lib/dpkg/info/linux-modules-$r.list"
probe dpkg-image-list "/var/lib/dpkg/info/linux-image-$r.list"
probe dpkg-status /var/lib/dpkg/status

d=/sys/firmware/efi/efivars
if [ -d "$d" ]; then
    echo "bootprobe: efivars:dir-present"
else
    echo "bootprobe: efivars:dir-not-found"
fi
# The first LoaderInfo-<guid>, if any (GRUB 2.12 sets it too).
set -- "$d"/LoaderInfo-*
probe LoaderInfo "$1"

# What gate 1's mount-placement check reads to map a device to UUID=
# or LABEL= (btrfs: sysfs; ext4/xfs: the udev database), for the
# device of /.
dev=$(awk '$5 == "/" {print $3; exit}' /proc/self/mountinfo 2>/dev/null)
if [ -d /sys/fs/btrfs ] && ls /sys/fs/btrfs > /dev/null 2>&1; then
    echo "bootprobe: sys-fs-btrfs:listable"
    for u in /sys/fs/btrfs/*-*; do
        [ -d "$u" ] || continue
        if ls "$u/devices" > /dev/null 2>&1; then s=listable; else s=unlistable; fi
        echo "bootprobe: sys-fs-btrfs-devices:$s"
        break
    done
else
    echo "bootprobe: sys-fs-btrfs:not-found"
fi
if [ -n "$dev" ]; then
    probe udev-data-root "/run/udev/data/b$dev"
fi

# This process's own view of the mounts (gates 1 and 2 read it from
# inside their sandboxes), one "mountinfo: <line>" each.
sed 's/^/mountinfo: /' /proc/self/mountinfo 2>/dev/null

echo "bootprobe: done"
