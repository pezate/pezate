#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# The release a .deb is made for, and what differs between releases.
# One build of the binaries is packed once per release; the packages
# differ only in their control data:
#
#   target        suite     archive keyring          Recommends
#   deb12         bookworm  debian-archive-keyring   snapper, btrfs-progs, sudo
#   deb13         trixie    debian-archive-keyring   snapper, btrfs-progs, sudo
#   ubuntu24.04   noble     ubuntu-keyring           snapper, btrfs-progs, sudo
#   ubuntu26.04   resolute  ubuntu-keyring           snapper, btrfs-progs, sudo
#
# The target name is also the suffix of the release version
# (<upstream>-1~<target>.<N>, see packaging/deb-release-version.sh), the
# suite is the dists/ directory of the apt repository
# (packaging/build-apt-repo.py --suite) and the Suites: value that
# packaging/install_pezate.sh writes on that release, and the keyring
# is the package that ships the archive keyring the executor checks a
# signed InRelease against.
#
# The target is chosen explicitly, never from the build system: the
# same build serves every release.
#
# Usage: sh packaging/deb-target.sh FIELD
#   FIELD  target | suite | keyring | recommends
# Environment:
#   PEZATE_DEB_TARGET  deb12, deb13, ubuntu24.04 or ubuntu26.04; unset
#                      or empty means ubuntu24.04
#
# Prints the value on one line. Refuses (exit 2, nothing on stdout) an
# unknown target or field.
#
# Written from the documentation only: deb-control(5), deb-version(7),
# os-release(5), Debian Policy 5.6.12.
set -eu

me=deb-target.sh
die() { echo "$me: $*" >&2; exit 2; }

[ $# -eq 1 ] || die "usage: $me target|suite|keyring|recommends"

target=${PEZATE_DEB_TARGET:-ubuntu24.04}
case "$target" in
    deb12) suite=bookworm keyring=debian-archive-keyring ;;
    deb13) suite=trixie keyring=debian-archive-keyring ;;
    ubuntu24.04) suite=noble keyring=ubuntu-keyring ;;
    ubuntu26.04) suite=resolute keyring=ubuntu-keyring ;;
    *) die "PEZATE_DEB_TARGET must be one of deb12, deb13, ubuntu24.04, ubuntu26.04; got '$target'" ;;
esac
recommends="snapper, btrfs-progs, sudo"

case "$1" in
    target) printf '%s\n' "$target" ;;
    suite) printf '%s\n' "$suite" ;;
    keyring) printf '%s\n' "$keyring" ;;
    recommends) printf '%s\n' "$recommends" ;;
    *) die "unknown field '$1'; use target, suite, keyring or recommends" ;;
esac
