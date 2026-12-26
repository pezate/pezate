#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Prints the Debian version of a release package:
#
#     <upstream>-1~<target>.<N>     e.g. 0.5.0-1~ubuntu24.04.1
#
# <target> is the release the package is made for (deb12, deb13,
# ubuntu24.04 or ubuntu26.04, see packaging/deb-target.sh), taken from
# PEZATE_DEB_TARGET and never from the build system: one build of the
# binaries is packed once per release, and the packages differ only in
# their control data. One apt repository can then offer the same
# upstream version in several suites (one per release) without two
# files of the same name, version and architecture but different
# contents.
#
# Ordering (deb-version(7), Debian Policy 5.6.12): "~" sorts before
# anything, even the end of the string, so
#     0.5.0-1~ubuntu24.04.1 < 0.5.0-1~ubuntu24.04.2
#       < 0.5.0-1~ubuntu26.04.1 < 0.5.0-1 < 0.5.1-1~ubuntu24.04.1
# and likewise 0.5.0-1~deb12.1 < 0.5.0-1~deb13.1 (12 < 13 as numbers),
# so an upgrade of the system to a later release also upgrades pezate
# to the package made for it. Only the package version carries the
# suffix: `pezate --version` and `pezate status` show the upstream
# version from Cargo.toml.
#
# Usage: sh packaging/deb-release-version.sh UPSTREAM
#   UPSTREAM  X.Y.Z, digits only (the release tag without its v)
# Environment:
#   PEZATE_DEB_TARGET    the release (default ubuntu24.04), see
#                        packaging/deb-target.sh
#   PEZATE_DEB_REVISION  N, the last part (default 1): digits only, no
#                        leading zero. Raise it only to publish a rebuild
#                        of the same upstream version for the same
#                        release.
#
# It refuses (exit 2, nothing printed on stdout) a malformed UPSTREAM or
# PEZATE_DEB_REVISION and an unknown PEZATE_DEB_TARGET.
#
# Written from the documentation only: deb-version(7),
# Debian Policy 5.6.12.
set -eu

me=deb-release-version.sh
die() { echo "$me: $*" >&2; exit 2; }

[ $# -eq 1 ] || die "usage: $me UPSTREAM"
upstream=$1

printf '%s\n' "$upstream" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' ||
    die "upstream version must be X.Y.Z with digits only, got '$upstream'"

revision=${PEZATE_DEB_REVISION:-1}
printf '%s\n' "$revision" | grep -Eqx '[1-9][0-9]*' ||
    die "PEZATE_DEB_REVISION must be digits without a leading zero, got '$revision'"

target=$(sh "$(dirname "$0")/deb-target.sh" target) ||
    die "no release version for an unknown target"

printf '%s-1~%s.%s\n' "$upstream" "$target" "$revision"
