#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Builds the release binaries once and packs them once per target
# release (packaging/deb-target.sh): deb12, deb13, ubuntu24.04 and
# ubuntu26.04, in that order. It runs packaging/build-release-deb.sh
# once per target with the same CARGO_TARGET_DIR: the first run builds,
# and cargo finds everything fresh in the later runs, so the four
# packages hold the same binaries. That is checked: the sha256 of every
# release binary is taken after the first run and must be the same
# after each later one, or the script fails.
#
# Run it on Debian 12 (bookworm), the oldest of the four target
# releases: dpkg-shlibdeps takes the library names and minimum versions
# in Depends from the system it runs on, and the binaries must not need
# a newer glibc than bookworm's. packaging/check-release-targets.sh
# checks the result.
#
# Usage: PEZATE_RELEASE_TAG=vX.Y.Z CARGO_TARGET_DIR=<dir> \
#            sh packaging/build-release-targets.sh OUT
#   OUT  output directory; each package goes to OUT/<target>/, as
#        build-release-deb.sh writes it (pezate_<version>_amd64.deb)
# Environment: as for build-release-deb.sh (PEZATE_RELEASE_TAG,
# PEZATE_RELEASE_LOCAL, PEZATE_DEB_REVISION); CARGO_TARGET_DIR must be
# set. PEZATE_DEB_TARGET is set here, once per run.
set -eu
umask 022

me=build-release-targets.sh
die() { echo "$me: $*" >&2; exit 2; }

TARGETS="deb12 deb13 ubuntu24.04 ubuntu26.04"

[ $# -eq 1 ] || die "usage: $me OUT"
[ -n "${CARGO_TARGET_DIR:-}" ] || die "set CARGO_TARGET_DIR: the runs for the four targets must share it"

top=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1" "$CARGO_TARGET_DIR"
out=$(cd "$1" && pwd)
tdir=$(cd "$CARGO_TARGET_DIR" && pwd)

# sha256 of every executable release binary, sorted by name.
release_sums() {
    (cd "$tdir/release" && find . -maxdepth 1 -type f -perm -u+x -name 'pezate*' -print |
        LC_ALL=C sort | xargs -r sha256sum)
}

first=
for t in $TARGETS; do
    echo "$me: packing $t" >&2
    mkdir -p "$out/$t"
    PEZATE_DEB_TARGET=$t CARGO_TARGET_DIR=$tdir PEZATE_RELEASE_OUT=$out/$t \
        sh "$top/packaging/build-release-deb.sh"
    sums=$(release_sums)
    [ -n "$sums" ] || die "no release binary in $tdir/release"
    if [ -z "$first" ]; then
        first=$sums
        printf '%s\n' "$sums" >&2
    elif [ "$sums" != "$first" ]; then
        die "the release binaries changed while packing $t (cargo built them again)"
    fi
done
