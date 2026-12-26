#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Installs the pinned Rust toolchain of the release build, without
# rustup, from the three standalone component tarballs that rustup's
# minimal profile installs (rustc, cargo and rust-std for
# x86_64-unknown-linux-gnu), into /opt/rust-<version>. Used by
# .github/workflows/release.yml inside the Debian 12 container, which
# has no rustup.
#
# Each tarball is pinned by its sha256: the xz_hash of the component in
# the channel manifest dist/channel-rust-<version>.toml, whose detached
# OpenPGP signature (.asc) was verified once, when the version was
# pinned, with the Rust release key (primary key fingerprint
# 108F 6620 5EAE B0AA A8DD 5E1C 85AB 96E6 FA1B E5FE). These are the same
# values rustup checks for this version. The sha256 of each tarball is
# checked right before it is unpacked, and any mismatch stops the
# script; nothing else that was downloaded is unpacked or run. After
# the install, `rustc -vV` must report the pinned release, commit hash
# and host.
#
# To move to another version: verify the signature of its channel
# manifest again, take the three xz_hash values, the dist date and the
# rustc commit hash from it, change all of them below together with
# PEZATE_STABLE in release.yml and ci.yml.
#
# Usage: sh packaging/install-release-rust.sh VERSION WORK_DIR
#   VERSION   must equal the pinned version (PEZATE_STABLE)
#   WORK_DIR  a new or empty directory for the downloads; removed again
#             at the end
# Needs: curl, sha256sum, tar with xz, bash (the component installers
# are bash scripts), and write access to /opt.
#
# Written from: the Rust Forge page "Other installation methods"
# (standalone installers, signing key), the channel manifest format as
# served by static.rust-lang.org, sha256sum(1), tar(1) and curl(1).
set -eu
umask 022

me=install-release-rust.sh
die() { echo "$me: $*" >&2; exit 2; }

RUST_VERSION=1.97.1
RUST_DATE=2026-07-16
RUST_COMMIT=8bab26f4f68e0e26f0bb7960be334d5b520ea452
RUST_TRIPLE=x86_64-unknown-linux-gnu
pin() {
    case "$1" in
        rustc) echo 9819d0a32d56bd339585319c80260e332779f5541fd66838ab7e016d6c814819 ;;
        cargo) echo e1be5f5ff7f7f80ca506fb65770b759edbdc6d303781ed71c5de8ec8a8394779 ;;
        rust-std) echo 1c1e704ae80126b7de34f72ea2825f7fd01736dec20732faed47374b95282fba ;;
        *) return 1 ;;
    esac
}

[ $# -eq 2 ] || die "usage: $me VERSION WORK_DIR"
[ "$1" = "$RUST_VERSION" ] ||
    die "this script pins Rust $RUST_VERSION, asked for '$1': change the pins and PEZATE_STABLE together"
work=$2
prefix=/opt/rust-$RUST_VERSION

if [ -e "$prefix" ] && [ -n "$(ls -A "$prefix")" ]; then
    die "$prefix exists and is not empty"
fi
mkdir -p "$work"
[ -z "$(ls -A "$work")" ] || die "$work is not empty"
work=$(cd "$work" && pwd)
# Removed on any exit; an interrupt or a TERM signal exits (130 or
# 143), which runs the EXIT trap too.
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for c in rustc cargo rust-std; do
    f=$c-$RUST_VERSION-$RUST_TRIPLE.tar.xz
    want=$(pin "$c")
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/$f" \
        "https://static.rust-lang.org/dist/$RUST_DATE/$f"
    # Checked right before it is unpacked.
    got=$(sha256sum "$work/$f" | cut -d' ' -f1)
    if [ "$got" != "$want" ]; then
        die "$f: sha256 is $got, pinned $want"
    fi
    echo "$got  $f: OK"
    mkdir "$work/$c"
    tar -C "$work/$c" --no-same-owner -xJf "$work/$f"
    rm -f "$work/$f"
    d=$work/$c/$c-$RUST_VERSION-$RUST_TRIPLE
    [ -f "$d/install.sh" ] || die "no installer in $f"
    bash "$d/install.sh" --prefix="$prefix" --disable-ldconfig >/dev/null ||
        die "the installer of $c failed"
    rm -rf "$work/$c"
done

vv=$("$prefix/bin/rustc" -vV)
printf '%s\n' "$vv"
for want in "release: $RUST_VERSION" "commit-hash: $RUST_COMMIT" "host: $RUST_TRIPLE"; do
    printf '%s\n' "$vv" | grep -qx "$want" || die "rustc -vV does not say '$want'"
done
cv=$("$prefix/bin/cargo" -V)
printf '%s\n' "$cv"
case "$cv" in "cargo $RUST_VERSION "*) ;; *) die "cargo -V does not say cargo $RUST_VERSION" ;; esac
sha256sum "$prefix/bin/rustc" "$prefix/bin/cargo"
