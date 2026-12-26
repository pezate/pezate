#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Builds every binary of the workspace for the packages, in more than one
# cargo run. With resolver 2, one cargo build unifies the features of
# every package it selects (The Cargo Book, "Features", "Feature
# unification"), so a single `cargo build --workspace` would give the
# root-run helpers the features that only the other programs need. The
# crates in ROOT_CRATES are therefore left out of the workspace build and
# built afterwards, each in its own `cargo build -p <crate>`, so that each
# gets exactly the features of its own dependency tree.
#
# Right after each separate build, the sha256 of the crate's binaries in
# the target directory is recorded in <target>/release/root-bins.sha256
# (lines "<crate> <binary> <sha256>"). build-test-deb.sh refuses to pack a
# root binary that does not match its record, so a later workspace build
# that rebuilt it with the unified features cannot slip into a package.
#
# Used by build-test-deb.sh, build-release-deb.sh and install.sh, so all
# packages are built the same way. Cargo settings (CARGO_TARGET_DIR,
# RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, ...) come from the caller.
#
# Usage: sh packaging/build-bins.sh                   build
#        sh packaging/build-bins.sh --list-root-crates  print ROOT_CRATES
#
# Written from The Cargo Book (Features, cargo-build(1) package
# selection, Build cache, JSON messages) and sha256sum(1).
set -eu

# The crates whose binaries run as root (User=root units, and
# pezate-setup-root, which root runs through sudo). A crate may have more
# than one binary; each is recorded. The only definition; the tests in crates/pezated-exec/tests/packaging.rs check it
# against the systemd units and the package's binary list.
ROOT_CRATES="pezate-rollback pezate-hold pezate-setup-root pezate-config-apply pezate-diffbackup"

case "${1:-}" in
    "") ;;
    --list-root-crates) echo "$ROOT_CRATES"; exit 0 ;;
    *) echo "usage: $0 [--list-root-crates]" >&2; exit 2 ;;
esac

top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"

rel="${CARGO_TARGET_DIR:-target}/release"
record="$rel/root-bins.sha256"
# A record left from an earlier build must not vouch for this one.
rm -f "$record" "$record.new"

excludes=""
for c in $ROOT_CRATES; do excludes="$excludes --exclude $c"; done
# shellcheck disable=SC2086
cargo build --release --locked --workspace --bins $excludes

mkdir -p "$rel"
msgs=$(mktemp)
trap 'rm -f "$msgs" "$record.new"' EXIT
: > "$record.new"
for c in $ROOT_CRATES; do
    # Not in a pipeline, so that a failed build stops the script.
    cargo build --release --locked -p "$c" --bins \
        --message-format=json-render-diagnostics > "$msgs"
    # The JSON messages name each binary built for the crate: the
    # "executable" of a compiler-artifact whose target kind is "bin".
    # Only the file name is taken; the binary is then read from $rel.
    names=$(sed -n '/"reason":"compiler-artifact"/{/"kind":\["bin"\]/s/.*"executable":"[^"]*\/\([^"/]*\)".*/\1/p;}' "$msgs")
    [ -n "$names" ] || { echo "cargo built no binary for $c" >&2; exit 1; }
    for b in $names; do
        [ -f "$rel/$b" ] || { echo "$c: $rel/$b not found after its build" >&2; exit 1; }
        sum=$(sha256sum "$rel/$b" | cut -d' ' -f1)
        printf '%s %s %s\n' "$c" "$b" "$sum" >> "$record.new"
    done
done
mv "$record.new" "$record"
echo "root binaries, each built in its own cargo run:" >&2
cat "$record" >&2
