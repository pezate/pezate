#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Builds the preview (0.x) release .deb from a release tag, in a way that
# two builds of the same commit give the same bytes. It does not sign or
# publish anything: signing is a separate, manual step.
#
# The package has the same files as the test package: after the build of
# packaging/build-bins.sh (the workspace, then each root-run helper in its
# own cargo run, as for every package) this script runs
# packaging/build-test-deb.sh --no-build with the release settings, so
# the two file lists cannot drift apart. What differs from the test
# package:
#   - the version comes from the tag and the target release
#     (v0.5.0 for ubuntu24.04 -> 0.5.0-1~ubuntu24.04.1, see
#     packaging/deb-release-version.sh), and the tag must equal the
#     workspace version in Cargo.toml;
#   - the control Description says "(preview)", not "(test build)";
#   - the build is made reproducible (below);
#   - the output goes to target/release-deb/ (or PEZATE_RELEASE_OUT);
#   - it ships /usr/share/doc/pezate/THIRD_PARTY_NOTICES (below).
#
# THIRD_PARTY_NOTICES: the license texts of the linked crates, written by
# cargo-about (packaging/about.toml, packaging/about.hbs) and committed as
# packaging/THIRD_PARTY_NOTICES; the CI job third-party-notices fails when
# that file does not match Cargo.lock (see packaging/README). This script
# does not run cargo-about. A release build fails without the file; a
# local trial (PEZATE_RELEASE_LOCAL=1) warns and ships none. The
# cargo-about documentation does not say that it collects NOTICE files
# (to be confirmed), and Apache-2.0 section 4(d) asks for
# them, so after the build this script appends every NOTICE, NOTICE.txt
# and NOTICE.md found in the source directory of a linked crate, using
# only `cargo metadata` output (needs jq). "Linked" here means reachable
# from a workspace member through normal (not dev, not build)
# dependencies on the host platform; proc-macro crates are included, which
# can only add text, never drop any.
#
# Reproducibility (see reproducible-builds.org):
#   - SOURCE_DATE_EPOCH is the commit time of HEAD; dpkg-deb uses it for
#     the ar time stamp and clamps every tar mtime to it;
#   - RUSTFLAGS remaps the source, CARGO_HOME and target directories to
#     fixed names (--remap-path-prefix), so no build path is embedded;
#   - owners are root:root (dpkg-deb --root-owner-group), modes are set
#     explicitly under umask 022, manual pages are compressed with gzip -n,
#     xz runs with one thread, and Installed-Size is computed from file
#     sizes. These are done by build-test-deb.sh for both packages.
#   - No time stamp is written into the package contents.
#   The test package itself stays non-reproducible on purpose: its
#   version carries the build time.
#
# Usage: PEZATE_RELEASE_TAG=v0.5.0 sh packaging/build-release-deb.sh
#    or: sh packaging/build-release-deb.sh v0.5.0
# The tag must exist and point at HEAD, and the work tree must be clean.
# For a local trial of an untagged tree, set PEZATE_RELEASE_LOCAL=1: the
# tag must still match Cargo.toml, but HEAD need not carry it and the
# tree may be dirty. Never publish a package built that way.
#
# Environment:
#   PEZATE_RELEASE_TAG   the tag, if not given as the argument
#   PEZATE_RELEASE_OUT   output directory (default target/release-deb)
#   PEZATE_DEB_TARGET    the release the package is for: deb12, deb13,
#                        ubuntu24.04 (the default) or ubuntu26.04, see
#                        packaging/deb-target.sh
#   PEZATE_DEB_REVISION  the last part of the version (default 1), see
#                        packaging/deb-release-version.sh
#   CARGO_TARGET_DIR     as for cargo (default target)
# Exported to the build: PEZATE_BUILD_COMMIT (12 hex digits of HEAD).
#
# Output: <out>/pezate_<x.y.z>-1~<target>.<N>_<arch>.deb,
# for example pezate_0.5.0-1~ubuntu24.04.1_amd64.deb; the path and its sha256 are
# printed on the last two lines.
set -eu
umask 022

top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"

case $# in
    0) tag=${PEZATE_RELEASE_TAG:-} ;;
    1) tag=$1 ;;
    *) echo "usage: $0 [vX.Y.Z]" >&2; exit 2 ;;
esac

# The tag: vX.Y.Z, digits only, equal to the workspace version.
if ! printf '%s\n' "$tag" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+'; then
    echo "release tag must look like v1.2.3, got '$tag'" >&2
    exit 2
fi
cargo_version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
if [ "$tag" != "v$cargo_version" ]; then
    echo "release tag $tag does not match the Cargo.toml version $cargo_version" >&2
    exit 2
fi

# The committed cargo-about output: required for a release, optional
# for a local trial. Checked before any build.
third_party=
if [ -f packaging/THIRD_PARTY_NOTICES ]; then
    command -v jq >/dev/null || {
        echo "jq is needed to collect the NOTICE files" >&2
        exit 2
    }
    third_party=$top/packaging/THIRD_PARTY_NOTICES
elif [ "${PEZATE_RELEASE_LOCAL:-}" = 1 ]; then
    echo "warning: packaging/THIRD_PARTY_NOTICES not found: this local trial ships no THIRD_PARTY_NOTICES" >&2
else
    echo "packaging/THIRD_PARTY_NOTICES not found: a release package needs THIRD_PARTY_NOTICES (cargo-about output, see packaging/README)" >&2
    exit 2
fi

# The Debian version: <upstream>-1~<target>.<N>. The target names the
# release the package is made for; it comes from PEZATE_DEB_TARGET
# (default ubuntu24.04), never from the build system, and
# build-test-deb.sh reads the same variable for the archive keyring and
# Recommends (packaging/deb-target.sh). An unknown target is refused
# here, before any build. Only the package version changes; the
# binaries show the Cargo.toml version.
deb_version=$(sh packaging/deb-release-version.sh "$cargo_version")

commit=$(git rev-parse --verify HEAD)
if [ "${PEZATE_RELEASE_LOCAL:-}" = 1 ]; then
    echo "note: PEZATE_RELEASE_LOCAL=1: local trial, tag and tree not checked; do not publish" >&2
else
    tagged=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || {
        echo "tag $tag does not exist" >&2
        exit 2
    }
    if [ "$tagged" != "$commit" ]; then
        echo "tag $tag is $tagged, but HEAD is $commit" >&2
        exit 2
    fi
    if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
        echo "the work tree is not clean" >&2
        exit 2
    fi
fi

PEZATE_BUILD_COMMIT=$(printf '%s' "$commit" | cut -c1-12)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
export PEZATE_BUILD_COMMIT SOURCE_DATE_EPOCH

target=${CARGO_TARGET_DIR:-target}
mkdir -p "$target"
target=$(cd "$target" && pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Fixed names for every path that could end up in a binary. The target
# directory is mapped first so that a target inside the source tree gets
# its own name (the last matching --remap-path-prefix wins in rustc).
RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$top=/build/pezate --remap-path-prefix=$target=/build/target"
export RUSTFLAGS
export CARGO_TARGET_DIR="$target"

sh packaging/build-bins.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Prints "name<TAB>version<TAB>source directory/" of every linked
# third-party crate, sorted, from cargo metadata only.
linked_crates() {
    host=$(rustc -vV | sed -n 's/^host: //p')
    cargo metadata --format-version 1 --locked --filter-platform "$host" |
        jq -r '
            (.resolve.nodes | map({key: .id, value: .}) | from_entries) as $n
            | def normal_deps: [.[] as $id | $n[$id].deps[]
                  | select(any(.dep_kinds[]; .kind == null)) | .pkg];
              def closure: . as $s | (($s + ($s | normal_deps)) | unique) as $t
                  | if ($t | length) == ($s | length) then $t else ($t | closure) end;
              ([.workspace_members[]] | closure) as $linked
            | [.packages[] | select(.source != null)
                  | select(.id as $i | any($linked[]; . == $i))]
            | sort_by(.name, .version)[]
            | [.name, .version, (.manifest_path | rtrimstr("Cargo.toml"))]
            | @tsv'
}

pkg_third_party=
if [ -n "$third_party" ]; then
    pkg_third_party=$tmp/THIRD_PARTY_NOTICES
    tab=$(printf '\t')
    linked_crates > "$tmp/linked"
    [ -s "$tmp/linked" ] || { echo "cargo metadata listed no linked crate" >&2; exit 1; }
    {
        cat "$third_party"
        printf '\n========================================================================\n'
        printf 'NOTICE files of the linked crates (Apache-2.0 section 4(d))\n'
        found=no
        while IFS="$tab" read -r name version dir; do
            for nf in NOTICE NOTICE.txt NOTICE.md; do
                [ -f "$dir$nf" ] || continue
                found=yes
                echo "NOTICE file: $name $version $nf" >&2
                printf '\n------------------------------------------------------------------------\n'
                printf '%s %s: %s\n\n' "$name" "$version" "$nf"
                cat "$dir$nf"
                printf '\n'
            done
        done < "$tmp/linked"
        if [ "$found" = no ]; then
            printf '\nNone of the linked crates ships a NOTICE file.\n'
        fi
    } > "$pkg_third_party"
    echo "THIRD_PARTY_NOTICES: $(wc -l < "$tmp/linked") linked crates checked for NOTICE files" >&2
fi

out=${PEZATE_RELEASE_OUT:-target/release-deb}
mkdir -p "$out"
out=$(cd "$out" && pwd)
rm -f "$out"/pezate_*.deb

deb=$(PEZATE_DEB_FLAVOR=release PEZATE_DEB_VERSION="$deb_version" PEZATE_DEB_OUT="$out" \
    PEZATE_DEB_THIRD_PARTY="$pkg_third_party" sh packaging/build-test-deb.sh --no-build)
rm -rf "$out/root"

echo "$deb"
sha256sum "$deb" | cut -d' ' -f1
