#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Checks the four release packages that packaging/build-release-targets.sh
# packed from one build on Debian 12 (bookworm):
#   - each Version is <upstream>-1~<target>.<N> (deb-release-version.sh);
#   - Depends names libssl3 with a version, never libssl3t64 (the name
#     that only the newer releases have; they provide libssl3), and its
#     libc6 minimum is at most 2.36, the glibc of bookworm;
#   - Depends names the archive keyring of its target
#     (packaging/deb-target.sh) and not the other one;
#   - the data of the four packages (dpkg-deb --fsys-tarfile) is the
#     same bytes: only the control data differs;
#   - no ELF file in the package needs a GLIBC_ symbol version above
#     2.36 (objdump -T and readelf -V, both read). Every regular file of
#     the unpacked tree is looked at (find -type f, symbolic links not
#     followed), not only the usual binary directories.
# Every check runs; the script prints each failure and exits 1 if one
# failed, 0 when all passed, 2 on a usage error.
#
# Usage: sh packaging/check-release-targets.sh DIR UPSTREAM
#   DIR       holds DIR/<target>/ with exactly one pezate_*.deb each
#   UPSTREAM  X.Y.Z, the release tag without its v
# Needs: dpkg-deb, dpkg (--compare-versions), objdump, readelf, sha256sum,
# find.
#
# Written from: deb-control(5), dpkg-deb(1), dpkg(1), objdump(1),
# readelf(1), find(1), Debian Policy 7.5 (virtual packages, versioned
# Provides).
set -eu

me=check-release-targets.sh
die() { echo "$me: $*" >&2; exit 2; }

TARGETS="deb12 deb13 ubuntu24.04 ubuntu26.04"
GLIBC_MAX=2.36

[ $# -eq 2 ] || die "usage: $me DIR UPSTREAM"
dir=$1
upstream=$2
printf '%s\n' "$upstream" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || die "UPSTREAM must be X.Y.Z"

failed=0
fail() { echo "FAILED: $*"; failed=1; }
ok() { echo "ok: $*"; }

one_deb() {
    [ "$(find "$dir/$1" -maxdepth 1 -type f -name 'pezate_*.deb' | wc -l)" -eq 1 ] ||
        die "expected exactly one pezate_*.deb in $dir/$1"
    find "$dir/$1" -maxdepth 1 -type f -name 'pezate_*.deb'
}

x=$(mktemp -d)
trap 'rm -rf "$x"' EXIT

fsys=
for t in $TARGETS; do
    deb=$(one_deb "$t")
    v=$(dpkg-deb -f "$deb" Version)
    case "$v" in
        "$upstream-1~$t."[1-9]*) ok "$t: Version $v" ;;
        *) fail "$t: Version $v does not end in ~$t.N" ;;
    esac
    dep=$(dpkg-deb -f "$deb" Depends)
    echo "$t: Depends: $dep"
    case ", $dep," in
        *", libssl3 ("*) ok "$t: Depends names libssl3" ;;
        *) fail "$t: Depends does not name libssl3 (>= ...)" ;;
    esac
    case "$dep" in *libssl3t64*) fail "$t: Depends names libssl3t64" ;; esac
    libc=$(printf '%s\n' "$dep" | tr ',' '\n' | sed -n 's/^ *libc6 (>= \([^)]*\)).*/\1/p')
    if [ -n "$libc" ] && dpkg --compare-versions "$libc" le "$GLIBC_MAX"; then
        ok "$t: libc6 (>= $libc)"
    else
        fail "$t: the libc6 minimum '$libc' is missing or above $GLIBC_MAX"
    fi
    case "$t" in
        deb*) want=debian-archive-keyring other=ubuntu-keyring ;;
        *) want=ubuntu-keyring other=debian-archive-keyring ;;
    esac
    case ", $dep," in
        *", $want,"*) ok "$t: Depends names $want" ;;
        *) fail "$t: Depends does not name $want" ;;
    esac
    case ", $dep," in *", $other,"*) fail "$t: Depends names $other" ;; esac
    # Into a file first, so that a failing dpkg-deb stops the script
    # instead of hashing nothing.
    dpkg-deb --fsys-tarfile "$deb" > "$x/data.tar"
    [ -s "$x/data.tar" ] || die "$t: empty data"
    fsys="$fsys$(sha256sum < "$x/data.tar" | cut -d' ' -f1)  $t
"
    rm -f "$x/data.tar"
done
printf '%s' "$fsys"
if [ "$(printf '%s' "$fsys" | cut -d' ' -f1 | sort -u | wc -l)" -eq 1 ]; then
    ok "the data of the four packages is the same bytes"
else
    fail "the data of the four packages differs"
fi

# The highest GLIBC_ version any ELF file needs. The four packages hold
# the same files (checked above), so one of them is unpacked.
deb=$(one_deb deb12)
mkdir "$x/root"
dpkg-deb -x "$deb" "$x/root"
highest=0
n=0
# Every regular file of the tree, wherever it is: find does not follow
# symbolic links (-P, the default), so a link is neither read twice nor
# followed out of the tree. The list goes to a file first, so that a
# failing find stops the script; a file name with a newline stops it
# too (dpkg-deb -c would show it), as it would split in the list.
find "$x/root" -type f > "$x/files"
nfiles=$(find "$x/root" -type f -exec printf '.' \; | wc -c)
[ "$(wc -l < "$x/files")" -eq "$nfiles" ] || die "a file name in the deb12 package holds a newline"
while IFS= read -r f; do
    # Only ELF files (the four magic bytes 0x7f E L F) are checked. The
    # bytes go to a file first, so that a file that cannot be read stops
    # the script instead of reading as "not ELF".
    od -An -c -N4 -- "$f" > "$x/magic"
    [ "$(tr -d ' \n' < "$x/magic")" = '177ELF' ] || continue
    readelf -h "$f" >/dev/null 2>&1 || { fail "${f#"$x"/root}: ELF magic, but readelf -h fails"; continue; }
    n=$((n + 1))
    # Into files first, so that a failing objdump or readelf stops the
    # script instead of reading as "no GLIBC_ version needed".
    objdump -T "$f" > "$x/syms"
    readelf -V "$f" >> "$x/syms"
    found=0
    for v in $(grep -o 'GLIBC_[0-9][0-9.]*' "$x/syms" | sed 's/^GLIBC_//' | sort -u); do
        found=1
        if dpkg --compare-versions "$v" gt "$highest"; then highest=$v; fi
    done
    [ "$found" -eq 1 ] || fail "${f#"$x"/root}: no GLIBC_ version found"
done < "$x/files"
if [ "$n" -eq 0 ]; then
    fail "no ELF file found in the deb12 package"
elif dpkg --compare-versions "$highest" le "$GLIBC_MAX"; then
    ok "highest GLIBC_ version needed: $highest, over $n ELF files"
else
    fail "an ELF file needs GLIBC_$highest, above $GLIBC_MAX"
fi

[ "$failed" -eq 0 ] || { echo "$me: a check failed" >&2; exit 1; }
echo "$me: all checks passed"
