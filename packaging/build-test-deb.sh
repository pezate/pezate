#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Builds an unsigned test .deb for disposable test machines, from the
# files in packaging/ and a release build of the workspace. Not a
# release package: no signature, not reproducible, no debian/ source
# package. Install the result only inside a throw-away VM.
#
# Build on the release you test (the binaries link against its libc
# and libssl): a package built on Ubuntu 24.04 is for Ubuntu 24.04.
#
# Usage: sh packaging/build-test-deb.sh [--no-build]
# Output: target/deb/pezate_<version>_<arch>.deb
#
# Environment (every flavor):
#   PEZATE_DEB_TARGET  the release the package is for: deb12, deb13,
#                      ubuntu24.04 (the default) or ubuntu26.04. It picks
#                      the archive keyring in Depends and the Recommends
#                      line (packaging/deb-target.sh); it is never taken
#                      from the build system. The test flavor's version
#                      does not name it.
#
# packaging/build-release-deb.sh reuses this script for the preview
# release package, and install.sh for a package built from source on the
# machine it is installed on, so all three packages have the same file
# list. They run it with --no-build and these variables, which are
# internal to those scripts and not meant to be set by hand:
#   PEZATE_DEB_FLAVOR=release  release wording in control, no test suffix
#   PEZATE_DEB_FLAVOR=local    install.sh: local-build wording in control;
#                              PEZATE_DEB_VERSION must be a local version
#                              (<cargo version>~local<UTC yyyymmddHHMMSS>,
#                              then optionally .g<12 hex digits of the
#                              commit>, then optionally .dirty)
#   PEZATE_DEB_VERSION         the Debian version, e.g. 0.5.0-1~ubuntu24.04.1
#   PEZATE_DEB_OUT             output directory (absolute)
#   PEZATE_DEB_THIRD_PARTY     release flavor: THIRD_PARTY_NOTICES to
#                              ship (absolute; the committed file with
#                              the NOTICE files appended). Empty: none.
# The test and local flavors ship packaging/THIRD_PARTY_NOTICES as it is
# (without the appended NOTICE files) when it is in the tree, and none
# otherwise.
set -eu
umask 022

top=$(cd "$(dirname "$0")/.." && pwd)
cd "$top"

build=yes
case "${1:-}" in
    "") ;;
    --no-build) build=no ;;
    *) echo "usage: $0 [--no-build]" >&2; exit 2 ;;
esac

LIBEXEC_BINS="pezated-exec pezated-plan pezated-collect pezate-fetch pezate-rollback pezate-hold pezate-setup-root pezate-setup-lower pezate-setup-inspect pezate-setup-front pezate-setup-ai pezate-setup-draw pezate-healthcheck pezate-notify pezated-audit pezated-scan pezate-diffbackup"

# The build: packaging/build-bins.sh builds the root-run helpers
# (ROOT_CRATES there) each in its own cargo run, apart from the workspace
# build, and records their sha256 (checked below, before packing).
if [ "$build" = yes ]; then
    sh packaging/build-bins.sh
fi

arch=$(dpkg --print-architecture)
case "${PEZATE_DEB_FLAVOR:-test}" in
    test)
        base=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
        rev=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
        # The time stamp is the commit time, not the build time: versions
        # then sort in commit order, and a rebuild of one commit gives the
        # same version. Without git, the time of Cargo.toml (git archive
        # sets every file to the commit time).
        epoch=$(git log -1 --format=%ct HEAD 2>/dev/null || stat -c %Y Cargo.toml)
        version="${base}~test+$(date -u -d "@$epoch" +%Y%m%d%H%M%S).g${rev}"
        out=target/deb
        summary="test build"
        note="This is an unsigned test build for disposable test machines only."
        ;;
    release)
        version=${PEZATE_DEB_VERSION:?PEZATE_DEB_VERSION is not set}
        out=${PEZATE_DEB_OUT:?PEZATE_DEB_OUT is not set}
        summary="preview"
        note="Preview release for disposable and personal machines. Do not use in production."
        ;;
    local)
        # Version ordering per Debian Policy 5.6.12: "~" sorts before
        # anything, even the end of the string, so <x.y.z>~local... is
        # lower than the release <x.y.z>-1~ubuntu<YY.MM>.<N> and an
        # official package of the same version replaces it. No "-":
        # the whole string is the upstream version.
        base=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)
        version=${PEZATE_DEB_VERSION:?PEZATE_DEB_VERSION is not set}
        rest=${version#"$base~local"}
        if [ "$rest" = "$version" ] ||
            ! printf '%s\n' "$rest" | grep -Eqx '[0-9]{14}(\.g[0-9a-f]{12})?(\.dirty)?'; then
            echo "PEZATE_DEB_VERSION $version is not a local version of $base" >&2
            exit 2
        fi
        out=${PEZATE_DEB_OUT:?PEZATE_DEB_OUT is not set}
        summary="local build from source"
        note="Unsigned local build from source made by install.sh; not a distributed package."
        ;;
    *) echo "unknown PEZATE_DEB_FLAVOR" >&2; exit 2 ;;
esac

# The release the package is for: what differs between the packages of
# one build (packaging/deb-target.sh). An unknown PEZATE_DEB_TARGET
# fails here, before anything is looked at.
keyring=$(sh packaging/deb-target.sh keyring)
recommends=$(sh packaging/deb-target.sh recommends)

# After the flavor checks, so that a wrong setting fails before anything
# is looked at.
rel="${CARGO_TARGET_DIR:-target}/release"
for b in $LIBEXEC_BINS pezate pezate-config-apply; do
    [ -x "$rel/$b" ] || { echo "missing $rel/$b" >&2; exit 1; }
done

# The root-run binaries must be the ones built in their own cargo run:
# each must match the sha256 recorded right after that run. A later
# workspace build that rebuilt one with the unified features fails here.
record="$rel/root-bins.sha256"
[ -f "$record" ] || {
    echo "$record not found: the root-run binaries were not built separately; build with: sh packaging/build-bins.sh" >&2
    exit 1
}
shipped=" $LIBEXEC_BINS pezate pezate-config-apply "
for c in $(sh packaging/build-bins.sh --list-root-crates); do
    grep -q "^$c " "$record" || {
        echo "$record has no binary of the root-run crate $c: it was not built separately" >&2
        exit 1
    }
done
while read -r c b sum; do
    case "$shipped" in
        *" $b "*) ;;
        *) echo "$record: $b (crate $c) is not a binary of the package" >&2; exit 1 ;;
    esac
    now=$(sha256sum "$rel/$b" | cut -d' ' -f1)
    [ "$now" = "$sum" ] || {
        echo "$rel/$b (crate $c) is not the binary of its own cargo run: sha256 $now, recorded $sum; build again with: sh packaging/build-bins.sh" >&2
        exit 1
    }
done < "$record"

# Paths below are made absolute against $top when relative.
case "$out" in /*) ;; *) out="$top/$out" ;; esac
root=$out/root
rm -rf "$root"
mkdir -p "$root/DEBIAN"

d() { install -d -m "$1" "$root$2"; }
f() { install -D -m "$1" "$2" "$root$3"; }

# Binaries. The CLI and the executor come from one build of one commit
# and ship in this one package: the CLI refuses an executor answer it does
# not know (deny_unknown_fields), so they must never be split into
# packages that could be upgraded apart.
for b in $LIBEXEC_BINS; do
    f 0755 "$rel/$b" "/usr/libexec/pezate/$b"
done
f 0755 "$rel/pezate" /usr/bin/pezate
f 0755 "$rel/pezate-config-apply" /usr/sbin/pezate-config-apply

# Users, directories, units, polkit (see packaging/README)
f 0644 packaging/sysusers.d/pezate.conf /usr/lib/sysusers.d/pezate.conf
f 0644 packaging/tmpfiles.d/pezate.conf /usr/lib/tmpfiles.d/pezate.conf
for u in packaging/systemd/*; do
    f 0644 "$u" "/usr/lib/systemd/system/$(basename "$u")"
done
f 0644 packaging/polkit-1/pezate-fixed.rules /usr/share/polkit-1/rules.d/49-pezate-fixed.rules
f 0644 packaging/polkit-1/pezate-deny.rules /usr/share/polkit-1/rules.d/90-pezate-deny.rules
f 0644 packaging/polkit-1/pezate-config.rules.in /usr/share/pezate/polkit/pezate-config.rules.in
if [ -f packaging/pezate.toml.example ]; then
    f 0644 packaging/pezate.toml.example /usr/share/pezate/pezate.toml.example
else
    echo "note: packaging/pezate.toml.example not found; the package ships no example configuration" >&2
fi
f 0644 LICENSE /usr/share/doc/pezate/copyright
if [ -f NOTICE ]; then
    f 0644 NOTICE /usr/share/doc/pezate/NOTICE
fi
# THIRD_PARTY_NOTICES: the license texts of the statically linked
# crates, committed as packaging/THIRD_PARTY_NOTICES (cargo-about output,
# see packaging/README). The release flavor gets it from
# build-release-deb.sh with the NOTICE files appended; the other flavors
# ship the committed file when there is one. A file named by the
# variable must exist.
if [ "${PEZATE_DEB_FLAVOR:-test}" = release ]; then
    third_party=${PEZATE_DEB_THIRD_PARTY:-}
elif [ -f packaging/THIRD_PARTY_NOTICES ]; then
    third_party=packaging/THIRD_PARTY_NOTICES
else
    third_party=
    echo "note: packaging/THIRD_PARTY_NOTICES not found; the package ships no THIRD_PARTY_NOTICES" >&2
fi
if [ -n "$third_party" ]; then
    [ -f "$third_party" ] || {
        echo "PEZATE_DEB_THIRD_PARTY: $third_party not found" >&2
        exit 1
    }
    f 0644 "$third_party" /usr/share/doc/pezate/THIRD_PARTY_NOTICES
fi

# Manual pages, compressed without a name or time stamp (gzip -n).
for m in man/*.[1-8]; do
    sec=${m##*.}
    install -d -m 0755 "$root/usr/share/man/man$sec"
    gzip -9n < "$m" > "$root/usr/share/man/man$sec/$(basename "$m").gz"
    chmod 0644 "$root/usr/share/man/man$sec/$(basename "$m").gz"
done

# needrestart: never restart the executor (a conffile).
f 0644 packaging/needrestart/pezate.conf /etc/needrestart/conf.d/pezate.conf
printf '/etc/needrestart/conf.d/pezate.conf\n' > "$root/DEBIAN/conffiles"

# Directories under /etc, package-owned and shipped empty. notify.d gets
# its group pezate-notify in postinst, once the group exists. ai.d stays
# root:root: systemd hands the key in it to the planner (LoadCredential=),
# so no service user opens the file.
d 0755 /etc/pezate
d 0755 /etc/pezate/healthcheck.d
d 0750 /etc/pezate/notify.d
d 0700 /etc/pezate/ai.d
# auto-approval/ holds the signed policy policy.json and policy.json.sig
# (root:root 0644), which a person installs; the package ships none, so
# by default there is no policy and every plan waits for a person. Not a
# conffile.
d 0755 /etc/pezate/auto-approval

# Maintainer scripts. The postrm gets the package version (below, once
# fill_version is defined).
for s in postinst prerm; do
    install -m 0755 "packaging/deb/$s" "$root/DEBIAN/$s"
done

# Depends: the shared libraries of the binaries, plus what the scripts
# and units need.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/debian"
printf 'Source: pezate\n\nPackage: pezate\nArchitecture: any\n' > "$tmp/debian/control"
bins=""
for b in $LIBEXEC_BINS; do bins="$bins $root/usr/libexec/pezate/$b"; done
bins="$bins $root/usr/bin/pezate $root/usr/sbin/pezate-config-apply"
# shellcheck disable=SC2086
shlibs=$(cd "$tmp" && dpkg-shlibdeps -O $bins | sed -n 's/^shlibs:Depends=//p')
# packagekit: the executor applies updates only through PackageKit.
# gpgv and the archive keyring (ubuntu-keyring or
# debian-archive-keyring, by target): the executor checks the archive's
# signed InRelease with gpgv(1) against the archive keyring before it
# applies an update without a person (auto-low-risk); the keyring path
# is fixed at build time, never read from the configuration.
# openssh-client: the CLI signs approvals with ssh-keygen -Y sign
# (/usr/bin/ssh-keygen). apt: the hold helper runs /usr/bin/apt-mark.
# passwd: the setup adds the approving person to the pezate-admin group
# with /usr/sbin/usermod and, if a later step fails, takes them out
# again with /usr/bin/gpasswd. None of these packages is Essential, so
# each is declared even where its Priority is required or standard
# (Debian Policy 3.5).
depends="${shlibs:+$shlibs, }systemd (>= 252), polkitd, packagekit, distro-info-data, ca-certificates, gpgv, $keyring, openssh-client, apt, passwd"

# The replacement text of a sed s command delimited by "|": "\\", "&"
# and "|" are special there (POSIX sed), and an alternative dependency
# "a | b" (Debian Policy 5.6.10) holds one, so each is escaped with a
# backslash. A newline would end the s command; it is refused instead.
sed_repl() {
    case $1 in
        *'
'*)
            echo "build-test-deb.sh: a control field value holds a newline" >&2
            return 1
            ;;
    esac
    printf '%s\n' "$1" | sed -e 's/[\\&|]/\\&/g'
}

# Fills the control template on stdin with version, architecture,
# Installed-Size, Depends, summary, note and Recommends ($1 to $7).
fill_control() {
    _version=$(sed_repl "$1") || return 1
    _arch=$(sed_repl "$2") || return 1
    _size=$(sed_repl "$3") || return 1
    _depends=$(sed_repl "$4") || return 1
    _summary=$(sed_repl "$5") || return 1
    _note=$(sed_repl "$6") || return 1
    _recommends=$(sed_repl "$7") || return 1
    sed -e "s|@VERSION@|$_version|" -e "s|@ARCH@|$_arch|" -e "s|@SIZE@|$_size|" \
        -e "s|@DEPENDS@|$_depends|" -e "s|@SUMMARY@|$_summary|" -e "s|@NOTE@|$_note|" \
        -e "s|@RECOMMENDS@|$_recommends|"
}

# Installed-Size in KiB: each regular file rounded up to whole KiB, plus
# 1 per directory. Computed from the file sizes, not from du, so it does
# not depend on the build machine's file system.
size=$(cd "$root" && find . -path ./DEBIAN -prune -o \( -type f -printf 'f %s\n' \) \
    -o \( ! -path . -printf 'd 0\n' \) |
    awk '{ n += ($1 == "f") ? int(($2 + 1023) / 1024) : 1 } END { print n + 0 }')
fill_control "$version" "$arch" "$size" "$depends" "$summary" "$note" "$recommends" \
    < packaging/deb/control.in > "$root/DEBIAN/control"

# Prints the script $2 with its one line PKG_VERSION=@VERSION@ set to
# the version $1, and fails when there is no such single line or the
# version is not a plain one (Debian Policy 5.6.12 characters, which
# need no escaping in sed, and at most the postrm's VERSION_MAX of 64
# characters). The postrm writes it into its marker of a
# remove (packaging/README: "Removal and purge").
fill_version() {
    case $1 in
        '' | [!0-9]* | *[!0-9A-Za-z.+~:-]*)
            echo "build-test-deb.sh: the version $1 is not a plain Debian version" >&2
            return 1
            ;;
    esac
    [ "${#1}" -le 64 ] || {
        echo "build-test-deb.sh: the version $1 is longer than 64 characters" >&2
        return 1
    }
    [ "$(grep -c '^PKG_VERSION=@VERSION@$' "$2")" = 1 ] || {
        echo "build-test-deb.sh: $2 has no single line PKG_VERSION=@VERSION@" >&2
        return 1
    }
    sed -e "s|^PKG_VERSION=@VERSION@\$|PKG_VERSION=$1|" "$2"
}
fill_version "$version" packaging/deb/postrm > "$tmp/postrm"
install -m 0755 "$tmp/postrm" "$root/DEBIAN/postrm"

# Fails when a file or directory of the data archive is not owned by
# root:root, by name and by number: dpkg gives an unpacked file to the
# user and group the archive names (dpkg-deb(1) --root-owner-group sets
# them all to root), and a pezate name would hand it to an existing
# account of that name before the postinst checks the accounts.
check_data_owners() {
    dpkg-deb --fsys-tarfile "$1" > "$tmp/data.tar" || return 1
    tar -tvf "$tmp/data.tar" > "$tmp/data.names" || return 1
    tar --numeric-owner -tvf "$tmp/data.tar" > "$tmp/data.ids" || return 1
    [ -s "$tmp/data.names" ] && [ -s "$tmp/data.ids" ] || return 1
    bad=$(awk '$2 != "root/root"' "$tmp/data.names"; awk '$2 != "0/0"' "$tmp/data.ids")
    rm -f "$tmp/data.tar" "$tmp/data.names" "$tmp/data.ids"
    if [ -n "$bad" ]; then
        printf '%s\n' "$bad" | head -n 5 >&2
        return 1
    fi
}

deb="$out/pezate_${version}_${arch}.deb"
# One compressor thread: the xz output then does not depend on the
# number of CPUs of the build machine.
dpkg-deb --root-owner-group -Zxz --threads-max=1 --build "$root" "$deb" >/dev/null
if ! check_data_owners "$deb"; then
    echo "build-test-deb.sh: $deb has files not owned by root:root (uid and gid 0)" >&2
    rm -f "$deb"
    exit 1
fi
echo "$deb"
