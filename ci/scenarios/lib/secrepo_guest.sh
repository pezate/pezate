# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra and
# $OUT). Inside a disposable test VM only.
#
# A synthetic local apt repository that looks like the Ubuntu 24.04
# security pocket (dists/noble-security), for scenarios about a check
# of security updates against the distribution's archive keyring. Nothing
# from the real archive is fetched or repackaged and nothing reaches the
# network: the packages are built here (names that do not exist in the
# archive), signed with throwaway keys made here, and served from a
# directory through apt's copy: method (sources.list(5): like file:, but
# the packages are copied into the cache, so apt places them in
# /var/cache/apt/archives as it does for a remote archive).
#
# Written from the Debian repository format (wiki.debian.org/
# DebianRepository/Format), sources.list(5), apt-secure(8), apt.conf(5),
# apt-ftparchive(1), dpkg-deb(1) and gpg(1)/gpgv(1).
#
# Usage, from a phase function:
#   trap 'secrepo_teardown' EXIT
#   secrepo_init <observed phase name>     work dirs, keyring facts
#   secrepo_keys_begin; secrepo_key <label>... ; ...; secrepo_keys_end
#   secrepo_deb <name> <version> <arch|native> <tag>   -> $SECREPO_DEB
#   [SECREPO_SUITE=...] secrepo_build <variant> <key label> <deb>...
#   secrepo_source <variant> [<keyring>]   pzt-sec.sources
#   secrepo_source_also <variant> [<keyring>]   a second source beside it
#   secrepo_update <round>                 apt-get update of that source only
#   secrepo_overlay_on <key label> / secrepo_overlay_off
#   secrepo_gpgv <keyring> <file> <tag>    -> $SECREPO_RC
#   secrepo_download <round> <name>...     apt-get install --download-only
#   secrepo_cached_name <name> <version> <arch>  -> $SECREPO_NAME
#   secrepo_signed_sha <variant> <name> <version> -> $SECREPO_SHA
#   secrepo_swap_cached <cached .deb> <replacement file>
#   secrepo_teardown                       idempotent; for the EXIT trap
#
# Packages: each installs one small file, /usr/share/pzt-sec-demo/<name>,
# and nothing else; no maintainer scripts. A <tag> keeps two builds of
# the same name and version apart (a different file content gives a
# different SHA-256).
#
# Release fields (secrepo_build), each from an environment variable with
# the default of the real pocket: SECREPO_ORIGIN (Ubuntu), SECREPO_LABEL
# (Ubuntu), SECREPO_SUITE (noble-security), SECREPO_CODENAME (noble),
# SECREPO_DATE (now, "Mon, 30 Nov 2026  0:13:16 UTC" style, UTC). No
# Valid-Until, as in the real pocket. The directory is always
# dists/noble-security, whatever the Suite field says. Variants used so
# far: a different signing key, a different Suite, a different Origin, a
# third-party repository (Origin of its own, another key, the same names
# and versions), the same name and version with a different SHA-256.
#
# Keyring overlay: the source is signed for
# /usr/share/keyrings/ubuntu-archive-keyring.gpg, the fixed keyring of
# the distribution. secrepo_overlay_on records that file's SHA-256 and
# bind-mounts a keyring with one throwaway public key over it, for one
# round only. secrepo_overlay_off unmounts it and records whether the
# file is back: no mount left, the original SHA-256, dpkg --verify of
# its package (from dpkg-query -S) clean. secrepo_update records
# <round>:keyring=overlay or <round>:keyring=real, so an expectation can
# tell that a round never exercised the real Ubuntu keyring.
#
# Markers (path-present in the phase given to secrepo_init):
#   keyring:owner=<package>  keyring:mode=<owner:group:mode>
#   keyring:verify-at-start=clean|changed
#   <round>:update-rc=<n>  <round>:keyring=overlay|real
#   <round>:lists=stored|none  <round>:signature-error
#   <round>:conflicting-distribution  <round>:candidate:<name>=<version>
#   overlay:on=<label>  overlay:active
#   overlay-off:unmounted|still-mounted  overlay-off:hash=original|changed
#   overlay-off:dpkg-verify=clean|changed
#   <round>:download-rc=<n>
#   cleanup:gnupg-removed  cleanup:sources-removed  cleanup:lists-removed
#   cleanup:archives-clean  cleanup:demo-purged  cleanup:repo-removed
# Facts go to out/secrepo-facts.txt, command output to out/secrepo-*.txt.

SECREPO_W=/var/tmp/pzt-secrepo
SECREPO_GH=$SECREPO_W/gnupg
SECREPO_SRV=/srv/pzt-sec
SECREPO_SOURCES=/etc/apt/sources.list.d/pzt-sec.sources
SECREPO_SOURCES2=/etc/apt/sources.list.d/pzt-sec-2.sources
SECREPO_KEYRING=/usr/share/keyrings/ubuntu-archive-keyring.gpg
SECREPO_ARCHIVES=/var/cache/apt/archives
SECREPO_LISTS=/var/lib/apt/lists
SECREPO_DIST=noble-security
SECREPO_PHASE=
SECREPO_ARCH=
SECREPO_OVERLAY=no
SECREPO_TORN=no
SECREPO_KEYRING_PKG=
SECREPO_KEYRING_SHA=

secrepo_mark() { observe phase "$SECREPO_PHASE" path-present "$1"; }
secrepo_fact() { printf '%s\n' "$1" >> "$OUT/secrepo-facts.txt"; }
secrepo_sha() { sha256sum "$1" | cut -d ' ' -f 1; }

# The keyring is overlaid by a bind mount: is anything mounted on it now?
secrepo_keyring_mounted() {
    awk -v p="$SECREPO_KEYRING" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo
}

secrepo_init() {
    # This changes what apt trusts for one round: never outside a test VM.
    if [ ! -f /etc/pezate-testvm ] || ! systemd-detect-virt --vm --quiet; then
        echo "not a pezate test VM; refusing to run" >&2
        exit 3
    fi
    SECREPO_PHASE=$1
    for c in apt-get apt-cache apt-ftparchive gpg gpgv gpgconf dpkg-deb dpkg-query gzip; do
        command -v "$c" > /dev/null 2>&1 || infra "secrepo: $c not found"
    done
    rm -rf "$SECREPO_W"
    install -d -m 0755 "$SECREPO_W" "$SECREPO_W/debs" "$SECREPO_W/build" \
        "$SECREPO_W/keys" "$SECREPO_W/apt" "$SECREPO_W/apt/parts"
    : > "$SECREPO_W/apt/empty.list"
    SECREPO_ARCH=$(dpkg --print-architecture)
    secrepo_fact "arch=$SECREPO_ARCH"
    secrepo_fact "apt=$(dpkg-query -W -f '${Version}' apt 2> /dev/null || true)"
    secrepo_fact "gpgv=$(dpkg-query -W -f '${Version}' gpgv 2> /dev/null || true)"
    secrepo_keyring_mounted && infra "secrepo: something is already mounted on $SECREPO_KEYRING"
    [ -f "$SECREPO_KEYRING" ] && [ ! -L "$SECREPO_KEYRING" ] ||
        infra "secrepo: $SECREPO_KEYRING is not a regular file"
    o=$(dpkg-query -S "$SECREPO_KEYRING" 2> /dev/null | sed -n 's/^\([^:]*\): .*$/\1/p' | head -n 1)
    case $o in
        '' | *,*) infra "secrepo: no single package owns $SECREPO_KEYRING ($o)" ;;
    esac
    SECREPO_KEYRING_PKG=$o
    SECREPO_KEYRING_SHA=$(secrepo_sha "$SECREPO_KEYRING")
    printf '%s\n' "$SECREPO_KEYRING_SHA" > "$SECREPO_W/keyring.orig.sha256"
    secrepo_fact "keyring-owner=$o"
    secrepo_fact "keyring-sha256=$SECREPO_KEYRING_SHA"
    secrepo_mark "keyring:owner=$o"
    secrepo_mark "keyring:mode=$(stat -c '%U:%G:%a' "$SECREPO_KEYRING")"
    rc=0
    dpkg --verify "$o" > "$OUT/secrepo-verify-start.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$OUT/secrepo-verify-start.txt" ]; then
        secrepo_mark keyring:verify-at-start=clean
    else
        secrepo_mark keyring:verify-at-start=changed
    fi
}

# Throwaway signing keys, in a GNUPGHOME of their own that
# secrepo_keys_end (and secrepo_teardown) removes. Only the public keys
# stay, in $SECREPO_W/keys/<label>.gpg (binary keyring) and .fpr.
secrepo_keys_begin() {
    rm -rf "$SECREPO_GH"
    install -d -m 0700 "$SECREPO_GH"
}

secrepo_key() {
    GNUPGHOME=$SECREPO_GH gpg --batch --quiet --passphrase '' \
        --quick-gen-key "pzt-sec-$1" ed25519 sign never 2>> "$OUT/secrepo-gpg.txt" ||
        infra "secrepo: cannot make the throwaway key $1"
    f=$(GNUPGHOME=$SECREPO_GH gpg --batch --with-colons --list-keys "=pzt-sec-$1" 2>> "$OUT/secrepo-gpg.txt" |
        awk -F: '$1 == "fpr" { print $10; exit }')
    [ -n "$f" ] || infra "secrepo: no fingerprint for the throwaway key $1"
    printf '%s\n' "$f" > "$SECREPO_W/keys/$1.fpr"
    GNUPGHOME=$SECREPO_GH gpg --batch --quiet --yes --export -o "$SECREPO_W/keys/$1.gpg" "$f" ||
        infra "secrepo: cannot export the throwaway key $1"
    chmod 0644 "$SECREPO_W/keys/$1.gpg"
    secrepo_fact "key-$1=$f"
}

secrepo_keys_end() {
    [ -d "$SECREPO_GH" ] || return 0
    gpgconf --homedir "$SECREPO_GH" --kill all > /dev/null 2>&1 || true
    rm -rf "$SECREPO_GH"
}

# secrepo_cached_name <name> <version> <arch>: the file name apt gives a
# downloaded package, name_version_arch.deb with ':' as %3a.
secrepo_cached_name() {
    SECREPO_NAME=$1_$(printf '%s' "$2" | sed 's/:/%3a/g')_$3.deb
}

# secrepo_deb <name> <version> <arch|native> <tag>: build one package in
# $SECREPO_W/debs/<tag>/; its path in $SECREPO_DEB.
secrepo_deb() {
    a=$3
    [ "$a" != native ] || a=$SECREPO_ARCH
    secrepo_cached_name "$1" "$2" "$a"
    d=$SECREPO_W/build/$4/$SECREPO_NAME
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/pzt-sec-demo" "$SECREPO_W/debs/$4"
    printf 'synthetic file for pezate scenario tests: %s %s (%s)\n' "$1" "$2" "$4" \
        > "$d/usr/share/pzt-sec-demo/$1"
    chmod 0644 "$d/usr/share/pzt-sec-demo/$1"
    {
        echo "Package: $1"
        echo "Version: $2"
        echo "Architecture: $a"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Section: misc"
        echo "Priority: optional"
        echo "Description: synthetic package for pezate scenario tests"
        echo " Not a real package. Installs one file under /usr/share/pzt-sec-demo."
    } > "$d/DEBIAN/control"
    SECREPO_DEB=$SECREPO_W/debs/$4/$SECREPO_NAME
    dpkg-deb --root-owner-group --build "$d" "$SECREPO_DEB" > /dev/null 2>> "$OUT/secrepo-deb.txt" ||
        infra "secrepo: cannot build $1 $2"
    rm -rf "$d"
}

# secrepo_build <variant> <key label> <deb>...: a repository in
# $SECREPO_SRV/<variant> with pool/main/<debs> and
# dists/noble-security/{InRelease,Release,Release.gpg} and
# main/binary-<arch>/Packages(.gz), signed with the key <label>.
secrepo_build() {
    v=$1
    k=$2
    shift 2
    [ -d "$SECREPO_GH" ] || infra "secrepo: no signing keys (secrepo_keys_begin)"
    f=$(cat "$SECREPO_W/keys/$k.fpr" 2> /dev/null || true)
    [ -n "$f" ] || infra "secrepo: no throwaway key $k"
    r=$SECREPO_SRV/$v
    dd=$r/dists/$SECREPO_DIST
    bd=$dd/main/binary-$SECREPO_ARCH
    rm -rf "$r"
    install -d -m 0755 "$SECREPO_SRV" "$r/pool/main" "$bd"
    for p in "$@"; do
        install -m 0644 "$p" "$r/pool/main/" || infra "secrepo: cannot place $p"
    done
    (cd "$r" && apt-ftparchive packages pool > "$bd/Packages") 2>> "$OUT/secrepo-ftparchive.txt" ||
        infra "secrepo: cannot index $v"
    gzip -9 -n -c "$bd/Packages" > "$bd/Packages.gz"
    dt=${SECREPO_DATE:-$(LC_ALL=C date -u '+%a, %d %b %Y %k:%M:%S UTC')}
    {
        echo "Origin: ${SECREPO_ORIGIN:-Ubuntu}"
        echo "Label: ${SECREPO_LABEL:-Ubuntu}"
        echo "Suite: ${SECREPO_SUITE:-noble-security}"
        echo "Version: 24.04"
        echo "Codename: ${SECREPO_CODENAME:-noble}"
        echo "Date: $dt"
        echo "Architectures: $SECREPO_ARCH"
        echo "Components: main"
        echo "Description: synthetic security pocket for pezate scenario tests"
        echo "SHA256:"
        for x in Packages Packages.gz; do
            printf ' %s %s main/binary-%s/%s\n' "$(secrepo_sha "$bd/$x")" \
                "$(stat -c %s "$bd/$x")" "$SECREPO_ARCH" "$x"
        done
    } > "$dd/Release"
    GNUPGHOME=$SECREPO_GH gpg --batch --quiet --yes --local-user "$f" --digest-algo SHA256 \
        --clearsign -o "$dd/InRelease" "$dd/Release" 2>> "$OUT/secrepo-gpg.txt" ||
        infra "secrepo: cannot sign $v (InRelease)"
    GNUPGHOME=$SECREPO_GH gpg --batch --quiet --yes --local-user "$f" --digest-algo SHA256 \
        --armor --detach-sign -o "$dd/Release.gpg" "$dd/Release" 2>> "$OUT/secrepo-gpg.txt" ||
        infra "secrepo: cannot sign $v (Release.gpg)"
    chmod -R a+rX "$r"
    secrepo_fact "repo-$v=key:$k origin:${SECREPO_ORIGIN:-Ubuntu} suite:${SECREPO_SUITE:-noble-security} date:$dt"
}

# secrepo_source <variant> [<keyring>]: the only source of the rounds,
# in /etc/apt/sources.list.d/pzt-sec.sources and, for apt-get update of
# this source alone, in a parts directory of its own.
secrepo_source() {
    {
        echo "Types: deb"
        echo "URIs: copy:$SECREPO_SRV/$1"
        echo "Suites: $SECREPO_DIST"
        echo "Components: main"
        echo "Architectures: $SECREPO_ARCH"
        echo "Signed-By: ${2:-$SECREPO_KEYRING}"
    } > "$SECREPO_W/apt/parts/pzt-sec.sources"
    install -m 0644 "$SECREPO_W/apt/parts/pzt-sec.sources" "$SECREPO_SOURCES"
    rm -f "$SECREPO_W/apt/parts/pzt-sec-2.sources" "$SECREPO_SOURCES2"
}

# secrepo_source_also <variant> [<keyring>]: a second source, read with
# the first one (after secrepo_source, which removes it again), for the
# rounds where two repositories offer the same name and version.
secrepo_source_also() {
    {
        echo "Types: deb"
        echo "URIs: copy:$SECREPO_SRV/$1"
        echo "Suites: $SECREPO_DIST"
        echo "Components: main"
        echo "Architectures: $SECREPO_ARCH"
        echo "Signed-By: ${2:-$SECREPO_KEYRING}"
    } > "$SECREPO_W/apt/parts/pzt-sec-2.sources"
    install -m 0644 "$SECREPO_W/apt/parts/pzt-sec-2.sources" "$SECREPO_SOURCES2"
}

# apt with this source alone: no other source is read (the VM has no
# network), and the other lists are kept (List-Cleanup).
secrepo_apt() {
    DEBIAN_FRONTEND=noninteractive apt-get -o Dir::Etc::SourceList="$SECREPO_W/apt/empty.list" \
        -o Dir::Etc::SourceParts="$SECREPO_W/apt/parts" -o APT::Get::List-Cleanup=false "$@"
}
secrepo_apt_cache() {
    apt-cache -o Dir::Etc::SourceList="$SECREPO_W/apt/empty.list" \
        -o Dir::Etc::SourceParts="$SECREPO_W/apt/parts" "$@"
}

secrepo_forget_lists() {
    rm -f "$SECREPO_LISTS"/*pzt-sec* "$SECREPO_LISTS"/partial/*pzt-sec*
}

secrepo_keyring_state() {
    if secrepo_keyring_mounted; then echo overlay; else echo real; fi
}

# secrepo_update <round>: forget this source's lists, then apt-get update
# of it alone; $SECREPO_RC.
secrepo_update() {
    secrepo_forget_lists
    secrepo_mark "$1:keyring=$(secrepo_keyring_state)"
    SECREPO_RC=0
    secrepo_apt update > "$OUT/secrepo-update-$1.txt" 2>&1 || SECREPO_RC=$?
    secrepo_mark "$1:update-rc=$SECREPO_RC"
    if ls "$SECREPO_LISTS"/*pzt-sec*_InRelease > /dev/null 2>&1 ||
        ls "$SECREPO_LISTS"/*pzt-sec*_Release > /dev/null 2>&1; then
        secrepo_mark "$1:lists=stored"
    else
        secrepo_mark "$1:lists=none"
    fi
    ! grep -Eq 'NO_PUBKEY|is not signed|BADSIG|EXPKEYSIG|signatures (were|could not be) ' \
        "$OUT/secrepo-update-$1.txt" || secrepo_mark "$1:signature-error"
    ! grep -q 'Conflicting distribution' "$OUT/secrepo-update-$1.txt" ||
        secrepo_mark "$1:conflicting-distribution"
}

# secrepo_candidate <round> <name>: apt's candidate with this source alone
# (the installed version when the source offers none, "none" when the
# package is not installed either).
secrepo_candidate() {
    c=$(secrepo_apt_cache policy "$2" 2> /dev/null | sed -n 's/^  Candidate: //p' | head -n 1)
    secrepo_mark "$1:candidate:$2=${c:-none}"
}

# secrepo_overlay_on <key label>: the keyring of that throwaway public key
# bind-mounted over the distribution keyring, for one round.
secrepo_overlay_on() {
    secrepo_keyring_mounted && infra "secrepo: the keyring overlay is already on"
    [ "$(secrepo_sha "$SECREPO_KEYRING")" = "$SECREPO_KEYRING_SHA" ] ||
        infra "secrepo: $SECREPO_KEYRING changed before the overlay"
    install -o root -g root -m 0644 "$SECREPO_W/keys/$1.gpg" "$SECREPO_W/overlay.gpg" ||
        infra "secrepo: no throwaway key $1"
    mount --bind "$SECREPO_W/overlay.gpg" "$SECREPO_KEYRING" 2>> "$OUT/secrepo-mount.txt" ||
        infra "secrepo: cannot bind the overlay over $SECREPO_KEYRING"
    SECREPO_OVERLAY=yes
    secrepo_mark "overlay:on=$1"
    if [ "$(secrepo_sha "$SECREPO_KEYRING")" = "$(secrepo_sha "$SECREPO_W/overlay.gpg")" ]; then
        secrepo_mark overlay:active
    fi
}

# Unmount, then record whether the distribution keyring is as it was.
secrepo_overlay_off() {
    [ "$SECREPO_OVERLAY" = yes ] || secrepo_keyring_mounted || return 0
    n=0
    while secrepo_keyring_mounted && [ "$n" -lt 4 ]; do
        umount "$SECREPO_KEYRING" 2>> "$OUT/secrepo-mount.txt" || true
        n=$((n + 1))
    done
    SECREPO_OVERLAY=no
    if secrepo_keyring_mounted; then
        secrepo_mark overlay-off:still-mounted
    else
        secrepo_mark overlay-off:unmounted
    fi
    if [ "$(secrepo_sha "$SECREPO_KEYRING")" = "$SECREPO_KEYRING_SHA" ]; then
        secrepo_mark overlay-off:hash=original
    else
        secrepo_mark overlay-off:hash=changed
    fi
    rc=0
    dpkg --verify "$SECREPO_KEYRING_PKG" > "$OUT/secrepo-verify-after.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$OUT/secrepo-verify-after.txt" ]; then
        secrepo_mark overlay-off:dpkg-verify=clean
    else
        secrepo_mark overlay-off:dpkg-verify=changed
    fi
}

# secrepo_gpgv <keyring> <file> <tag>: gpgv with only that keyring and an
# empty home of its own; $SECREPO_RC, output in out/secrepo-gpgv-<tag>.txt.
secrepo_gpgv() {
    h=$SECREPO_W/gpgv-home-$3
    rm -rf "$h"
    install -d -m 0700 "$h"
    SECREPO_RC=0
    gpgv --homedir "$h" --keyring "$1" "$2" > "$OUT/secrepo-gpgv-$3.txt" 2>&1 || SECREPO_RC=$?
    rm -rf "$h"
}

# secrepo_download <round> <name>...: apt-get install --download-only from
# this source, as apt places a package in /var/cache/apt/archives.
secrepo_download() {
    r=$1
    shift
    SECREPO_RC=0
    secrepo_apt install --download-only -y --no-install-recommends "$@" \
        > "$OUT/secrepo-download-$r.txt" 2>&1 || SECREPO_RC=$?
    secrepo_mark "$r:download-rc=$SECREPO_RC"
}

# secrepo_signed_sha <variant> <name> <version>: the SHA256 field of that
# stanza in the variant's Packages (the file the signed Release hashes).
secrepo_signed_sha() {
    SECREPO_SHA=$(awk -v n="$2" -v v="$3" '
        BEGIN { RS = "" }
        {
            p = ""; ver = ""; s = ""
            k = split($0, L, "\n")
            for (i = 1; i <= k; i++) {
                if (L[i] ~ /^Package: /) p = substr(L[i], 10)
                else if (L[i] ~ /^Version: /) ver = substr(L[i], 10)
                else if (L[i] ~ /^SHA256: /) s = substr(L[i], 9)
            }
            if (p == n && ver == v) { print s; exit }
        }' "$SECREPO_SRV/$1/dists/$SECREPO_DIST/main/binary-$SECREPO_ARCH/Packages")
}

# secrepo_swap_cached <cached .deb> <replacement>: the cached file's
# content replaced in one rename, name kept, root:root 0644 as apt left it.
secrepo_swap_cached() {
    t=$(dirname "$1")/.pzt-swap-$$
    install -o root -g root -m 0644 "$2" "$t" || infra "secrepo: cannot stage the swap of $1"
    mv -f "$t" "$1" || infra "secrepo: cannot swap $1"
}

# Everything back: the overlay first (it lives in $SECREPO_W), then the
# keys, the source and its lists, cached and installed demo packages and
# the repositories. Idempotent; called by the EXIT trap.
secrepo_teardown() {
    [ "$SECREPO_TORN" = no ] || return 0
    SECREPO_TORN=yes
    [ -n "$SECREPO_PHASE" ] || return 0
    secrepo_overlay_off || true
    secrepo_keys_end || true
    rm -f "$SECREPO_SOURCES" "$SECREPO_SOURCES2"
    secrepo_forget_lists || true
    for p in $(dpkg-query -W -f '${Package}\n' 'pzt-sec*' 2> /dev/null || true); do
        dpkg --purge "$p" >> "$OUT/secrepo-purge.txt" 2>&1 || true
    done
    rm -f "$SECREPO_ARCHIVES"/pzt-sec* "$SECREPO_ARCHIVES"/partial/pzt-sec* \
        "$SECREPO_ARCHIVES"/.pzt-swap-*
    rm -rf "$SECREPO_SRV" "$SECREPO_W"
    [ -e "$SECREPO_GH" ] || secrepo_mark cleanup:gnupg-removed
    [ -e "$SECREPO_SOURCES" ] || [ -e "$SECREPO_SOURCES2" ] || secrepo_mark cleanup:sources-removed
    ls "$SECREPO_LISTS"/*pzt-sec* > /dev/null 2>&1 || secrepo_mark cleanup:lists-removed
    ls "$SECREPO_ARCHIVES"/pzt-sec* > /dev/null 2>&1 || secrepo_mark cleanup:archives-clean
    [ -z "$(dpkg-query -W -f '${Package} ${Status}\n' 'pzt-sec*' 2> /dev/null | grep ' installed$' || true)" ] &&
        secrepo_mark cleanup:demo-purged
    [ -e "$SECREPO_SRV" ] || secrepo_mark cleanup:repo-removed
    return 0
}
