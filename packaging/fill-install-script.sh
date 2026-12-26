#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Fills the five release values of packaging/install_pezate.sh and
# writes the copy that is attached to a release. The release workflow
# runs it after the package build; it can be run by hand the same way.
#
# Usage: sh packaging/fill-install-script.sh VERSION FINGERPRINT REPO_URL KEY_URL PUBLISHED INPUT OUTPUT
#   VERSION      the release version without the leading v, X.Y.Z with
#                digits only (the form of the release tag vX.Y.Z that
#                packaging/build-release-deb.sh accepts)
#   FINGERPRINT  the fingerprint of the repository key: exactly 40
#                characters 0-9 A-F (no lower case, no spaces; nothing
#                is normalized)
#   REPO_URL     the base URL of the apt repository
#   KEY_URL      the URL of the repository key file
#                Both: https://, then only A-Z a-z 0-9 . / _ - (no port,
#                user, query, quote, space or shell character), not
#                ending in /; the same form install_pezate.sh checks.
#   PUBLISHED    the targets whose package the release publishes (the
#                release workflow's PEZATE_PUBLISHED_TARGETS), separated
#                by spaces: one or more of deb12, deb13, ubuntu24.04 and
#                ubuntu26.04, each at most once. It is written into the
#                script with single spaces; install_pezate.sh refuses the
#                other releases before it changes anything.
#   INPUT        the template (packaging/install_pezate.sh)
#   OUTPUT       the file to write; it is replaced only when every check
#                passed
#
# Every value is checked before anything is written. Because the checked
# values can hold none of the characters # \ & or a newline, sed with #
# as the delimiter replaces them literally. The result is written to a
# temporary file beside OUTPUT, must have no @PEZATE_ left and must
# parse with sh -n; only then is it moved to OUTPUT. On any failure
# OUTPUT is not created or changed and the exit status is 2 (bad
# arguments) or 1 (anything else).
#
# Written from the documentation only: the POSIX shell command language,
# sed(1p), grep(1p), mktemp(1) and mv(1).
set -eu

# fail CODE MESSAGE: print the message and exit with CODE.
fail() {
    code=$1
    shift
    printf 'fill-install-script.sh: %s\n' "$*" >&2
    exit "$code"
}
usage() {
    fail 2 "usage: sh packaging/fill-install-script.sh VERSION FINGERPRINT REPO_URL KEY_URL PUBLISHED INPUT OUTPUT"
}

[ $# -eq 7 ] || usage
version=$1
fpr=$2
repo_url=$3
key_url=$4
published_in=$5
input=$6
output=$7

# A value with a newline in it would pass the per-line grep checks
# below, so refuse it first.
nl='
'
for v in "$version" "$fpr" "$repo_url" "$key_url" "$published_in"; do
    case "$v" in
        *"$nl"*) fail 2 "a value holds a newline" ;;
    esac
done

printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' ||
    fail 2 "VERSION must look like 1.2.3 (digits and two dots, no v), got '$version'"
printf '%s\n' "$fpr" | grep -Eqx '[0-9A-F]{40}' ||
    fail 2 "FINGERPRINT must be exactly 40 characters 0-9 A-F (upper case, no spaces), got '$fpr'"
for u in "$repo_url" "$key_url"; do
    case "$u" in
        https://?*) ;;
        *) fail 2 "not an https:// URL: '$u'" ;;
    esac
    case "${u#https://}" in
        *[!0-9A-Za-z./_-]* | */ | /*)
            fail 2 "URL must be https:// then only A-Z a-z 0-9 . / _ - and must not end in /: '$u'" ;;
    esac
done

# The same rules as the release workflow's stage step: not empty, each
# one of the four built targets, none twice. The words are split on
# blanks only, with globbing off, and joined again with single spaces.
set -f
published=
for t in $published_in; do
    case "$t" in
        deb12 | deb13 | ubuntu24.04 | ubuntu26.04) ;;
        *) fail 2 "PUBLISHED: '$t' is not one of deb12, deb13, ubuntu24.04, ubuntu26.04" ;;
    esac
    case " $published " in
        *" $t "*) fail 2 "PUBLISHED: $t is listed twice" ;;
    esac
    published="${published:+$published }$t"
done
set +f
[ -n "$published" ] || fail 2 "PUBLISHED names no target"

[ -f "$input" ] || fail 2 "no template file: $input"
for p in @PEZATE_VERSION@ @PEZATE_KEY_FINGERPRINT@ @PEZATE_REPO_URL@ @PEZATE_KEY_URL@ @PEZATE_PUBLISHED_TARGETS@; do
    [ "$(grep -c -- "$p" "$input")" -eq 1 ] ||
        fail 1 "$input does not hold $p exactly once; is it the template?"
done

out_dir=$(dirname -- "$output")
[ -d "$out_dir" ] || fail 2 "no directory for the output: $out_dir"
tmp=$(mktemp "$out_dir/.install_pezate.XXXXXXXXXX")
trap 'rm -f "$tmp"' EXIT
trap 'exit 130' HUP INT TERM

sed -e "s#@PEZATE_VERSION@#$version#" \
    -e "s#@PEZATE_KEY_FINGERPRINT@#$fpr#" \
    -e "s#@PEZATE_REPO_URL@#$repo_url#" \
    -e "s#@PEZATE_KEY_URL@#$key_url#" \
    -e "s#@PEZATE_PUBLISHED_TARGETS@#$published#" \
    "$input" > "$tmp"

if grep -q '@PEZATE_' "$tmp"; then
    fail 1 "a release value is left unfilled"
fi
sh -n "$tmp" || fail 1 "the filled script does not parse with sh -n"
chmod 0644 "$tmp"
mv -f "$tmp" "$output"
trap - EXIT
printf '%s\n' "$output"
