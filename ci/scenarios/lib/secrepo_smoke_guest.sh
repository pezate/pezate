# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra and
# $OUT) after lib/secrepo_guest.sh.
#
# secrepo-smoke (k48, after prepare with TEST_REPO=none): checks only the
# test infrastructure of lib/secrepo_guest.sh, not pezate (installed by
# prepare and otherwise left alone). Markers in after_secrepo_smoke, besides
# the library's own (see its header):
#   pezate:installed  keys:made=3  keys:gnupg-removed-after-signing
#   debs:built=<n>  deb:epoch-file-has-%3a
#   repo:<variant>:files  repo:<variant>:origin=<o>  repo:<variant>:suite=<s>
#   repo:<variant>:packages-hash-in-release  repo:<variant>:signed-by=<key>
#   repo:other-sha:sha-differs
#   gpgv-overlay:rc=<n>  gpgv-overlay-other-key:rc=<n>  gpgv-real:rc=<n>
#   overlay-good:lists-same-as-repo
#   old:installed=1.0-1
#   download:<name>:file=<file>  download:<name>:owner-mode=<u:g:mode>
#   download:<name>:sha=signed|other
#   swap:name-kept  swap:sha=replacement  swap:owner-mode=<u:g:mode>
#   secrepo:smoke-done
# Rounds: no-overlay (the good repository, the real keyring: refused),
# overlay-good (accepted), overlay-other-key and overlay-third-party
# (signed with a key not in the overlay: refused), download (accepted,
# then the packages downloaded), after-overlay (the real keyring again:
# refused).

phase_secrepo_smoke() {
    P=after_secrepo_smoke
    observe phase $P state checked
    trap 'secrepo_teardown' EXIT
    secrepo_init $P
    if dpkg-query -W -f '${Status}' pezate 2> /dev/null | grep -q 'install ok installed'; then
        secrepo_mark pezate:installed
    fi
    A=$SECREPO_ARCH

    # Keys, packages and every repository variant; the private keys are
    # gone before apt sees anything.
    secrepo_keys_begin
    secrepo_key main
    secrepo_key other
    secrepo_key third
    [ "$(ls "$SECREPO_W/keys"/*.gpg | wc -l)" = 3 ] && secrepo_mark keys:made=3
    secrepo_deb pzt-sec-demo 1.0-1 native old
    old_deb=$SECREPO_DEB
    secrepo_deb pzt-sec-demo 1.0-1ubuntu0.1 native good
    demo_deb=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-epoch 2:1.0-1ubuntu0.1 native good
    epoch_deb=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-all 1.0-1ubuntu0.1 all good
    all_deb=$SECREPO_DEB
    secrepo_deb pzt-sec-1.0-1+data 1.0-1ubuntu0.1 native good
    data_deb=$SECREPO_DEB
    secrepo_deb pzt-sec-demo 1.0-1ubuntu0.1 native alt
    alt_deb=$SECREPO_DEB
    secrepo_mark "debs:built=$(ls "$SECREPO_W"/debs/*/*.deb | wc -l)"
    case $(basename "$epoch_deb") in
        pzt-sec-demo-epoch_2%3a1.0-1ubuntu0.1_"$A".deb) secrepo_mark deb:epoch-file-has-%3a ;;
    esac
    set -- "$demo_deb" "$epoch_deb" "$all_deb" "$data_deb"
    secrepo_build good main "$@"
    secrepo_build other-key other "$@"
    SECREPO_SUITE=noble-updates secrepo_build other-suite main "$@"
    SECREPO_ORIGIN=pzt-other secrepo_build other-origin main "$@"
    SECREPO_ORIGIN=pzt-third-party SECREPO_LABEL=pzt-third-party \
        secrepo_build third-party third "$@"
    secrepo_build other-sha main "$alt_deb" "$epoch_deb" "$all_deb" "$data_deb"
    secrepo_keys_end
    [ -e "$SECREPO_GH" ] || secrepo_mark keys:gnupg-removed-after-signing

    for v in good other-key other-suite other-origin third-party other-sha; do
        dd=$SECREPO_SRV/$v/dists/noble-security
        bd=$dd/main/binary-$A
        if [ -s "$dd/InRelease" ] && [ -s "$dd/Release" ] && [ -s "$dd/Release.gpg" ] &&
            [ -s "$bd/Packages" ] && [ -s "$bd/Packages.gz" ]; then
            secrepo_mark "repo:$v:files"
        fi
        secrepo_mark "repo:$v:origin=$(sed -n 's/^Origin: //p' "$dd/Release")"
        secrepo_mark "repo:$v:suite=$(sed -n 's/^Suite: //p' "$dd/Release")"
        if grep -qx " $(secrepo_sha "$bd/Packages") $(stat -c %s "$bd/Packages") main/binary-$A/Packages" "$dd/Release"; then
            secrepo_mark "repo:$v:packages-hash-in-release"
        fi
        for k in main other third; do
            secrepo_gpgv "$SECREPO_W/keys/$k.gpg" "$dd/InRelease" "repo-$v-$k"
            [ "$SECREPO_RC" != 0 ] || secrepo_mark "repo:$v:signed-by=$k"
        done
    done
    secrepo_signed_sha good pzt-sec-demo 1.0-1ubuntu0.1
    s1=$SECREPO_SHA
    secrepo_signed_sha other-sha pzt-sec-demo 1.0-1ubuntu0.1
    [ -z "$s1" ] || [ "$s1" = "$SECREPO_SHA" ] || secrepo_mark repo:other-sha:sha-differs

    # The good repository against the real keyring: apt must refuse it.
    secrepo_source good
    secrepo_update no-overlay
    secrepo_candidate no-overlay pzt-sec-demo
    secrepo_gpgv "$SECREPO_KEYRING" "$SECREPO_SRV/good/dists/noble-security/InRelease" real
    secrepo_mark "gpgv-real:rc=$SECREPO_RC"

    # The overlay with the main key: the good repository is accepted, the
    # ones signed with another key are not.
    secrepo_overlay_on main
    secrepo_update overlay-good
    secrepo_candidate overlay-good pzt-sec-demo
    l=$(ls "$SECREPO_LISTS"/*pzt-sec*_InRelease 2> /dev/null | head -n 1 || true)
    if [ -n "$l" ] && cmp -s "$l" "$SECREPO_SRV/good/dists/noble-security/InRelease"; then
        secrepo_mark overlay-good:lists-same-as-repo
    fi
    secrepo_gpgv "$SECREPO_W/overlay.gpg" "$SECREPO_SRV/good/dists/noble-security/InRelease" overlay
    secrepo_mark "gpgv-overlay:rc=$SECREPO_RC"
    secrepo_gpgv "$SECREPO_W/overlay.gpg" "$SECREPO_SRV/other-key/dists/noble-security/InRelease" overlay-other-key
    secrepo_mark "gpgv-overlay-other-key:rc=$SECREPO_RC"
    secrepo_source other-key
    secrepo_update overlay-other-key
    secrepo_candidate overlay-other-key pzt-sec-demo
    secrepo_source third-party
    secrepo_update overlay-third-party
    secrepo_candidate overlay-third-party pzt-sec-demo

    # Download as apt does, with an older pzt-sec-demo installed.
    secrepo_source good
    secrepo_update download
    rm -f "$SECREPO_ARCHIVES"/pzt-sec*
    dpkg -i "$old_deb" > "$OUT/secrepo-old-install.txt" 2>&1 || infra "secrepo: cannot install the old demo package"
    secrepo_mark "old:installed=$(dpkg-query -W -f '${Version}' pzt-sec-demo 2> /dev/null || true)"
    secrepo_download download pzt-sec-demo pzt-sec-demo-epoch pzt-sec-demo-all pzt-sec-1.0-1+data
    ls -l "$SECREPO_ARCHIVES" > "$OUT/secrepo-archives.txt" 2>&1 || true
    for e in "pzt-sec-demo 1.0-1ubuntu0.1 $A" "pzt-sec-demo-epoch 2:1.0-1ubuntu0.1 $A" \
        "pzt-sec-demo-all 1.0-1ubuntu0.1 all" "pzt-sec-1.0-1+data 1.0-1ubuntu0.1 $A"; do
        set -- $e
        secrepo_cached_name "$1" "$2" "$3"
        c=$SECREPO_ARCHIVES/$SECREPO_NAME
        [ -f "$c" ] || continue
        secrepo_mark "download:$1:file=$SECREPO_NAME"
        secrepo_mark "download:$1:owner-mode=$(stat -c '%U:%G:%a' "$c")"
        secrepo_signed_sha good "$1" "$2"
        if [ -n "$SECREPO_SHA" ] && [ "$(secrepo_sha "$c")" = "$SECREPO_SHA" ]; then
            secrepo_mark "download:$1:sha=signed"
        else
            secrepo_mark "download:$1:sha=other"
        fi
    done

    # The swap helper, for a later round with a replaced .deb.
    secrepo_cached_name pzt-sec-demo 1.0-1ubuntu0.1 "$A"
    c=$SECREPO_ARCHIVES/$SECREPO_NAME
    if [ -f "$c" ]; then
        secrepo_swap_cached "$c" "$alt_deb"
        [ -f "$c" ] && secrepo_mark swap:name-kept
        [ "$(secrepo_sha "$c")" != "$(secrepo_sha "$alt_deb")" ] || secrepo_mark swap:sha=replacement
        secrepo_mark "swap:owner-mode=$(stat -c '%U:%G:%a' "$c")"
    fi

    # The real keyring back, then the good repository refused again.
    secrepo_overlay_off
    secrepo_update after-overlay
    # pzt-sec-demo 1.0-1 is installed: its candidate stays 1.0-1.
    secrepo_candidate after-overlay pzt-sec-demo
    secrepo_candidate after-overlay pzt-sec-demo-all

    secrepo_teardown
    trap - EXIT
    secrepo_mark secrepo:smoke-done
    copy_logs
}
