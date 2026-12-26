# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT and
# $id).
#
# snapper-support-probe (the only phase of its case, so it starts the
# record itself, as prepare does, on the image as built; pezate is not
# installed and nothing is rolled back): is this distribution's snapper
# built with the rollback command, and does it say so the way the root
# helper reads it? The helper (crates/pezate-rollback, check 8) runs
# "snapper --version" and looks for a line "flags <list>" with the word
# "rollback" (or "no-rollback") in the comma-separated list; snapper(8)
# says rollback support is a compile-time option. Recorded, from the
# installed program's behaviour and the packaged man page only:
#   snp:os=<ID>-<VERSION_ID>, snp:rootfs=<type>
#   snp:package=<version> | snp:package=not-installed   (dpkg-query)
#   snp:lib-package=<name>=<version>      (libsnapper*, when installed)
#   snp:version-rc=<n>, snp:version=<x.y.z>
#   snp:flags-line=present|absent, snp:flag=<word> for each word
#   snp:helper-reads=rollback|no-rollback|no-flags|version-failed
#       what the helper's reading of that output gives
#   snp:help-lists-rollback=yes|no        "snapper --help"
#   snp:man-mentions-rollback=yes|no|no-man-page, with the lines in
#       snapper-man-rollback.txt
#   snp:root-config=present|absent
#   snp:rollback-cmd-rc=<n>,
#   snp:rollback-cmd=unknown-command|unknown-config|other
#       "snapper --ambit classic -c pezate-scenario-absent rollback 1":
#       a configuration that does not exist, so a build with the command
#       refuses the configuration and a build without it the command
#   snp:rollback-cmd-no-dbus-rc=<n>, snp:rollback-cmd-no-dbus=<the same>
#   snp:snapperd=present|absent
# Outputs go to snapper-version.txt, snapper-help.txt,
# snapper-rollback-cmd.txt, snapper-rollback-cmd-no-dbus.txt. The case
# judges that the probe ran and what the helper would read.
snp_mark() { observe phase after_snapper_support_probe path-present "snp:$1"; }

# $1 the output file of a refused rollback command.
snp_class() {
    if grep -qi 'unknown command' "$1"; then
        echo unknown-command
    elif grep -qi -e 'unknown config' -e 'config .* not found' -e 'no such config' "$1"; then
        echo unknown-config
    else
        echo other
    fi
}

phase_snapper_support_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_snapper_support_probe state checked
    os=$(sed -n 's/^ID=\([a-z0-9._-]*\)$/\1/p' /etc/os-release | head -n 1)
    ver=$(sed -n 's/^VERSION_ID="\{0,1\}\([A-Za-z0-9._-]*\)"\{0,1\}$/\1/p' /etc/os-release | head -n 1)
    snp_mark "os=${os:-unknown}-${ver:-unknown}"
    fs=$(findmnt -no FSTYPE / 2>/dev/null | tr -cd 'a-z0-9')
    snp_mark "rootfs=${fs:-unknown}"
    pv=$(dpkg-query -W -f='${Version}' snapper 2>/dev/null | tr -cd 'A-Za-z0-9.+~:-')
    if [ -z "$pv" ]; then
        snp_mark package=not-installed
        return 0
    fi
    snp_mark "package=$pv"
    dpkg-query -W -f='${Package}=${Version}\n' 'libsnapper*' 2>/dev/null |
        tr -cd 'A-Za-z0-9.+~:=\n-' | while read -r l; do
            case $l in
                '' | *=) ;;
                *) snp_mark "lib-package=$l" ;;
            esac
        done
    dpkg-query -W -f='${Package} ${Version} ${Status}\n' snapper 'libsnapper*' btrfs-progs \
        > "$OUT/snapper-packages.txt" 2>&1 || true

    rc=0
    env -i PATH=/usr/sbin:/usr/bin LANG=C /usr/bin/snapper --version > "$OUT/snapper-version.txt" 2>&1 || rc=$?
    snp_mark "version-rc=$rc"
    v=$(sed -n 's/^snapper \([0-9][0-9.]*\)$/\1/p' "$OUT/snapper-version.txt" | head -n 1)
    snp_mark "version=${v:-unread}"
    flags=$(sed -n 's/^flags \(.*\)$/\1/p' "$OUT/snapper-version.txt" | head -n 1)
    reads=no-flags
    if [ "$rc" != 0 ]; then
        reads=version-failed
    fi
    if [ -n "$flags" ]; then
        snp_mark flags-line=present
        printf '%s\n' "$flags" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | tr -cd 'A-Za-z0-9_\n-' |
            while read -r w; do
                [ -z "$w" ] || snp_mark "flag=$w"
            done
        # As the helper: no-rollback first, then rollback, whole words.
        words=$(printf '%s\n' "$flags" | tr ',' '\n' | sed 's/^ *//; s/ *$//')
        if [ "$rc" = 0 ]; then
            if printf '%s\n' "$words" | grep -qx 'no-rollback'; then
                reads=no-rollback
            elif printf '%s\n' "$words" | grep -qx 'rollback'; then
                reads=rollback
            fi
        fi
    else
        snp_mark flags-line=absent
    fi
    snp_mark "helper-reads=$reads"

    env -i PATH=/usr/sbin:/usr/bin LANG=C /usr/bin/snapper --help > "$OUT/snapper-help.txt" 2>&1 || true
    if grep -q 'snapper rollback' "$OUT/snapper-help.txt"; then
        snp_mark help-lists-rollback=yes
    else
        snp_mark help-lists-rollback=no
    fi
    mp=""
    for f in /usr/share/man/man8/snapper.8.gz /usr/share/man/man8/snapper.8; do
        if [ -f "$f" ]; then
            mp=$f
        fi
    done
    if [ -z "$mp" ]; then
        snp_mark man-mentions-rollback=no-man-page
    else
        case $mp in
            *.gz) gzip -dc "$mp" > "$OUT/snapper-man.raw" 2>/dev/null || true ;;
            *) cp "$mp" "$OUT/snapper-man.raw" ;;
        esac
        grep -n -i -B2 -A8 'rollback' "$OUT/snapper-man.raw" | head -n 200 > "$OUT/snapper-man-rollback.txt" || true
        rm -f "$OUT/snapper-man.raw"
        if [ -s "$OUT/snapper-man-rollback.txt" ]; then
            snp_mark man-mentions-rollback=yes
        else
            snp_mark man-mentions-rollback=no
        fi
    fi
    if [ -f /etc/snapper/configs/root ]; then
        snp_mark root-config=present
    else
        snp_mark root-config=absent
    fi
    if [ -x /usr/sbin/snapperd ]; then
        snp_mark snapperd=present
    else
        snp_mark snapperd=absent
    fi

    # A configuration name that does not exist: nothing can be switched.
    rc=0
    env -i PATH=/usr/sbin:/usr/bin LANG=C /usr/bin/snapper --ambit classic -c pezate-scenario-absent rollback 1 \
        > "$OUT/snapper-rollback-cmd.txt" 2>&1 < /dev/null || rc=$?
    snp_mark "rollback-cmd-rc=$rc"
    snp_mark "rollback-cmd=$(snp_class "$OUT/snapper-rollback-cmd.txt")"
    rc=0
    env -i PATH=/usr/sbin:/usr/bin LANG=C /usr/bin/snapper --no-dbus --ambit classic -c pezate-scenario-absent rollback 1 \
        > "$OUT/snapper-rollback-cmd-no-dbus.txt" 2>&1 < /dev/null || rc=$?
    snp_mark "rollback-cmd-no-dbus-rc=$rc"
    snp_mark "rollback-cmd-no-dbus=$(snp_class "$OUT/snapper-rollback-cmd-no-dbus.txt")"
    observe phase after_snapper_support_probe path-present "probe:snp:ran"
    return 0
}
