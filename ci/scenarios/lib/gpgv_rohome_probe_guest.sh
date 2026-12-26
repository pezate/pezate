# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB
# and $id).
#
# gpgv-rohome-probe (the only phase of its case, so it starts the record
# itself, as prepare does, on the image as built): what gpgv does when it
# runs as an unprivileged system user (pezate-gpgv, made here) through
# setpriv with all capabilities dropped, with a home directory it can or
# cannot write, on an InRelease file already in /var/lib/apt/lists
# (nothing is fetched), a copy with one byte changed and a file with no
# signature. pezate is not installed or used. lib/gpgv_rohome_probe.py
# does the work and writes every command, its exit code, the stdout
# length and SHA-256, the stderr verbatim and find -ls of the home before
# and after to out/gpgv-rohome-probe.txt. Markers (gpgvro:*) are facts,
# not judged; the case judges only probe:gpgvro:ran.
phase_gpgv_rohome_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_gpgv_rohome_probe state checked
    # Outside $BASE and 0755, so the runs as pezate-gpgv can reach it.
    w=/var/tmp/pezate-gpgv-rohome-probe
    rm -rf "$w"
    mkdir -m 0755 "$w"
    rc=0
    python3 -I "$LIB/gpgv_rohome_probe.py" "$OUT" "$w" > "$OUT/gpgvro-marks.txt" 2>> "$OUT/gpgv-rohome-probe.err" || rc=$?
    observe phase after_gpgv_rohome_probe path-present "probe:gpgvro:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_gpgv_rohome_probe path-present "$m"
    done < "$OUT/gpgvro-marks.txt"
    rm -rf "$w"
    [ "$rc" = 0 ] && observe phase after_gpgv_rohome_probe path-present "probe:gpgvro:ran"
    return 0
}
