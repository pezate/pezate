# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB
# and $id).
#
# gpgv-probe (the only phase of its case, so it starts the record itself,
# as prepare does, on the image as built): what gpgv writes to stdout and
# stderr when it is called as
#   env -i /usr/bin/gpgv --homedir <empty 0700 dir> --keyring <keyring>
#       --status-fd 2 [--logger-fd 3 3>/dev/null | --log-file /dev/null]
#       --output - <file>
# on the InRelease files already in /var/lib/apt/lists (nothing is
# fetched), on copies with one byte changed, two blocks or text around
# the block, against a throwaway key, and with the home directory missing
# or not writable. pezate is not installed or used. lib/gpgv_probe.py
# does the work and writes every command, its exit code, the stdout
# length and SHA-256 and the stderr verbatim to out/gpgv-probe.txt.
# Markers (gpgv:*) are facts, not judged; the case judges only
# probe:gpgv:ran.
phase_gpgv_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_gpgv_probe state checked
    # Outside $BASE and 0755, so the runs as nobody can reach their homes.
    w=/var/tmp/pezate-gpgv-probe
    rm -rf "$w"
    mkdir -m 0755 "$w"
    rc=0
    python3 -I "$LIB/gpgv_probe.py" "$OUT" "$w" > "$OUT/gpgv-marks.txt" 2>> "$OUT/gpgv-probe.err" || rc=$?
    observe phase after_gpgv_probe path-present "probe:gpgv:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_gpgv_probe path-present "$m"
    done < "$OUT/gpgv-marks.txt"
    rm -rf "$w"
    [ "$rc" = 0 ] && observe phase after_gpgv_probe path-present "probe:gpgv:ran"
    return 0
}
