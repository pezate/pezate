# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB,
# $BASE and $id).
#
# snapper-rollback-sandbox-probe (the only phase of its case, so it
# starts the record itself, as prepare does, on the image as built):
# what "snapper --ambit classic -c root rollback N" makes, and whether
# it works from a transient unit started with
#   systemd-run --wait --pipe --collect -p ProtectSystem=strict
#       -p ReadWritePaths=... [-p SystemCallFilter=...] [...] <cmd>
# pezate is not installed (the sandbox lines of the shipped
# pezate-rollback@.service are read from the .deb in $BASE/dist), and
# the machine is not rebooted. lib/snapper_rollback_sandbox_probe.py
# does the work, puts the default subvolume back and deletes the new
# snapshots after every try, and writes every command, its exit code
# and its output verbatim to out/snapper-rollback-sandbox-probe.txt.
# Markers (srb:*) are facts, not judged; the case judges only
# probe:srb:ran.
phase_snapper_rollback_sandbox_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_snapper_rollback_sandbox_probe state checked
    rc=0
    python3 -I "$LIB/snapper_rollback_sandbox_probe.py" "$OUT" "$BASE/dist" > "$OUT/srb-marks.txt" 2>> "$OUT/snapper-rollback-sandbox-probe.err" || rc=$?
    observe phase after_snapper_rollback_sandbox_probe path-present "probe:srb:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_snapper_rollback_sandbox_probe path-present "$m"
    done < "$OUT/srb-marks.txt"
    [ "$rc" = 0 ] && observe phase after_snapper_rollback_sandbox_probe path-present "probe:srb:ran"
    return 0
}
