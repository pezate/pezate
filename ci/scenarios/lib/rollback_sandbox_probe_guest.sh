# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, $OUT, $LIB
# and $id).
#
# rollback-sandbox-probe (the only phase of its case, so it starts the
# record itself, as prepare does, on the image as built): whether
# "btrfs subvolume set-default" and "btrfs subvolume snapshot -r" work
# from a transient unit started with
#   systemd-run --wait --pipe -p ProtectSystem=<strict|full|yes>
#       [-p ReadWritePaths=...] [-p CapabilityBoundingSet=...] <cmd>
# and what statvfs reports for / inside each sandbox. pezate is not
# installed or used, and the machine is not rebooted.
# lib/rollback_sandbox_probe.py does the work, puts the default
# subvolume back after every try, deletes the snapshots it made and
# writes every command, its exit code and its output verbatim to
# out/rollback-sandbox-probe.txt. Markers (rbsandbox:*) are facts, not
# judged; the case judges only probe:rbsandbox:ran.
phase_rollback_sandbox_probe() {
    rm -rf "$OUT"
    mkdir -p "$OUT"
    observe init "$id"
    observe phase after_rollback_sandbox_probe state checked
    rc=0
    python3 -I "$LIB/rollback_sandbox_probe.py" "$OUT" > "$OUT/rbsandbox-marks.txt" 2>> "$OUT/rollback-sandbox-probe.err" || rc=$?
    observe phase after_rollback_sandbox_probe path-present "probe:rbsandbox:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase after_rollback_sandbox_probe path-present "$m"
    done < "$OUT/rbsandbox-marks.txt"
    [ "$rc" = 0 ] && observe phase after_rollback_sandbox_probe path-present "probe:rbsandbox:ran"
    return 0
}
