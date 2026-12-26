# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, conf_opt,
# $OUT, $LIB, $BASE and $id).
#
# strict-facts: a record of the rollback helper's ProtectSystem=strict
# sandbox, for a case with STRICT_FACTS=yes, in any place of PHASES and
# as often as wanted (u12, s95, s91). Each run is numbered n = 1, 2, ...
# (out/strict-facts-count, kept across a reboot with the rest of out/)
# and records phase after_strict_facts_<n>, state checked.
# lib/strict_facts.py runs the inner part in a transient unit with the
# [Service] lines of pezate-rollback@.service and writes
# out/strict-facts-<n>.txt, out/strict-facts-<n>-sandbox-mountinfo.txt
# and out/strict-facts-<n>-host-mountinfo.txt. Markers (strict:*) are
# facts; the case judges that they were recorded (probe:strict:ran and
# the strict:* patterns in its expect.json).
# Each run appends the boot ID (/proc/sys/kernel/random/boot_id) to
# out/strict-facts-boot-ids. A run on a boot other than run 1's (s95's
# second run, after the rollback reboot) is "after-reboot":
# strict_facts.py then also records, as root, snapper -c root list, ls
# -la /.snapshots and the lines of btrfs subvolume list / that mention
# .snapshots (strict:after-reboot:* markers, outputs in
# out/strict-facts-<n>-after-reboot.txt).
phase_strict_facts() {
    [ "$(conf_opt STRICT_FACTS)" = yes ] || infra "strict-facts needs STRICT_FACTS=yes"
    mkdir -p "$OUT"
    n=0
    if [ -f "$OUT/strict-facts-count" ]; then
        n=$(tr -cd '0-9' < "$OUT/strict-facts-count")
    fi
    n=${n:-0}
    case $n in [0-8]) ;; *) infra "strict-facts: count $n" ;; esac
    n=$((n + 1))
    printf '%s\n' "$n" > "$OUT/strict-facts-count"
    ph=after_strict_facts_$n
    observe phase "$ph" state checked
    boot=$(tr -cd '0-9a-f-' < /proc/sys/kernel/random/boot_id)
    first=""
    if [ -f "$OUT/strict-facts-boot-ids" ]; then
        first=$(head -n 1 "$OUT/strict-facts-boot-ids" | tr -cd '0-9a-f-')
    fi
    printf '%s\n' "$boot" >> "$OUT/strict-facts-boot-ids"
    when=same-boot
    if [ -n "$first" ] && [ -n "$boot" ] && [ "$first" != "$boot" ]; then
        when=after-reboot
    fi
    observe phase "$ph" path-present "probe:strict:when=$when"
    rc=0
    python3 -I "$LIB/strict_facts.py" "$OUT" "$BASE/dist" "$n" "$when" \
        > "$OUT/strict-facts-$n-marks.txt" 2>> "$OUT/strict-facts-$n.err" || rc=$?
    observe phase "$ph" path-present "probe:strict:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        observe phase "$ph" path-present "$m"
    done < "$OUT/strict-facts-$n-marks.txt"
    [ "$rc" = 0 ] && observe phase "$ph" path-present "probe:strict:ran"
    return 0
}
