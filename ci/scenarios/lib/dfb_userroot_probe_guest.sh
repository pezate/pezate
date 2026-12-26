# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh after diffbackup_guest.sh (POSIX sh, set -eu; uses
# observe, infra, plan_field, copy_logs, dfb_mark, dfb_word,
# dfb_helper_marks, $OUT, $LIB, $PLAN_ID, $DFB_HELPER).
#
# dfb-userroot (u15), after approve: a record, not a judgement. Waits
# until the plan has left approved, running and verifying (the shipped
# save unit has run), then lib/dfb_userroot_probe.py runs the save of
# the same plan through lib/dfb_userroot_mimic.py with the settings of
# the installed pezate-diffbackup-save@.service without User=root, with
# -p User=root, in the installed unit itself and by hand, and writes the
# ids, groups and capability sets of the save and of its gpgv child (and
# strace, when installed) to out/dfb-userroot-probe.txt. Markers
# (probe:userroot:*) are facts, not judged; the case judges only
# probe:userroot:ran.
phase_dfb_userroot() {
    p=after_dfb_userroot
    observe phase "$p" state checked
    w=0
    while :; do
        s=$(plan_field state)
        case $s in
            approved | awaiting_second | running | verifying | rolling_back | '') ;;
            *) break ;;
        esac
        [ "$w" -lt 900 ] || infra "userroot: the plan did not end"
        sleep 1
        w=$((w + 1))
    done
    dfb_mark "$p" "userroot:plan-state=$(dfb_word "$s")"
    dfb_helper_marks "$p" save
    # Outside /var/tmp: the save unit has PrivateTmp=yes.
    d=/run/pezate-test-userroot
    rm -rf "$d"
    install -d -m 0755 "$d"
    install -m 0644 "$LIB/dfb_userroot_mimic.py" "$d/mimic.py"
    rc=0
    python3 -I "$LIB/dfb_userroot_probe.py" "$OUT" "$PLAN_ID" "$DFB_HELPER" "$d/mimic.py" \
        > "$OUT/dfb-userroot-marks.txt" 2>> "$OUT/dfb-userroot-probe.err" || rc=$?
    dfb_mark "$p" "probe:userroot:rc=$rc"
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        dfb_mark "$p" "$m"
    done < "$OUT/dfb-userroot-marks.txt"
    rm -rf "$d"
    copy_logs
    [ "$rc" != 0 ] || dfb_mark "$p" probe:userroot:ran
    return 0
}
