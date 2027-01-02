# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf_opt, plan_field, plan_state, wait_verifying, copy_logs, $LIB,
# $OUT, $PLAN_ID). Inside a disposable test VM only.
#
# The default check failed_units_increased compares the failed units by
# name as well as by count (u80, u81, u82, k80), and names a unit failed
# at the baseline that failed again in another run (u87). The units are the
# case's own oneshot test units (SCENARIO_UNITS, placed in prepare), each
# ending failed when started (systemd.service(5): a oneshot whose
# ExecStart exits non-zero). Written from systemctl(1),
# systemd.service(5) and org.freedesktop.systemd1(5) (NFailedUnits);
# pezate(1) for status. These phases record facts only; expect.json says
# what the case expects of them.
#
# Phases:
#   fn-setup (after prepare, before plan): start each unit of
#     FN_FAIL_BEFORE (colon-separated) and wait, at most 30 s each, until
#     it is failed. Markers in after_fn_setup:
#       fn:failed=<unit>      each unit systemctl --failed lists then
#       fn:failed-count=<n>   the manager's NFailedUnits then
#   fn-verify (after approve): wait until the plan is verifying (its
#     steps and first check passed), then reset-failed each unit of
#     FN_RECOVER and start each unit of FN_NEWFAIL, waiting at most 30 s
#     each until it is failed, and starts each unit of FN_REFAIL (failed
#     at the baseline) once more, waiting at most 30 s until it is failed
#     in a new run (another InvocationID), all before the second check is
#     due. Markers fn:refail:<unit>=new-run|same-run for FN_REFAIL.
#     Markers in after_fn_verify: fn:failed=<unit>, fn:failed-count=<n>
#     after the changes, and fn:due-left-secs=<n>, the seconds left
#     before the second check was due when they were done.
#   fn-marks (the last phase): pezate status (one plan and all, text and
#     the plan's JSON), the executor's state (as fn-verify saved it, while
#     the plan was verifying; else as it is now) and audit log, as the
#     markers of lib/failed_names_marks.py (after_fn_marks), and
#     fn:failed=<unit>, fn:failed-count=<n> at that time.

fn_mark() { observe phase "$1" path-present "$2"; }

# fn_failed_marks <phase>: what the manager counts and lists as failed.
fn_failed_marks() {
    systemctl list-units --failed --all --plain --no-legend > "$OUT/fn-failed-$1.txt" 2>&1 || true
    n=0
    while read -r u _; do
        case $u in '' | *[!A-Za-z0-9@._:-]*) continue ;; esac
        fn_mark "$1" "fn:failed=$u"
        n=$((n + 1))
    done < "$OUT/fn-failed-$1.txt"
    [ "$n" -gt 0 ] || fn_mark "$1" "fn:failed=none"
    c=$(systemctl show -p NFailedUnits --value 2>/dev/null || true)
    case $c in '' | *[!0-9]*) c=unknown ;; esac
    fn_mark "$1" "fn:failed-count=$c"
}

# fn_start_failed <unit>: start a test unit and wait until it is failed.
fn_start_failed() {
    case $1 in scenario-*.service) ;; *) infra "failed-names: not a scenario unit: $1" ;; esac
    systemctl start --no-block "$1" > /dev/null 2>&1 || infra "failed-names: cannot start $1"
    w=0
    while :; do
        a=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
        [ "$a" != failed ] || return 0
        [ "$w" -lt 30 ] || infra "failed-names: $1 is $a, not failed, after 30 s"
        sleep 1
        w=$((w + 1))
    done
}

# fn_refail <unit>: start a test unit that is failed once more and wait
# until it is failed in a new run (its InvocationID changed).
fn_refail() {
    case $1 in scenario-*.service) ;; *) infra "failed-names: not a scenario unit: $1" ;; esac
    i0=$(systemctl show -p InvocationID --value "$1" 2>/dev/null || true)
    [ -n "$i0" ] || infra "failed-names: $1 has no InvocationID"
    systemctl start --no-block "$1" > /dev/null 2>&1 || infra "failed-names: cannot start $1"
    w=0
    while :; do
        a=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
        i=$(systemctl show -p InvocationID --value "$1" 2>/dev/null || true)
        if [ "$a" = failed ] && [ -n "$i" ] && [ "$i" != "$i0" ]; then
            fn_mark after_fn_verify "fn:refail:$1=new-run"
            return 0
        fi
        if [ "$w" -ge 30 ]; then
            fn_mark after_fn_verify "fn:refail:$1=same-run"
            infra "failed-names: $1 is $a in the same run after 30 s"
        fi
        sleep 1
        w=$((w + 1))
    done
}

phase_fn_setup() {
    for u in $(conf_opt FN_FAIL_BEFORE | tr ':' ' '); do
        fn_start_failed "$u"
    done
    fn_failed_marks after_fn_setup
    copy_logs
}

phase_fn_verify() {
    wait_verifying "the failed units could change"
    due=$(date -d "$(plan_field second_check_due)" +%s 2>/dev/null || true)
    case $due in '' | *[!0-9]*) infra "failed-names: cannot read second_check_due" ;; esac
    [ $((due - $(date +%s))) -gt 40 ] || infra "failed-names: the second check is due too soon"
    for u in $(conf_opt FN_RECOVER | tr ':' ' '); do
        case $u in scenario-*.service) ;; *) infra "failed-names: not a scenario unit: $u" ;; esac
        systemctl reset-failed "$u" || infra "failed-names: reset-failed $u failed"
    done
    for u in $(conf_opt FN_NEWFAIL | tr ':' ' '); do
        fn_start_failed "$u"
    done
    for u in $(conf_opt FN_REFAIL | tr ':' ' '); do
        fn_refail "$u"
    done
    fn_mark after_fn_verify "fn:due-left-secs=$((due - $(date +%s)))"
    # The executor's state while the plan waits, for fn-marks: after a
    # rollback the plan's entry no longer holds the baseline.
    cp /var/lib/pezate-exec/state.json "$OUT/fn-state.json" 2>/dev/null || true
    fn_failed_marks after_fn_verify
    copy_logs
}

phase_fn_marks() {
    pezate status "$PLAN_ID" > "$OUT/fn-status-one.txt" 2>&1 || true
    pezate status > "$OUT/fn-status-all.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/fn-status-one.json" 2>&1 || true
    [ -e "$OUT/fn-state.json" ] ||
        cp /var/lib/pezate-exec/state.json "$OUT/fn-state.json" 2>/dev/null || true
    copy_logs
    python3 -I "$LIB/failed_names_marks.py" "$OUT" "$PLAN_ID" > "$OUT/fn-marks.txt" 2>&1 ||
        infra "failed-names: cannot read the results"
    while IFS= read -r m; do
        [ -z "$m" ] || fn_mark after_fn_marks "$m"
    done < "$OUT/fn-marks.txt"
    rm -f "$OUT/fn-state.json"
    fn_failed_marks after_fn_marks
    observe phase after_fn_marks state "$(plan_field state)"
}
