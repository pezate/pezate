# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf_opt, plan_field, wait_verifying, keep_out, copy_logs, $LIB, $OUT,
# $PLAN_ID). Inside a disposable test VM only.
#
# The watch after applying counts how often a unit the plan touched
# restarts by itself (u83 to u86). The unit is the case's own
# test service scenario-rwloop.service (SCENARIO_UNITS, started in
# prepare, restarted by the plan's unit step). It has Restart=always and
# no start limit (systemd.service(5), systemd.unit(5)); each second it
# reads /run/scenario-rwloop.left and, while that holds a number above
# 0, writes the number less one and exits 1, so systemd starts it again:
# each exit is one restart by itself (the NRestarts property of
# org.freedesktop.systemd1(5) goes up by one). Written from
# systemctl(1), systemd.service(5), systemd.unit(5), busctl(1) and
# org.freedesktop.systemd1(5); pezate(1) for status. These phases record
# facts only; expect.json says what the case expects of them.
#
# Phases:
#   rw-verify (after approve): wait until the plan is verifying (its
#     steps and first check passed, so the executor kept its anchor),
#     then, with RW_LEVEL_NOW=<PLn>, set that protection level in
#     /etc/pezate/pezate.toml and restart the executor; then write
#     RW_CRASHES to the file and wait, at most 90 s, until NRestarts went
#     up by that many and the unit is active again, all before the second
#     check is due. With RW_REBOOT=yes it then enables the unit (its file
#     has an [Install] section), keeps the results and asks for a reboot
#     (exit 10), so the wait goes on across it. Markers in
#     after_rw_verify:
#       rw:before:<m>, rw:after:<m>   what systemctl show and busctl said
#                                     of the unit before and after:
#         nrestarts=<n>               NRestarts as systemctl shows it
#         nrestarts-form=digits|other
#         invocation-form=hex32|empty|other   InvocationID as shown
#         dbus-nrestarts-type=<sig>   busctl get-property: the D-Bus type
#         dbus-invocation-type=<sig>  of NRestarts and InvocationID
#         dbus-invocation-bytes=<n>   the length of the InvocationID array
#       rw:restarted-by-itself=<n>    after less before
#       rw:invocation-changed=yes|no
#       rw:due-left-secs=<n>          seconds left before the second check
#       rw:level-now=<PLn>            with RW_LEVEL_NOW
#   rw-marks (the last phase): pezate status (one plan and all, text and
#     the plan's JSON) and the audit log, as the markers of
#     lib/restart_watch_marks.py (after_rw_marks).

RW_UNIT=scenario-rwloop.service
RW_LEFT=/run/scenario-rwloop.left

rw_mark() { observe phase "$1" path-present "$2"; }

# rw_unit_marks <phase> <before|after>: the unit's counter and run, as
# systemctl shows them and as busctl reads them from the manager. Sets
# rw_n to NRestarts and rw_inv to InvocationID.
rw_unit_marks() {
    systemctl show -p NRestarts,InvocationID "$RW_UNIT" > "$OUT/rw-show-$2.txt" 2>&1 || true
    rw_n=$(sed -n 's/^NRestarts=//p' "$OUT/rw-show-$2.txt")
    rw_inv=$(sed -n 's/^InvocationID=//p' "$OUT/rw-show-$2.txt")
    case $rw_n in '' | *[!0-9]*) rw_mark "$1" "rw:$2:nrestarts-form=other" ;;
        *) rw_mark "$1" "rw:$2:nrestarts-form=digits"; rw_mark "$1" "rw:$2:nrestarts=$rw_n" ;;
    esac
    case $rw_inv in
        '') rw_mark "$1" "rw:$2:invocation-form=empty" ;;
        *[!0-9a-f]*) rw_mark "$1" "rw:$2:invocation-form=other" ;;
        *) if [ ${#rw_inv} -eq 32 ]; then rw_mark "$1" "rw:$2:invocation-form=hex32"
           else rw_mark "$1" "rw:$2:invocation-form=other"; fi ;;
    esac
    p=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager GetUnit s "$RW_UNIT" 2>/dev/null | sed -n 's/^o "\(.*\)"$/\1/p')
    if [ -z "$p" ]; then
        rw_mark "$1" "rw:$2:dbus=no-path"
        return 0
    fi
    busctl get-property org.freedesktop.systemd1 "$p" org.freedesktop.systemd1.Service NRestarts \
        > "$OUT/rw-dbus-nrestarts-$2.txt" 2>&1 || true
    busctl get-property org.freedesktop.systemd1 "$p" org.freedesktop.systemd1.Unit InvocationID \
        > "$OUT/rw-dbus-invocation-$2.txt" 2>&1 || true
    t=$(cut -d' ' -f1 "$OUT/rw-dbus-nrestarts-$2.txt" | head -n 1 | tr -cd 'a-z()')
    rw_mark "$1" "rw:$2:dbus-nrestarts-type=${t:-none}"
    t=$(cut -d' ' -f1 "$OUT/rw-dbus-invocation-$2.txt" | head -n 1 | tr -cd 'a-z()')
    rw_mark "$1" "rw:$2:dbus-invocation-type=${t:-none}"
    t=$(cut -d' ' -f2 "$OUT/rw-dbus-invocation-$2.txt" | head -n 1 | tr -cd 0-9)
    rw_mark "$1" "rw:$2:dbus-invocation-bytes=${t:-none}"
}

phase_rw_verify() {
    wait_verifying "the unit could restart by itself"
    due=$(date -d "$(plan_field second_check_due)" +%s 2>/dev/null || true)
    case $due in '' | *[!0-9]*) infra "restart-watch: cannot read second_check_due" ;; esac
    [ $((due - $(date +%s))) -gt 50 ] || infra "restart-watch: the second check is due too soon"
    lvl=$(conf_opt RW_LEVEL_NOW)
    if [ -n "$lvl" ]; then
        case $lvl in PL[0-3]) ;; *) infra "restart-watch: RW_LEVEL_NOW is not PL0 to PL3: $lvl" ;; esac
        grep -q '^protection_level = "PL[0-3]"$' /etc/pezate/pezate.toml ||
            infra "restart-watch: no protection_level line in pezate.toml"
        sed -i "s/^protection_level = \"PL[0-3]\"\$/protection_level = \"$lvl\"/" /etc/pezate/pezate.toml ||
            infra "restart-watch: cannot set the protection level"
        systemctl restart pezated-exec.service || infra "restart-watch: cannot restart the executor"
        w=0
        until [ "$(plan_field state)" = verifying ]; do
            [ "$w" -lt 60 ] || infra "restart-watch: the plan is not verifying after the executor restarted"
            sleep 1
            w=$((w + 1))
        done
        rw_mark after_rw_verify "rw:level-now=$lvl"
    fi
    rw_unit_marks after_rw_verify before
    n0=$rw_n
    inv0=$rw_inv
    case $n0 in '' | *[!0-9]*) infra "restart-watch: NRestarts of $RW_UNIT is not a number: $n0" ;; esac
    c=$(conf_opt RW_CRASHES)
    case $c in [0-9] | [1-9][0-9]) ;; *) infra "restart-watch: RW_CRASHES is not a small number: $c" ;; esac
    echo "$c" > "$RW_LEFT" || infra "restart-watch: cannot write $RW_LEFT"
    w=0
    while :; do
        n=$(systemctl show -p NRestarts --value "$RW_UNIT" 2>/dev/null || true)
        a=$(systemctl show -p ActiveState --value "$RW_UNIT" 2>/dev/null || true)
        case $n in '' | *[!0-9]*) n=-1 ;; esac
        [ "$n" -lt $((n0 + c)) ] || [ "$a" != active ] || [ "$(cat "$RW_LEFT")" != 0 ] || break
        [ "$w" -lt 90 ] || infra "restart-watch: $RW_UNIT is $a with NRestarts $n, not $((n0 + c)), after 90 s"
        sleep 1
        w=$((w + 1))
    done
    rw_mark after_rw_verify "rw:due-left-secs=$((due - $(date +%s)))"
    rw_unit_marks after_rw_verify after
    rw_mark after_rw_verify "rw:restarted-by-itself=$((rw_n - n0))"
    if [ "$rw_inv" = "$inv0" ]; then rw_mark after_rw_verify "rw:invocation-changed=no"
    else rw_mark after_rw_verify "rw:invocation-changed=yes"; fi
    observe phase after_rw_verify state "$(plan_field state)"
    copy_logs
    if [ "$(conf_opt RW_REBOOT)" = yes ]; then
        # The plan's unit step needs the unit running after the reboot.
        systemctl enable "$RW_UNIT" > /dev/null 2>&1 || infra "restart-watch: cannot enable $RW_UNIT"
        keep_out
        exit 10
    fi
}

phase_rw_marks() {
    pezate status "$PLAN_ID" > "$OUT/rw-status-one.txt" 2>&1 || true
    pezate status > "$OUT/rw-status-all.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/rw-status-one.json" 2>&1 || true
    copy_logs
    python3 -I "$LIB/restart_watch_marks.py" "$OUT" > "$OUT/rw-marks.txt" 2>&1 ||
        infra "restart-watch: cannot read the results"
    while IFS= read -r m; do
        [ -z "$m" ] || rw_mark after_rw_marks "$m"
    done < "$OUT/rw-marks.txt"
    observe phase after_rw_marks state "$(plan_field state)"
}
