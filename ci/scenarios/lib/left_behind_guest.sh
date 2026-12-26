# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf_opt, copy_logs, record_phase, plan_state, btrfs_bin, $OUT, $LIB,
# $PLAN_ID). Inside a disposable test VM only. Written from the man
# pages only: snapper(8), btrfs-subvolume(8), btrfs-property(8),
# systemctl(1), systemd-run(1), systemd.exec(5), kill(1).
#
# What the root rollback helper reports after a failed rollback switch
# (s97, s98): the snapshots newer than the list it read before the
# switch (left_behind in its result file, version 2), or why it could
# not list them (left_behind_unread), and what pezate status says.
# LEFT_BEHIND_STANDIN in scenario.env:
#   pair   the case's drop-in binds lib/snapper_left_behind_standin.sh
#          over /usr/bin/snapper in the helper's unit only: for
#          "rollback <N>" the real snapperd makes the two snapshots
#          snapper rollback makes ("rollback backup", "writable copy of
#          #<N>") and the stand-in exits 1 (snapper_failed) without
#          setting the default subvolume
#   stall  the same, and a watcher (lib/snapperd_stall_watch.sh) stops
#          snapperd for 25 seconds right after the pair is made, so the
#          helper's one list after the switch is not answered in time
#   none   no stand-in (the control: the helper refuses before snapper)
#
# lbx-arm (after plan, before approve): snapper's list, the default
#   subvolume and the length of snapper's log; installs the stand-in, a
#   copy of the real program (snapper-real) and the mode next to it in
#   /usr/local/libexec/pezate-scenario/, and starts the watcher.
#   Markers in after_lbx_arm: lbx:before:count=<n>, lbx:standin=<mode>,
#   lbx:standin:installed, lbx:watch:started
# lbx-after (after run): see lib/left_behind_marks.py for the markers in
#   after_lbx_after. Reads the result file, the helper's journal, the
#   executor's audit log, snapper's list and log, the read-only flag of
#   each new snapshot, pezate status (text and --json, all and the
#   plan), then lists again after status and after a restart of
#   pezated-exec: pezate must have deleted nothing.

LBX_D=/usr/local/libexec/pezate-scenario
LBX_COLS=number,type,pre-number,description,cleanup,userdata,default,active

lbx_list() {
    snapper --csvout -c root list --columns "$LBX_COLS" > "$1" 2>&1 || echo "list-failed" >> "$1"
}

lbx_default() {
    if b=$(btrfs_bin); then
        "$b" subvolume get-default / 2>&1 | sed -n 's/^ID \([0-9]*\) .*/\1/p'
    fi
}

lbx_mode() {
    m=$(conf_opt LEFT_BEHIND_STANDIN)
    case $m in
        pair|stall|none) echo "$m" ;;
        *) infra "LEFT_BEHIND_STANDIN must be pair, stall or none" ;;
    esac
}

phase_lbx_arm() {
    p=after_lbx_arm
    mode=$(lbx_mode)
    lbx_list "$OUT/lbx-before-list.csv"
    lbx_default > "$OUT/lbx-before-default.txt" || true
    wc -l < /var/log/snapper.log > "$OUT/lbx-before-snapper-log-lines.txt" 2> /dev/null ||
        echo 0 > "$OUT/lbx-before-snapper-log-lines.txt"
    n=$(grep -c '^[0-9][0-9]*,' "$OUT/lbx-before-list.csv" || true)
    observe phase "$p" path-present "lbx:before:count=${n:-0}"
    observe phase "$p" path-present "lbx:standin=$mode"
    if [ "$mode" != none ]; then
        [ -x /usr/bin/snapper ] || infra "no /usr/bin/snapper"
        install -d -m 0755 "$LBX_D" || infra "cannot make $LBX_D"
        install -m 0755 /usr/bin/snapper "$LBX_D/snapper-real" || infra "cannot copy snapper"
        install -m 0755 "$LIB/snapper_left_behind_standin.sh" "$LBX_D/snapper-left-behind" ||
            infra "cannot install the stand-in"
        printf '%s\n' "$mode" > "$LBX_D/snapper-left-behind.mode"
        chmod 0644 "$LBX_D/snapper-left-behind.mode"
        cp "$LIB/snapper_left_behind_standin.sh" "$OUT/lbx-standin.sh"
        "$LBX_D/snapper-real" --version > "$OUT/lbx-snapper-version.txt" 2>&1 || true
        observe phase "$p" path-present "lbx:standin:installed"
    fi
    if [ "$mode" = stall ]; then
        install -m 0755 "$LIB/snapperd_stall_watch.sh" "$LBX_D/snapperd-stall-watch" ||
            infra "cannot install the watcher"
        systemd-run --unit=pezate-scenario-snapperd-stall --collect \
            /bin/sh "$LBX_D/snapperd-stall-watch" > "$OUT/lbx-watch-start.txt" 2>&1 ||
            infra "cannot start the watcher"
        observe phase "$p" path-present "lbx:watch:started"
    fi
    record_phase "$p" "$(plan_state)"
}

phase_lbx_after() {
    p=after_lbx_after
    mode=$(lbx_mode)
    if [ "$mode" = stall ]; then
        systemctl stop pezate-scenario-snapperd-stall.service > /dev/null 2>&1 || true
        for s in $(pidof snapperd || true); do
            kill -CONT "$s" 2> /dev/null || true
        done
        cp /var/tmp/pezate-scenario-stall.log "$OUT/lbx-watch.log" 2> /dev/null || true
    fi
    lbx_list "$OUT/lbx-after-list.csv"
    rm -f "$OUT/lbx-result.json"
    for f in /var/lib/pezate-exec/rollback/*"$PLAN_ID"*; do
        [ -f "$f" ] || continue
        cp "$f" "$OUT/lbx-result.json" 2> /dev/null || true
    done
    journalctl -u "pezate-rollback@$PLAN_ID.service" --no-pager -o cat \
        > "$OUT/lbx-helper-journal.txt" 2>&1 || true
    lbx_default > "$OUT/lbx-after-default.txt" || true
    # The read-only flag of every snapshot in the list after.
    : > "$OUT/lbx-ro.txt"
    for n in $(sed -n 's/^\([0-9][0-9]*\),.*/\1/p' "$OUT/lbx-after-list.csv"); do
        [ "$n" != 0 ] || continue
        ro=unread
        if b=$(btrfs_bin); then
            ro=$("$b" property get -ts "/.snapshots/$n/snapshot" ro 2> /dev/null |
                sed -n 's/^ro=\(true\|false\)$/\1/p')
        fi
        printf '%s %s\n' "$n" "${ro:-unread}" >> "$OUT/lbx-ro.txt"
    done
    l0=$(cat "$OUT/lbx-before-snapper-log-lines.txt" 2> /dev/null || echo 0)
    tail -n "+$((l0 + 1))" /var/log/snapper.log > "$OUT/lbx-snapper-log-new.txt" 2> /dev/null || true
    cp /var/log/pezate-exec/audit.jsonl "$OUT/lbx-exec-audit.jsonl" 2> /dev/null || true
    pezate status > "$OUT/lbx-status.txt" 2>&1 || true
    pezate status --json > "$OUT/lbx-status.json" 2>&1 || true
    pezate status "$PLAN_ID" > "$OUT/lbx-plan-status.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/lbx-plan-status.json" 2>&1 || true
    lbx_list "$OUT/lbx-after-status-list.csv"
    systemctl restart pezated-exec.service > "$OUT/lbx-exec-restart.txt" 2>&1 || true
    sleep 15
    pezate status "$PLAN_ID" > "$OUT/lbx-plan-status-2.txt" 2>&1 || true
    lbx_list "$OUT/lbx-after-restart-list.csv"
    python3 -I "$LIB/left_behind_marks.py" "$OUT" > "$OUT/lbx-marks.txt" ||
        infra "cannot read the left-behind facts"
    while IFS= read -r k; do
        [ -z "$k" ] || observe phase "$p" path-present "$k"
    done < "$OUT/lbx-marks.txt"
    copy_logs
    record_phase "$p" "$(plan_state)"
}
