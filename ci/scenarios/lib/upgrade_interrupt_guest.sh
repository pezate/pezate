# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, blocked, conf, conf_opt, record_phase, plan_field,
# installed_version, install_from_signed_repo, exec_answer_wait,
# mark_audit, copy_logs, $OUT, $BASE, $PLAN_ID).
#
# An upgrade of pezate while a plan of the older pezate is in the
# middle (r03). The older package (run-scenario --old-dist) writes the
# executor's state as version 18, before the Level-A and Level-B rename;
# the newer one reads version 19. What the newer executor does at its
# first start (pezated-exec audit.rs and server.rs, pezate-exec
# renamed.rs and lib.rs Executor::restore):
#   - a procedure whose saved fields (not the procedure itself) carry a
#     word of before the rename, such as the auditor's outcome
#     no_script_steps, is set aside: one that already ran keeps its
#     state, its auditor's result and approval records (auditor,
#     issued, stage1, stage2) are dropped, and state_upgraded says
#     set_aside_reason plan_words_renamed, set_aside_count 1 and
#     set_aside_invalidated_count 0;
#   - then the restore: a procedure saved as running is rolled back
#     (failure interrupted), from its snapshot, which needs no approval
#     record; one saved as rolling_back is never rolled back again (the
#     helper may have switched already): it becomes needs_attention with
#     reason rollback_interrupted and the executor pauses.
#
# Phase upgrade-interrupt (after approve). UPGRADE_INTERRUPT_AT says
# where the older executor is stopped:
#   rolling_back  a test-only drop-in makes the root rollback helper
#                 (pezate-rollback@.service) sleep in ExecStartPre=, so
#                 the plan stays rolling_back; once the state file says
#                 so, the executor is killed and the helper's start is
#                 stopped before its ExecStart= ran: nothing was switched.
#   running       wait until UPGRADE_INTERRUPT_WAIT_UNIT is activating
#                 (the plan's restart of a unit whose ExecStartPre=
#                 sleeps), and the state file says running.
# Before the kill a test-only drop-in sets Restart=no on the executor,
# so systemd does not start the older one again; the drop-ins are
# removed before the newer package goes in. The kill is SIGKILL to the
# executor's MainPID, as a crash would. Then the newer .deb from dist/
# is installed through the signed repository (the package scripts never
# start or restart the executor on an upgrade), and the executor is
# started by hand.
#
# Markers:
#   before_kill (state: the plan's state in the state file)
#     old-state:v=<n>               the daemon state's version
#     old-state:auditor-outcome=<w> the auditor's outcome saved (none)
#     old-state:stage1=present|null the stage-1 approval record
#     old-state:busy=<word>         the busy marker beside the state
#   after_kill
#     exec:killed                   the main process is gone
#     exec:not-restarted            still not active 5 s later
#     rollback-helper:stopped-before-exec  (rolling_back) its ExecStart=
#                                   never ran
#     default:unchanged-at-kill     the default subvolume is the one
#                                   before the plan rolled back
#   after_upgrade
#     exec:not-started-by-upgrade   the package scripts left it stopped
#   after_restart (record_phase, plus)
#     unit-active pezated-exec.service
#     state-upgraded:from=<n>, :set-aside-reason=<w>,
#     :set-aside-count=<n>, :set-aside-invalidated-count=<n>,
#     :hand-offs-dropped-count=<n>, :reset-count=<n>,
#     :set-aside:<plan id>          from the state_upgraded event
#     new-state:v=<n>, new-state:auditor=null|present,
#     new-state:stage1=null|present, new-state:old-word-left|
#     new-state:no-old-word         the plan's entry after the start
#     event:<kind>                  (mark_audit)
#
# With UPGRADE_INTERRUPT_AT=running the newer executor rolls the plan
# back and it waits for the reboot (run exits 10). The snapshot of step 0
# predates the upgrade, so the reboot brings back the older pezate in
# /usr, while the executor's state and audit log, outside the snapshot,
# stay as the newer one wrote them (state version 19). The older
# executor then waits, state_from_newer_version (pezated-exec server.rs
# of the older package): it opens neither the state nor the audit log
# and writes nothing, its status has that warning and no procedures, so
# the older CLI cannot show the plan. That is the safe side, and a
# limit: nothing is approved or applied until pezate is updated again.
# after-reboot (ui_after_reboot) records, in after_reboot:
#   pezate-version:old|new|other  the installed pezate, against the
#                                 versions of upgrade-interrupt
#   exec-journal:state_from_newer_version, exec-journal:state-v=<n>,
#   exec-journal:supported-v=<n>, exec-journal:update-again-text
#                                 the older executor's line in this
#                                 boot's journal
#   reboot-state:v=<n>, reboot-state:state=<s>  the state file
#   status-warning:<code>         pezate status --json (status.json)
#   status-text:warning-state-from-newer-version,
#   status-text:update-again-sentence  its fixed Warning: line in
#                                 pezate status
#   old-cli-plan-status:exit=<n>  pezate status <plan id> (a fact)
#   old-exec:state-unchanged|state-changed,
#   old-exec:audit-unchanged|audit-changed  the state file and the
#                                 audit log over about 10 s of the wait
# reupgrade (after after-reboot) installs the newer .deb from dist/
# again through the signed repository and restarts the executor:
#   before_reupgrade: pezate-version:<w>, old-exec:state-unchanged|
#     state-changed, old-exec:audit-unchanged|audit-changed (against
#     after_reboot)
#   after_reupgrade (record_phase, plus): pezate-version:<w>,
#     exec:not-restarted-by-reupgrade, unit-active pezated-exec.service,
#     reupgrade-state:v=<n>, reupgrade-state:state=<s>,
#     new-exec-journal:state_from_newer_version (the started executor's
#     journal lines have it), status-warning:<code>, event:<kind>

# The plan's entry in the executor's state file, one field per line:
# v=<n>, state=<s>, auditor-outcome=<w>, stage1=<present|null>,
# auditor=<present|null>, old-word=<yes|no>.
ui_state_facts() {
    python3 -I - /var/lib/pezate-exec/state.json "$PLAN_ID" <<'PY' 2>/dev/null || true
import json, re, sys
safe = re.compile(r"[A-Za-z0-9_.-]+")
OLD = ("no_script_steps", "script_steps_", "l3-canon/1", "l3-effects/1",
       "too_many_script_steps", "bad_script_step", "auto_script_step",
       "l3_disabled", "step_not_l3", "unit_action_not_in_l2")
def w(x):
    x = str(x)
    return x if safe.fullmatch(x) else "unsafe"
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    sys.exit(0)
print("v=" + w(d.get("v")))
ex = d.get("exec")
try:
    ex = json.loads(ex) if isinstance(ex, str) else ex
except ValueError:
    ex = None
for p in (ex or {}).get("plans") or []:
    if not isinstance(p, dict):
        continue
    if (p.get("proc") or {}).get("plan_id") != sys.argv[2]:
        continue
    print("state=" + w(p.get("state")))
    a = p.get("auditor")
    o = a.get("outcome") if isinstance(a, dict) else None
    print("auditor-outcome=" + (w(o) if o is not None else "none"))
    print("auditor=" + ("null" if a is None else "present"))
    print("stage1=" + ("null" if p.get("stage1") is None else "present"))
    rest = json.dumps({k: v for k, v in p.items() if k != "proc"})
    print("old-word=" + ("yes" if any(s in rest for s in OLD) else "no"))
    break
PY
}

# ui_fact <name>: one field of ui_state_facts, or empty.
ui_fact() {
    ui_state_facts | sed -n "s/^$1=//p" | head -n 1
}

ui_dropin_exec=/run/systemd/system/pezated-exec.service.d/50-scenario-no-restart.conf
ui_dropin_rb=/run/systemd/system/pezate-rollback@.service.d/50-scenario-hold.conf

ui_dropins_remove() {
    rm -f "$ui_dropin_exec" "$ui_dropin_rb"
    rmdir /run/systemd/system/pezated-exec.service.d 2> /dev/null || true
    rmdir /run/systemd/system/pezate-rollback@.service.d 2> /dev/null || true
    systemctl daemon-reload || true
}

ui_default_id() {
    if b=$(btrfs_bin); then
        "$b" subvolume get-default / 2> /dev/null | sed -n 's/^ID \([0-9]*\).*/\1/p'
    fi
}

phase_upgrade_interrupt() {
    at=$(conf UPGRADE_INTERRUPT_AT)
    case $at in rolling_back | running) ;; *) infra "bad UPGRADE_INTERRUPT_AT" ;; esac
    # UPGRADE_INTERRUPT_UPGRADE=no (k43): the same crash, then the same
    # executor is started again, with no package installed in between.
    noup=$(conf_opt UPGRADE_INTERRUPT_UPGRADE)
    [ "$noup" = no ] || [ "$(conf_opt UPGRADE)" = yes ] ||
        infra "upgrade-interrupt needs UPGRADE=yes or UPGRADE_INTERRUPT_UPGRADE=no"
    # Test-only drop-ins, under /run so a reboot forgets them.
    install -d -m 0755 /run/systemd/system/pezated-exec.service.d
    printf '[Service]\nRestart=no\n' > "$ui_dropin_exec"
    if [ "$at" = rolling_back ]; then
        install -d -m 0755 /run/systemd/system/pezate-rollback@.service.d
        printf '[Service]\nExecStartPre=/bin/sleep 600\n' > "$ui_dropin_rb"
    fi
    systemctl daemon-reload || infra "daemon-reload failed"
    def0=$(ui_default_id)
    # Wait for the point to stop at.
    w=0
    if [ "$at" = running ]; then
        su=$(conf UPGRADE_INTERRUPT_WAIT_UNIT)
        until [ "$(systemctl show -p ActiveState --value "$su")" = activating ]; do
            [ "$w" -lt 300 ] || { ui_dropins_remove; infra "the plan's unit step did not start"; }
            sleep 1
            w=$((w + 1))
        done
    fi
    w=0
    while :; do
        s=$(ui_fact state)
        [ "$s" = "$at" ] && break
        case $s in
            done | rolled_back | awaiting_reboot | needs_attention | invalid | rejected | expired)
                ui_dropins_remove
                infra "the plan was $s before it could be stopped $at" ;;
        esac
        [ "$w" -lt 600 ] || { ui_dropins_remove; infra "the plan never became $at (last: ${s:-none})"; }
        sleep 1
        w=$((w + 1))
    done
    rb=pezate-rollback@$PLAN_ID.service
    if [ "$at" = rolling_back ]; then
        # The helper's start job is in ExecStartPre= (the drop-in).
        w=0
        until [ "$(systemctl show -p ActiveState --value "$rb")" = activating ]; do
            [ "$w" -lt 60 ] || { ui_dropins_remove; infra "the rollback helper did not start"; }
            sleep 1
            w=$((w + 1))
        done
    fi
    # Facts of the older state, before the kill.
    ui_state_facts > "$OUT/state-facts-before-kill.txt"
    observe phase before_kill state "$(sed -n 's/^state=//p' "$OUT/state-facts-before-kill.txt")"
    for k in v auditor-outcome stage1; do
        x=$(sed -n "s/^$k=//p" "$OUT/state-facts-before-kill.txt" | head -n 1)
        observe phase before_kill path-present "old-state:$k=${x:-unknown}"
    done
    bw=$(head -c 32 /var/lib/pezate-exec/busy 2> /dev/null | tr -cd 'a-z_ ' | tr ' ' '-' || true)
    observe phase before_kill path-present "old-state:busy=${bw:-none}"
    observe phase before_kill package pezate "$(installed_version pezate)"
    observe phase before_kill package "$(conf TARGET_PACKAGE)" "$(installed_version "$(conf TARGET_PACKAGE)")"
    mark_audit before_kill
    # The crash: SIGKILL to the executor's main process.
    pid0=$(systemctl show -p MainPID --value pezated-exec.service)
    case $pid0 in '' | 0 | *[!0-9]*) ui_dropins_remove; infra "no executor main process to kill" ;; esac
    kill -9 "$pid0" || { ui_dropins_remove; infra "cannot kill the executor"; }
    k=0
    while kill -0 "$pid0" 2> /dev/null && [ "$k" -lt 10 ]; do
        sleep 1
        k=$((k + 1))
    done
    kill -0 "$pid0" 2> /dev/null || observe phase after_kill path-present "exec:killed"
    if [ "$at" = rolling_back ]; then
        # The rest of the crash: the helper's start, still in
        # ExecStartPre=, is stopped before the switch.
        systemctl stop "$rb" > "$OUT/helper-stop.txt" 2>&1 || true
        x=$(systemctl show -p ExecMainStartTimestampMonotonic --value "$rb" 2> /dev/null || true)
        if [ "${x:-0}" = 0 ]; then
            observe phase after_kill path-present "rollback-helper:stopped-before-exec"
        fi
        journalctl -u "$rb" --no-pager -o short-iso > "$OUT/helper-journal-at-kill.txt" 2>&1 || true
    fi
    sleep 5
    if ! systemctl is-active --quiet pezated-exec.service; then
        observe phase after_kill path-present "exec:not-restarted"
    fi
    def1=$(ui_default_id)
    if [ -n "$def0" ] && [ "$def0" = "$def1" ]; then
        observe phase after_kill path-present "default:unchanged-at-kill"
    fi
    systemctl show pezated-exec.service -p ActiveState -p Result -p MainPID \
        > "$OUT/exec-after-kill.txt" 2>&1 || true
    copy_logs
    # Back to the shipped units before the newer package goes in.
    ui_dropins_remove
    systemctl reset-failed pezated-exec.service 2> /dev/null || true
    if [ "$noup" != no ]; then
        set -- "$BASE"/dist/*.deb
        [ -f "$1" ] || blocked "no pezate .deb in dist/"
        nv=$(dpkg-deb -f "$1" Version 2> /dev/null || true)
        ov=$(installed_version pezate)
        if [ -n "$nv" ] && [ -n "$ov" ] && ! dpkg --compare-versions "$nv" gt "$ov"; then
            blocked "dist/ has pezate $nv, not newer than the installed $ov (build the older package first)"
        fi
        # The two versions, for after-reboot and reupgrade (kept across the
        # reboot with the rest of $OUT).
        printf '%s\n' "$ov" > "$OUT/ui-old-version.txt"
        printf '%s\n' "$nv" > "$OUT/ui-new-version.txt"
        install_from_signed_repo "$@"
        observe phase after_upgrade package pezate "$(installed_version pezate)"
        if ! systemctl is-active --quiet pezated-exec.service; then
            observe phase after_upgrade path-present "exec:not-started-by-upgrade"
        fi
    fi
    systemctl start pezated-exec.service || failed "the newer executor did not start"
    exec_answer_wait after_restart
    sleep 5
    copy_logs
    record_phase after_restart "$(plan_field state)"
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_restart unit-active pezated-exec.service
    fi
    mark_audit after_restart
    ui_state_facts > "$OUT/state-facts-after-restart.txt"
    for k in v auditor stage1; do
        x=$(sed -n "s/^$k=//p" "$OUT/state-facts-after-restart.txt" | head -n 1)
        observe phase after_restart path-present "new-state:$k=${x:-unknown}"
    done
    case $(sed -n 's/^old-word=//p' "$OUT/state-facts-after-restart.txt") in
        yes) observe phase after_restart path-present "new-state:old-word-left" ;;
        no) observe phase after_restart path-present "new-state:no-old-word" ;;
    esac
    # What state_upgraded says.
    python3 -I - /var/log/pezate-exec/audit.jsonl "$OUT/plan.json" "$PLAN_ID" <<'PY' > "$OUT/state-upgraded-marks.txt" 2>/dev/null || true
import json, re, sys
safe = re.compile(r"[A-Za-z0-9_.-]+")
try:
    own = json.load(open(sys.argv[2])).get("plan_hash")
except (OSError, ValueError, AttributeError):
    own = None
for raw in open(sys.argv[1], errors="replace"):
    try:
        ev = json.loads(raw)
    except ValueError:
        continue
    if ev.get("event") != "state_upgraded":
        continue
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    for k in ("from", "set_aside_reason", "set_aside_count",
              "set_aside_invalidated_count", "hand_offs_dropped_count",
              "reset_count"):
        if k in d and safe.fullmatch(str(d[k])):
            print("state-upgraded:%s=%s" % (k.replace("_", "-"), d[k]))
    for i in d.get("set_aside") or []:
        if isinstance(i, str) and own and i == own and safe.fullmatch(sys.argv[3]):
            print("state-upgraded:set-aside:" + sys.argv[3])
        elif isinstance(i, str) and safe.fullmatch(i):
            print("state-upgraded:set-aside:other")
PY
    while read -r m; do
        [ -z "$m" ] || observe phase after_restart path-present "$m"
    done < "$OUT/state-upgraded-marks.txt"
    pezate status > "$OUT/status-after-restart.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/status-plan-after-restart.json" 2>&1 || true
    if grep -q 'plan_words_renamed' "$OUT/status-after-restart.txt"; then
        observe phase after_restart path-present "status-text:plan-words-renamed"
    fi
    if grep -q 'rollback_interrupted' "$OUT/status-after-restart.txt"; then
        observe phase after_restart path-present "status-text:rollback-interrupted"
    fi
    if grep -q '^Paused' "$OUT/status-after-restart.txt"; then
        observe phase after_restart path-present "status-text:paused"
    fi
}

# ui_version_mark <phase>: the installed pezate, against the versions
# upgrade-interrupt saw.
ui_version_mark() {
    v=$(installed_version pezate)
    observe phase "$1" package pezate "$v"
    o=$(cat "$OUT/ui-old-version.txt" 2> /dev/null || true)
    n=$(cat "$OUT/ui-new-version.txt" 2> /dev/null || true)
    if [ -n "$v" ] && [ "$v" = "$o" ]; then
        observe phase "$1" path-present "pezate-version:old"
    elif [ -n "$v" ] && [ "$v" = "$n" ]; then
        observe phase "$1" path-present "pezate-version:new"
    else
        observe phase "$1" path-present "pezate-version:other"
    fi
}

# The executor's state file and audit log, by hash.
ui_hashes() {
    for f in /var/lib/pezate-exec/state.json /var/log/pezate-exec/audit.jsonl; do
        sha256sum "$f" 2> /dev/null || echo "missing $f"
    done
}

# ui_same <phase> <before> <after>: old-exec:state-unchanged|changed and
# old-exec:audit-unchanged|changed, line by line of ui_hashes.
ui_same() {
    for i in 1 2; do
        k=state
        [ "$i" = 1 ] || k=audit
        a=$(sed -n "${i}p" "$2")
        b=$(sed -n "${i}p" "$3")
        if [ -n "$a" ] && [ "$a" = "$b" ]; then
            observe phase "$1" path-present "old-exec:$k-unchanged"
        else
            observe phase "$1" path-present "old-exec:$k-changed"
        fi
    done
}

ui_after_reboot() {
    hp=after_reboot
    exec_answer_wait "$hp"
    ui_hashes > "$OUT/ui-hashes-after-reboot-1.txt"
    ui_version_mark "$hp"
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase "$hp" unit-active pezated-exec.service
    fi
    # The older executor's one line (pezated-exec server.rs), at most 30 s.
    j=$OUT/exec-journal-after-reboot.txt
    w=0
    while :; do
        journalctl -u pezated-exec.service -b --no-pager -o cat > "$j" 2>&1 || true
        grep -q '^pezated-exec state_from_newer_version ' "$j" && break
        [ "$w" -lt 30 ] || break
        sleep 1
        w=$((w + 1))
    done
    l=$(grep '^pezated-exec state_from_newer_version ' "$j" | head -n 1 || true)
    if [ -n "$l" ]; then
        observe phase "$hp" path-present "exec-journal:state_from_newer_version"
        x=$(printf '%s\n' "$l" | sed -n 's/.* state_v=\([0-9]*\) .*/\1/p')
        observe phase "$hp" path-present "exec-journal:state-v=${x:-unknown}"
        x=$(printf '%s\n' "$l" | sed -n 's/.* supported_v=\([0-9]*\):.*/\1/p')
        observe phase "$hp" path-present "exec-journal:supported-v=${x:-unknown}"
        if printf '%s\n' "$l" | grep -qF ": the executor's state was written by a newer pezate; update pezate again (see pezate status); nothing is approved or applied until then"; then
            observe phase "$hp" path-present "exec-journal:update-again-text"
        fi
    fi
    ui_state_facts > "$OUT/state-facts-after-reboot.txt"
    for k in v state; do
        x=$(sed -n "s/^$k=//p" "$OUT/state-facts-after-reboot.txt" | head -n 1)
        observe phase "$hp" path-present "reboot-state:$k=${x:-unknown}"
    done
    # The older CLI: status with no plan id, as text and as JSON
    # (status.json, for status_warnings_contain).
    pezate status > "$OUT/status-after-reboot.txt" 2>&1 || true
    if grep -q '^Warning: state_from_newer_version: ' "$OUT/status-after-reboot.txt"; then
        observe phase "$hp" path-present "status-text:warning-state-from-newer-version"
    fi
    if grep -qxF "Warning: state_from_newer_version: pezate's state was written by a newer pezate; this one is older, probably because an update of pezate was rolled back. Update pezate again to the newer version; nothing is approved or applied until then." "$OUT/status-after-reboot.txt"; then
        observe phase "$hp" path-present "status-text:update-again-sentence"
    fi
    record_status_warnings "$hp" status.json
    # The plan through the older CLI: kept as a fact, not judged.
    rc=0
    pezate status "$PLAN_ID" > "$OUT/status-plan-after-reboot.txt" 2>&1 || rc=$?
    observe phase "$hp" path-present "old-cli-plan-status:exit=$rc"
    pezate status "$PLAN_ID" --json > "$OUT/status-plan-after-reboot.json" 2>&1 || true
    sleep 10
    ui_hashes > "$OUT/ui-hashes-after-reboot-2.txt"
    ui_same "$hp" "$OUT/ui-hashes-after-reboot-1.txt" "$OUT/ui-hashes-after-reboot-2.txt"
    record_phase "$hp" ""
}

# reupgrade: the way out, pezate updated again to the newer package.
phase_reupgrade() {
    ui_version_mark before_reupgrade
    ui_hashes > "$OUT/ui-hashes-before-reupgrade.txt"
    ui_same before_reupgrade "$OUT/ui-hashes-after-reboot-2.txt" "$OUT/ui-hashes-before-reupgrade.txt"
    observe phase before_reupgrade package "$(conf TARGET_PACKAGE)" "$(installed_version "$(conf TARGET_PACKAGE)")"
    pid0=$(systemctl show -p MainPID --value pezated-exec.service)
    set -- "$BASE"/dist/*.deb
    [ -f "$1" ] || blocked "no pezate .deb in dist/"
    install_from_signed_repo "$@"
    ui_version_mark after_reupgrade
    pid1=$(systemctl show -p MainPID --value pezated-exec.service)
    if [ "${pid0:-0}" != 0 ] && [ "$pid0" = "$pid1" ]; then
        observe phase after_reupgrade path-present "exec:not-restarted-by-reupgrade"
    fi
    systemctl restart pezated-exec.service || failed "the newer executor did not start again"
    exec_answer_wait after_reupgrade
    sleep 5
    record_phase after_reupgrade "$(plan_state)"
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_reupgrade unit-active pezated-exec.service
    fi
    mark_audit after_reupgrade
    ui_state_facts > "$OUT/state-facts-after-reupgrade.txt"
    for k in v state; do
        x=$(sed -n "s/^$k=//p" "$OUT/state-facts-after-reupgrade.txt" | head -n 1)
        observe phase after_reupgrade path-present "reupgrade-state:$k=${x:-unknown}"
    done
    inv=$(systemctl show -p InvocationID --value pezated-exec.service)
    case $inv in '' | *[!0-9a-f]*) inv="" ;; esac
    if [ -n "$inv" ]; then
        journalctl "_SYSTEMD_INVOCATION_ID=$inv" --no-pager -o cat \
            > "$OUT/exec-journal-after-reupgrade.txt" 2>&1 || true
        if grep -q 'state_from_newer_version' "$OUT/exec-journal-after-reupgrade.txt"; then
            observe phase after_reupgrade path-present "new-exec-journal:state_from_newer_version"
        fi
    fi
    pezate status > "$OUT/status-after-reupgrade.txt" 2>&1 || true
    record_status_warnings after_reupgrade status-after-reupgrade.json
    pezate status "$PLAN_ID" > "$OUT/status-plan-after-reupgrade.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/status-plan-after-reupgrade.json" 2>&1 || true
    copy_logs
}
