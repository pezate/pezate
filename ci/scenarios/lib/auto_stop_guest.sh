# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, plan_field, exec_audit_lines; ap_* and $AP_WORK of
# lib/auto_policy_guest.sh; ag_* and $AG_* of lib/auto_gate_guest.sh;
# lib/secrepo_guest.sh). Inside a disposable test VM only.
#
# x03, x04: two ways automatic approval stops that no other case reaches,
# each on the synthetic security pocket of lib/secrepo_guest.sh with the
# signed policy of auto-setup (pezate(1) AUTOMATIC APPROVAL, "Stopping
# and resuming"):
#   - auto_unfinished_at_start: at its start the executor finds an
#     automatically approved procedure that began to apply
#     (auto_apply_started) and has no end it can trust, and the state it
#     restored does not hold it as running or verifying. It logs
#     auto_stopped with that code and queues the notification
#     auto_approval_off (codes auto_stopped, auto_unfinished_at_start);
#   - audit_chain_restarted: a submit carries another genesis value of
#     the planner's audit chain than the executor remembers (the
#     planner's log and genesis file were removed, so its next run began
#     a new chain). The event itself stops automatic approval (no
#     auto_stopped line) and the notification auto_approval_off follows
#     (codes auto_stopped, audit_chain_restarted); status warns
#     planner_chain_restarted.
# In both, pezate status gives code auto_stopped with stop_reason the
# reason (JSON and text), every later plan waits for a person, a restart
# does not lift the stop, and only a new signed policy (another
# policy_id, issued after the stop) lifts it (auto_resumed).
#
# Phases (after prepare and auto-setup):
#   as-unfinished (x03): one plan approved automatically and applied to
#     done, with a copy of the executor's state file taken before the
#     plan (the executor stopped, as root). Then, the executor stopped
#     again, the copy is put back, as a restore of the state from a
#     backup would, and the executor started: the log is ahead of that
#     state (state_behind_log), and the plan it holds no end for stops
#     automatic approval.
#   as-chain (x04): one plan approved automatically and applied to done
#     (its submit gives the executor the planner's genesis). Then the
#     planner's audit log and genesis file are moved aside as root (kept,
#     as pezate(1) advises), and the next plan's submit carries the new
#     chain's genesis.
#
# Markers in after_as_unfinished / after_as_chain (besides those of
# lib/secrepo_guest.sh, lib/auto_gate_guest.sh and ap_status):
#   good:...                 the first plan (ag_audit_marks, ag_plan_marks)
#   good-done:...            status once it is done (ap_status)
#   kept:...                 x03, status after the state copy was taken
#   state:kept, state:put-back, state:owner-mode=same|changed   x03
#   start:...                x03, the audit lines of the start with the old
#                            state, for the first plan (ag_audit_marks:
#                            start:stopped=<code>, start:notify:...)
#   old-state:..., old-state-2:...   x03, status after each such start
#   planner:moved-aside, planner:genesis=new|same|missing     x04
#   chain:...                x04, the second plan from its submit on
#                            (ag_audit_marks, ag_plan_marks)
#   chain:restarted-events=<n>   audit_chain_restarted lines in the log
#   chain-stopped:..., chain-restart:...  x04, status before and after a
#                            restart
#   wait:...                 x03, the plan made while stopped
#   lift:..., lift-restart:...   status with a new policy, and after a
#                            restart
#   inv:dpkg-audit=clean|dirty, inv:<name>=<dpkg status, spaces as ->,
#   inv:<name>:version=<v>, inv:audit-verify=ok|<consistency>-exit-<n>
#   audit:...                ap_audit over the whole log
#   as-unfinished:done, as-chain:done

AS_STATE=/var/lib/pezate-exec/state.json
AS_PLANNER=/var/lib/pezate

# Keys, packages and the good repository only.
as_build() {
    ag_ai_key
    secrepo_init "$AG_P"
    rm -rf "$AG_W"
    ag_lists_aside
    install -d -m 0700 "$AG_W"
    secrepo_keys_begin
    secrepo_key main
    secrepo_deb pzt-sec-demo 1.0-1 native old
    AG_OLD_DEMO=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-all 1.0-1 all old
    AG_OLD_ALL=$SECREPO_DEB
    secrepo_deb pzt-sec-demo "$AG_TO" native good
    AG_NEW_DEMO=$SECREPO_DEB
    secrepo_deb pzt-sec-demo-all "$AG_TO" all good
    AG_NEW_ALL=$SECREPO_DEB
    AG_OLD_DATA=
    secrepo_build good main "$AG_OLD_DEMO" "$AG_NEW_DEMO" "$AG_OLD_ALL" "$AG_NEW_ALL"
    secrepo_keys_end
}

# as_good: pzt-sec-demo planned from the good repository, approved
# automatically and applied; waits until it ends. GOOD_HASH is set.
as_good() {
    AG_HASH=-
    GOOD_HASH=-
    ag_plan good pzt-sec-demo CVE-2026-19801 || return 0
    AG_HASH=$(ag_hash)
    GOOD_HASH=$AG_HASH
    GOOD_ID=$PLAN_ID
    ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
    ag_wait_state 900 done rolled_back awaiting_reboot needs_attention failed invalid pending
    sleep 2
    ag_audit_marks good
    ag_plan_marks good pzt-sec-demo
    ap_status "$AG_P" good-done
}

# as_inv: no package left half done, and the executor's audit log checks.
as_inv() {
    rc=0
    dpkg --audit > "$OUT/as-dpkg-audit.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$OUT/as-dpkg-audit.txt" ]; then
        ag_mark inv:dpkg-audit=clean
    else
        ag_mark inv:dpkg-audit=dirty
    fi
    for n in pzt-sec-demo pzt-sec-demo-all; do
        s=$(dpkg-query -W -f '${Status}' "$n" 2> /dev/null | tr ' ' '-' || true)
        ag_mark "inv:$n=${s:-none}"
        v=$(installed_version "$n")
        ag_mark "inv:$n:version=${v:-none}"
    done
    vrc=0
    pezate audit --json > "$OUT/as-audit.json" 2> "$OUT/as-audit.err" || vrc=$?
    c=$(python3 -I -c '
import json, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
i = t.find("{")
try:
    v = json.loads(t[i:]) if i >= 0 else {}
    c = v.get("verification", {}).get("consistency")
except (ValueError, AttributeError):
    c = None
print(c if isinstance(c, str) and c.isalpha() else "unreadable")' "$OUT/as-audit.json" 2> /dev/null) || c=unreadable
    if [ "$vrc" = 0 ] && [ "$c" = ok ]; then
        ag_mark inv:audit-verify=ok
    else
        ag_mark "inv:audit-verify=$c-exit-$vrc"
    fi
}

# as_lift: a new policy (another id, issued after the stop), then a
# restart.
as_lift() {
    sleep 2
    ap_make lift
    ap_sign lift "$AP_WORK/signer"
    ap_install lift
    ap_wait "$AG_P" lift
    ap_restart "$AG_P" lift-restart
}

as_end() {
    ag_overlay_off good
    as_inv
    ap_audit "$AG_P"
    ag_cleanup
    trap - EXIT
    rm -rf "$AP_WORK"
    ag_mark "$1:done"
    copy_logs
}

phase_as_unfinished() {
    AG_P=after_as_unfinished
    observe phase $AG_P state checked
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ag_fetch_stop
    trap 'ag_cleanup' EXIT
    as_build
    ag_begin good pzt-sec-demo ag_src_good
    # The state as it is before any plan, kept by root.
    ap_stop_exec
    [ -f "$AS_STATE" ] || infra "the executor has no state"
    stat -c '%U:%G %a' "$AS_STATE" > "$AP_WORK/state-stat"
    cp -p "$AS_STATE" "$AP_WORK/state-before.json" || infra "cannot copy the state file"
    ag_mark state:kept
    ap_restart $AG_P kept
    as_good
    if [ "$GOOD_HASH" != - ] && [ "$(plan_field state)" = done ]; then
        # The copy put back while the executor is stopped, then a start.
        ap_stop_exec
        cp -p "$AP_WORK/state-before.json" "$AP_WORK/state-put.json" || infra "cannot copy the kept state"
        mv -f "$AP_WORK/state-put.json" "$AS_STATE" || infra "cannot put the kept state back"
        ag_mark state:put-back
        if [ "$(stat -c '%U:%G %a' "$AS_STATE")" = "$(cat "$AP_WORK/state-stat")" ]; then
            ag_mark state:owner-mode=same
        else
            ag_mark state:owner-mode=changed
        fi
        AG_AUDIT0=$(exec_audit_lines)
        ap_restart $AG_P old-state
        sleep 2
        AG_HASH=$GOOD_HASH
        ag_audit_marks start
        ap_restart $AG_P old-state-2
        # A plan made now waits for a person.
        dpkg -i "$AG_OLD_ALL" >> "$OUT/ag-dpkg.txt" 2>&1 || infra "cannot install pzt-sec-demo-all 1.0-1"
        if ag_plan wait pzt-sec-demo-all CVE-2026-19802; then
            AG_HASH=$(ag_hash)
            ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
            sleep 2
            ag_audit_marks wait
            ag_plan_marks wait pzt-sec-demo-all
            as_lift
            ag_reject wait
        fi
    fi
    as_end as-unfinished
}

phase_as_chain() {
    AG_P=after_as_chain
    observe phase $AG_P state checked
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    ag_fetch_stop
    trap 'ag_cleanup' EXIT
    as_build
    ag_begin good pzt-sec-demo ag_src_good
    as_good
    if [ "$GOOD_HASH" != - ] && [ "$(plan_field state)" = done ]; then
        # The planner's log and genesis file moved aside (kept), as root,
        # between two planner runs.
        [ -f "$AS_PLANNER/audit.jsonl" ] && [ -f "$AS_PLANNER/audit.genesis" ] ||
            infra "the planner has no audit log and genesis file"
        install -d -m 0700 "$AP_WORK/planner-old"
        mv "$AS_PLANNER/audit.jsonl" "$AS_PLANNER/audit.genesis" "$AP_WORK/planner-old/" ||
            infra "cannot move the planner's audit log aside"
        ag_mark planner:moved-aside
        dpkg -i "$AG_OLD_ALL" >> "$OUT/ag-dpkg.txt" 2>&1 || infra "cannot install pzt-sec-demo-all 1.0-1"
        if ag_plan chain pzt-sec-demo-all CVE-2026-19802; then
            if [ ! -f "$AS_PLANNER/audit.genesis" ]; then
                ag_mark planner:genesis=missing
            elif cmp -s "$AS_PLANNER/audit.genesis" "$AP_WORK/planner-old/audit.genesis"; then
                ag_mark planner:genesis=same
            else
                ag_mark planner:genesis=new
            fi
            AG_HASH=$(ag_hash)
            ag_wait_event auto_not_eligible,auto_approved 300 > /dev/null
            sleep 2
            ag_audit_marks chain
            ag_plan_marks chain pzt-sec-demo-all
            n=$(grep -c '"event":"audit_chain_restarted"' "$AG_LOG" || true)
            ag_mark "chain:restarted-events=${n:-0}"
            ap_status $AG_P chain-stopped
            ap_restart $AG_P chain-restart
            as_lift
            ag_reject chain
        fi
    fi
    as_end as-chain
}
