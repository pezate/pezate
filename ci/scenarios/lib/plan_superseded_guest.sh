# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf, fill, json_field, run_planner, plan_audit_lines,
# exec_audit_lines, plan_state, record_phase, copy_logs, phase_approve,
# phase_run, $OUT, $CASE, $LIB, $PLAN_ID, $PLAN_UNIT and
# $HOST_ID_FILE).
#
# A newer procedure for the same package (k62, k63). What the executor
# does (pezate-exec lib.rs submit_from and replaced_by, man pezate(1)
# "superseded"): a procedure accepted to approve replaces each waiting
# (pending) procedure that names one of its packages; the replaced one
# is superseded and every request about it is refused with
# plan_superseded. One that carries an approval is kept, and the newer
# one is refused with package_in_approved_plan; the planner then ends
# with exit 0 and its fixed line (pezated-plan deliver.rs
# OLDER_PLAN_KEPT). The executor decides from its own list: the
# recorded answers name no older procedure.
#
# Each plan is made the way k28 does it (lib/plan_big_feed_guest.sh
# pb_request): the planner writes the request for a plan id, the case's
# answer template is filled in under the request's key in a directory
# of its own, and the planner runs again with that directory, the same
# time and the plan id. No collector run in between (the fetch timer is
# stopped first, as in k28).
#
# Phases:
#   sup-submit (k62, after prepare, instead of plan): three plans,
#     each followed by the states of all of them:
#       1 SUP_ID1 from answer-a.tmpl.json   (scenario-synth-a)
#       2 SUP_ID2 from answer-b.tmpl.json   (scenario-synth-b only)
#       3 SUP_ID3 from answer.tmpl.json  (both)
#     Markers in after_sup_submit: sup_submit's for the steps 1, 2, 3,
#     and sup:after-<step>:<facts of `status`> (plan_superseded_facts.py)
#   sup-old (k62): what a person sees of and can do with the replaced
#     plans, in after_sup_old:
#       pezate status (text and --json), pezate status <id> for each,
#       pezate list (text and --json): sup:status:*, sup:text:*,
#       sup:text-<n>:*, sup:list:*
#       pezate show <id> of plans 1 and 2 and pezate approve <id> of plan
#       1 (signed on a terminal, as phase_approve does):
#       sup:show-<n>:exit=<rc>, sup:show-<n>:refused:<code>,
#       sup:show-<n>:detail-names-newer (the refusal's detail is the
#       fixed sentence naming SUP_ID3), sup:approve-1:exit=<rc>,
#       sup:approve-1:refused:<code>, sup:approve-1:detail-names-newer,
#       sup:approve-1:asked-passphrase (the key's passphrase was asked)
#       then the executor is restarted (it reads its saved state again)
#       and the status read once more: sup:restart:*
#   sup-new (k62): plan 3 approved and run as phase_approve and
#     phase_run do (after_approve, after_run), then in after_sup_new:
#     sup:status-end:*, sup:list-end:* and sup:whole:* (the whole
#     executor audit log, plan_superseded_facts.py whole)
#   sup-kept (k63, after plan, pause and approve: plan 1 is approved
#     and waits): the state before, plan 2 (SUP_ID2, the same answer as
#     plan 1, answer.tmpl.json) submitted, the state after, in
#     after_sup_kept: sup_submit's for step 2, sup:before:*, sup:after:*,
#     sup:plans-unchanged | sup:plans-changed (the plan ids and states
#     of status --json), sup:state-file=same | changed (sha256 of the
#     executor's state.json, recorded), sup:status-2:exit=<rc>,
#     sup:status-2:no-such-procedure (pezate status SUP_ID2: no such plan)
#   sup-end (k63, after run): sup:status-end:*, sup:whole:*, in
#     after_sup_end
#
# sup_submit <step> <plan id> <template>, markers sup:<step>:...:
#   planner-rc=<n>        systemctl start of the planner unit (oneshot:
#                         0 when the planner exited 0)
#   result=<Result>, exit=<ExecMainStatus>   of that run
#   plan-audit:plan_submitted | plan-audit:submit_failed:<executor_code>
#   exec:plan_accepted | exec:plan_refused:<code>
#   exec:superseded:from=<s>:overlap=<n>:was_shown=<b>   each replaced
#   journal:older-plan-kept=<code>   the planner's fixed line for that
#                         code (OLDER_PLAN_KEPT) in its journal since
#                         the run started
#   journal:unknown-refusal   a "refused" line that is none of them

SUP_PHASE=after_sup
SUP_ID1=pp-20261122-0001
SUP_ID2=pp-20261122-0002
SUP_ID3=pp-20261122-0003
SUP_WORK=/var/lib/pezate/scenario-sup

sup_mark() { observe phase "$SUP_PHASE" path-present "$1"; }

# sup_marks <file>: each line of <file> as a marker.
sup_marks() {
    while IFS= read -r smk; do
        [ -z "$smk" ] || sup_mark "$smk"
    done < "$1"
}

# sup_facts <name> <mode> <args>...: plan_superseded_facts.py, its
# markers kept in out/sup-<name>-marks.txt and observed.
sup_facts() {
    sfn=$1
    shift
    python3 -I "$LIB/plan_superseded_facts.py" "$@" > "$OUT/sup-$sfn-marks.txt" ||
        infra "plan_superseded_facts.py $1 failed"
    sup_marks "$OUT/sup-$sfn-marks.txt"
}

# sup_status <prefix>: pezate status --json, as facts.
sup_status() {
    pezate status --json > "$OUT/sup-$1-status.json" 2> "$OUT/sup-$1-status.err" || true
    sup_facts "$1" status "sup:$1" "$OUT/sup-$1-status.json"
}

# sup_list <prefix>: pezate list, text and --json.
sup_list() {
    pezate list > "$OUT/sup-$1-list.txt" 2>&1 || true
    pezate list --json > "$OUT/sup-$1-list.json" 2> "$OUT/sup-$1-list.err" || true
    sup_facts "$1-list" list "sup:$1" "$OUT/sup-$1-list.txt" "$OUT/sup-$1-list.json"
}

# The fixed lines of the planner when the executor keeps an older plan
# (pezated-plan deliver.rs OLDER_PLAN_KEPT), by code.
sup_kept_line() {
    case $1 in
        package_in_approved_plan)
            echo "The plan was not submitted: the executor already has an approved plan for the same packages (package_in_approved_plan). This is not an error; a later planner run offers it again." ;;
        package_in_reviewed_plan)
            echo "The plan was not submitted: a plan for the same packages is being reviewed (package_in_reviewed_plan). This is not an error; a later planner run offers it again." ;;
        too_many_superseded)
            echo "The plan was not submitted: plans for the same packages were replaced too often, so the executor keeps the older one (too_many_superseded). This is not an error; a later planner run offers it again." ;;
    esac
}

sup_submit() {
    st=$1
    sid=$2
    tmpl=$CASE/$3
    [ -f "$tmpl" ] || infra "sup: the case has no $3"
    sd=$SUP_WORK/$st
    rm -rf "$sd"
    install -d -m 0750 -o pezate -g pezate "$SUP_WORK" "$sd" "$sd/rec"
    sreq=$sd/request.json
    PLAN_STEP=sup-$st-request
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$sreq" "PEZATE_PLAN_PLAN_ID=$sid" ||
        infra "sup: --write-request failed ($st)"
    cp "$sreq" "$OUT/sup-request-$st.json"
    NOW=$(json_field "$sreq" created_at)
    INVENTORY_HASH=$(json_field "$sreq" inventory_hash)
    key=$(json_field "$sreq" request_key)
    case $key in *[!0-9a-f]* | '') infra "sup: bad request_key" ;; esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    ssaved=$PLAN_ID
    PLAN_ID=$sid
    fill "$tmpl" "$sd/rec/$key.json"
    PLAN_ID=$ssaved
    chown pezate:pezate "$sd/rec/$key.json"
    cp "$sd/rec/$key.json" "$OUT/sup-recording-$st.json"

    PLAN_STEP=sup-$st-submit
    pa=$(plan_audit_lines)
    ea=$(exec_audit_lines)
    t0=$(date +%s)
    systemctl reset-failed "$PLAN_UNIT" 2>/dev/null || true
    src=0
    run_planner "PEZATE_PLAN_RECORDINGS=$sd/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$sid" || src=$?
    sup_mark "sup:$st:planner-rc=$src"
    sr=$(systemctl show -p Result --value "$PLAN_UNIT" 2>/dev/null || true)
    sx=$(systemctl show -p ExecMainStatus --value "$PLAN_UNIT" 2>/dev/null || true)
    case $sr in '' | *[!a-z0-9-]*) sr=other ;; esac
    case $sx in '' | *[!0-9]*) sx=other ;; esac
    sup_mark "sup:$st:result=$sr"
    sup_mark "sup:$st:exit=$sx"
    sup_facts "submit-$st" submit "sup:$st" /var/lib/pezate/audit.jsonl "$pa" \
        /var/log/pezate-exec/audit.jsonl "$ea"
    journalctl -u "$PLAN_UNIT" --no-pager -o cat --since "@$t0" \
        > "$OUT/sup-planner-$st.txt" 2>&1 || true
    for sc in package_in_approved_plan package_in_reviewed_plan too_many_superseded; do
        if grep -qF "$(sup_kept_line "$sc")" "$OUT/sup-planner-$st.txt"; then
            sup_mark "sup:$st:journal:older-plan-kept=$sc"
        fi
    done
    copy_logs
}

# sup_refused <file>: the executor's code of a refusal in the CLI's
# output ("executor refused: <code> (<detail>)"), or none.
sup_refused() {
    srf=$(sed -n 's/.*executor refused: \([a-z0-9_]*\) .*/\1/p' "$1" | head -n 1)
    echo "${srf:-none}"
}

# The refusal's detail for a plan replaced by SUP_ID3 (pezate-ipc lib.rs
# PLAN_SUPERSEDED_DETAIL).
sup_detail() {
    echo "This procedure was replaced by $SUP_ID3 before it was approved; nothing was applied. Review the new one with pezate show $SUP_ID3."
}

phase_sup_submit() {
    SUP_PHASE=after_sup_submit
    systemctl stop pezate-fetch.timer pezate-fetch.service 2>/dev/null || true
    sup_submit 1 "$SUP_ID1" answer-a.tmpl.json
    sup_status after-1
    sup_submit 2 "$SUP_ID2" answer-b.tmpl.json
    sup_status after-2
    sup_submit 3 "$SUP_ID3" answer.tmpl.json
    sup_status after-3
    observe phase "$SUP_PHASE" state checked
}

phase_sup_old() {
    SUP_PHASE=after_sup_old
    sup_status status
    pezate status > "$OUT/sup-status.txt" 2>&1 || true
    sup_facts text status-text "sup:text" "$OUT/sup-status.txt"
    son=0
    for i in "$SUP_ID1" "$SUP_ID2" "$SUP_ID3"; do
        son=$((son + 1))
        pezate status "$i" > "$OUT/sup-status-$son.txt" 2>&1 || true
        sup_facts "text-$son" status-text "sup:text-$son" "$OUT/sup-status-$son.txt"
    done
    sup_list list
    son=0
    for i in "$SUP_ID1" "$SUP_ID2"; do
        son=$((son + 1))
        sorc=0
        pezate show "$i" > "$OUT/sup-show-$son.txt" 2>&1 || sorc=$?
        sup_mark "sup:show-$son:exit=$sorc"
        sup_mark "sup:show-$son:refused:$(sup_refused "$OUT/sup-show-$son.txt")"
        ! grep -qF "($(sup_detail))" "$OUT/sup-show-$son.txt" ||
            sup_mark "sup:show-$son:detail-names-newer"
    done
    sorc=0
    sign_tty y pezate approve "$SUP_ID1" --key "$KEY" > "$OUT/sup-approve-1.txt" 2>&1 || sorc=$?
    sup_mark "sup:approve-1:exit=$sorc"
    sup_mark "sup:approve-1:refused:$(sup_refused "$OUT/sup-approve-1.txt")"
    ! grep -qF "($(sup_detail))" "$OUT/sup-approve-1.txt" ||
        sup_mark "sup:approve-1:detail-names-newer"
    ! grep -qi 'passphrase' "$OUT/sup-approve-1.txt" ||
        sup_mark "sup:approve-1:asked-passphrase"
    # The executor reads its saved state, with the superseded plans in
    # it, at start.
    systemctl restart pezated-exec.service || infra "sup: cannot restart the executor"
    sow=0
    until pezate status --json > /dev/null 2>&1; do
        [ "$sow" -lt 90 ] || infra "sup: the executor did not answer after its restart"
        sleep 1
        sow=$((sow + 1))
    done
    sup_status restart
    copy_logs
    observe phase "$SUP_PHASE" state checked
}

phase_sup_new() {
    PLAN_ID=$SUP_ID3
    phase_approve
    # The newer plan's screen names the plans it replaced (show --json).
    python3 -I -c '
import json, sys
try:
    s = json.load(open(sys.argv[1])).get("supersedes")
except (OSError, ValueError, AttributeError):
    s = None
print("+".join(s) if isinstance(s, list) and s else "none" if s == [] else "missing")' \
        "$OUT/plan.json" > "$OUT/sup-show-new.txt" 2>/dev/null || echo other > "$OUT/sup-show-new.txt"
    snv=$(head -n 1 "$OUT/sup-show-new.txt")
    case $snv in *[!a-z0-9+-]*) snv=other ;; esac
    observe phase after_approve path-present "sup:show-new:supersedes=$snv"
    phase_run
    SUP_PHASE=after_sup_new
    sup_status status-end
    sup_list list-end
    sup_facts whole whole "sup:whole" /var/log/pezate-exec/audit.jsonl
    copy_logs
    observe phase "$SUP_PHASE" state checked
}

phase_sup_kept() {
    SUP_PHASE=after_sup_kept
    systemctl stop pezate-fetch.timer pezate-fetch.service 2>/dev/null || true
    sup_status before
    skf=/var/lib/pezate-exec/state.json
    skh0=$(sha256sum "$skf" 2>/dev/null | cut -d' ' -f1)
    sup_submit 2 "$SUP_ID2" answer.tmpl.json
    skh1=$(sha256sum "$skf" 2>/dev/null | cut -d' ' -f1)
    if [ -n "$skh0" ] && [ "$skh0" = "$skh1" ]; then
        sup_mark sup:state-file=same
    else
        sup_mark sup:state-file=changed
    fi
    sup_status after
    if [ "$(grep -v ':supersede' "$OUT/sup-before-marks.txt" | sed 's/^sup:before://')" = \
        "$(grep -v ':supersede' "$OUT/sup-after-marks.txt" | sed 's/^sup:after://')" ]; then
        sup_mark sup:plans-unchanged
    else
        sup_mark sup:plans-changed
    fi
    skrc=0
    pezate status "$SUP_ID2" > "$OUT/sup-status-2.txt" 2>&1 || skrc=$?
    sup_mark "sup:status-2:exit=$skrc"
    # pezate-cli main.rs: "no such procedure: <id>" for a plan the
    # executor's status does not list.
    ! grep -qxF "pezate: no such procedure: $SUP_ID2" "$OUT/sup-status-2.txt" ||
        sup_mark sup:status-2:no-such-procedure
    record_phase "$SUP_PHASE" "$(plan_state)"
}

phase_sup_end() {
    SUP_PHASE=after_sup_end
    sup_status status-end
    sup_facts whole whole "sup:whole" /var/log/pezate-exec/audit.jsonl
    copy_logs
    observe phase "$SUP_PHASE" state checked
}
