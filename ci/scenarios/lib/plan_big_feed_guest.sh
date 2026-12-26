# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh after plan_oom_guest.sh (POSIX sh, set -eu; uses
# the po_* helpers of plan_oom_guest.sh and guest.sh's observe, infra,
# conf, copy_logs, fill, json_field, plan_audit_lines, plan_state, $OUT,
# $CASE, $PLAN_ID, $PLAN_UNIT and $HOST_ID_FILE).
#
# plan-big-feed (k28, after prepare, instead of plan): how much memory
# the planner needs for a feed close to the feed size limit (32 MiB),
# and whether it fits the unit's limit. The case's make-big-usn.py makes
# a feed of about 31 MiB (step 0 of plan-oom, po_big_feed; its files in
# out/ keep the plan-oom- names). Then:
#   1. big     with a runtime drop-in (po_dropin, gone at reboot)
#              MemoryMax=<PLAN_BIG_MAX> and MemorySwapMax=0, the request
#              is written, the recording filled in, and the submit run
#              made: it must succeed and submit the plan
#   2. shipped the request for a second plan id is written under the
#              same drop-in, the drop-in is removed, and the submit run
#              made under the unit's shipped limit; what happens is
#              recorded only
# The memory.peak of the unit's cgroup is sampled every 50 ms while the
# unit runs (po_run), since systemd drops the cgroup, and so MemoryPeak,
# when the run ends (cgroup-v2.rst: memory.peak, "the max memory usage
# recorded for the cgroup and its descendants").
#
# Markers in after_plan_big_feed:
#   big-feed:gen-ok, big-feed:collect-rc=<n>, big-feed:feed-mib=<n>
#   big-feed:feed-bytes=<n>
#   swap-kib=<n>   SwapTotal in /proc/meminfo (a limit without
#                MemorySwapMax=0 may push memory to swap)
#   <step>:peak-mib=<n>   (po_run) for request, big, request2, shipped
#   <step>:peak-bytes=<n>   the same, in bytes
#   <step>:wall-ms=<n>   systemd's "Starting" line of the unit to its
#                "Finished" or "Failed" line (journalctl -o short-unix;
#                systemd forgets the run's timestamps once the inactive
#                unit is unloaded at the next daemon-reload)
#   <step>:step-ms=<n>   the whole po_run, with its two daemon-reloads
#   <step>:start-rc=<n>, <step>:result=<Result>, <step>:exit=<status>
#   <step>:memory-max=<bytes>, <step>:memory-swap-max=<bytes>
#   <step>:submitted | <step>:not-submitted   (a plan_submitted event in
#                the planner's audit log since the run started)
#   <step>:kernel-oom   a kernel OOM line since the run started
#   shipped:first-plan-state=<state>   the first plan's state after the
#                shipped run (recorded only: superseded when that run
#                submitted its plan for the same package)
# And after_plan_big_feed_plan: state <the first plan's state> after the
# big run, before the second request.

PB_PHASE=after_plan_big_feed

# pb_run <step> <var=value>...: one po_run with the facts of the run.
pb_run() {
    st=$1
    shift
    pa=$(plan_audit_lines)
    t0=$(date +%s)
    n0=$(date +%s%N)
    po_run "$st" "$@"
    n1=$(date +%s%N)
    po_mark "$st:start-rc=$PO_RC"
    po_mark "$st:step-ms=$(((n1 - n0) / 1000000))"
    v=$(tr -cd '0-9' < "$OUT/plan-oom-$st-peak.txt")
    [ -z "$v" ] || po_mark "$st:peak-bytes=$v"
    journalctl -u "$PLAN_UNIT" --no-pager -o short-unix --since "@$t0" \
        > "$OUT/plan-big-$st-times.txt" 2>/dev/null || true
    w=$(awk '
        / Starting / && a == "" { a = $1 }
        / Finished | Failed to start / { b = $1 }
        END { if (a != "" && b != "") printf "%d\n", (b - a) * 1000 }' \
        "$OUT/plan-big-$st-times.txt")
    [ -z "$w" ] || po_mark "$st:wall-ms=$w"
    po_mark "$st:result=$(po_clean "$(po_prop Result)")"
    po_mark "$st:exit=$(po_clean "$(po_prop ExecMainStatus)")"
    po_mark "$st:memory-max=$(po_clean "$(po_prop MemoryMax)")"
    po_mark "$st:memory-swap-max=$(po_clean "$(po_prop MemorySwapMax)")"
    if tail -n "+$((pa + 1))" /var/lib/pezate/audit.jsonl 2>/dev/null | grep -qF '"event":"plan_submitted"'; then
        po_mark "$st:submitted"
    else
        po_mark "$st:not-submitted"
    fi
    journalctl -k --no-pager -o cat --since "@$t0" 2>/dev/null |
        grep -i 'out of memory\|oom' > "$OUT/plan-big-$st-kernel.txt" || true
    [ ! -s "$OUT/plan-big-$st-kernel.txt" ] || po_mark "$st:kernel-oom"
}

# pb_request <dir> <plan id> <step>: write the request for the plan id
# (one po_run named <step>) and fill in its recording (as phase_plan
# does). Sets NOW.
pb_request() {
    install -d -m 0750 -o pezate -g pezate "$1" "$1/rec"
    req=$1/request.json
    pb_run "$3" "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$2"
    [ "$PO_RC" -eq 0 ] || infra "plan-big-feed: --write-request failed ($3)"
    cp "$req" "$OUT/request-$3.json"
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in *[!0-9a-f]* | '') infra "bad request_key" ;; esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    saved=$PLAN_ID
    PLAN_ID=$2
    fill "$CASE/answer.tmpl.json" "$1/rec/$key.json"
    PLAN_ID=$saved
    chown pezate:pezate "$1/rec/$key.json"
    cp "$1/rec/$key.json" "$OUT/recording-$3.json"
}

phase_plan_big_feed() {
    PO_PHASE=$PB_PHASE
    lim=$(conf PLAN_BIG_MAX)
    po_limit_ok "$lim" || infra "PLAN_BIG_MAX is not a size: $lim"
    [ ! -e "$PO_DROPIN" ] || infra "plan-big-feed: a limit drop-in is already in place"
    # No collector run in between (it would start the planner by itself
    # when OnSuccess= is kept, and change the feeds).
    systemctl stop pezate-fetch.timer pezate-fetch.service 2>/dev/null || true
    po_big_feed
    sz=$(stat -c %s /var/lib/pezate-collect/feeds/ubuntu-usn.json 2>/dev/null || echo 0)
    po_mark "big-feed:feed-bytes=$sz"
    [ "$sz" -gt 31457280 ] || infra "plan-big-feed: the feed is only $sz bytes, not near the limit"
    sw=$(sed -n 's/^SwapTotal: *\([0-9]*\) kB$/\1/p' /proc/meminfo)
    po_mark "swap-kib=${sw:-unknown}"

    # 1. Under the drop-in limit: request, then the submit run.
    po_dropin "$lim"
    work=/var/lib/pezate/scenario
    rm -rf "$work"
    pb_request "$work/a" "$PLAN_ID" request
    pb_run big "PEZATE_PLAN_RECORDINGS=$work/a/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    copy_logs
    # The first plan's state now, before the second run: that run's plan
    # names the same package, so when it is submitted the executor
    # replaces the first one (superseded).
    observe phase after_plan_big_feed_plan state "$(plan_state)"

    # 2. Under the shipped limit, with a second plan id (a plan id is
    # used once).
    id2=pp-20261122-0002
    pb_request "$work/b" "$id2" request2
    po_dropin -
    po_mark shipped:drop-in-removed
    pb_run shipped "PEZATE_PLAN_RECORDINGS=$work/b/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$id2"
    copy_logs
    po_mark "shipped:first-plan-state=$(po_clean "$(plan_state)")"
    observe phase "$PB_PHASE" state checked
}
