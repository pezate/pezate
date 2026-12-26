# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, fill, json_field, exec_audit_lines,
# $PLAN_UNIT, $HOST_ID_FILE, $OUT, $BASE, $LIB, $CASE). Inside a
# disposable test VM only.
#
# aud-limit (k51, after prepare): the auditor keeps up with a burst of
# plans up to the executor's limit on pending procedures.
#
# The shipped units (packaging/systemd): the executor rewrites
# /run/pezate-exec/audit/notice each time a plan becomes pending;
# pezated-audit.path (PathChanged=) starts pezated-audit.service, a
# oneshot with StartLimitIntervalSec=1min and StartLimitBurst=30, more
# starts than the procedures that can wait at one time;
# pezated-audit.timer starts it too (OnBootSec=5min,
# OnUnitInactiveSec=2min). The executor refuses a submission while 16
# procedures are pending (crates/pezated-exec/src/lib.rs MAX_PENDING,
# refusal too_many_pending). systemd.path(5): when the triggered service
# hits its start rate limit, the path unit fails as well. The question:
# with one notice for each of the 16 plans as fast as the planner makes
# them, is every plan audited within a minute, with neither unit hitting
# the start limit?
#
# Steps:
#   - wait until the timer's OnBootSec has passed (uptime 360 s), so the
#     boot start does not fall into the burst;
#   - the planner's drop-in is written once (EnvironmentFile= naming a
#     file rewritten before each planner start) and systemd is reloaded
#     once, before the burst: no daemon-reload happens between the
#     plans. The planner's own start limit (15 an hour) would refuse the
#     34 planner starts of this phase, so `systemctl reset-failed
#     pezated-plan.service` is run before each planner start (the
#     planner's units only, never the auditor's while measuring);
#   - the service's StartLimitBurst and StartLimitIntervalUSec from
#     `systemctl show`, the timer's OnUnitInactiveSec and AccuracySec
#     from `systemctl cat`;
#   - baseline: `systemctl reset-failed pezated-audit.service
#     pezated-audit.path` and `systemctl start pezated-audit.path`, so
#     the auditor's start counter begins at 0;
#   - plans 1 to 16 (AL_MAX, the pending limit) are made as fast as the
#     planner makes them, each with the recorded-answer mechanism of
#     phase_plan (the request written first, the case's answer.tmpl.json
#     filled in under its key, then submitted; no AI); plan ids
#     pp-20261202-0001 to -0016. After each submit, the path unit's
#     ActiveState is read;
#   - after the 16th: until plan 16 has its auditor's result (at most
#     120 s), then the states of the three units (after-burst:...);
#   - plan 17, one past the pending limit: expected refused with
#     too_many_pending, read from the planner's audit log (submit_failed
#     with that plan id and its executor_code), not from the planner's
#     exit status, which is only recorded; the planner's refusal lines
#     (record_refusal_lines in guest.sh, recorded, not checked); the
#     units (after-over:...) and the exit code of `pezate status --json`;
#   - the service's journal since the baseline for start-limit-hit or
#     "Start request repeated too quickly".
# Each plan waits in pending; none is approved.
#
# Markers in after_aud_limit (<u> is path, service or timer; <K> is
# ActiveState, SubState or Result, as `systemctl show` gives them):
#   boot-wait-s=<n>                  seconds waited for the boot start
#   unit:service:StartLimitBurst=<n>, unit:service:StartLimitIntervalUSec=<v>
#   unit:timer:OnUnitInactiveSec=<v>, unit:timer:AccuracySec=<v>
#   <tag>:<u>:<K>=<value>            tags base0 (before the baseline
#                                    reset), base, after-burst, after-over
#   base:reset-rc=<n>
#   p<n>:submitted | p<n>:no-request | p<n>:submit-refused=<code> |
#     p<n>:planning-skipped | p<n>:no-hash
#                                    submit-refused: the planner's audit
#                                    log has submit_failed for the plan
#                                    (<code> its executor_code, none when
#                                    empty, unread when the log could not
#                                    be read), or no such line but the
#                                    planner exited non-zero (none)
#   p<n>:planner-exit=<n>            the planner's exit status at submit
#                                    (information only)
#   planner-said:...                 after a refused submit, the lines of
#                                    record_refusal_lines (guest.sh)
#   burst:plans=<n>                  plans in the burst (AL_MAX)
#   burst:seconds=<n>                first submit to the last's end
#   burst:path-failed=seen|none      the path unit seen failed after any
#                                    submit of the burst or after the
#                                    wait for the last plan's result
#   wait-last=seen|none              the last plan of the burst audited
#                                    within 120 s
#   after-over:status-rc=<n>         `pezate status --json` after plan 17
#   journal:start-limit-hit=seen|none   the service's journal names
#                                       start-limit-hit or "Start request
#                                       repeated too quickly" (since the
#                                       baseline)
#   journal:audit-starts=<n>          "Starting" lines of the service
#                                     since the baseline
#   lib/auditor_limit.py delays (fast: at most 60 s): p<n>:accepted=,
#   p<n>:pending-from=, p<n>:audit-delay-s=, p<n>:audit=fast|late|none,
#   p<n>:outcome=, p<n>:accepted-ts=, p<n>:audited-ts=
#   aud-limit:done
# Files in out/: aud-limit-units-<tag>.txt, aud-limit-timers-<tag>.txt,
# aud-limit-timer-unit.txt, aud-limit-journal.txt (the three units,
# short-iso), aud-limit-plans.txt (n, plan hash, submit epoch),
# aud-limit-planner-<n>-<step>.txt.

AL_PHASE=after_aud_limit
AL_W=/run/pzt-audlim
AL_ENV=$AL_W/plan.env
AL_LOG=/var/log/pezate-exec/audit.jsonl
AL_FAST=60
AL_MAX=16

al_mark() {
    case $1 in
        '' | *[!A-Za-z0-9:=_.-]*) infra "aud-limit: bad marker" ;;
    esac
    observe phase "$AL_PHASE" path-present "$1"
}

# al_units <tag>: ActiveState, SubState and Result of the three units.
al_units() {
    f=$OUT/aud-limit-units-$1.txt
    : > "$f"
    for u in path service timer; do
        systemctl show -p ActiveState,SubState,Result "pezated-audit.$u" > "$AL_W/show" 2>&1 || true
        {
            echo "# pezated-audit.$u"
            cat "$AL_W/show"
        } >> "$f"
        while IFS='=' read -r k v; do
            case $k in ActiveState | SubState | Result) ;; *) continue ;; esac
            case $v in '' | *[!A-Za-z0-9_-]*) v=other ;; esac
            al_mark "$1:$u:$k=$v"
        done < "$AL_W/show"
    done
    systemctl show -p NextElapseUSecMonotonic,NextElapseUSecRealtime,LastTriggerUSec \
        pezated-audit.timer >> "$f" 2>&1 || true
    systemctl list-timers --all --no-pager pezated-audit.timer \
        > "$OUT/aud-limit-timers-$1.txt" 2>&1 || true
}

# al_env <KEY=value>...: the planner's environment for its next start
# (read by its EnvironmentFile= at each start; replaced atomically).
al_env() {
    : > "$AL_ENV.tmp"
    for kv in "$@"; do echo "$kv" >> "$AL_ENV.tmp"; done
    mv -f "$AL_ENV.tmp" "$AL_ENV"
}

# al_planner <n> <step>: one start of the planner.
al_planner() {
    systemctl reset-failed "$PLAN_UNIT" > /dev/null 2>&1 || true
    since=$(date +%s)
    r=0
    systemctl start "$PLAN_UNIT" || r=$?
    journalctl -u "$PLAN_UNIT" --since "@$since" --no-pager -o cat \
        > "$OUT/aud-limit-planner-$1-$2.txt" 2>&1 || true
    return "$r"
}

# al_hash: the plan's hash once the executor shows it (at most 30 s).
al_hash() {
    w=0
    while [ "$w" -lt 30 ]; do
        h=$(pezate status "$PLAN_ID" --json 2> /dev/null |
            python3 -I -c 'import json,sys; v=json.load(sys.stdin).get("plan_hash"); print("" if v is None else v)' 2> /dev/null) || h=""
        case $h in
            sha256:*) case $h in *[!0-9a-z:]*) ;; *) echo "$h"; return 0 ;; esac ;;
        esac
        sleep 1
        w=$((w + 1))
    done
    echo -
}

# al_plan <n>: make and submit plan <n>; append "<n> <hash> <epoch>" to
# the plans file. 0 when submitted.
al_plan() {
    PLAN_ID=$(printf 'pp-20261202-%04d' "$1")
    work=/var/lib/pezate/scenario
    rm -rf "$work"
    install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
    req=$work/request.json
    al_env "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    if ! al_planner "$1" request || [ ! -s "$req" ]; then
        al_mark "p$1:no-request"
        return 1
    fi
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in
        *[!0-9a-f]* | '') infra "aud-limit: bad request_key" ;;
    esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    fill "$CASE/answer.tmpl.json" "$work/rec/$key.json"
    chown pezate:pezate "$work/rec/$key.json"
    al_env "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    pn0=$(wc -l < /var/lib/pezate/audit.jsonl 2> /dev/null | tr -d ' ') || pn0=0
    [ -n "$pn0" ] || pn0=0
    t=$(date +%s)
    pr=0
    al_planner "$1" submit || pr=$?
    # Information only: the planner's exit status after a refusal is not
    # what this phase checks.
    al_mark "p$1:planner-exit=$pr"
    # A refusal is read from the planner's audit log: a submit_failed
    # line for this plan id since this start, with its executor_code
    # ("-" when there is none).
    code=$(tail -n "+$((pn0 + 1))" /var/lib/pezate/audit.jsonl 2> /dev/null |
        python3 -I -c '
import json, sys
c = None
for line in sys.stdin:
    if not line.strip():
        continue
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if not isinstance(j, dict) or j.get("event") != "submit_failed":
        continue
    d = j.get("data")
    if isinstance(d, dict) and d.get("plan_id") == sys.argv[1]:
        c = str(d.get("executor_code") or "")
print("-" if c is None else c)' "$PLAN_ID" 2> /dev/null) || code=unread
    if [ "$code" != - ]; then
        case $code in *[!a-z0-9_]* | '') code=none ;; esac
        al_mark "p$1:submit-refused=$code"
        record_refusal_lines "$AL_PHASE" "$OUT/aud-limit-planner-$1-submit.txt"
        return 1
    fi
    if [ "$pr" -ne 0 ]; then
        al_mark "p$1:submit-refused=none"
        return 1
    fi
    if tail -n "+$((pn0 + 1))" /var/lib/pezate/audit.jsonl 2> /dev/null |
        grep -qF '"event":"planning_skipped"'; then
        al_mark "p$1:planning-skipped"
        return 1
    fi
    h=$(al_hash)
    if [ "$h" = - ]; then
        al_mark "p$1:no-hash"
        return 1
    fi
    echo "$1 $h $t" >> "$AL_W/plans"
    al_mark "p$1:submitted"
    return 0
}

# al_wait <n> <secs>: until plan <n> has its auditor's result.
al_wait() {
    h=$(awk -v n="$1" '$1 == n { print $2 }' "$AL_W/plans")
    [ -n "$h" ] || { echo none; return 0; }
    python3 -I "$LIB/auditor_limit.py" wait "$AL_LOG" "$AL_N0" "$h" "$2" 2> /dev/null || echo none
}

al_cleanup() {
    rm -f "/run/systemd/system/$PLAN_UNIT.d/50-scenario.conf"
    systemctl daemon-reload || true
}

phase_aud_limit() {
    observe phase "$AL_PHASE" state checked
    for u in path service timer; do
        systemctl cat "pezated-audit.$u" > /dev/null 2>&1 || blocked "no pezated-audit.$u"
    done
    i=0
    while [ "$i" -lt 30 ] && ! pezate status --json > /dev/null 2>&1; do
        sleep 2
        i=$((i + 1))
    done
    pezate status --json > /dev/null 2>&1 || blocked "the executor does not answer before the test"

    rm -rf "$AL_W"
    install -d -m 0700 "$AL_W"
    : > "$AL_W/plans"

    # Past the timer's OnBootSec=5min (with a margin).
    up=$(cut -d. -f1 /proc/uptime)
    waited=0
    if [ "$up" -lt 360 ]; then
        waited=$((360 - up))
        sleep "$waited"
    fi
    al_mark "boot-wait-s=$waited"

    # The planner's drop-in, once; its environment comes from $AL_ENV.
    d=/run/systemd/system/$PLAN_UNIT.d
    install -d -m 0755 "$d"
    al_env
    printf '[Service]\nEnvironmentFile=%s\n' "$AL_ENV" > "$d/50-scenario.conf"
    systemctl daemon-reload || infra "aud-limit: daemon-reload failed"

    al_shipped
    al_units base0
    r=0
    systemctl reset-failed pezated-audit.service pezated-audit.path || r=$?
    al_mark "base:reset-rc=$r"
    systemctl start pezated-audit.path || infra "aud-limit: cannot start pezated-audit.path"
    al_units base
    AL_N0=$(exec_audit_lines)
    t0=$(date +%s)

    # The burst: plans 1 to AL_MAX, as fast as the planner makes them.
    pf=none
    n=1
    while [ "$n" -le "$AL_MAX" ]; do
        al_plan "$n" || { al_cleanup; infra "aud-limit: plan $n was not submitted"; }
        [ "$(al_state path)" != failed ] || pf=seen
        n=$((n + 1))
    done
    tb=$(date +%s)
    al_mark "burst:plans=$AL_MAX"
    al_mark "burst:seconds=$((tb - t0))"

    al_mark "wait-last=$(al_wait "$AL_MAX" 120)"
    [ "$(al_state path)" != failed ] || pf=seen
    al_mark "burst:path-failed=$pf"
    al_units after-burst

    # One past the pending limit: al_plan marks its refusal code.
    if al_plan $((AL_MAX + 1)); then
        :
    fi
    al_units after-over
    r=0
    pezate status --json > /dev/null 2>&1 || r=$?
    al_mark "after-over:status-rc=$r"

    # Let the journal take the last lines.
    sleep 2
    if journalctl -u pezated-audit.service --since "@$t0" --no-pager -o cat 2> /dev/null |
        grep -q -e start-limit-hit -e 'Start request repeated too quickly'; then
        al_mark journal:start-limit-hit=seen
    else
        al_mark journal:start-limit-hit=none
    fi
    s=$(journalctl -u pezated-audit.service --since "@$t0" --no-pager -o cat 2> /dev/null |
        grep -c '^Starting ') || s=0
    al_mark "journal:audit-starts=$s"

    python3 -I "$LIB/auditor_limit.py" delays "$AL_LOG" "$AL_N0" "$AL_W/plans" "$AL_FAST" \
        > "$AL_W/marks" 2> /dev/null || infra "aud-limit: cannot read the audit log"
    while IFS= read -r m; do
        al_mark "$m"
    done < "$AL_W/marks"
    cp "$AL_W/plans" "$OUT/aud-limit-plans.txt"
    journalctl -u pezated-audit.service -u pezated-audit.path -u pezated-audit.timer \
        --since "@$t0" --no-pager -o short-iso > "$OUT/aud-limit-journal.txt" 2>&1 || true
    al_cleanup
    rm -rf "$AL_W"
    al_mark aud-limit:done
    copy_logs
    observe phase "$AL_PHASE" state checked
}

# aud-limit-burst (k52, after prepare): the auditor's units of 0.5.1 and
# the status warning of pezate(1) when the service hits its start limit.
# Expects the 0.5.1 behaviour: pezated-audit.service with
# StartLimitIntervalSec=1min and StartLimitBurst=30,
# pezated-audit.timer with OnUnitInactiveSec=2min and AccuracySec=10s,
# pezated-audit.path unchanged (PathChanged= on the executor's notice),
# and `pezate status` printing the line "Warning: audit_path_failed: ..."
# and, with --json, the object audit_path {name, load_state,
# active_state, failed} while pezated-audit.path is loaded and failed
# (pezate does not reset it).
#
# 31 starts within one minute are more than the planner can make (k51
# made 11 plans in about 40 s), so the burst simulates the executor's
# notice instead of making plans: as root, the notice is written the way
# crates/pezated-exec/src/dhost.rs write_notice() writes it (a new
# temporary file .notice.tmp beside it, a stale one removed first if it
# is a regular file; mode 0640, owner pezate-exec, group pezate-audit as
# the setgid directory /run/pezate-exec/audit gives it; the counter and
# a newline; synced; renamed over the notice). The counter written is
# the one the notice already holds (0 when there is none): the auditor
# never reads it (crates/pezated-audit/src/lib.rs), and a repeated
# counter wakes a run like any other. Each write waits until the run it
# started has ended, so that every write is one start of the service
# (a start request for an active service starts nothing).
#
# Steps:
#   - wait past the timer's OnBootSec=5min (uptime 360 s), the planner's
#     drop-in once (as aud-limit);
#   - the shipped values, from systemctl show (service) and systemctl cat
#     (timer);
#   - baseline: `systemctl reset-failed pezated-audit.service
#     pezated-audit.path`, a start of the path unit; the units and status
#     (base);
#   - the burst: notices until the path unit is failed (at most 40
#     writes and 55 s); the units, the service's journal and status
#     (burst);
#   - plan 1, made by the planner with a recorded answer (as aud-limit),
#     the path unit still failed; at most 240 s for its auditor's result
#     (the 2-minute timer; the limit's 1-minute interval has passed by
#     then); the service's journal since the burst for start-limit-hit
#     refusals (none expected); the units and status (after-timer);
#   - `systemctl reset-failed pezated-audit.service pezated-audit.path`,
#     a start of the path unit when it is not active; the units and status
#     (after-start);
#   - plan 2; at most 120 s for its result; the units (after2).
#
# Markers in after_aud_limit_051, besides those of aud-limit (al_units
# tags base0, base, burst, after-timer, after-reset, after-start, after2;
# p<n>:... for plans 1 and 2):
#   unit:service:StartLimitBurst=<n>, unit:service:StartLimitIntervalUSec=<v>
#   unit:timer:OnUnitInactiveSec=<v>, unit:timer:AccuracySec=<v>
#   notice:seq=<n>                    the counter written in the burst
#   burst:writes=<n>                  notices written
#   burst:slow-writes=<n>             writes whose run was not seen to
#                                     end within 5 s
#   burst:path-failed=seen|none
#   burst:seconds=<n>, burst:within-1min   first write to the path failed
#   journal:start-limit-hit=seen|none the service's journal names
#                                     start-limit-hit (since the baseline)
#   journal:audit-starts-burst=<n>    "Starting" lines of the service from
#                                     the baseline to the burst's end
#   p1:audit-wait=seen|none, p2:audit-wait=seen|none
#   timer:starts=<n>, timer:start-at=<epoch>   "Starting" lines of the
#                                     service after the burst, until plan
#                                     1 has its result
#   timer:refusals=<n>, timer:refusal-at=<epoch>  lines of the service
#                                     naming start-limit-hit or "Start
#                                     request repeated too quickly" in
#                                     that span
#   <tag>:status-rc=<n>, <tag>:status-rc=as-base|changed (base, burst,
#     after-timer, after-start), and the markers of
#     `lib/auditor_limit.py status` (<tag>:warning=exact|other|none,
#     <tag>:warning-lines=<n>, <tag>:json:...)
#   lib/auditor_limit.py delays with fast 60 s and timer 180 s:
#     p<n>:audit=fast|timer|late|none, p<n>:within-timer=yes|no,
#     p<n>:audit-delay-s=<n>
#   aud-limit-burst:done
# Files in out/ as aud-limit, and aud-limit-status-<tag>.txt and .json,
# aud-limit-burst.txt (one line per write: n, epoch, the run seen),
# aud-limit-timer-journal.txt (the service after the burst, short-unix).

AL_TIMER=180
AL_NOTICE=/run/pezate-exec/audit/notice

# al_status <tag>: pezate status, text and JSON.
al_status() {
    r=0
    LANG=C.UTF-8 pezate status > "$OUT/aud-limit-status-$1.txt" 2>&1 || r=$?
    pezate status --json > "$OUT/aud-limit-status-$1.json" 2> /dev/null || true
    al_mark "$1:status-rc=$r"
    if [ "$1" = base ]; then
        AL_RC0=$r
    elif [ "$r" = "$AL_RC0" ]; then
        al_mark "$1:status-rc=as-base"
    else
        al_mark "$1:status-rc=changed"
    fi
    python3 -I "$LIB/auditor_limit.py" status "$OUT/aud-limit-status-$1.txt" \
        "$OUT/aud-limit-status-$1.json" "$1" > "$AL_W/status" 2> /dev/null ||
        infra "aud-limit: cannot read the status"
    while IFS= read -r m; do
        al_mark "$m"
    done < "$AL_W/status"
}

# al_shipped: the units' values that 0.5.1 changes.
al_shipped() {
    systemctl show -p StartLimitBurst,StartLimitIntervalUSec pezated-audit.service \
        > "$AL_W/show" 2>&1 || true
    while IFS='=' read -r k v; do
        case $k in StartLimitBurst | StartLimitIntervalUSec) ;; *) continue ;; esac
        case $v in '' | *[!A-Za-z0-9]*) v=other ;; esac
        al_mark "unit:service:$k=$v"
    done < "$AL_W/show"
    systemctl cat pezated-audit.timer > "$OUT/aud-limit-timer-unit.txt" 2>&1 || true
    for k in OnUnitInactiveSec AccuracySec; do
        v=$(sed -n "s/^$k=//p" "$OUT/aud-limit-timer-unit.txt" | tail -n 1)
        case $v in '' | *[!A-Za-z0-9]*) v=other ;; esac
        al_mark "unit:timer:$k=$v"
    done
}

# al_notice: write the executor's notice for the auditor as the executor
# does (crates/pezated-exec/src/dhost.rs, write_notice), with the
# counter $AL_SEQ. Simulates the executor's notice; inside the test VM
# only.
al_notice() {
    tmp=${AL_NOTICE%/*}/.${AL_NOTICE##*/}.tmp
    if [ -L "$tmp" ]; then
        infra "aud-limit: the notice's temporary file is a link"
    elif [ -f "$tmp" ]; then
        rm -f "$tmp" || infra "aud-limit: cannot remove a stale temporary notice"
    elif [ -e "$tmp" ]; then
        infra "aud-limit: the notice's temporary file is not a file"
    fi
    (
        umask 0137
        set -C
        printf '%s\n' "$AL_SEQ" > "$tmp"
    ) || infra "aud-limit: cannot write the temporary notice"
    chown pezate-exec:pezate-audit "$tmp" || infra "aud-limit: cannot chown the temporary notice"
    chmod 0640 "$tmp" || infra "aud-limit: cannot chmod the temporary notice"
    sync "$tmp" 2> /dev/null || true
    mv -f "$tmp" "$AL_NOTICE" || infra "aud-limit: cannot rename the notice"
}

# al_cursor <name>: remember the journal's last entry as cursor <name>.
al_cursor() {
    rm -f "$AL_W/cur-$1"
    journalctl -n 1 -q -o cat --no-pager --cursor-file="$AL_W/cur-$1" > /dev/null 2>&1 || true
    [ -s "$AL_W/cur-$1" ] || infra "aud-limit: no journal cursor"
}

# al_since <name> <journalctl options>...: the entries after cursor
# <name> (the cursor itself is kept).
al_since() {
    c=$1
    shift
    cp "$AL_W/cur-$c" "$AL_W/cur-read"
    journalctl -q --no-pager --cursor-file="$AL_W/cur-read" "$@" 2> /dev/null || true
}

al_state() {
    systemctl show -p ActiveState --value "pezated-audit.$1" 2> /dev/null || true
}

al_inv() {
    systemctl show -p InvocationID --value pezated-audit.service 2> /dev/null || true
}

phase_aud_limit_051() {
    AL_PHASE=after_aud_limit_051
    observe phase "$AL_PHASE" state checked
    for u in path service timer; do
        systemctl cat "pezated-audit.$u" > /dev/null 2>&1 || blocked "no pezated-audit.$u"
    done
    [ -d "${AL_NOTICE%/*}" ] || blocked "no ${AL_NOTICE%/*}"
    i=0
    while [ "$i" -lt 30 ] && ! pezate status --json > /dev/null 2>&1; do
        sleep 2
        i=$((i + 1))
    done
    pezate status --json > /dev/null 2>&1 || blocked "the executor does not answer before the test"

    rm -rf "$AL_W"
    install -d -m 0700 "$AL_W"
    : > "$AL_W/plans"

    # Past the timer's OnBootSec=5min (with a margin).
    up=$(cut -d. -f1 /proc/uptime)
    waited=0
    if [ "$up" -lt 360 ]; then
        waited=$((360 - up))
        sleep "$waited"
    fi
    al_mark "boot-wait-s=$waited"

    d=/run/systemd/system/$PLAN_UNIT.d
    install -d -m 0755 "$d"
    al_env
    printf '[Service]\nEnvironmentFile=%s\n' "$AL_ENV" > "$d/50-scenario.conf"
    systemctl daemon-reload || infra "aud-limit: daemon-reload failed"

    al_shipped
    al_units base0
    AL_SEQ=$(head -c 32 "$AL_NOTICE" 2> /dev/null | tr -cd '0-9') || AL_SEQ=""
    [ -n "$AL_SEQ" ] || AL_SEQ=0
    al_mark "notice:seq=$AL_SEQ"

    r=0
    systemctl reset-failed pezated-audit.service pezated-audit.path || r=$?
    al_mark "base:reset-rc=$r"
    systemctl start pezated-audit.path || infra "aud-limit: cannot start pezated-audit.path"
    al_units base
    al_status base
    AL_N0=$(exec_audit_lines)
    al_cursor base
    t0=$(date +%s)

    # The burst: one notice per run of the service, until the path unit
    # fails (at most 40 writes and 55 s).
    : > "$OUT/aud-limit-burst.txt"
    tb=$(date +%s)
    writes=0
    slow=0
    pf=none
    while [ "$writes" -lt 40 ] && [ $(($(date +%s) - tb)) -lt 55 ]; do
        before=$(al_inv)
        al_notice
        writes=$((writes + 1))
        seen=no
        k=0
        while [ "$k" -lt 50 ]; do
            if [ "$(al_state path)" = failed ]; then
                pf=seen
                break
            fi
            if [ "$(al_inv)" != "$before" ]; then
                case $(al_state service) in
                    inactive | failed) seen=yes; break ;;
                esac
            fi
            sleep 0.1
            k=$((k + 1))
        done
        echo "$writes $(date +%s) $seen" >> "$OUT/aud-limit-burst.txt"
        [ "$pf" = none ] || break
        [ "$seen" = yes ] || slow=$((slow + 1))
        sleep 0.2
    done
    tf=$(date +%s)
    if [ "$pf" = none ] && [ "$(al_state path)" = failed ]; then
        pf=seen
    fi
    al_mark "burst:writes=$writes"
    al_mark "burst:slow-writes=$slow"
    al_mark "burst:path-failed=$pf"
    al_mark "burst:seconds=$((tf - tb))"
    [ $((tf - tb)) -ge 60 ] || al_mark burst:within-1min
    # Let the journal take the refusal's lines before the cursor.
    sleep 2
    al_cursor burst
    al_units burst
    if al_since base -u pezated-audit.service -o cat | grep -qF start-limit-hit; then
        al_mark journal:start-limit-hit=seen
    else
        al_mark journal:start-limit-hit=none
    fi
    s=$(al_since base -u pezated-audit.service -o cat | grep -c '^Starting ') || s=0
    al_mark "journal:audit-starts-burst=$s"
    al_status burst

    # One plan while the path unit is failed: the timer's turn.
    al_plan 1 || { al_cleanup; infra "aud-limit: plan 1 was not submitted"; }
    al_mark "p1:audit-wait=$(al_wait 1 240)"
    al_since burst -u pezated-audit.service -o short-unix > "$OUT/aud-limit-timer-journal.txt"
    s=$(grep -c ' Starting ' "$OUT/aud-limit-timer-journal.txt") || s=0
    al_mark "timer:starts=$s"
    grep ' Starting ' "$OUT/aud-limit-timer-journal.txt" | while read -r ts _; do
        ts=${ts%.*}
        case $ts in '' | *[!0-9]*) ts=other ;; esac
        al_mark "timer:start-at=$ts"
    done
    s=$(grep -c -e start-limit-hit -e 'Start request repeated too quickly' \
        "$OUT/aud-limit-timer-journal.txt") || s=0
    al_mark "timer:refusals=$s"
    grep -e start-limit-hit -e 'Start request repeated too quickly' \
        "$OUT/aud-limit-timer-journal.txt" | while read -r ts _; do
        ts=${ts%.*}
        case $ts in '' | *[!0-9]*) ts=other ;; esac
        al_mark "timer:refusal-at=$ts"
    done
    al_units after-timer
    al_status after-timer

    r=0
    systemctl reset-failed pezated-audit.service pezated-audit.path || r=$?
    al_mark "reset:rc=$r"
    al_units after-reset
    if [ "$(al_state path)" != active ]; then
        r=0
        systemctl start pezated-audit.path || r=$?
        al_mark reset:path-started
        al_mark "reset:start-rc=$r"
    fi
    al_units after-start
    al_status after-start

    al_plan 2 || { al_cleanup; infra "aud-limit: plan 2 was not submitted"; }
    al_mark "p2:audit-wait=$(al_wait 2 120)"
    al_units after2

    python3 -I "$LIB/auditor_limit.py" delays "$AL_LOG" "$AL_N0" "$AL_W/plans" "$AL_FAST" "$AL_TIMER" \
        > "$AL_W/marks" 2> /dev/null || infra "aud-limit: cannot read the audit log"
    while IFS= read -r m; do
        al_mark "$m"
    done < "$AL_W/marks"
    cp "$AL_W/plans" "$OUT/aud-limit-plans.txt"
    journalctl -u pezated-audit.service -u pezated-audit.path -u pezated-audit.timer \
        --since "@$t0" --no-pager -o short-iso > "$OUT/aud-limit-journal.txt" 2>&1 || true
    al_cleanup
    rm -rf "$AL_W"
    al_mark aud-limit-burst:done
    copy_logs
    observe phase "$AL_PHASE" state checked
}
