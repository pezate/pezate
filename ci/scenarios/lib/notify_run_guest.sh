# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf, copy_logs, plan_field, $OUT, $PLAN_ID). Inside a disposable test
# VM only.
#
# n11-ub24-top-notifier-keeps-running: the notifier units as the package
# installs them, left alone for about 70 minutes, with one notification
# made through the usual flow in the middle:
#   - pezate-notify.service (one run per start) has the start limit of
#     the unit file, StartLimitBurst 60 in StartLimitIntervalUSec 10min;
#   - pezate-notify.timer starts it again one minute after each run
#     (OnUnitInactiveSec=1min), and pezate-notify.path when its inputs
#     change;
#   - over the whole time the path and the timer stay active, every run
#     ends with Result=success, and the journal has no start-limit-hit
#     and no "Start request repeated too quickly" for the three units;
#   - the notification of the plan (awaiting_approval) is picked up by
#     the units on their own (no systemctl start by the case) and
#     delivered on the journal channel, the only channel of this
#     configuration.
#
# Phases:
#   nr-start (after prepare): the unit settings and states.
#   nr-watch-a (after nr-start): NR_WATCH_A_MIN minutes of watching.
#   plan: the usual plan phase; the executor puts awaiting_approval in
#     its spool (/run/pezate-exec/notify) once the plan is pending.
#   nr-watch-b (after plan): waits at most NR_NOTICE_WAIT seconds
#     (default 180) for the delivery of the plan's notification, watches
#     for the rest of NR_WATCH_B_MIN minutes, then checks the end state.
#
# While watching, a progress line goes to stderr every minute and one
# line of the three units (ActiveState, SubState, Result) is added to
# notify-run-snaps.txt every 5 minutes, and at the start and end of
# each watch.
#
# Delivered means: the notifier's journal line "pezate-notify deliver
# kind=awaiting_approval plan_id=<id> id=<n> channel=journal"
# (crates/pezate-notify/src/channel.rs journal_line) and a notify_sent
# line in /var/lib/pezate-notify/audit.jsonl with the same id, kind
# awaiting_approval and channel journal. The notifier never removes spool
# files (the executor prunes them), so the spool is only recorded.
#
# Markers:
#   after_nr_start: nr-start:start-limit-burst=<n>,
#     nr-start:start-limit-interval=<value>,
#     nr-start:timer-on-unit-inactive=<value>|none,
#     nr-start:<path|timer>=<ActiveState>,
#     nr-start:<path|timer>-file=<UnitFileState>,
#     nr-start:service-result=<Result>
#   after_nr_watch_a, after_nr_watch_b (tag nr-a, nr-b):
#     <tag>:snaps=<n>, <tag>:path-not-active, <tag>:timer-not-active,
#     <tag>:service-result-not-success (any snapshot)
#   after_nr_watch_b, the notification: nr-notice:exec-line,
#     nr-notice:delivered, nr-notice:waited=<s>|timed-out,
#     nr-notice:audit-sent, nr-notice:manual-start=none,
#     nr-notice:spool-files=<n>|no-spool
#   after_nr_watch_b, the end: nr-end:path=<ActiveState>,
#     nr-end:timer=<ActiveState>, nr-end:service-result=<Result>,
#     nr-end:start-limit-lines=<n>, nr-end:starts=<n>,
#     nr-end:starts=at-least-50|below-50, nr-end:finished=<n>,
#     nr-end:failed-runs=<n>

NR_UNITS="pezate-notify.service pezate-notify.path pezate-notify.timer"

# One property of a unit, as systemctl show gives it.
nr_prop() {
    systemctl show -p "$2" --value "$1" 2>/dev/null || true
}

# A value made safe for a marker.
nr_clean() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | cut -c 1-40
}

nr_mark() {
    observe phase "$1" path-present "$2"
}

# The journal of the three units since boot.
nr_journal() {
    journalctl -b --no-pager -o cat -u pezate-notify.service -u pezate-notify.path -u pezate-notify.timer \
        2>/dev/null || true
}

# One line: time, uptime, then ActiveState/SubState/Result of each unit.
# Marks a state off the expected one with the tag ($1) and phase ($2).
nr_snap() {
    line="$(date -u '+%Y-%m-%dT%H:%M:%SZ') up=$(cut -d' ' -f1 /proc/uptime)"
    for u in $NR_UNITS; do
        a=$(nr_prop "$u" ActiveState)
        s=$(nr_prop "$u" SubState)
        r=$(nr_prop "$u" Result)
        line="$line | $u $a/$s/$r"
        case $u in
            *.path) [ "$a" = active ] || nr_mark "$2" "$1:path-not-active" ;;
            *.timer) [ "$a" = active ] || nr_mark "$2" "$1:timer-not-active" ;;
            *.service) [ "$r" = success ] || nr_mark "$2" "$1:service-result-not-success" ;;
        esac
    done
    printf '%s\n' "$line" >> "$OUT/notify-run-snaps.txt"
    NR_SNAPS=$((NR_SNAPS + 1))
}

# Watch for $3 minutes with tag $1 and phase $2.
nr_watch() {
    case $3 in '' | *[!0-9]*) infra "nr: bad number of minutes" ;; esac
    NR_SNAPS=0
    nr_snap "$1" "$2"
    i=0
    while [ "$i" -lt "$3" ]; do
        sleep 60
        i=$((i + 1))
        echo "notifier watch $1: minute $i of $3" >&2
        [ $((i % 5)) -ne 0 ] || nr_snap "$1" "$2"
    done
    [ $((i % 5)) -eq 0 ] || nr_snap "$1" "$2"
    nr_mark "$2" "$1:snaps=$NR_SNAPS"
}

phase_nr_start() {
    p=after_nr_start
    : > "$OUT/notify-run-snaps.txt"
    for u in $NR_UNITS; do
        echo "--- $u"
        systemctl show "$u" 2>&1 | grep -E '^(ActiveState|SubState|Result|UnitFileState|StartLimit|Timers|Triggers|TriggeredBy)' || true
    done > "$OUT/notify-run-units.txt"
    b=$(nr_prop pezate-notify.service StartLimitBurst)
    nr_mark "$p" "nr-start:start-limit-burst=$(nr_clean "$b")"
    iv=$(nr_prop pezate-notify.service StartLimitIntervalUSec)
    nr_mark "$p" "nr-start:start-limit-interval=$(nr_clean "$iv")"
    tm=$(nr_prop pezate-notify.timer TimersMonotonic |
        sed -n 's/.*OnUnitInactiveUSec=\([^ ;}]*\).*/\1/p' | head -n 1)
    nr_mark "$p" "nr-start:timer-on-unit-inactive=$(nr_clean "${tm:-none}")"
    for k in path timer; do
        nr_mark "$p" "nr-start:$k=$(nr_clean "$(nr_prop "pezate-notify.$k" ActiveState)")"
        nr_mark "$p" "nr-start:$k-file=$(nr_clean "$(nr_prop "pezate-notify.$k" UnitFileState)")"
    done
    nr_mark "$p" "nr-start:service-result=$(nr_clean "$(nr_prop pezate-notify.service Result)")"
    copy_logs
}

phase_nr_watch_a() {
    nr_watch nr-a after_nr_watch_a "$(conf NR_WATCH_A_MIN)"
    copy_logs
}

# The plan's notification, without starting the notifier by hand.
nr_notice() {
    p=after_nr_watch_b
    wmax=$(conf_opt NR_NOTICE_WAIT)
    case $wmax in '' | *[!0-9]*) wmax=180 ;; esac
    re="^pezate-notify deliver kind=awaiting_approval plan_id=$PLAN_ID id=[0-9]+ channel=journal( warnings=[0-9]+ see=\"[^\"]*\")?\$"
    w=0
    while :; do
        journalctl -b --no-pager -o cat -u pezate-notify.service > "$OUT/notify-run-journal.txt" 2>&1 || true
        if grep -qE "$re" "$OUT/notify-run-journal.txt"; then
            nr_mark "$p" "nr-notice:waited=$w"
            nr_mark "$p" nr-notice:delivered
            break
        fi
        if [ "$w" -ge "$wmax" ]; then
            nr_mark "$p" nr-notice:timed-out
            break
        fi
        sleep 5
        w=$((w + 5))
    done
    nr_mark "$p" nr-notice:manual-start=none
    journalctl -b --no-pager -o cat -u pezated-exec.service > "$OUT/notify-run-exec-journal.txt" 2>&1 || true
    if grep -qE "^pezated-exec notify kind=awaiting_approval plan_id=$PLAN_ID id=[0-9]+ audit_seq=[0-9]+( warnings=[0-9]+ see=\"[^\"]*\")?\$" \
        "$OUT/notify-run-exec-journal.txt"; then
        nr_mark "$p" nr-notice:exec-line
    fi
    id=$(sed -n "s/^pezate-notify deliver kind=awaiting_approval plan_id=$PLAN_ID id=\([0-9]*\) channel=journal.*/\1/p" \
        "$OUT/notify-run-journal.txt" | head -n 1)
    na=/var/lib/pezate-notify/audit.jsonl
    cp "$na" "$OUT/notify-run-audit.jsonl" 2>/dev/null || : > "$OUT/notify-run-audit.jsonl"
    if [ -n "$id" ] && python3 -I -c '
import json, sys
want = sys.argv[2]
for raw in open(sys.argv[1], encoding="utf-8"):
    try:
        ev = json.loads(raw)
    except ValueError:
        continue
    d = ev.get("data") if isinstance(ev, dict) else None
    if not isinstance(d, dict) or ev.get("event") != "notify_sent":
        continue
    if str(d.get("id")) == want and d.get("kind") == "awaiting_approval" and d.get("channel") == "journal":
        sys.exit(0)
sys.exit(1)' "$OUT/notify-run-audit.jsonl" "$id" 2>/dev/null; then
        nr_mark "$p" nr-notice:audit-sent
    fi
    sp=/run/pezate-exec/notify
    if [ -d "$sp" ]; then
        nr_mark "$p" "nr-notice:spool-files=$(find "$sp" -maxdepth 1 -type f | wc -l)"
    else
        nr_mark "$p" nr-notice:no-spool
    fi
}

phase_nr_watch_b() {
    p=after_nr_watch_b
    mins=$(conf NR_WATCH_B_MIN)
    case $mins in '' | *[!0-9]*) infra "nr: bad NR_WATCH_B_MIN" ;; esac
    t0=$(date +%s)
    nr_notice
    now=$(date +%s)
    used=$(( (now - t0) / 60 ))
    left=$((mins - used))
    [ "$left" -ge 0 ] || left=0
    nr_watch nr-b "$p" "$left"

    for k in path timer; do
        nr_mark "$p" "nr-end:$k=$(nr_clean "$(nr_prop "pezate-notify.$k" ActiveState)")"
    done
    nr_mark "$p" "nr-end:service-result=$(nr_clean "$(nr_prop pezate-notify.service Result)")"
    nr_journal > "$OUT/notify-run-units-journal.txt"
    nl=$(grep -ciE "start-limit-hit|start request repeated too quickly" "$OUT/notify-run-units-journal.txt" || true)
    nr_mark "$p" "nr-end:start-limit-lines=${nl:-0}"
    journalctl -b --no-pager -o cat -u pezate-notify.service > "$OUT/notify-run-journal.txt" 2>&1 || true
    ns=$(grep -c '^Starting ' "$OUT/notify-run-journal.txt" || true)
    ns=${ns:-0}
    nr_mark "$p" "nr-end:starts=$ns"
    if [ "$ns" -ge 50 ]; then
        nr_mark "$p" nr-end:starts=at-least-50
    else
        nr_mark "$p" nr-end:starts=below-50
    fi
    nf=$(grep -c '^Finished ' "$OUT/notify-run-journal.txt" || true)
    nr_mark "$p" "nr-end:finished=${nf:-0}"
    nx=$(grep -c 'Failed with result' "$OUT/notify-run-journal.txt" || true)
    nr_mark "$p" "nr-end:failed-runs=${nx:-0}"
    for u in $NR_UNITS; do
        echo "--- $u"
        systemctl status --no-pager -l "$u" 2>&1 | head -n 20
    done > "$OUT/notify-run-status-end.txt"
    st=$(plan_field state)
    observe phase "$p" state "${st:-none}"
    copy_logs
}
