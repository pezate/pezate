# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, copy_logs, f81_wait_idle, $OUT, $LIB). Inside a disposable
# test VM only. Written from the man pages only: systemctl(1),
# journalctl(1), systemd.exec(5), systemd.service(5), runuser(1).
#
# fetch-nothing-due (after prepare; f83): what pezate status says on its
# Last fetch line after a fetcher run that tried nothing. The VM has no
# outside network. The steps of the u24 record, judged:
#
#   1. Stop pezate-fetch.timer and pezate-fetch.service, wait until no
#      fetch or collector run is going on, remove the fetcher's state
#      file (/var/lib/pezate-collect/fetch/fetch-state.json) and add a
#      runtime drop-in with no start delay and a 10 s request timeout
#      (PEZATE_FETCH_JITTER_MAX_SECS=0, PEZATE_FETCH_TIMEOUT_SECS=10).
#   2. Run "first": every enabled source is due and tried; it fails
#      (no network): the failure control.
#   3. Run "backoff": every source waits for its backoff.
#   4. Rewrite the state file as the fetcher leaves it (its user, 0600):
#      in every row the last attempt is now and not_before is removed,
#      failures kept, so every source waits for its interval while it is
#      still failing. Run "interval-failing".
#   5. The same rewrite with failures 0 and no last failure (as after a
#      success). Run "interval".
#   6. Give pezated-collect.service a runtime drop-in with a condition
#      that never holds, run "stale": the collector is started but
#      skipped (ConditionResult=no), so its status file still holds the
#      record of the run before. Remove the drop-in, start the collector
#      once and read pezate status again ("collected").
#   pezate status (text and --json) is read as root after each run, and
#   as a user in pezate-admin (runuser -l) after "backoff" and
#   "interval". Every run is waited for until the unit has ended
#   (pezate-fetch.service is Type=exec, so systemctl start returns
#   while the fetcher still runs) and the collector it starts
#   (OnSuccess=, OnFailure=) has ended, before anything is read.
#
#   Markers in after_fetch_nothing_due (state checked), <run> one of
#   first, backoff, interval-failing, interval, stale; <who> is <run>,
#   admin-<run> or collected:
#     fdue:timer-stopped, fdue:seed-<run>=ok|<word>
#     fdue:<run>:start-rc=<n>             systemctl start
#     fdue:<run>:unit-ended=yes|no        the unit left activating/active
#     fdue:<run>:unit-result=<Result>, fdue:<run>:unit-exit=<ExecMainStatus>,
#     fdue:<run>:unit-active=<ActiveState>   read after it ended
#     fdue:<run>:collect-started=yes|no   pezated-collect.service got a
#                                         new invocation
#     fdue:<run>:audit:<event>=<n>, fdue:<run>:audit-skip:<reason>=<n>,
#     fdue:<run>:audit-fail:<code>=<n>    new lines of the fetcher's
#                                         audit log; audit=none if none
#     fdue:<run>:state-last-run=present|absent, ...:due=<n>,
#     ...:failing=<n>, ...:code=<code>|none   last_run in the state file
#     fdue:<run>:state:<source>:failures=<n>, ...:last_failure=<code|null>
#     fdue:<who>:collect-last-run=present|absent, ...:due=<n>,
#     ...:failing=<n>, ...:code=<code>|none, ...:in-unit=yes|no|unknown
#                                         fetch_last_run in the collector's
#                                         status file; in-unit: its start
#                                         lies within the unit's last
#                                         ExecMainStartTimestamp and
#                                         ExecMainExitTimestamp
#     fdue:<who>:status-rc=<n>, fdue:<who>:json-rc=<n>
#     fdue:<who>:fetch-lines=<n>          lines starting "Last fetch: "
#     fdue:<who>:fetch-form=time-word | time-word-code | time-failed |
#                 other               "<time> <word>", "<time>
#                                     backing_off (<code>)", "<time>
#                                     failed (<result>). Its log tells
#                                     why: journalctl -u
#                                     pezate-fetch.service"
#     fdue:<who>:fetch-word=<word>, fdue:<who>:fetch-code=<code>
#     fdue:<who>:fetch-time=systemd|differs|unknown   the time against
#                                         ExecMainExitTimestamp (UTC)
#     fdue:<who>:feed-never               a "Collector warning:
#                                         feed_never" line
#     fdue:<who>:text-escape              an ESC byte in the text
#     fdue:<who>:json-fetch-units=<n>, fdue:<who>:json-fetch-result=<r>,
#     fdue:<who>:json-fetch-active=<a>, fdue:<who>:json-fetch-exit=
#                 matches-text|differs|null   the units entry of
#                                         pezate-fetch.service in --json
#     fdue:stale:collect-condition=<ConditionResult of the collector>
#     fdue:collector-back, fdue:collected:start-rc=<n>
#   Files: fdue-<run>-*.txt, fdue-state-<run>.json, fdue-status-<who>.txt,
#   fdue-status-<who>.json, fdue-collect-<who>.json, fdue-audit-<run>.jsonl.

FDUE_P=after_fetch_nothing_due
FDUE_UNIT=pezate-fetch.service
FDUE_COLLECT=pezated-collect.service
FDUE_DIR=/var/lib/pezate-collect/fetch
FDUE_STATE=$FDUE_DIR/fetch-state.json
FDUE_AUDIT=$FDUE_DIR/audit.jsonl
FDUE_CSTATUS=/var/lib/pezate-collect/status/collect-status.json
FDUE_DROPIN_DIR=/run/systemd/system/pezate-fetch.service.d
FDUE_CDROPIN_DIR=/run/systemd/system/pezated-collect.service.d
FDUE_CDROPIN=$FDUE_CDROPIN_DIR/60-scenario-fdue.conf
FDUE_ADMIN=scenario-fdue-admin

fdue_mark() { observe phase "$FDUE_P" path-present "$1"; }

# fdue_marks <file>: one marker per line of <file>.
fdue_marks() {
    while IFS= read -r m; do
        [ -z "$m" ] || fdue_mark "fdue:$m"
    done < "$1"
}

fdue_prop() {
    v=$(systemctl show -p "$2" --value "$1" 2> /dev/null || true)
    case $v in '' | *[!A-Za-z0-9_.-]*) echo unknown ;; *) printf '%s\n' "$v" ;; esac
}

fdue_show() {
    LANG=C systemctl show --no-pager --timestamp=unix -p ActiveState -p Result \
        -p ExecMainStartTimestamp -p ExecMainExitTimestamp "$FDUE_UNIT" > "$1" 2>&1 || true
}

# fdue_read <who> [user]: pezate status (text and --json) as root, or as
# <user> through runuser -l; then the markers of both and of the
# collector's status file.
fdue_read() {
    w=$1
    src=0
    jrc=0
    if [ $# -ge 2 ]; then
        runuser -l "$2" -c 'pezate status' > "$OUT/fdue-status-$w.txt" 2>&1 || src=$?
        runuser -l "$2" -c 'pezate status --json' > "$OUT/fdue-status-$w.json" 2> "$OUT/fdue-status-$w.err" || jrc=$?
    else
        pezate status > "$OUT/fdue-status-$w.txt" 2>&1 || src=$?
        pezate status --json > "$OUT/fdue-status-$w.json" 2> "$OUT/fdue-status-$w.err" || jrc=$?
    fi
    fdue_mark "fdue:$w:status-rc=$src"
    fdue_mark "fdue:$w:json-rc=$jrc"
    fdue_show "$OUT/fdue-show-$w.txt"
    python3 -I "$LIB/fetch_nothing_due_marks.py" status "$w" "$OUT/fdue-status-$w.txt" \
        "$OUT/fdue-status-$w.json" "$OUT/fdue-show-$w.txt" > "$OUT/fdue-status-$w.marks" 2>&1 || true
    fdue_marks "$OUT/fdue-status-$w.marks"
    cp "$FDUE_CSTATUS" "$OUT/fdue-collect-$w.json" 2> /dev/null || true
    python3 -I "$LIB/fetch_nothing_due_marks.py" collect "$w" "$OUT/fdue-collect-$w.json" \
        "$OUT/fdue-show-$w.txt" > "$OUT/fdue-collect-$w.marks" 2>&1 || true
    fdue_marks "$OUT/fdue-collect-$w.marks"
}

# fdue_wait_collect <invocation before> <yes|no>: when the collector is
# expected (yes), wait until it has a new invocation that has ended;
# then until neither unit runs (f81_wait_idle).
fdue_wait_collect() {
    if [ "$2" = yes ]; then
        w=0
        while :; do
            ci=$(systemctl show -p InvocationID --value "$FDUE_COLLECT" 2> /dev/null || true)
            ca=$(systemctl show -p ActiveState --value "$FDUE_COLLECT" 2> /dev/null || true)
            if [ -n "$ci" ] && [ "$ci" != "$1" ]; then
                case $ca in activating | active | deactivating | reloading) ;; *) break ;; esac
            fi
            [ "$w" -lt 300 ] || break
            sleep 2
            w=$((w + 2))
        done
    fi
    f81_wait_idle
}

# fdue_run <run> <collector expected yes|no>: one start of the fetcher,
# waited for until the unit has ended, and what it left.
fdue_run() {
    l=$1
    sleep 2
    ci0=$(systemctl show -p InvocationID --value "$FDUE_COLLECT" 2> /dev/null || true)
    a0=0
    [ ! -f "$FDUE_AUDIT" ] || a0=$(wc -l < "$FDUE_AUDIT")
    t0=$(date +%s)
    rc=0
    timeout 900 systemctl start "$FDUE_UNIT" > "$OUT/fdue-$l-start.txt" 2>&1 || rc=$?
    fdue_mark "fdue:$l:start-rc=$rc"
    # Type=exec: start returns once the fetcher runs. Wait for its end.
    w=0
    ended=no
    while [ "$w" -lt 600 ]; do
        case $(systemctl show -p ActiveState --value "$FDUE_UNIT" 2> /dev/null || true) in
            activating | active | deactivating | reloading) ;;
            *) ended=yes; break ;;
        esac
        sleep 1
        w=$((w + 1))
    done
    fdue_mark "fdue:$l:unit-ended=$ended"
    [ "$ended" = yes ] || infra "fetch-nothing-due: the $l run did not end"
    fdue_mark "fdue:$l:unit-result=$(fdue_prop "$FDUE_UNIT" Result)"
    fdue_mark "fdue:$l:unit-exit=$(fdue_prop "$FDUE_UNIT" ExecMainStatus)"
    fdue_mark "fdue:$l:unit-active=$(fdue_prop "$FDUE_UNIT" ActiveState)"
    fdue_wait_collect "$ci0" "$2"
    ci1=$(systemctl show -p InvocationID --value "$FDUE_COLLECT" 2> /dev/null || true)
    if [ -n "$ci1" ] && [ "$ci1" != "$ci0" ]; then
        fdue_mark "fdue:$l:collect-started=yes"
    else
        fdue_mark "fdue:$l:collect-started=no"
    fi
    journalctl -u "$FDUE_UNIT" --since "@$t0" --no-pager -o cat > "$OUT/fdue-$l-journal.txt" 2>&1 || true
    if [ -f "$FDUE_AUDIT" ]; then
        tail -n "+$((a0 + 1))" "$FDUE_AUDIT" > "$OUT/fdue-audit-$l.jsonl" 2> /dev/null || true
    else
        : > "$OUT/fdue-audit-$l.jsonl"
    fi
    python3 -I "$LIB/fetch_nothing_due_marks.py" audit "$l" "$OUT/fdue-audit-$l.jsonl" \
        > "$OUT/fdue-audit-$l.marks" 2>&1 || true
    fdue_marks "$OUT/fdue-audit-$l.marks"
    cp "$FDUE_STATE" "$OUT/fdue-state-$l.json" 2> /dev/null || true
    python3 -I "$LIB/fetch_nothing_due_marks.py" state "$l" "$OUT/fdue-state-$l.json" \
        > "$OUT/fdue-state-$l.marks" 2>&1 || true
    fdue_marks "$OUT/fdue-state-$l.marks"
    fdue_read "$l"
}

# fdue_seed <label> <keep|clear>: every row waits for its interval (last
# attempt now, no not_before); clear also sets failures 0 and no last
# failure. Placed as the fetcher leaves the file (its user, 0600).
fdue_seed() {
    [ -f "$FDUE_STATE" ] || failed "fetch-nothing-due: no fetch state before $1"
    seed=$(python3 -I -c 'import json, sys, time
d = json.load(open(sys.argv[1]))
now = int(time.time())
rows = d.get("sources") or {}
for row in rows.values():
    row["last_attempt"] = now
    row["not_before"] = None
    if sys.argv[3] == "clear":
        row["failures"] = 0
        row["last_failure"] = None
open(sys.argv[2], "w").write(json.dumps(d, separators=(",", ":")) + "\n")
print("ok" if rows else "no-rows")' "$FDUE_STATE" "$OUT/fdue-seed-$1.json" "$2" 2>&1) || seed=error
    case $seed in ok | no-rows) ;; *) seed=error ;; esac
    fdue_mark "fdue:seed-$1=$seed"
    install -o pezate-collect -g pezate-collect -m 0600 "$OUT/fdue-seed-$1.json" "$FDUE_DIR/.fetch-state.json.tmp" &&
        mv "$FDUE_DIR/.fetch-state.json.tmp" "$FDUE_STATE" || infra "fetch-nothing-due: cannot place the fetch state"
}

phase_fetch_nothing_due() {
    systemctl stop pezate-fetch.timer || infra "fetch-nothing-due: cannot stop pezate-fetch.timer"
    systemctl stop "$FDUE_UNIT" || infra "fetch-nothing-due: cannot stop $FDUE_UNIT"
    f81_wait_idle
    fdue_mark "fdue:timer-stopped"
    rm -f "$FDUE_STATE" || infra "fetch-nothing-due: cannot remove the fetch state"
    install -d -m 0755 "$FDUE_DROPIN_DIR"
    printf '[Service]\nEnvironment=PEZATE_FETCH_JITTER_MAX_SECS=0\nEnvironment=PEZATE_FETCH_TIMEOUT_SECS=10\n' \
        > "$FDUE_DROPIN_DIR/50-scenario-fdue.conf"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl reset-failed "$FDUE_UNIT" > /dev/null 2>&1 || true

    id "$FDUE_ADMIN" > /dev/null 2>&1 || useradd --create-home --shell /bin/sh "$FDUE_ADMIN" ||
        infra "cannot add $FDUE_ADMIN"
    usermod -aG pezate-admin "$FDUE_ADMIN" || infra "cannot add $FDUE_ADMIN to pezate-admin"

    fdue_run first yes
    fdue_run backoff yes
    fdue_read admin-backoff "$FDUE_ADMIN"
    fdue_seed interval-failing keep
    fdue_run interval-failing yes
    fdue_seed interval clear
    fdue_run interval yes
    fdue_read admin-interval "$FDUE_ADMIN"

    # The collector does not run after this one: a runtime drop-in with a
    # condition that never holds (prepare keeps a copy of its unit under
    # /etc, which a runtime mask would not override; drop-ins from every
    # directory apply).
    install -d -m 0755 "$FDUE_CDROPIN_DIR"
    printf '[Unit]\nConditionPathExists=/run/pezate-scenario-fdue-never\n' > "$FDUE_CDROPIN"
    systemctl daemon-reload || infra "daemon-reload failed"
    fdue_run stale no
    fdue_mark "fdue:stale:collect-condition=$(fdue_prop "$FDUE_COLLECT" ConditionResult)"
    rm -f "$FDUE_CDROPIN"
    systemctl daemon-reload || infra "daemon-reload failed"
    fdue_mark "fdue:collector-back"
    ci0=$(systemctl show -p InvocationID --value "$FDUE_COLLECT" 2> /dev/null || true)
    crc=0
    timeout 600 systemctl start "$FDUE_COLLECT" > "$OUT/fdue-collected-start.txt" 2>&1 || crc=$?
    fdue_mark "fdue:collected:start-rc=$crc"
    fdue_wait_collect "$ci0" yes
    fdue_read collected

    ls -la "$FDUE_DIR" /var/lib/pezate-collect/status > "$OUT/fdue-dirs.txt" 2>&1 || true
    rm -f "$FDUE_DROPIN_DIR/50-scenario-fdue.conf"
    systemctl daemon-reload || true
    copy_logs
    observe phase "$FDUE_P" state checked
}
