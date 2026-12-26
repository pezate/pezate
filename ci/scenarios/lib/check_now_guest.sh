# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, blocked, record_phase, plan_state, plan_field, run_planner,
# json_field, fill, exec_audit_lines, keep_out, copy_logs, $OUT, $BASE,
# $CASE, sign_tty, $KEY, $PLAN_ID, $PLAN_UNIT, $HOST_ID_FILE, $STATE_TIMEOUT).
#
# `pezate check` (start pezate-fetch.service and pezate-scan.service once
# now, man pezate(1) "check") and the first procedure a new user follows:
# check, status, list, show, approve, rollback (q01, q02).
#
# How a check leads to a plan here. The shipped chain is
# pezate-fetch.service -> (OnSuccess=/OnFailure=) pezated-collect.service
# -> (OnSuccess=) pezated-plan.service. In the VM:
#   - the fetcher has no network, so it fails and the collector runs from
#     the synthetic notices prepare placed in input/; a test-only drop-in
#     (/etc/systemd/system/pezate-fetch.service.d/60-scenario-check.conf)
#     sets its per-host delay to 0 and its time limit to 10 s, so that
#     failure comes at once;
#   - prepare cleared the collector's OnSuccess= (a copy of the shipped
#     unit under /etc); chk_chain_on moves that copy aside, so the shipped
#     OnSuccess= starts the planner again, and chk_chain_off puts it back;
#   - the planner finds a recorded answer: one fetch and collector run
#     first (as root), then the request is written (run_planner, as
#     phase_plan does), the answer filled in under its key, and a runtime
#     drop-in (60-scenario-check.conf) gives the planner the recordings,
#     the request's created_at and the plan id. Both planner runs read
#     the scanner's summary from a path where there is none
#     (PEZATE_PLAN_SCAN_SUMMARY), so a scan that ends in between does not
#     change the request.
# The timers are stopped (still enabled) for the whole case, so no start
# but the case's own changes an InvocationID.
#
# Users: scenario-chk-admin (in pezate-admin) and scenario-chk-other (not),
# each command run in a new login (runuser -l), as a person would.
#
# Markers, in the phase named by CHK_PHASE:
#   <tag>:exit=<n>                 exit status of the command
#   <tag>:fetch-started | <tag>:fetch-not-started
#   <tag>:scan-started | <tag>:scan-not-started
#                                  InvocationID of the unit changed or not
#                                  (read 5 s after the command)
#   <tag>:text                     its whole output is the expected one
#
# chk-guards (q01, after prepare): after_chk_guards
#   timer-initial:<timer>=<UnitFileState>, timers:stopped-enabled
#   nogroup:*   scenario-chk-other: refused with the connect error
#   disabled:*  pezate-fetch.timer disabled: check_timer_disabled, five
#               times; disabled:audit-lines=<n> request_refused lines
#               with that code for the uid, disabled:audit-timer=<timer>
#   scan-disabled:*  then pezate-scan.timer disabled instead (same code
#               and uid, the other timer: one more line, so 2 in all),
#               scan-disabled:audit-lines=<n>
#   accepted:*  both timers enabled and stopped, the scanner's ExecStart=
#               replaced by /bin/true for this check only (a runtime
#               drop-in), so both start jobs end done within the
#               executor's short look: accepted, the three fixed lines;
#               accepted:audit-requested=<n>, accepted:audit-started=<n>
#               for the uid, accepted:audit-running=<n>,
#               accepted:audit-failed=<n>, accepted:audit-requested-op=check
#   rate:*      six more checks: check_rate_limited; rate:audit-lines=<n>
#               for the uid; rate-root:* the same as root (uid 0),
#               rate-root:audit-lines=<n>
#   check-plan:<state>             the plan the chain made, or none
#   chain:planner-started          the planner unit started after the check
# chk-polkit (q01, after chk-guards): after_chk_polkit. As pezate-exec
#   (runuser -u, no password asked), each start only queued (--no-block):
#   polkit:<label>:exit=<n>, polkit:<label>:<allowed|refused>,
#   polkit:<label>:msg=<access-denied|interactive|invalid-name|no-such-unit|other>
#   and polkit:<label>:started when the InvocationID changed. Labels:
#     fixed-fetch, fixed-scan      systemctl start of the two fixed units
#     fixed-fetch-busctl           StartUnit of pezate-fetch.service by busctl
#     other                        systemctl start pezated-collect.service
#     restart-fetch                systemctl restart pezate-fetch.service
#     alias                        systemctl start scenario-chk-alias.service,
#                                  a symbolic link in /etc/systemd/system to
#                                  the shipped pezate-fetch.service
#                                  (alias:id=<Id> as systemd resolves it)
#     nosuffix                     systemctl start pezate-fetch
#     nosuffix-busctl              StartUnit of "pezate-fetch" by busctl
#   The messages go to chk-polkit.txt.
# chk-limit (q01, after chk-polkit): after_chk_limit. Root starts
#   pezate-fetch.service until systemd refuses it (StartLimitBurst=):
#   limit:burst=<n>, limit:interval-usec=<n>, limit:root-starts=<n>,
#   limit:root-exit=<n>, limit:root-result=<Result>,
#   limit:root-msg=<job-failed|other|none>; then the executor is restarted
#   (its window is in memory) and `pezate check --json` runs:
#   limit-check:exit=<n>, limit-check:units=<a+b> | limit-check:refused:<code>,
#   limit-check:text (the refusal and its fixed advice: journalctl -u,
#   and reset-failed for a start limit, on standard error),
#   limit-check:fetch-result=<Result>, limit-check:audit-started=<n>,
#   limit-check:audit-running=<n>, limit-check:audit-failed=<n>,
#   limit-check:failed-code=<code>, limit-check:failed-unit=<unit>,
#   limit-check:failed-started=<units or empty>,
#   limit-check:journal-start-limit-line. StartUnit queues the job and
#   systemd fails it at once (start-limit-hit); the executor sees that
#   within its short look and refuses, and does not start the scanner.
#   Then both units are reset (as a person would), the scanner gets
#   ExecStartPre=/bin/sleep 6 (runtime drop-in), the executor is
#   restarted and `pezate check` runs: running:exit=<n>, running:text,
#   running:audit-started=<n>, running:audit-running=<n> (for the uid),
#   running:audit-failed=<n>, running:audit-units=<a+b>,
#   running:audit-running-units=<units>, running:scan-result=<Result>
#   (after its run).
# last-runs (q01; chk_last_runs <tag>): `pezate status` and its --json as
#   the admin, and systemctl show --timestamp=unix of the two units right
#   after. <u> is fetch or scan:
#   <tag>:exit=<n>, <tag>-json:exit=<n>
#   <tag>:<u>-lines=<n>    lines starting "Last fetch: " / "Last scan: "
#   <tag>:lines-together   Last scan is the line right after Last fetch
#   <tag>:after-collector  a "Collector: " line comes before Last fetch
#   <tag>:<u>-form=<form>  the value after the label: unknown, never-ran,
#               never-ran-now (never ran; now: <word>), running-since
#               (running since <time>), prev-ended-now (previous run
#               ended <time>; now: <word>), time-word (<time> <word>, or
#               <time> <word> (<code>)), other, missing (no line)
#   <tag>:<u>-word=<word>  the word, or not-in-list (success, other,
#               the failure words, nothing_due and backing_off of
#               crates/pezate-cli status/units.rs)
#   <tag>:<u>-code=<code>  the code in brackets after the word (the
#               fetcher's backing_off)
#   <tag>:<u>-time=systemd | differs | unknown   the time against
#               ExecMainExitTimestamp (ExecMainStartTimestamp for
#               running-since) as UTC
#   <tag>:<u>-systemd-active=<ActiveState>, <tag>:<u>-systemd-result=<Result>
#   <tag>:json-units=<a+b> (names in order), <tag>:json-<u>-result=<r>,
#   <tag>:json-<u>-active=<a|null>, <tag>:json-<u>-exit=matches-text |
#               null | differs (exit_time against the text's time)
#   Tags: last-initial (start of chk-guards), last-after-check (after the
#   accepted check's chain), last-limit (right after the start-limit
#   refusal), last-running (right after the check_running check, while
#   the scanner's ExecStartPre= sleeps).
# chk-first (q02, after prepare): after_chk_first. The first procedure:
#   first-check:*  accepted, the three fixed lines;
#               first-check:audit-started=<n>, first-check:audit-running=<n>,
#               first-check:audit-failed=<n> (the shipped scanner: its job
#               may outlast the executor's short look),
#               first-check:audit-one-line when exactly one of the two was
#               written
#   check-plan:<state>
#   status:plan-line               `  <plan>  pending` in pezate status
#   list:*, list-pending:*  (chk_list_marks): header, plan-line,
#               lines=<n> (2: no value broke a line), aligned, no-esc,
#               no-planner-text
#   list-done:no-plans             `pezate list --state done` before approval
#   list-xyz:exit=<n>, list-xyz:text, list-xyz-nogroup:text,
#   list-xyz-nosocket:text         an unknown state refused with the fixed
#               message, also for a user who cannot connect and with a
#               socket that does not exist: refused before connecting
#   list-json:*   one line, one plan, plan_id, state, created_at, summary,
#               no-esc, no-planner-text
#   show:exit=<n>, show:names-package, show:no-raw-esc, show:explain-shown
# chk-rollback (q02, after run): after_chk_rollback. A signed pezate
#   rollback of the done plan (a pseudo-terminal, as approve):
#   manual-rollback:exit=<n>, manual-rollback:refused:<code>; when the plan
#   is then awaiting_reboot, the results are kept and the phase exits 10.

CHK_DIR=$BASE/chk
CHK_ADMIN=scenario-chk-admin
CHK_OTHER=scenario-chk-other
CHK_FETCH_DROPIN_DIR=/etc/systemd/system/pezate-fetch.service.d
CHK_FETCH_DROPIN=$CHK_FETCH_DROPIN_DIR/60-scenario-check.conf
CHK_PLAN_DROPIN_DIR=/run/systemd/system/pezated-plan.service.d
CHK_PLAN_DROPIN=$CHK_PLAN_DROPIN_DIR/60-scenario-check.conf
CHK_COLLECT_COPY=/etc/systemd/system/pezated-collect.service
CHK_NOSCAN_DIR=/var/lib/pezate-scenario-noscan
CHK_NOSCAN=$CHK_NOSCAN_DIR/scan-summary.json
CHK_ALIAS=/etc/systemd/system/scenario-chk-alias.service
CHK_SCAN_DROPIN_DIR=/run/systemd/system/pezate-scan.service.d
CHK_SCAN_DROPIN=$CHK_SCAN_DROPIN_DIR/60-scenario-check.conf
CHK_EXEC_AUDIT=/var/log/pezate-exec/audit.jsonl

CHK_DENIED='pezate: cannot connect to the executor: permission denied on /run/pezate-exec/admin/admin.sock; is this user in the pezate-admin group? (log in again after adding it)'
CHK_FETCH_DISABLED='pezate: executor refused: check_timer_disabled (pezate-fetch.timer is disabled on this machine; enable the timer, or to run it by hand: sudo systemctl start pezate-fetch.service)'
CHK_SCAN_DISABLED='pezate: executor refused: check_timer_disabled (pezate-scan.timer is disabled on this machine; enable the timer, or to run it by hand: sudo systemctl start pezate-scan.service)'
CHK_RATE='pezate: executor refused: check_rate_limited (pezate check runs at most once in 10 minutes; try again later)'
CHK_BAD_STATE='pezate: --state is one of: pending, awaiting_second, approved, running, verifying, done, rejected, expired, invalid, rolling_back, rolled_back, awaiting_reboot, needs_attention, superseded'

chk_mark() { observe phase "$CHK_PHASE" path-present "$1"; }

# The three fixed lines of an accepted check (man pezate(1), check).
chk_started_text() {
    for u in pezate-fetch.service pezate-scan.service; do
        printf 'Asked systemd to start %s; it is running or has just finished; see `pezate status` for the result.\n' "$u"
    done
    printf '%s\n' 'This usually takes a few minutes. On a new server, the first fill of the vulnerability sources usually takes 2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading data; pezate asks the AI only when there is something to plan from, and a plan made before the first fill ends is marked because it may miss fixes.'
}

# The refusal of a check whose fetcher start job failed at its start
# limit: the executor's line, then the fixed advice (man pezate(1),
# check; crates/pezate-cli check_now).
chk_limit_text() {
    u=pezate-fetch.service
    printf 'pezate: executor refused: check_unit_failed_to_start (%s: start-limit-hit)\n' "$u"
    printf 'systemd did not start %s. Wait a little and try again; if it keeps failing, run: journalctl -u %s\n' "$u" "$u"
    printf '%s was started too often in a short time and systemd stopped starting it. Wait a few minutes, or, after reading the journal, run: sudo systemctl reset-failed %s (pezate does not reset it for you)\n' "$u" "$u"
}

# chk_scan_dropin <body>: a runtime drop-in for the scanner (removed by
# chk_scan_dropin_off), then daemon-reload.
chk_scan_dropin() {
    install -d -m 0755 "$CHK_SCAN_DROPIN_DIR" || infra "cannot make $CHK_SCAN_DROPIN_DIR"
    printf '[Service]\n%s\n' "$1" > "$CHK_SCAN_DROPIN" || infra "cannot write the scanner drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
}

chk_scan_dropin_off() {
    rm -f -- "$CHK_SCAN_DROPIN"
    systemctl daemon-reload || infra "daemon-reload failed"
}

# chk_exec_restart: restart the executor (its check window is in memory)
# and wait until it answers.
chk_exec_restart() {
    systemctl restart pezated-exec.service || infra "cannot restart the executor"
    w=0
    until pezate status --json > /dev/null 2>&1; do
        [ "$w" -lt 90 ] || infra "the executor did not answer after its restart"
        sleep 1
        w=$((w + 1))
    done
}

chk_users() {
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    getent group pezate-admin > /dev/null 2>&1 || failed "the package did not make the pezate-admin group"
    for u in "$CHK_ADMIN" "$CHK_OTHER"; do
        if ! id "$u" > /dev/null 2>&1; then
            useradd --create-home --shell /bin/sh "$u" || infra "cannot add $u"
        fi
    done
    usermod -aG pezate-admin "$CHK_ADMIN" || infra "cannot add $CHK_ADMIN to pezate-admin"
    CHK_ADMIN_UID=$(id -u "$CHK_ADMIN")
    install -d -m 0700 "$CHK_DIR"
}

# chk_as <user> <tag> <command>: run a fixed command line in a new login
# of <user>; its output in chk-<tag>.out and .err, its status in CHK_RC
# and as <tag>:exit=<n>.
chk_as() {
    u=$1
    t=$2
    shift 2
    CHK_RC=0
    timeout -k 5 120 runuser -l "$u" -c "LANG=C.UTF-8 $*" \
        > "$OUT/chk-$t.out" 2> "$OUT/chk-$t.err" || CHK_RC=$?
    chk_mark "$t:exit=$CHK_RC"
}

# chk_err_is <tag> <text>: <tag>:text when standard error is exactly that
# one line and standard output is empty.
chk_err_is() {
    printf '%s\n' "$2" > "$CHK_DIR/want.txt"
    if cmp -s "$CHK_DIR/want.txt" "$OUT/chk-$1.err" && [ ! -s "$OUT/chk-$1.out" ]; then
        chk_mark "$1:text"
    fi
}

chk_inv() { systemctl show -p InvocationID --value "$1" 2> /dev/null || true; }

# chk_last_runs <tag>: `pezate status` and `pezate status --json` as the
# admin, then systemctl show of the two units (the answers in
# chk-<tag>.out, chk-<tag>-json.out and chk-<tag>-systemd.txt). Markers
# are listed at the top (last-runs).
chk_last_runs() {
    # chk_as sets t, so the tag is kept in lt.
    lt=$1
    chk_as "$CHK_ADMIN" "$lt" 'pezate status'
    chk_as "$CHK_ADMIN" "$lt-json" 'pezate status --json'
    LANG=C systemctl show --no-pager --timestamp=unix -p Id -p ActiveState -p Result \
        -p ExecMainStartTimestamp -p ExecMainExitTimestamp \
        pezate-fetch.service pezate-scan.service > "$OUT/chk-$lt-systemd.txt" 2>&1 || true
    python3 -I - "$OUT/chk-$lt.out" "$OUT/chk-$lt-json.out" "$OUT/chk-$lt-systemd.txt" "$lt" <<'PY' > "$CHK_DIR/marks.txt" || true
import datetime, json, re, sys
text_f, json_f, sd_f, tag = sys.argv[1:5]
T = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
WORDS = {"success", "other", "start-limit-hit", "exit-code", "signal", "timeout",
         "resources", "oom-kill", "core-dump", "watchdog", "protocol", "exec-condition",
         "nothing_due", "backing_off"}
out = []
def clean(s):
    s = str(s)
    return s if re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", s) else "other-value"
def utc(secs):
    return datetime.datetime.fromtimestamp(secs, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
sd = {}
try:
    for blk in open(sd_f, encoding="utf-8").read().strip("\n").split("\n\n"):
        kv = dict(l.split("=", 1) for l in blk.split("\n") if "=" in l)
        if kv.get("Id") in ("pezate-fetch.service", "pezate-scan.service"):
            sd[kv["Id"]] = kv
except OSError:
    pass
try:
    lines = open(text_f, encoding="utf-8", errors="replace").read().split("\n")
except OSError:
    lines = []
units = {"fetch": ("Last fetch: ", "pezate-fetch.service"), "scan": ("Last scan: ", "pezate-scan.service")}
idx = {}
texttime = {}
for u, (label, name) in units.items():
    hits = [i for i, l in enumerate(lines) if l.startswith(label)]
    out.append("%s-lines=%d" % (u, len(hits)))
    if not hits:
        out.append("%s-form=missing" % u)
        continue
    idx[u] = hits[0]
    v = lines[hits[0]][len(label):]
    word, when, code = None, None, None
    m_prev = re.fullmatch(r"previous run ended (%s); now: ([a-z0-9-]+)" % T, v)
    m_time = re.fullmatch(r"(%s) ([a-z0-9_-]+)(?: \(([a-z0-9_]+)\))?" % T, v)
    m_never = re.fullmatch(r"never ran; now: ([a-z0-9-]+)", v)
    m_run = re.fullmatch(r"running since (%s|unknown)" % T, v)
    if v == "unknown":
        form = "unknown"
    elif v == "never ran":
        form = "never-ran"
    elif m_never:
        form, word = "never-ran-now", m_never.group(1)
    elif m_run:
        form, when = "running-since", m_run.group(1)
    elif m_prev:
        form, when, word = "prev-ended-now", m_prev.group(1), m_prev.group(2)
    elif m_time:
        form, when, word, code = "time-word", m_time.group(1), m_time.group(2), m_time.group(3)
    else:
        form = "other"
    out.append("%s-form=%s" % (u, form))
    if word is not None:
        out.append("%s-word=%s" % (u, word if word in WORDS else "not-in-list"))
    if code is not None:
        out.append("%s-code=%s" % (u, clean(code)))
    texttime[u] = when
    s = sd.get(name)
    if s:
        out.append("%s-systemd-active=%s" % (u, clean(s.get("ActiveState", ""))))
        out.append("%s-systemd-result=%s" % (u, clean(s.get("Result", ""))))
    if when is not None:
        key = "ExecMainStartTimestamp" if form == "running-since" else "ExecMainExitTimestamp"
        raw = (s or {}).get(key, "")
        if when == "unknown" or not re.fullmatch(r"@\d{1,19}", raw):
            out.append("%s-time=unknown" % u)
        else:
            out.append("%s-time=%s" % (u, "systemd" if utc(int(raw[1:])) == when else "differs"))
if "fetch" in idx and "scan" in idx and idx["scan"] == idx["fetch"] + 1:
    out.append("lines-together")
if "fetch" in idx and any(l.startswith("Collector: ") for l in lines[:idx["fetch"]]):
    out.append("after-collector")
try:
    j = json.loads(open(json_f, encoding="utf-8").read())
    us = j.get("units")
    out.append("json-units=" + "+".join(clean(x.get("name")) for x in us))
    for x in us:
        u = {"pezate-fetch.service": "fetch", "pezate-scan.service": "scan"}.get(x.get("name"))
        if not u:
            continue
        out.append("json-%s-result=%s" % (u, clean(x.get("result"))))
        a = x.get("active_state")
        out.append("json-%s-active=%s" % (u, "null" if a is None else clean(a)))
        e = x.get("exit_time")
        if e is None:
            out.append("json-%s-exit=null" % u)
        else:
            out.append("json-%s-exit=%s" % (u, "matches-text" if e == texttime.get(u) else "differs"))
except Exception:
    out.append("json-units=unreadable")
print("\n".join(tag + ":" + x for x in out))
PY
    while read -r m; do [ -z "$m" ] || chk_mark "$m"; done < "$CHK_DIR/marks.txt"
}

chk_inv_save() {
    CHK_F0=$(chk_inv pezate-fetch.service)
    CHK_S0=$(chk_inv pezate-scan.service)
}

# chk_inv_marks <tag>: whether either unit started since chk_inv_save.
chk_inv_marks() {
    sleep 5
    f=$(chk_inv pezate-fetch.service)
    s=$(chk_inv pezate-scan.service)
    if [ -n "$f" ] && [ "$f" != "$CHK_F0" ]; then chk_mark "$1:fetch-started"; else chk_mark "$1:fetch-not-started"; fi
    if [ -n "$s" ] && [ "$s" != "$CHK_S0" ]; then chk_mark "$1:scan-started"; else chk_mark "$1:scan-not-started"; fi
}

# chk_wait_idle [seconds]: wait until the fetcher, the collector and the
# planner are not running and have no job (default 600 s).
chk_wait_idle() {
    lim=${1:-600}
    w=0
    while :; do
        busy=no
        for u in pezate-fetch.service pezated-collect.service "$PLAN_UNIT"; do
            a=$(systemctl show -p ActiveState --value "$u" 2> /dev/null || true)
            case $a in activating | active | deactivating | reloading) busy=yes ;; esac
        done
        j=$(systemctl list-jobs --no-legend --no-pager 2> /dev/null |
            grep -E 'pezate-fetch|pezated-collect|pezated-plan' || true)
        [ -z "$j" ] || busy=yes
        [ "$busy" = yes ] || return 0
        [ "$w" -lt "$lim" ] || return 1
        sleep 2
        w=$((w + 2))
    done
}

# chk_audit_count <from-line> <event> <code or -> <uid or ->: lines of the
# executor's audit log after <from-line> with that event, code and uid.
chk_audit_count() {
    python3 -I -c '
import json, sys
path, start, ev, code, uid = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except OSError:
    lines = []
n = 0
for raw in lines[start:]:
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    d = j.get("data") or {}
    if j.get("event") != ev:
        continue
    if code != "-" and d.get("code") != code:
        continue
    if uid != "-" and str(d.get("uid")) != uid:
        continue
    n += 1
print(n)' "$CHK_EXEC_AUDIT" "$@" 2> /dev/null || echo unknown
}

# chk_audit_field <from-line> <event> <code or -> <field>: the field of the
# first such line, when it is a short plain value.
chk_audit_field() {
    python3 -I -c '
import json, re, sys
path, start, ev, code, field = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except OSError:
    lines = []
for raw in lines[start:]:
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    d = j.get("data") or {}
    if j.get("event") == ev and (code == "-" or d.get("code") == code):
        v = d.get(field)
        if isinstance(v, list):
            v = "+".join(str(x) for x in v)
        v = str(v) or "empty"
        print(v if re.fullmatch(r"[A-Za-z0-9._+@-]{1,128}", v) else "other")
        break
else:
    print("none")' "$CHK_EXEC_AUDIT" "$@" 2> /dev/null || echo unknown
}

# The timers stay enabled and are stopped, so nothing starts the units
# but the case. Each timer's UnitFileState as installed is recorded; one
# that is not enabled is enabled (a check would be refused).
chk_timers_stop() {
    for t in pezate-fetch.timer pezate-scan.timer; do
        st=$(systemctl show -p UnitFileState --value "$t" 2> /dev/null || true)
        case $st in '' | *[!a-z-]*) st=unknown ;; esac
        chk_mark "timer-initial:$t=$st"
        [ "$st" = enabled ] || systemctl enable "$t" > /dev/null 2>&1 || infra "cannot enable $t"
        systemctl stop "$t" || infra "cannot stop $t"
    done
    a1=$(systemctl show -p UnitFileState --value pezate-fetch.timer)
    a2=$(systemctl show -p UnitFileState --value pezate-scan.timer)
    b1=$(systemctl show -p ActiveState --value pezate-fetch.timer)
    b2=$(systemctl show -p ActiveState --value pezate-scan.timer)
    if [ "$a1$a2" = enabledenabled ] && [ "$b1$b2" = inactiveinactive ]; then
        chk_mark timers:stopped-enabled
    fi
}

chk_timers_restore() {
    systemctl enable pezate-fetch.timer pezate-scan.timer > /dev/null 2>&1 || true
    systemctl start pezate-fetch.timer pezate-scan.timer || true
}

# Ready the chain so that a check leads to a plan (see the top).
chk_chain_on() {
    [ -f "$CASE/answer.tmpl.json" ] || infra "no answer.tmpl.json in the case"
    install -d -m 0755 "$CHK_FETCH_DROPIN_DIR" || infra "cannot make $CHK_FETCH_DROPIN_DIR"
    printf '[Service]\nEnvironment=PEZATE_FETCH_JITTER_MAX_SECS=0\nEnvironment=PEZATE_FETCH_TIMEOUT_SECS=10\n' \
        > "$CHK_FETCH_DROPIN" || infra "cannot write the fetcher drop-in"
    systemctl daemon-reload || infra "daemon-reload failed"
    chk_wait_idle 600 || infra "the fetcher, collector or planner did not settle"
    # One fetch and collector run first (OnSuccess= still cleared), so the
    # collector's status is as after the check's own run.
    rc=0
    systemctl start pezate-fetch.service > "$OUT/chk-warmup.txt" 2>&1 || rc=$?
    chk_wait_idle 600 || infra "the warm-up fetch did not settle"
    systemctl show pezate-fetch.service -p Result,ExecMainStatus >> "$OUT/chk-warmup.txt" 2>&1 || true
    chk_mark "warmup:exit=$rc"
    # The request, as phase_plan makes it, with no scanner summary.
    install -d -o root -g root -m 0755 "$CHK_NOSCAN_DIR" || infra "cannot make $CHK_NOSCAN_DIR"
    work=/var/lib/pezate/scenario
    rm -rf "$work"
    install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
    req=$work/request.json
    PLAN_STEP=chk-request
    run_planner "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID" \
        "PEZATE_PLAN_SCAN_SUMMARY=$CHK_NOSCAN" || infra "pezated-plan --write-request failed"
    cp "$req" "$OUT/request.json"
    NOW=$(json_field "$req" created_at)
    INVENTORY_HASH=$(json_field "$req" inventory_hash)
    key=$(json_field "$req" request_key)
    case $key in *[!0-9a-f]* | '') infra "bad request_key" ;; esac
    HOST_ID=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read $HOST_ID_FILE"
    EXPIRES=$(date -u -d "$NOW + 24 hours" +%Y-%m-%dT%H:%M:%SZ)
    fill "$CASE/answer.tmpl.json" "$work/rec/$key.json"
    chown pezate:pezate "$work/rec/$key.json"
    cp "$work/rec/$key.json" "$OUT/recording.json"
    printf '%s\n' "$NOW" > "$CHK_DIR/now"
    install -d -m 0755 "$CHK_PLAN_DROPIN_DIR"
    {
        echo "[Service]"
        echo "Environment=PEZATE_PLAN_RECORDINGS=$work/rec"
        echo "Environment=PEZATE_PLAN_NOW=$NOW"
        echo "Environment=PEZATE_PLAN_PLAN_ID=$PLAN_ID"
        echo "Environment=PEZATE_PLAN_SCAN_SUMMARY=$CHK_NOSCAN"
    } > "$CHK_PLAN_DROPIN" || infra "cannot write the planner drop-in"
    # The shipped OnSuccess= of the collector back.
    if [ -f "$CHK_COLLECT_COPY" ]; then
        mv -- "$CHK_COLLECT_COPY" "$CHK_DIR/collect-no-onsuccess.service" ||
            infra "cannot move the collector copy aside"
    fi
    systemctl daemon-reload || infra "daemon-reload failed"
    case " $(systemctl show -p OnSuccess --value pezated-collect.service) " in
        *" $PLAN_UNIT "*) chk_mark collect-on-success:restored ;;
        *) infra "the collector's OnSuccess= did not come back" ;;
    esac
    CHK_P0=$(chk_inv "$PLAN_UNIT")
    CHK_PLAN_AUDIT0=$(plan_audit_lines)
}

# The chain as prepare left it: no planner after the collector, no
# recordings.
chk_chain_off() {
    if [ -f "$CHK_DIR/collect-no-onsuccess.service" ]; then
        mv -- "$CHK_DIR/collect-no-onsuccess.service" "$CHK_COLLECT_COPY" ||
            infra "cannot put the collector copy back"
    fi
    rm -f -- "$CHK_PLAN_DROPIN"
    systemctl daemon-reload || infra "daemon-reload failed"
}

# chk_wait_plan: wait (at most 900 s) for the plan the chain makes, then
# for the chain to settle; check-plan:<state> or check-plan:none.
chk_wait_plan() {
    w=0
    s=""
    while :; do
        s=$(plan_field state)
        [ -z "$s" ] || break
        [ "$w" -lt 900 ] || break
        sleep 5
        w=$((w + 5))
    done
    chk_wait_idle 300 || true
    journalctl -u "$PLAN_UNIT" --no-pager -o cat > "$OUT/chk-planner.txt" 2>&1 || true
    journalctl -u pezated-collect.service --no-pager -o cat > "$OUT/chk-collect.txt" 2>&1 || true
    journalctl -u pezate-fetch.service --no-pager -o cat > "$OUT/chk-fetch.txt" 2>&1 || true
    case $s in '' | *[!a-z_]*) chk_mark check-plan:none ;; *) chk_mark "check-plan:$s" ;; esac
    p1=$(chk_inv "$PLAN_UNIT")
    if [ -n "$p1" ] && [ "$p1" != "$CHK_P0" ]; then chk_mark chain:planner-started; fi
    tail -n "+$((CHK_PLAN_AUDIT0 + 1))" /var/lib/pezate/audit.jsonl > "$OUT/chk-plan-audit-new.jsonl" 2> /dev/null || true
    [ -z "$s" ] || observe phase "$CHK_PHASE" path-present submitted
}

phase_chk_guards() {
    CHK_PHASE=after_chk_guards
    chk_users
    # Before the case starts either unit.
    chk_last_runs last-initial
    chk_timers_stop
    chk_chain_on
    a0=$(exec_audit_lines)
    uid=$CHK_ADMIN_UID

    # A user not in pezate-admin.
    chk_inv_save
    chk_as "$CHK_OTHER" nogroup 'pezate check'
    chk_err_is nogroup "$CHK_DENIED"
    chk_inv_marks nogroup

    # pezate-fetch.timer disabled: refused five times, one audit line.
    systemctl disable pezate-fetch.timer > /dev/null 2>&1 || infra "cannot disable pezate-fetch.timer"
    chk_inv_save
    i=1
    while [ "$i" -le 5 ]; do
        chk_as "$CHK_ADMIN" "disabled-$i" 'pezate check'
        chk_err_is "disabled-$i" "$CHK_FETCH_DISABLED"
        i=$((i + 1))
    done
    chk_inv_marks disabled
    chk_mark "disabled:audit-lines=$(chk_audit_count "$a0" request_refused check_timer_disabled "$uid")"
    chk_mark "disabled:audit-timer=$(chk_audit_field "$a0" request_refused check_timer_disabled timer)"
    systemctl enable pezate-fetch.timer > /dev/null 2>&1 || infra "cannot enable pezate-fetch.timer"

    # pezate-scan.timer disabled instead: the same code and uid.
    systemctl disable pezate-scan.timer > /dev/null 2>&1 || infra "cannot disable pezate-scan.timer"
    chk_inv_save
    chk_as "$CHK_ADMIN" scan-disabled 'pezate check'
    chk_err_is scan-disabled "$CHK_SCAN_DISABLED"
    chk_inv_marks scan-disabled
    chk_mark "scan-disabled:audit-lines=$(chk_audit_count "$a0" request_refused check_timer_disabled "$uid")"
    systemctl enable pezate-scan.timer > /dev/null 2>&1 || infra "cannot enable pezate-scan.timer"

    # Both timers enabled, still stopped: accepted.
    a1=$(exec_audit_lines)
    b1=$(systemctl show -p ActiveState --value pezate-fetch.timer)
    b2=$(systemctl show -p ActiveState --value pezate-scan.timer)
    if [ "$b1$b2" = inactiveinactive ]; then chk_mark accepted:timers-stopped; fi
    # The scanner's start job (Type=oneshot) lasts as long as its run; a
    # run that ends at once makes both jobs end done within the executor's
    # short look, so the success line is check_started.
    chk_scan_dropin 'ExecStart=
ExecStart=/bin/true'
    chk_inv_save
    chk_as "$CHK_ADMIN" accepted 'pezate check'
    chk_started_text > "$CHK_DIR/want.txt"
    if cmp -s "$CHK_DIR/want.txt" "$OUT/chk-accepted.out" && [ ! -s "$OUT/chk-accepted.err" ]; then
        chk_mark accepted:text
    fi
    chk_inv_marks accepted
    chk_scan_dropin_off
    chk_mark "accepted:audit-requested=$(chk_audit_count "$a1" check_requested - "$uid")"
    chk_mark "accepted:audit-started=$(chk_audit_count "$a1" check_started - "$uid")"
    chk_mark "accepted:audit-running=$(chk_audit_count "$a1" check_running - -)"
    chk_mark "accepted:audit-failed=$(chk_audit_count "$a1" check_unit_failed_to_start - -)"
    chk_mark "accepted:audit-requested-op=$(chk_audit_field "$a1" check_requested - op)"
    chk_mark "accepted:audit-started-units=$(chk_audit_field "$a1" check_started - units)"

    # Inside the window: refused, one audit line per uid.
    a2=$(exec_audit_lines)
    chk_inv_save
    i=1
    while [ "$i" -le 6 ]; do
        chk_as "$CHK_ADMIN" "rate-$i" 'pezate check'
        chk_err_is "rate-$i" "$CHK_RATE"
        i=$((i + 1))
    done
    rc=0
    pezate check > "$OUT/chk-rate-root.out" 2> "$OUT/chk-rate-root.err" || rc=$?
    chk_mark "rate-root:exit=$rc"
    chk_err_is rate-root "$CHK_RATE"
    pezate check > /dev/null 2>&1 || true
    chk_inv_marks rate
    chk_mark "rate:audit-lines=$(chk_audit_count "$a2" request_refused check_rate_limited "$uid")"
    chk_mark "rate-root:audit-lines=$(chk_audit_count "$a2" request_refused check_rate_limited 0)"
    chk_mark "rate:audit-requested=$(chk_audit_count "$a2" check_requested - -)"

    # The plan the check led to.
    chk_wait_plan
    # The accepted check's runs: the fetcher failed (no network), the
    # scanner ran /bin/true.
    chk_last_runs last-after-check
    chk_chain_off
    record_phase after_chk_guards "$(plan_state)"
}

# chk_polkit_try <label> <command...>: run as pezate-exec, no password.
chk_polkit_try() {
    l=$1
    shift
    chk_inv_save
    rc=0
    out=$(timeout -k 5 60 runuser -u pezate-exec -- "$@" 2>&1) || rc=$?
    printf '%s rc=%s %s\n' "$l" "$rc" "$(printf '%s' "$out" | tr '\n' ' ')" >> "$OUT/chk-polkit.txt"
    chk_mark "polkit:$l:exit=$rc"
    if [ "$rc" = 0 ]; then
        chk_mark "polkit:$l:allowed"
    else
        chk_mark "polkit:$l:refused"
        case $out in
            *'Access denied'* | *AccessDenied*) m=access-denied ;;
            *'Interactive authentication required'* | *InteractiveAuthorizationRequired*) m=interactive ;;
            *'not valid'* | *InvalidArgs* | *'Invalid argument'*) m=invalid-name ;;
            *'not found'* | *NoSuchUnit*) m=no-such-unit ;;
            *) m=other ;;
        esac
        chk_mark "polkit:$l:msg=$m"
    fi
    sleep 3
    f=$(chk_inv pezate-fetch.service)
    s=$(chk_inv pezate-scan.service)
    if { [ -n "$f" ] && [ "$f" != "$CHK_F0" ]; } || { [ -n "$s" ] && [ "$s" != "$CHK_S0" ]; }; then
        chk_mark "polkit:$l:started"
    fi
    chk_wait_idle 300 || true
}

phase_chk_polkit() {
    CHK_PHASE=after_chk_polkit
    observe phase "$CHK_PHASE" state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    id pezate-exec > /dev/null 2>&1 || failed "the package did not make the pezate-exec user"
    install -d -m 0700 "$CHK_DIR"
    : > "$OUT/chk-polkit.txt"
    chk_wait_idle 600 || infra "the fetcher, collector or planner did not settle"
    src=$(systemctl show -p FragmentPath --value pezate-fetch.service)
    [ -f "$src" ] || infra "no unit file for pezate-fetch.service"
    ln -s -- "$src" "$CHK_ALIAS" || infra "cannot make the alias"
    systemctl daemon-reload || infra "daemon-reload failed"
    aid=$(systemctl show -p Id --value scenario-chk-alias.service 2> /dev/null || true)
    case $aid in '' | *[!A-Za-z0-9@._-]*) aid=other ;; esac
    chk_mark "alias:id=$aid"
    sc='--no-block --no-ask-password'
    bc='--allow-interactive-authorization=no call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StartUnit ss'
    # shellcheck disable=SC2086
    chk_polkit_try fixed-fetch systemctl $sc start pezate-fetch.service
    # shellcheck disable=SC2086
    chk_polkit_try fixed-scan systemctl $sc start pezate-scan.service
    # shellcheck disable=SC2086
    chk_polkit_try fixed-fetch-busctl busctl $bc pezate-fetch.service replace
    # shellcheck disable=SC2086
    chk_polkit_try other systemctl $sc start pezated-collect.service
    # shellcheck disable=SC2086
    chk_polkit_try restart-fetch systemctl $sc restart pezate-fetch.service
    # shellcheck disable=SC2086
    chk_polkit_try alias systemctl $sc start scenario-chk-alias.service
    # shellcheck disable=SC2086
    chk_polkit_try nosuffix systemctl $sc start pezate-fetch
    # shellcheck disable=SC2086
    chk_polkit_try nosuffix-busctl busctl $bc pezate-fetch replace
    rm -f -- "$CHK_ALIAS"
    systemctl daemon-reload || infra "daemon-reload failed"
    copy_logs
}

phase_chk_limit() {
    CHK_PHASE=after_chk_limit
    observe phase "$CHK_PHASE" state checked
    chk_users
    bu=$(systemctl show -p StartLimitBurst --value pezate-fetch.service 2> /dev/null || true)
    iv=$(systemctl show -p StartLimitIntervalUSec --value pezate-fetch.service 2> /dev/null || true)
    case $bu in '' | *[!0-9]*) bu=unknown ;; esac
    case $iv in '' | *[!0-9a-z]*) iv=unknown ;; esac
    chk_mark "limit:burst=$bu"
    chk_mark "limit:interval=$iv"
    chk_wait_idle 600 || infra "the fetcher, collector or planner did not settle"
    : > "$OUT/chk-limit-root.txt"
    i=0
    rc=0
    r=""
    while [ "$i" -lt 30 ]; do
        i=$((i + 1))
        rc=0
        systemctl start pezate-fetch.service > "$CHK_DIR/start.txt" 2>&1 || rc=$?
        r=$(systemctl show -p Result --value pezate-fetch.service 2> /dev/null || true)
        printf 'start %s rc=%s result=%s %s\n' "$i" "$rc" "$r" "$(tr '\n' ' ' < "$CHK_DIR/start.txt")" \
            >> "$OUT/chk-limit-root.txt"
        [ "$rc" = 0 ] || break
        [ "$r" != start-limit-hit ] || break
        chk_wait_idle 300 || break
    done
    case $r in '' | *[!a-z-]*) r=unknown ;; esac
    chk_mark "limit:root-starts=$i"
    chk_mark "limit:root-exit=$rc"
    chk_mark "limit:root-result=$r"
    if [ "$rc" != 0 ]; then
        if grep -q 'failed' "$CHK_DIR/start.txt"; then chk_mark limit:root-msg=job-failed; else chk_mark limit:root-msg=other; fi
    else
        chk_mark limit:root-msg=none
    fi
    chk_wait_idle 300 || true
    # The executor's window is in memory: a restart forgets it.
    chk_exec_restart
    a0=$(exec_audit_lines)
    t0=$(date +%s)
    chk_inv_save
    chk_as "$CHK_ADMIN" limit-check 'pezate check --json'
    u=$(python3 -I -c '
import json, re, sys
try:
    j = json.loads(open(sys.argv[1]).read())
    u = j["units"]
    print("+".join(x for x in u if re.fullmatch(r"[a-z0-9.@-]{1,64}", x)))
except Exception:
    print("")' "$OUT/chk-limit-check.out" 2> /dev/null || true)
    [ -z "$u" ] || chk_mark "limit-check:units=$u"
    c=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\) .*/\1/p' "$OUT/chk-limit-check.err" | head -n 1)
    [ -z "$c" ] || chk_mark "limit-check:refused:$c"
    chk_limit_text > "$CHK_DIR/want.txt"
    if cmp -s "$CHK_DIR/want.txt" "$OUT/chk-limit-check.err" && [ ! -s "$OUT/chk-limit-check.out" ]; then
        chk_mark limit-check:text
    fi
    chk_inv_marks limit-check
    r=$(systemctl show -p Result --value pezate-fetch.service 2> /dev/null || true)
    case $r in '' | *[!a-z-]*) r=unknown ;; esac
    chk_mark "limit-check:fetch-result=$r"
    # The fetcher left at its start limit.
    chk_last_runs last-limit
    chk_mark "limit-check:audit-started=$(chk_audit_count "$a0" check_started - -)"
    chk_mark "limit-check:audit-failed=$(chk_audit_count "$a0" check_unit_failed_to_start - -)"
    chk_mark "limit-check:audit-running=$(chk_audit_count "$a0" check_running - -)"
    chk_mark "limit-check:failed-code=$(chk_audit_field "$a0" check_unit_failed_to_start - code)"
    chk_mark "limit-check:failed-unit=$(chk_audit_field "$a0" check_unit_failed_to_start - unit)"
    chk_mark "limit-check:failed-started=$(chk_audit_field "$a0" check_unit_failed_to_start - started)"
    journalctl -u pezate-fetch.service --since "@$t0" --no-pager -o cat > "$OUT/chk-limit-journal.txt" 2>&1 || true
    if grep -q 'Start request repeated too quickly' "$OUT/chk-limit-journal.txt"; then
        chk_mark limit-check:journal-start-limit-line
    fi
    # The fetcher was left at its limit (pezate does not reset it); the
    # person's reset, then a check whose scanner job outlasts the short
    # look (ExecStartPre= sleeps 6 s): accepted, check_running, not
    # check_started.
    systemctl reset-failed pezate-fetch.service pezate-scan.service > /dev/null 2>&1 || true
    chk_wait_idle 300 || true
    chk_scan_dropin 'ExecStartPre=/bin/sleep 6'
    chk_exec_restart
    a0=$(exec_audit_lines)
    chk_inv_save
    chk_as "$CHK_ADMIN" running 'pezate check'
    # At once, while the scanner's ExecStartPre= still sleeps.
    chk_last_runs last-running
    chk_started_text > "$CHK_DIR/want.txt"
    if cmp -s "$CHK_DIR/want.txt" "$OUT/chk-running.out" && [ ! -s "$OUT/chk-running.err" ]; then
        chk_mark running:text
    fi
    chk_inv_marks running
    chk_mark "running:audit-started=$(chk_audit_count "$a0" check_started - -)"
    chk_mark "running:audit-running=$(chk_audit_count "$a0" check_running - "$CHK_ADMIN_UID")"
    chk_mark "running:audit-failed=$(chk_audit_count "$a0" check_unit_failed_to_start - -)"
    chk_mark "running:audit-units=$(chk_audit_field "$a0" check_running - units)"
    chk_mark "running:audit-running-units=$(chk_audit_field "$a0" check_running - running)"
    w=0
    while [ "$(systemctl show -p ActiveState --value pezate-scan.service)" != inactive ] ||
        systemctl list-jobs --no-legend --no-pager 2> /dev/null | grep -q pezate-scan; do
        [ "$w" -lt 600 ] || break
        sleep 2
        w=$((w + 2))
    done
    r=$(systemctl show -p Result --value pezate-scan.service 2> /dev/null || true)
    case $r in '' | *[!a-z-]*) r=unknown ;; esac
    chk_mark "running:scan-result=$r"
    chk_wait_idle 300 || true
    chk_scan_dropin_off
    systemctl reset-failed pezate-fetch.service pezate-scan.service > /dev/null 2>&1 || true
    rm -f -- "$CHK_FETCH_DROPIN"
    systemctl daemon-reload || true
    chk_timers_restore
    copy_logs
}

# chk_list_marks <tag> <file>: the text of pezate list.
chk_list_marks() {
    python3 -I - "$2" "$PLAN_ID" "$(cat "$CHK_DIR/now")" "$1" <<'PY' > "$CHK_DIR/marks.txt" || true
import re, sys
raw = open(sys.argv[1], "rb").read()
plan, now, tag = sys.argv[2], sys.argv[3], sys.argv[4]
out = []
if b"\x1b" not in raw:
    out.append("no-esc")
if b"CHKMARK" not in raw:
    out.append("no-planner-text")
text = raw.decode("utf-8", "replace")
lines = text.split("\n")
if lines and lines[-1] == "":
    lines.pop()
out.append("lines=%d" % len(lines))
if lines and lines[0].split() == ["PLAN_ID", "STATE", "CREATED", "SUMMARY"]:
    out.append("header")
want = [plan, "pending", now, "1 package: scenario-synth-a"]
for l in lines[1:]:
    cols = re.split(r"  +", l.rstrip(" "))
    if cols == want:
        out.append("plan-line")
        h = lines[0]
        starts_h = [h.index(x) for x in ("PLAN_ID", "STATE", "CREATED", "SUMMARY")]
        starts_l = [l.index(want[0]), l.index("pending", len(plan)), l.index(now), l.index(want[3])]
        if starts_h == starts_l:
            out.append("aligned")
print("\n".join(tag + ":" + x for x in out))
PY
    while read -r m; do [ -z "$m" ] || chk_mark "$m"; done < "$CHK_DIR/marks.txt"
}

phase_chk_first() {
    CHK_PHASE=after_chk_first
    chk_users
    chk_timers_stop
    chk_chain_on

    # 1. pezate check (the shipped scanner: its job may outlast the
    # executor's short look, so check_started or check_running).
    a0=$(exec_audit_lines)
    chk_inv_save
    chk_as "$CHK_ADMIN" first-check 'pezate check'
    chk_started_text > "$CHK_DIR/want.txt"
    if cmp -s "$CHK_DIR/want.txt" "$OUT/chk-first-check.out" && [ ! -s "$OUT/chk-first-check.err" ]; then
        chk_mark first-check:text
    fi
    chk_inv_marks first-check
    n1=$(chk_audit_count "$a0" check_started - -)
    n2=$(chk_audit_count "$a0" check_running - -)
    chk_mark "first-check:audit-started=$n1"
    chk_mark "first-check:audit-running=$n2"
    if [ "$n1$n2" = 10 ] || [ "$n1$n2" = 01 ]; then chk_mark first-check:audit-one-line; fi
    chk_mark "first-check:audit-failed=$(chk_audit_count "$a0" check_unit_failed_to_start - -)"
    chk_wait_plan
    chk_chain_off

    # 2. pezate status shows the plan.
    chk_as "$CHK_ADMIN" status 'pezate status'
    if grep -qE "^  $PLAN_ID  pending( |\$)" "$OUT/chk-status.out"; then
        chk_mark status:plan-line
    fi

    # 3. pezate list, its filter, an unknown state and --json.
    chk_as "$CHK_ADMIN" list 'pezate list'
    chk_list_marks list "$OUT/chk-list.out"
    chk_as "$CHK_ADMIN" list-pending 'pezate list --state pending'
    chk_list_marks list-pending "$OUT/chk-list-pending.out"
    chk_as "$CHK_ADMIN" list-done 'pezate list --state done'
    if [ "$(cat "$OUT/chk-list-done.out")" = "no plans" ] && [ "$(wc -l < "$OUT/chk-list-done.out")" = 1 ]; then
        chk_mark list-done:no-plans
    fi
    chk_as "$CHK_ADMIN" list-xyz 'pezate list --state xyz'
    chk_err_is list-xyz "$CHK_BAD_STATE"
    chk_as "$CHK_OTHER" list-xyz-nogroup 'pezate list --state xyz'
    chk_err_is list-xyz-nogroup "$CHK_BAD_STATE"
    chk_as "$CHK_ADMIN" list-xyz-nosocket 'pezate list --state xyz --socket /nonexistent/x.sock'
    chk_err_is list-xyz-nosocket "$CHK_BAD_STATE"
    chk_as "$CHK_ADMIN" list-json 'pezate list --json'
    python3 -I - "$OUT/chk-list-json.out" "$PLAN_ID" "$(cat "$CHK_DIR/now")" <<'PY' > "$CHK_DIR/marks.txt" || true
import json, sys
raw = open(sys.argv[1], "rb").read()
plan, now = sys.argv[2], sys.argv[3]
out = []
if b"\x1b" not in raw:
    out.append("no-esc")
if b"CHKMARK" not in raw:
    out.append("no-planner-text")
if raw.count(b"\n") == 1 and raw.endswith(b"\n"):
    out.append("one-line")
try:
    j = json.loads(raw)
    ps = j.get("plans")
    out.append("plans=%d" % len(ps))
    for p in ps:
        if p.get("plan_id") == plan:
            out.append("plan_id")
            if p.get("state") == "pending":
                out.append("state=pending")
            if p.get("created_at") == now:
                out.append("created_at=now")
            if p.get("summary") == "1 package: scenario-synth-a":
                out.append("summary")
except Exception:
    out.append("unreadable")
print("\n".join("list-json:" + x for x in out))
PY
    while read -r m; do [ -z "$m" ] || chk_mark "$m"; done < "$CHK_DIR/marks.txt"

    # 4. pezate show.
    chk_as "$CHK_ADMIN" show "pezate show $PLAN_ID"
    if grep -q 'scenario-synth-a' "$OUT/chk-show.out"; then chk_mark show:names-package; fi
    if grep -q 'CHKMARK-EXPLAIN' "$OUT/chk-show.out"; then chk_mark show:explain-shown; fi
    if python3 -I -c 'import sys; sys.exit(b"\x1b" in open(sys.argv[1], "rb").read())' "$OUT/chk-show.out"; then
        chk_mark show:no-raw-esc
    fi
    record_phase after_chk_first "$(plan_state)"
}

# The plan done, rolled back by hand with a signed pezate rollback.
phase_chk_rollback() {
    p=after_chk_rollback
    [ ! -e "$OUT/submit-refused" ] || return 0
    rc=0
    sign_tty y pezate rollback "$PLAN_ID" --key "$KEY" \
        > "$OUT/chk-rollback.txt" 2>&1 || rc=$?
    observe phase $p path-present "manual-rollback:exit=$rc"
    c=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/chk-rollback.txt" | head -n 1)
    [ -z "$c" ] || observe phase $p path-present "manual-rollback:refused:$c"
    w=0
    while :; do
        s=$(plan_state)
        case $s in rolling_back) ;; *) break ;; esac
        [ "$w" -lt "$STATE_TIMEOUT" ] || infra "the plan stayed rolling_back"
        sleep 5
        w=$((w + 5))
    done
    record_phase $p "$s"
    if [ "$s" = awaiting_reboot ]; then
        keep_out
        exit 10
    fi
}
