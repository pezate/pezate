# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, plan_field, plan_state, wait_verifying, $OUT, $PLAN_ID).
# Inside a disposable test VM only.
#
# k53: pezate's own fetcher fails while an approved plan waits for its
# second health check. The VM has no outside network, so a run of
# pezate-fetch.service that tries a source ends failed. These phases
# record facts only; expect.json says what the case expects of them.
#
# Phases:
#   of-setup (after prepare): stop pezate-fetch.timer, so the hourly run
#     does not start at a random time, wait until pezate-fetch.service is
#     not running, and record what it was. Markers in after_of_setup:
#       of-setup:timer-was=<is-active>        pezate-fetch.timer before
#       of-setup:timer-stopped
#       of-setup:fetch-was=<ActiveState>/<Result>   pezate-fetch.service
#       of-setup:failed-unit=<unit>           each unit systemctl --failed
#                                             lists then (none: of-setup:failed-none)
#   of-verify (after approve): wait until the plan is verifying, then
#     start pezate-fetch.service without waiting for it, and wait until
#     it ends or until 30 s before the second check is due. Then wait
#     until the plan leaves verifying and the rollback (if any) has
#     ended. Markers in after_of_verify:
#       of:fetch-before-due=failed|ended-not-failed|still-running
#       of:fetch:<Property>=<value>   systemctl show -p ActiveState,
#                                     Result,ExecMainCode,ExecMainStatus,
#                                     NRestarts of pezate-fetch.service
#                                     right after it ended (or at the
#                                     deadline)
#       of:due-left-at-start-secs=<n> seconds left before the second
#                                     check was due at the start
#       of:fetch-secs=<n>             seconds from the start to the end
#       of:due-left-secs=<n>          seconds left before the second
#                                     check was due when the fetch ended
#       of:failed-before-fetch=<unit>, of:failed-after-fetch=<unit>,
#       of:failed-after-check=<unit>  systemctl --failed --no-legend
#                                     --plain at those times (or
#                                     ...=none)
#       of:fetch-journal:<n>=<line>   the last (up to 20) lines pezate's
#                                     fetcher wrote to the journal during
#                                     that run (SYSLOG_IDENTIFIER
#                                     pezate-fetch), cleaned to printable
#                                     ASCII without spaces
#       of:status-text:<line>         lines of pezate status naming fetch
#       of:status-json:<path>=<value> scalar fields of pezate status
#                                     --json whose path names fetch
#       of:status-warning:<code>      warnings of pezate status --json
#       of:audit:<n>:<event>          each executor audit line from the
#                                     plan's switch to verifying on, and
#       of:audit:<n>:<event>:<key>=<value>   its scalar data fields
#                                     (lists joined with +)
#       of:audit-names-fetch-unit=yes|no   whether any of those lines
#                                     holds the text pezate-fetch
#       of:plan:<key>=<value>         fields of pezate status <plan>
#                                     --json about the check (state,
#                                     reason, failure, check_code,
#                                     second_check_due and every key
#                                     naming check, fail, auto or rollback)
#       of:state-after-check=<state>
#       of:check-ended-after-due-secs=<n>
#     Files: of-*.txt, of-audit.jsonl, of-status*.json.

OF_UNIT=pezate-fetch.service
OF_TIMER=pezate-fetch.timer

of_mark() { observe phase "$1" path-present "$2"; }

# of_clean: letters, digits and a few signs only; anything else
# (spaces, and the characters fnmatch reads as patterns) as _, at most
# 160 bytes.
of_clean() {
    printf '%s' "$1" | tr -c 'A-Za-z0-9._:=/@+,%()<>#-' '_' | cut -c1-160
}

of_failed_marks() {
    systemctl --failed --no-legend --plain > "$OUT/of-failed-$2.txt" 2>&1 || true
    n=0
    while read -r u _; do
        [ -n "$u" ] || continue
        of_mark "$1" "of:failed-$2=$(of_clean "$u")"
        n=$((n + 1))
    done < "$OUT/of-failed-$2.txt"
    [ "$n" -gt 0 ] || of_mark "$1" "of:failed-$2=none"
}

phase_of_setup() {
    ph=after_of_setup
    t=$(systemctl is-active "$OF_TIMER" 2>/dev/null || true)
    of_mark $ph "of-setup:timer-was=$(of_clean "${t:-unknown}")"
    systemctl stop "$OF_TIMER" || infra "of-setup: cannot stop $OF_TIMER"
    of_mark $ph of-setup:timer-stopped
    w=0
    while systemctl is-active --quiet "$OF_UNIT"; do
        [ "$w" -lt 900 ] || infra "of-setup: $OF_UNIT kept running"
        sleep 5
        w=$((w + 5))
    done
    a=$(systemctl show -p ActiveState --value "$OF_UNIT" 2>/dev/null || true)
    r=$(systemctl show -p Result --value "$OF_UNIT" 2>/dev/null || true)
    of_mark $ph "of-setup:fetch-was=$(of_clean "${a:-unknown}/${r:-unknown}")"
    systemctl --failed --no-legend --plain > "$OUT/of-setup-failed.txt" 2>&1 || true
    n=0
    while read -r u _; do
        [ -n "$u" ] || continue
        of_mark $ph "of-setup:failed-unit=$(of_clean "$u")"
        n=$((n + 1))
    done < "$OUT/of-setup-failed.txt"
    [ "$n" -gt 0 ] || of_mark $ph of-setup:failed-none
    observe phase $ph state checked
}

# of_due_epoch: the plan's second_check_due as seconds since the epoch,
# or empty.
of_due_epoch() {
    d=$(plan_field second_check_due)
    [ -n "$d" ] || return 0
    case $d in
        *[!0-9]*) date -d "$d" +%s 2>/dev/null || true ;;
        *) printf '%s\n' "$d" ;;
    esac
}

of_status_marks() {
    ph=$1
    pezate status > "$OUT/of-status.txt" 2>&1 || true
    pezate status --json > "$OUT/of-status.json" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/of-status-plan.json" 2>&1 || true
    grep -i 'fetch' "$OUT/of-status.txt" | head -n 20 | while IFS= read -r l; do
        of_mark "$ph" "of:status-text:$(of_clean "$l")"
    done
    python3 -I - "$OUT/of-status.json" "$OUT/of-status-plan.json" > "$OUT/of-status-marks.txt" 2>/dev/null <<'PY' || true
import json, re, sys

def load(p):
    try:
        return json.load(open(p))
    except Exception:
        return None

def clean(s):
    return re.sub(r"[^A-Za-z0-9._:=/@+,%()<>#-]", "_", str(s))[:160]

def walk(v, path, out):
    if isinstance(v, dict):
        for k in sorted(v):
            walk(v[k], path + [str(k)], out)
    elif isinstance(v, list):
        if all(not isinstance(x, (dict, list)) for x in v):
            out.append((path, "+".join(str(x) for x in v)))
        else:
            for i, x in enumerate(v):
                walk(x, path + [str(i)], out)
    else:
        out.append((path, v))

s = load(sys.argv[1])
if isinstance(s, dict):
    for w in s.get("warnings") or []:
        if isinstance(w, str):
            print("of:status-warning:" + clean(w))
    rows = []
    walk(s, [], rows)
    for path, v in rows:
        if any("fetch" in p.lower() for p in path):
            print("of:status-json:" + clean(".".join(path)) + "=" + clean(v))
        elif path and path[-1] in ("source", "last_result", "detail") and len(path) > 1:
            print("of:status-json:" + clean(".".join(path)) + "=" + clean(v))
p = load(sys.argv[2])
if isinstance(p, dict):
    want = ("state", "reason", "failure", "check_code", "second_check_due")
    for k in sorted(p):
        v = p[k]
        if isinstance(v, (dict, list)):
            continue
        if k in want or any(x in k for x in ("check", "fail", "auto", "rollback")):
            print("of:plan:" + clean(k) + "=" + clean(v))
PY
    while IFS= read -r k; do
        [ -z "$k" ] || of_mark "$ph" "$k"
    done < "$OUT/of-status-marks.txt"
}

of_audit_marks() {
    ph=$1
    a=/var/log/pezate-exec/audit.jsonl
    [ -f "$a" ] || { of_mark "$ph" of:audit-none; return 0; }
    python3 -I - "$a" "$PLAN_ID" "$OUT/of-audit.jsonl" > "$OUT/of-audit-marks.txt" 2>/dev/null <<'PY' || true
import json, re, sys
path, plan_id, keep = sys.argv[1:4]

def clean(s):
    return re.sub(r"[^A-Za-z0-9._:=/@+,%()<>#-]", "_", str(s))[:160]

lines = [x for x in open(path, encoding="utf-8") if x.strip()]
start = None
for i, raw in enumerate(lines):
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    d = j.get("data") or {}
    if j.get("event") == "state_changed" and d.get("to") == "verifying":
        start = i
if start is None:
    print("of:audit-no-verifying")
    sys.exit(0)
sel = lines[start:]
with open(keep, "w", encoding="utf-8") as f:
    f.writelines(sel)
named = False
for n, raw in enumerate(sel):
    if "pezate-fetch" in raw:
        named = True
    try:
        j = json.loads(raw)
    except ValueError:
        print("of:audit:%d:unreadable" % n)
        continue
    ev = clean(j.get("event"))
    print("of:audit:%d:%s" % (n, ev))
    d = j.get("data")
    if not isinstance(d, dict):
        continue
    for k in sorted(d):
        v = d[k]
        if isinstance(v, dict):
            v = "dict(" + ",".join(sorted(str(x) for x in v)) + ")"
        elif isinstance(v, list):
            v = "+".join(json.dumps(x, sort_keys=True) if isinstance(x, (dict, list)) else str(x) for x in v)
        if k.endswith("hash") or k.endswith("sha256") or k in ("prev", "head"):
            v = "h"
        print("of:audit:%d:%s:%s=%s" % (n, ev, clean(k), clean(v)))
print("of:audit-names-fetch-unit=" + ("yes" if named else "no"))
PY
    while IFS= read -r k; do
        [ -z "$k" ] || of_mark "$ph" "$k"
    done < "$OUT/of-audit-marks.txt"
}

phase_of_verify() {
    ph=after_of_verify
    wait_verifying "the fetcher could be started"
    due=$(of_due_epoch)
    case $due in '' | *[!0-9]*) infra "of-verify: cannot read second_check_due" ;; esac
    plan_field second_check_due > "$OUT/of-due.txt" 2>&1 || true
    of_failed_marks $ph before-fetch
    t0=$(date +%s)
    left0=$((due - t0))
    of_mark $ph "of:due-left-at-start-secs=$left0"
    [ "$left0" -gt 60 ] || infra "of-verify: the second check is due in ${left0} s, too soon to start the fetcher"
    systemctl reset-failed "$OF_UNIT" 2>/dev/null || true
    systemctl start --no-block "$OF_UNIT" > "$OUT/of-fetch-start.txt" 2>&1 ||
        infra "of-verify: cannot start $OF_UNIT"
    end=still-running
    sleep 2
    while :; do
        now=$(date +%s)
        a=$(systemctl show -p ActiveState --value "$OF_UNIT" 2>/dev/null || true)
        case $a in
            failed) end=failed; break ;;
            inactive)
                end=ended-not-failed; break ;;
        esac
        [ "$now" -lt $((due - 30)) ] || break
        sleep 2
    done
    t1=$(date +%s)
    of_mark $ph "of:fetch-before-due=$end"
    of_mark $ph "of:fetch-secs=$((t1 - t0))"
    of_mark $ph "of:due-left-secs=$((due - t1))"
    systemctl show -p ActiveState,Result,ExecMainCode,ExecMainStatus,NRestarts "$OF_UNIT" \
        > "$OUT/of-fetch-show.txt" 2>&1 || true
    while IFS= read -r l; do
        [ -z "$l" ] || of_mark $ph "of:fetch:$(of_clean "$l")"
    done < "$OUT/of-fetch-show.txt"
    of_failed_marks $ph after-fetch
    # pezate's own lines of this run (not systemd's), the last 20.
    journalctl --no-pager -o cat --since "@$t0" SYSLOG_IDENTIFIER=pezate-fetch \
        > "$OUT/of-fetch-journal.txt" 2>&1 || true
    journalctl --no-pager -o short-iso -u "$OF_UNIT" --since "@$t0" \
        > "$OUT/of-fetch-journal-all.txt" 2>&1 || true
    tail -n 20 "$OUT/of-fetch-journal.txt" > "$OUT/of-fetch-journal-20.txt" || true
    n=0
    while IFS= read -r l; do
        n=$((n + 1))
        of_mark $ph "of:fetch-journal:$n=$(of_clean "$l")"
    done < "$OUT/of-fetch-journal-20.txt"
    of_status_marks $ph

    # The second check and what follows it.
    w=0
    while :; do
        s=$(plan_state)
        case $s in
            verifying | running | rolling_back) ;;
            *) break ;;
        esac
        now=$(date +%s)
        [ "$now" -lt $((due + 900)) ] || infra "of-verify: the plan stayed $s past the second check"
        sleep 3
        w=$((w + 3))
    done
    case $s in '' | *[!a-z_]*) s=unknown ;; esac
    of_mark $ph "of:state-after-check=$s"
    of_mark $ph "of:check-ended-after-due-secs=$(( $(date +%s) - due ))"
    of_failed_marks $ph after-check
    systemctl show -p ActiveState,Result "$OF_UNIT" > "$OUT/of-fetch-show-after.txt" 2>&1 || true
    of_audit_marks $ph
    of_status_marks $ph
    copy_logs
    observe phase $ph state "$s"
}
