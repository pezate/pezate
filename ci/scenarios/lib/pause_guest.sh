# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, record_phase, plan_state, plan_field, wait_verifying,
# keep_out, copy_logs, $OUT, $BASE, $PLAN_ID,
# $SUF, $STATE_TIMEOUT).
#
# pezate pause, resume and reject as a person uses them (p20 to p23).
# What the executor does (pezate-exec lib.rs pause_by, resume, reject_by,
# run_next; pezated-exec view.rs pause_event, rejected_events;
# man pezate(1) pause, resume, reject, second_check_paused):
#   - a pause stops new plans only: a plan already verifying still gets
#     its second health check when due, and a failed check still rolls
#     back by itself ([rollback] mode = "auto"); with mode = "manual"
#     it stops needs_attention with rollback_manual_required;
#   - resume is refused with host_blocked while a plan holds the host
#     (awaiting_reboot, rolling_back, or needs_attention of class B/C);
#   - every person's pause and resume is logged: paused (paused_at,
#     paused_by_uid; already_paused true when already paused) and
#     resumed (was_paused true when it ends a pause, false when not
#     paused; expects the 0.5.1 behaviour: the resume of a pause saved
#     by an older version records was_paused true too);
#   - a reject writes plan_rejected (uid, plan_hash, from, was_approved,
#     rejected_at, reason_hash), never the plan id or the reason text;
#   - pezate status starts with "Paused since <time> by <user>" and one
#     "Approved plan <id> was rejected by <user> at <time>" line for each
#     rejected plan that had been approved.
#
# Phases:
#   pz-pause-verifying (after approve): wait until the plan is verifying,
#     then pezate pause as root. Markers in after_pz_pause (pz_marks).
#   pz-held (after run, with NEEDS_REBOOT=no): pz_marks, then pezate
#     resume, expected refused while the plan holds the host
#     (resume:exit=<n>, resume:ok | resume:refused:<code>), and
#     pz_marks again with prefix held-. When the plan is awaiting_reboot,
#     the results are kept and the phase exits 10 (reboot, then
#     after-reboot).
#   pz-resume-twice: pz_marks (prefix before-), pezate resume (resume1:),
#     pz_marks (prefix mid-), pezate resume again (resume2:) and pz_marks
#     (prefix after-), in after_pz_resume. Used after a reboot (p20) and
#     before run (p21).
#   pz-pause-twice (before approve): pezate pause as PZ_USER (a new login
#     in pezate-admin, uid PZ_UID), then as root; after_pz_pause_twice
#     with pz_marks after each (prefixes first-, second-) and
#     pz:paused-at-kept | pz:paused-at-changed (paused_at of the status
#     JSON before and after the second pause).
#   pz-hold (after approve, while paused): PZ_HOLD_WAIT seconds (default
#     60), then the plan's state (hold:state=<s>) and hold:no-run |
#     hold:run-started (a step_started in the executor's audit log).
#   pz-reject: pezate reject <plan> --reason "$PZ_REASON" as root, in
#     after_pz_reject<SUF>; markers reject:exit=<n>, the state before
#     (reject:from=<s>) and pz_marks.
#
# pz_marks <phase> [prefix]: pezate status (text and --json) and the
# executor's audit log, as markers in <phase>, each with [prefix]:
#   status-json:paused=<true|false>
#   status-json:paused-by-uid=<n|none>, status-json:paused-at=<set|none>
#   status-warning:<code>              each warning of the status JSON
#   status-text:paused-since-by=<user> the line "Paused since <t> by <user>"
#   status-text:paused-since-top       it is the first line after the
#                                      "Preview release: ..." banner
#   status-text:paused-since-time=json | other   its time against paused_at
#   status-text:no-paused-since        no such line
#   status-text:second-check-paused-hint   the warning line with the fixed
#                                      sentence (pezate-render heading.rs
#                                      SECOND_CHECK_PAUSED_HINT)
#   status-text:approved-rejected=<plan>:by=<user>   each "Approved plan"
#                                      line; :time=json | :time=other
#                                      against the plan's rejected_at
#   status-json:<plan>:rejected-by-uid=<n|none>,
#   status-json:<plan>:was-approved=<true|false|none>,
#   status-json:<plan>:rejected-at=<set|none>   each rejected plan
#   audit:paused=<n>, audit:paused-already=<n>, audit:resumed=<n>,
#   audit:resumed-not-paused=<n>       counts of the events
#   audit:notify-paused=<n>, audit:notify-approved-plan-rejected=<n>
#                                      notify_queued events of those kinds
#   audit:paused-before-second-check   a person's paused event comes
#                                      before the first second_check_due
#   audit:resumed-before-rolling-back=<n>   resumed events before the
#                                      first state_changed to rolling_back
#   audit:plan-rejected:<n>:from=<s>, :was-approved=<true|false>,
#     :plan-id=absent|present, :reason-hash=match|other|none,
#     :rejected-at=set|none, :keys=<sorted data keys>
#   reason-text:absent | reason-text:present   PZ_REASON in any captured
#                                      audit log or the executor's journal
#                                      (only with PZ_REASON set)

PZ_HINT='the executor is paused while a procedure waits for its second health check. The pause stops new plans only: the check still runs when due, and if it fails the procedure is rolled back by itself. To decide by hand instead, set [rollback] mode = "manual" before a run: a failed check then waits in needs_attention for pezate keep or pezate rollback.'
# A synthetic reason; only its hash may reach the audit log.
PZ_REASON='scenario reject reason canary 5d1e'

pz_mark() { observe phase "$1" path-present "$2"; }

pz_marks() {
    pp=$1
    pf=${2:-}
    tag=$pp${pf:+-$pf}
    pezate status --json > "$OUT/pz-status-$tag.json" 2>&1 || true
    LANG=C.UTF-8 pezate status > "$OUT/pz-status-$tag.txt" 2>&1 || true
    copy_logs
    journalctl -u pezated-exec.service --no-pager -o cat > "$BASE/pz-journal.txt" 2>/dev/null || true
    python3 -I - "$OUT/pz-status-$tag.json" "$OUT/pz-status-$tag.txt" \
        "$OUT" "$BASE/pz-journal.txt" "$PZ_HINT" "$PZ_REASON" "$(conf_opt PZ_REASON_CHECK)" \
        <<'PY' > "$BASE/pz-marks.txt" || infra "cannot read the pause facts"
import hashlib, json, os, re, sys
sj, st, out, journal, hint, reason, check = sys.argv[1:8]
code = re.compile(r"^[a-z0-9_]{1,64}$")
plan_re = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
user_re = re.compile(r"^[A-Za-z0-9._$()-]{1,40}$")
time_re = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
def word(v, pat=code):
    return v if isinstance(v, str) and pat.match(v) else "other"
def read(p):
    try:
        with open(p, errors="replace") as f:
            return f.read(4 * 1024 * 1024)
    except OSError:
        return ""
m = []
try:
    s = json.loads(read(sj))
except ValueError:
    s = {}
if not isinstance(s, dict):
    s = {}
m.append("status-json:paused=" + ("true" if s.get("paused") is True else "false"))
u = s.get("paused_by_uid")
m.append("status-json:paused-by-uid=" + (str(u) if isinstance(u, int) else "none"))
pat = s.get("paused_at")
m.append("status-json:paused-at=" + ("set" if isinstance(pat, str) and time_re.match(pat) else "none"))
for w in s.get("warnings") or []:
    if isinstance(w, str):
        m.append("status-warning:" + word(w))
rej_at = {}
for p in s.get("plans") or []:
    if not isinstance(p, dict) or p.get("state") != "rejected":
        continue
    pid = word(p.get("plan_id"), plan_re)
    rb = p.get("rejected_by_uid")
    wa = p.get("was_approved")
    ra = p.get("rejected_at")
    rej_at[pid] = ra
    m.append("status-json:%s:rejected-by-uid=%s" % (pid, rb if isinstance(rb, int) else "none"))
    m.append("status-json:%s:was-approved=%s" % (pid, {True: "true", False: "false"}.get(wa, "none")))
    m.append("status-json:%s:rejected-at=%s" % (pid, "set" if isinstance(ra, str) and time_re.match(ra) else "none"))
lines = read(st).splitlines()
# The top: the first line after the preview release banner, if any.
top = 0
while top < len(lines) and lines[top].startswith("Preview release: "):
    top += 1
seen = False
for i, l in enumerate(lines):
    r = re.fullmatch(r"Paused since (\S+) by (.+)", l)
    if r:
        seen = True
        m.append("status-text:paused-since-by=" + word(r.group(2), user_re))
        if i == top:
            m.append("status-text:paused-since-top")
        m.append("status-text:paused-since-time=" + ("json" if r.group(1) == pat else "other"))
    r = re.fullmatch(r"Approved plan (\S+) was rejected by (.+) at (\S+)", l)
    if r:
        pid = word(r.group(1), plan_re)
        m.append("status-text:approved-rejected=%s:by=%s" % (pid, word(r.group(2), user_re)))
        m.append("status-text:approved-rejected=%s:time=%s" % (pid, "json" if r.group(3) == rej_at.get(pid) else "other"))
    if l == "Warning: second_check_paused: " + hint:
        m.append("status-text:second-check-paused-hint")
if not seen:
    m.append("status-text:no-paused-since")
# The executor's audit log.
ev = []
for raw in read(os.path.join(out, "audit.jsonl")).splitlines():
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    if isinstance(j, dict):
        d = j.get("data")
        ev.append((j.get("event"), d if isinstance(d, dict) else {}))
def count(f):
    return sum(1 for e in ev if f(e))
m.append("audit:paused=%d" % count(lambda e: e[0] == "paused"))
m.append("audit:paused-already=%d" % count(lambda e: e[0] == "paused" and e[1].get("already_paused") is True))
m.append("audit:resumed=%d" % count(lambda e: e[0] == "resumed"))
m.append("audit:resumed-not-paused=%d" % count(lambda e: e[0] == "resumed" and e[1].get("was_paused") is False))
m.append("audit:notify-paused=%d" % count(lambda e: e[0] == "notify_queued" and e[1].get("kind") == "paused"))
m.append("audit:notify-approved-plan-rejected=%d" % count(
    lambda e: e[0] == "notify_queued" and e[1].get("kind") == "approved_plan_rejected"))
def first(f):
    for i, e in enumerate(ev):
        if f(e):
            return i
    return None
pi = first(lambda e: e[0] == "paused" and e[1].get("op") == "pause")
si = first(lambda e: e[0] == "second_check_due")
if pi is not None and si is not None and pi < si:
    m.append("audit:paused-before-second-check")
ri = first(lambda e: e[0] == "state_changed" and e[1].get("to") == "rolling_back")
if ri is not None:
    m.append("audit:resumed-before-rolling-back=%d" % sum(1 for e in ev[:ri] if e[0] == "resumed"))
want_hash = "sha256:" + hashlib.sha256(reason.encode("utf-8")).hexdigest()
n = 0
for k, d in ev:
    if k != "plan_rejected":
        continue
    n += 1
    pre = "audit:plan-rejected:%d:" % n
    m.append(pre + "from=" + word(d.get("from")))
    m.append(pre + "was-approved=" + {True: "true", False: "false"}.get(d.get("was_approved"), "none"))
    m.append(pre + "plan-id=" + ("present" if "plan_id" in d else "absent"))
    rh = d.get("reason_hash")
    m.append(pre + "reason-hash=" + ("none" if rh is None else "match" if rh == want_hash else "other"))
    ra = d.get("rejected_at")
    m.append(pre + "rejected-at=" + ("set" if isinstance(ra, str) and time_re.match(ra) else "none"))
    m.append(pre + "keys=" + ",".join(sorted(x for x in d if code.match(x))))
if check == "yes":
    hay = read(journal)
    for name in ("audit.jsonl", "collect-audit.jsonl", "plan-audit.jsonl", "auditor-audit.jsonl"):
        hay += read(os.path.join(out, name))
    m.append("reason-text:" + ("present" if reason in hay else "absent"))
print("\n".join(m))
PY
    rm -f "$BASE/pz-journal.txt"
    while read -r k; do
        [ -z "$k" ] || pz_mark "$pp" "${pf:+$pf-}$k"
    done < "$BASE/pz-marks.txt"
}

# pz_call <phase> <tag> <command...>: run a pezate command, markers
# <tag>:exit=<n> and <tag>:ok | <tag>:refused:<code>.
pz_call() {
    cp_=$1 ct_=$2
    shift 2
    rc=0
    "$@" > "$OUT/pz-$ct_.txt" 2>&1 || rc=$?
    pz_mark "$cp_" "$ct_:exit=$rc"
    if [ "$rc" -eq 0 ]; then
        pz_mark "$cp_" "$ct_:ok"
    else
        c=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/pz-$ct_.txt" | head -n 1)
        pz_mark "$cp_" "$ct_:refused:${c:-none}"
    fi
}

phase_pz_pause_verifying() {
    p=after_pz_pause
    wait_verifying "the pause"
    pz_mark $p "pz:state-at-pause=verifying"
    pz_call $p pause pezate pause
    pz_marks $p
    record_phase $p "$(plan_state)"
}

phase_pz_held() {
    p=after_pz_held
    s=$(plan_state)
    pz_marks $p
    pz_call $p resume pezate resume
    pz_marks $p held
    record_phase $p "$s"
    if [ "$s" = awaiting_reboot ]; then
        keep_out
        exit 10
    fi
}

phase_pz_resume_twice() {
    p=after_pz_resume
    pz_marks $p before
    pz_call $p resume1 pezate resume
    pz_marks $p mid
    pz_call $p resume2 pezate resume
    pz_marks $p after
    record_phase $p "$(plan_state)"
}

pz_user_ready() {
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    u=$(conf PZ_USER)
    uid=$(conf PZ_UID)
    if ! id "$u" > /dev/null 2>&1; then
        useradd --create-home --shell /bin/sh -u "$uid" "$u" || infra "cannot add $u"
    fi
    usermod -aG pezate-admin "$u" || infra "cannot add $u to pezate-admin"
}

pz_paused_at() {
    pezate status --json 2>/dev/null |
        python3 -I -c 'import json,sys; v=json.load(sys.stdin).get("paused_at"); print(v if isinstance(v,str) else "")' 2>/dev/null || true
}

phase_pz_pause_twice() {
    p=after_pz_pause_twice
    pz_user_ready
    pz_call $p pause-user runuser -l "$(conf PZ_USER)" -c 'LANG=C.UTF-8 pezate pause'
    pz_marks $p first
    t1=$(pz_paused_at)
    sleep 2
    pz_call $p pause-root pezate pause
    pz_marks $p second
    t2=$(pz_paused_at)
    if [ -n "$t1" ] && [ "$t1" = "$t2" ]; then
        pz_mark $p pz:paused-at-kept
    else
        pz_mark $p pz:paused-at-changed
    fi
    record_phase $p "$(plan_state)"
}

phase_pz_hold() {
    p=after_pz_hold
    w=$(conf_opt PZ_HOLD_WAIT)
    w=${w:-60}
    case $w in '' | *[!0-9]*) infra "PZ_HOLD_WAIT is not a number of seconds: $w" ;; esac
    sleep "$w"
    s=$(plan_state)
    case $s in '' | *[!a-z_]*) s=unknown ;; esac
    pz_mark $p "hold:state=$s"
    copy_logs
    if grep -q '"event":"step_started"' "$OUT/audit.jsonl" 2>/dev/null; then
        pz_mark $p hold:run-started
    else
        pz_mark $p hold:no-run
    fi
    pz_marks $p
    record_phase $p "$s"
}

phase_pz_reject() {
    p=after_pz_reject$SUF
    s=$(plan_state)
    case $s in '' | *[!a-z_]*) s=unknown ;; esac
    pz_mark $p "reject:from=$s"
    pz_call $p reject pezate reject "$PLAN_ID" --reason "$PZ_REASON"
    pz_marks $p
    record_phase $p "$(plan_state)"
}
