# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, conf, conf_opt, installed_version, exec_audit_lines,
# record_phase, plan_state, $OUT, $PLAN_ID, $HOST_ID_FILE).
#
# The executor checks the package targets of a submitted procedure
# against the package allow list (g30). The case's pezate.toml lists
# only scenario-synth-a in allow.packages, and the synthetic repository
# offers 1.1 of both scenario-synth-a and scenario-synth-b (TEST_REPO
# synthetic-two-update; one synthetic notice names both). The planner's
# own plan (round 1, phase plan) upgrades scenario-synth-a and is the
# control: accepted, approved and applied by the phases after this one.
#
# allow-gate (after plan, before approve) submits, as the planner's
# user on plan.sock, a procedure that upgrades scenario-synth-b (outside
# the list), bound to the same request as the planner's plan, as a
# planner that skipped its own allow-list rule would send it. The same
# way of submitting as the script-gate phase (lib/l3_gate_guest.sh).
# The executor is expected to refuse it with EXPECTED_ALLOW_REFUSAL
# (scenario.env) and store nothing.
#
# Markers in after_allow_gate:
#   allow:send-rc=<n>                 the sender's exit code
#   allow:reply=ok | allow:reply-refused=<code> | allow:reply=none
#   allow:exec-refused=<code>         each plan_refused event the
#                                     executor's audit log gained with it
#   allow:exec-refused-events=<n>
#   allow:exec-accepted-events=<n>    plan_accepted events the
#                                     executor's audit log gained with it
#                                     (its events name the plan by hash,
#                                     not by id; nothing else is
#                                     submitted meanwhile)
#   allow:refused-as-expected=yes|no  the reply and every plan_refused
#                                     event carry EXPECTED_ALLOW_REFUSAL
#                                     (no when any of them is missing)
#   allow:status-one:rc=<n>           pezate status <id> of the submitted id
#   allow:status-one:said=no-such-procedure
#   allow:status-listed=yes|no        the id among status --json plans
#   allow:hand-off-listed=yes|no      the id among status --json hand_offs
#   control:status-listed=yes|no      the planner's plan among them
#   status:read=ok|failed
# and the state of the planner's plan with both package versions
# (record_phase, WATCH_PACKAGES=scenario-synth-b).
# Raw outputs: allow-submit.*, allow-*.txt, allow-status.json.

ALLOW_DIRECT_ID=pp-20261122-0051
ALLOW_PLAN_SOCK=/run/pezate-exec/plan/plan.sock

# The procedure and its message, written as root into a file the
# planner's user can read, then sent by that user.
allow_submit() {
    want=$(conf EXPECTED_ALLOW_REFUSAL)
    case $want in *[!a-z0-9_]*) infra "EXPECTED_ALLOW_REFUSAL must be a code" ;; esac
    pkg=$(conf ALLOW_GATE_PACKAGE)
    from=$(conf ALLOW_GATE_FROM)
    to=$(conf ALLOW_GATE_TO)
    host_id=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read the host id"
    line=/var/lib/pezate/scenario/allow-submit.line
    python3 -I - "$OUT/request.json" "$host_id" "$ALLOW_DIRECT_ID" "$pkg" "$from" "$to" \
        /var/lib/pezate/audit.jsonl "$line" <<'PY' || infra "cannot build the allow-gate submission"
import datetime, json, sys
req, host_id, plan_id, pkg, frm, to, plan_log, out = sys.argv[1:9]
r = json.load(open(req))
created = r["created_at"]
t = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
expires = (t + datetime.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
body = [{"op": "snapshot"},
        {"op": "package", "action": "upgrade", "name": pkg,
         "from": frm, "to": to, "cves": ["CVE-2026-19983"]}]
proc = {"schema": "procedure/v1", "plan_id": plan_id, "host_id": host_id,
        "created_at": created, "expires_at": expires,
        "inventory_hash": r["inventory_hash"], "steps": body,
        "explain": "Synthetic plan for scenario tests."}
plan = json.dumps(proc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
head = "sha256:" + "0" * 64
try:
    for ln in open(plan_log):
        if ln.strip():
            head = json.loads(ln).get("hash") or head
except OSError:
    pass
msg = {"v": 1, "op": "submit", "args": {"plan": plan, "planner_audit_head": head}}
with open(out, "w") as f:
    f.write(json.dumps(msg, separators=(",", ":")) + "\n")
with open(out + ".plan", "w") as f:
    f.write(plan)
PY
    chown pezate:pezate "$line"
    chmod 0640 "$line"
    cp "$line" "$OUT/allow-submit.line"
    cp "$line.plan" "$OUT/allow-submit.plan.json"
    n0=$(exec_audit_lines)
    rc=0
    runuser -u pezate -- timeout 60 python3 -I - "$line" "$ALLOW_PLAN_SOCK" \
        > "$OUT/allow-submit.reply" 2> "$OUT/allow-submit.err" <<'PY' || rc=$?
import socket, sys
data = open(sys.argv[1], "rb").read()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(50)
s.connect(sys.argv[2])
s.sendall(data)
s.shutdown(socket.SHUT_WR)
buf = b""
while True:
    b = s.recv(65536)
    if not b:
        break
    buf += b
sys.stdout.write(buf.decode("utf-8", "replace"))
PY
    observe phase after_allow_gate path-present "allow:send-rc=$rc"
    # Give the executor's audit log a moment for the lines of this submit.
    sleep 2
    python3 -I - "$OUT/allow-submit.reply" /var/log/pezate-exec/audit.jsonl "$n0" \
        "$want" <<'PY' > "$OUT/allow-marks.txt" || infra "cannot read the allow-gate answer"
import json, sys
reply, log, n0, want = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
out = []
codes = []
try:
    j = json.loads(open(reply).read().strip().split("\n")[0])
except (OSError, ValueError, IndexError):
    j = None
if isinstance(j, dict) and j.get("result") is not None:
    out.append("allow:reply=ok")
elif isinstance(j, dict) and isinstance(j.get("error"), dict):
    c = j["error"].get("code")
    out.append("allow:reply-refused=%s" % c)
    codes.append(c)
else:
    out.append("allow:reply=none")
refused = accepted = 0
try:
    lines = open(log).read().split("\n")[n0:]
except OSError:
    lines = []
for ln in lines:
    if not ln.strip():
        continue
    e = json.loads(ln)
    d = e.get("data") or {}
    if e.get("event") == "plan_refused":
        refused += 1
        out.append("allow:exec-refused=%s" % d.get("code"))
        codes.append(d.get("code"))
    elif e.get("event") == "plan_accepted":
        accepted += 1
out.append("allow:exec-refused-events=%d" % refused)
out.append("allow:exec-accepted-events=%d" % accepted)
ok = refused >= 1 and len(codes) == refused + 1 and all(c == want for c in codes)
out.append("allow:refused-as-expected=%s" % ("yes" if ok else "no"))
print("\n".join(out))
PY
    while IFS= read -r m; do
        case $m in *[!A-Za-z0-9_:=.-]*) m=allow:bad-marker ;; esac
        observe phase after_allow_gate path-present "$m"
    done < "$OUT/allow-marks.txt"
    rm -f "$line" "$line.plan"
}

allow_status_marks() {
    rc=0
    timeout 120 pezate status "$ALLOW_DIRECT_ID" > "$OUT/allow-status-one.txt" 2>&1 < /dev/null || rc=$?
    observe phase after_allow_gate path-present "allow:status-one:rc=$rc"
    ! grep -qx "pezate: no such procedure: $ALLOW_DIRECT_ID" "$OUT/allow-status-one.txt" ||
        observe phase after_allow_gate path-present "allow:status-one:said=no-such-procedure"
    pezate status --json > "$OUT/allow-status.json" 2> "$OUT/allow-status.err" || true
    python3 -I - "$OUT/allow-status.json" "$PLAN_ID" "$ALLOW_DIRECT_ID" \
        <<'PY' > "$OUT/allow-status-marks.txt" || infra "cannot read the status"
import json, sys
sj, planned, direct = sys.argv[1:4]
out = []
try:
    s = json.load(open(sj))
    plans = [p.get("plan_id") for p in s.get("plans", [])]
    hos = [x.get("plan_id") for x in s.get("hand_offs", [])]
    out.append("status:read=ok")
    out.append("allow:status-listed=%s" % ("yes" if direct in plans else "no"))
    out.append("allow:hand-off-listed=%s" % ("yes" if direct in hos else "no"))
    out.append("control:status-listed=%s" % ("yes" if planned in plans else "no"))
except (OSError, ValueError, AttributeError):
    out.append("status:read=failed")
print("\n".join(out))
PY
    while IFS= read -r m; do
        case $m in *[!A-Za-z0-9_:=.-]*) m=status:bad-marker ;; esac
        observe phase after_allow_gate path-present "$m"
    done < "$OUT/allow-status-marks.txt"
}

phase_allow_gate() {
    [ -f "$OUT/request.json" ] || infra "the plan phase wrote no request"
    [ ! -e "$OUT/submit-refused" ] || infra "the planner's control plan was refused at submit"
    allow_submit
    allow_status_marks
    record_phase after_allow_gate "$(plan_state)"
    copy_logs
}
