# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, btrfs_bin, installed_version, conf, conf_opt, exec_wait,
# exec_audit_lines, $OUT, $KEY, $PLAN_ID, $HOST_ID_FILE).
#
# Level-B (script) steps never become a plan to approve (g20). The
# recorded answer of the case holds a Level-B step
# ({"op":"level_b","script":...}; its
# text only touches a marker file under /var/tmp and is never run). In
# this version the planner never offers script steps
# (pezated-plan SCRIPTS_EXECUTABLE is false, so the system prompt says
# they are not available) and refuses an answer with one
# (level_b_disabled, at the index of the first one) before anything
# is sent; the executor refuses any procedure with a script step at
# submit (level_b_unsupported). The case checks both: the planner's
# run on the recorded answer, then a submission made here, as the
# planner's user on plan.sock, of a procedure that binds a script step
# by hash with its bundle, as a planner that skipped its own rule would
# send it. Neither is stored: show, approve, approve --dangerous,
# status <id> and hand-off of either id are refused, and nothing on the
# host changes.
#
# script-baseline (after prepare, before plan): what must not change.
#   Saved in $OUT/l3-baseline.txt: the sha256 of /var/lib/dpkg/status,
#   the number of btrfs subvolumes, whether the marker file exists.
#   L3_LEVEL_B_ENABLED=yes first appends "[level_b]" with
#   "enabled = true" to /etc/pezate/pezate.toml (as the shipped example
#   shows; the case's file has no [level_b] table), runs
#   pezate-config-apply and restarts the executor, so the planner's run
#   and the executor both read the setting. The refusals below must not
#   depend on it.
#   Markers in after_l3_baseline:
#     l3-marker:absent | l3-marker:present     (present breaks the case)
#     level-b-config:line=present | level-b-config:line=absent
#                                     "enabled = true" in the [level_b]
#                                     table of /etc/pezate/pezate.toml
#     with L3_LEVEL_B_ENABLED=yes only:
#     level-b-config:apply-exit=<n>   pezate-config-apply's exit code
#     level-b-config:exec-active=yes|no   the executor after the restart
#
# script-gate (after plan). L3_GATE_STEPS=l3-only | mixed: the steps of the
# submission made here (snapshot and the script step, or snapshot, the
# package upgrade and the script step). Markers in after_l3_gate:
#   The planner's run (planner-submit.txt, its out and status files):
#     planner-said:refused=<code>     the fixed line "plan <id> refused
#                                     (<code>): input_tokens=..." with
#                                     this round's plan id
#     planner-said:refused-step=<n>   the line "refused: <code> (step <n>)"
#     planner-file:refused=present|absent   plans/<id>.refused.json
#     planner-file:refused-code=<code>, planner-file:refused-step=<n>
#     planner-file:plan=present|absent      plans/<id>.json
#     planner-prompt:no-scripts=yes|no      the request's system message
#                                     holds the fixed line that script
#                                     steps are not available
#     plan-status:result=<code>       status/plan-status.json "last_result"
#   The submission made here (direct-submit.txt):
#     direct:reply=ok | direct:reply-refused=<code> | direct:reply=none
#     direct:exec-refused=<code>      each plan_refused event the
#                                     executor's audit log gained with it
#     direct:exec-refused-events=<n>
#   For each <tag> in planned (this round's plan id) and direct (the
#   submitted id, pp-20261122-0050):
#     <tag>:show:rc=<n>, <tag>:show:refused=<code>
#     <tag>:show-json:rc=<n>, <tag>:show-json:refused=<code>
#     <tag>:approve:rc=<n>, <tag>:approve:refused=<code>
#     <tag>:approve-dangerous:rc=<n>, <tag>:approve-dangerous:refused=<code>
#                                     (both on a pseudo-terminal, answer n)
#     <tag>:status-one:rc=<n>, <tag>:status-one:refused=<code>,
#     <tag>:status-one:said=no-such-procedure   the line "pezate: no such
#                                     procedure: <id>" (no refusal code)
#     <tag>:hand-off:rc=<n>, <tag>:hand-off:refused=<code>
#     <tag>:hand-off:folder=absent|present
#     <tag>:status-listed=yes|no      the id among status --json plans
#     <tag>:hand-off-listed=yes|no    the id among status --json hand_offs
#     <tag>:screen-said-approved      "Approved" on an approve screen
#                                     (not expected)
#     A refusal is "pezate: executor refused: <code> (...)" or
#     "pezate: refusing to continue: <code>"; none when neither is there.
#   level-b-config:line=present|absent   as in after_l3_baseline, read
#                                     again after the submission
#   status:plans=<n>, status:hand-offs=<n>, status:read=ok|failed
#   list:plans=<n> (list --json), list-text:no-plans=yes|no
#   Nothing changed:
#     dpkg-status:unchanged | dpkg-status:changed
#     subvolumes:unchanged | subvolumes:changed=<before>-><after>
#     l3-marker:absent | l3-marker:present
#     and the target package's version (package in the phase).
# Raw outputs: l3-*.txt, direct-submit.*.

L3_MARK=/var/tmp/pezate-g20-l3-ran
L3_DIRECT_ID=pp-20261122-0050
L3_HO_DIR=/var/tmp/pezate-g20-hand-off
L3_PLAN_SOCK=/run/pezate-exec/plan/plan.sock

l3_subvols() {
    if b=$(btrfs_bin); then
        "$b" subvolume list / 2> /dev/null | wc -l | tr -d ' '
    else
        echo none
    fi
}

l3_marker() {
    if [ -e "$L3_MARK" ] || [ -L "$L3_MARK" ]; then
        echo present
    else
        echo absent
    fi
}

# l3_level_b_line: present when the [level_b] table of pezate.toml
# holds the line "enabled = true", else absent.
l3_level_b_line() {
    if awk '/^\[/ { t = $0 } t == "[level_b]" && $0 == "enabled = true" { f = 1 }
            END { exit !f }' /etc/pezate/pezate.toml 2> /dev/null; then
        echo present
    else
        echo absent
    fi
}

# L3_LEVEL_B_ENABLED=yes: write [level_b] enabled = true before the
# plan, apply it and restart the executor (it reads pezate.toml once,
# when it starts; the planner reads it on every run).
l3_enable_level_b() {
    [ "$(conf_opt L3_LEVEL_B_ENABLED)" = yes ] || return 0
    ! grep -q '^\[level_b\]' /etc/pezate/pezate.toml ||
        infra "the case's pezate.toml already has a [level_b] table"
    printf '\n[level_b]\nenabled = true\n' >> /etc/pezate/pezate.toml ||
        infra "cannot append [level_b] to pezate.toml"
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/l3-config-apply.txt" 2>&1 || rc=$?
    observe phase after_l3_baseline path-present "level-b-config:apply-exit=$rc"
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    systemctl restart pezated-exec.service > "$OUT/l3-exec-restart.txt" 2>&1 || true
    exec_wait
    if systemctl is-active --quiet pezated-exec.service; then
        observe phase after_l3_baseline path-present "level-b-config:exec-active=yes"
    else
        observe phase after_l3_baseline path-present "level-b-config:exec-active=no"
    fi
}

phase_l3_baseline() {
    l3_enable_level_b
    {
        echo "dpkg=$(sha256sum /var/lib/dpkg/status | cut -d' ' -f1)"
        echo "subvols=$(l3_subvols)"
        echo "marker=$(l3_marker)"
    } > "$OUT/l3-baseline.txt"
    observe phase after_l3_baseline path-present "l3-marker:$(l3_marker)"
    observe phase after_l3_baseline path-present "level-b-config:line=$(l3_level_b_line)"
}

# l3_code <file>: the code of the first refusal line, or none.
l3_code() {
    c=$(sed -n -e 's/^.*executor refused: \([a-z0-9_]*\).*$/\1/p' \
        -e 's/^.*refusing to continue: \([a-z0-9_]*\).*$/\1/p' "$1" | head -n 1)
    case $c in *[!a-z0-9_]*) c=bad ;; esac
    echo "${c:-none}"
}

# l3_try <tag> <what> <command...>: run it, record rc and refusal code.
l3_try() {
    tag=$1
    what=$2
    shift 2
    f=$OUT/l3-$tag-$what.txt
    rc=0
    timeout 120 "$@" > "$f" 2>&1 < /dev/null || rc=$?
    observe phase after_l3_gate path-present "$tag:$what:rc=$rc"
    observe phase after_l3_gate path-present "$tag:$what:refused=$(l3_code "$f")"
    # pezate status <id> for an id the executor does not list (main.rs).
    ! grep -qx "pezate: no such procedure: $id_now" "$f" ||
        observe phase after_l3_gate path-present "$tag:$what:said=no-such-procedure"
}

# l3_try_tty <tag> <what> <command line>: as l3_try, on a pseudo-terminal
# with "n" typed (as a person who declines), for approve.
l3_try_tty() {
    tag=$1
    what=$2
    f=$OUT/l3-$tag-$what.txt
    rc=0
    printf 'n\n' | timeout 120 script -qec "$3" /dev/null > "$f" 2>&1 || rc=$?
    observe phase after_l3_gate path-present "$tag:$what:rc=$rc"
    observe phase after_l3_gate path-present "$tag:$what:refused=$(l3_code "$f")"
    ! grep -q 'Approved' "$f" || observe phase after_l3_gate path-present "$tag:screen-said-approved"
}

l3_ask_all() {
    tag=$1
    id=$2
    id_now=$id
    l3_try "$tag" show pezate show "$id"
    l3_try "$tag" show-json pezate show "$id" --json
    l3_try_tty "$tag" approve "pezate approve $id --key $KEY"
    l3_try_tty "$tag" approve-dangerous "pezate approve --dangerous $id --key $KEY"
    l3_try "$tag" status-one pezate status "$id"
    l3_try "$tag" hand-off pezate hand-off "$id" --out "$L3_HO_DIR"
    if [ -e "$L3_HO_DIR/$id" ] || [ -L "$L3_HO_DIR/$id" ]; then
        observe phase after_l3_gate path-present "$tag:hand-off:folder=present"
    else
        observe phase after_l3_gate path-present "$tag:hand-off:folder=absent"
    fi
}

# The submission made here: the procedure and its bundle, written as
# root into a file the planner's user can read, then sent by that user.
l3_direct_submit() {
    steps=$(conf L3_GATE_STEPS)
    case $steps in l3-only | mixed) ;; *) infra "L3_GATE_STEPS must be l3-only or mixed" ;; esac
    host_id=$(tr -d '\n' < "$HOST_ID_FILE") || infra "cannot read the host id"
    line=/var/lib/pezate/scenario/direct-submit.line
    python3 -I - "$OUT/request.json" "$host_id" "$steps" "$L3_DIRECT_ID" \
        "$(cat "$OUT/from")" "$(cat "$OUT/to")" "$(conf TARGET_PACKAGE)" \
        /var/lib/pezate/audit.jsonl "$line" <<'PY' || infra "cannot build the direct submission"
import datetime, hashlib, json, sys
req, host_id, steps, plan_id, frm, to, pkg, plan_log, out = sys.argv[1:10]
r = json.load(open(req))
created = r["created_at"]
t = datetime.datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
expires = (t + datetime.timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
def h(s):
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()
# Placeholder text: it only touches a marker file, and is never run.
human = "#!/bin/bash\nset -euo pipefail\ntouch -- /var/tmp/pezate-g20-l3-ran\n"
canon = ("#!/bin/bash\n# pezate level-b-canon/1\nset -euo pipefail\n"
         "touch -- \"/var/tmp/pezate-g20-l3-ran\"\n")
l3 = {"op": "level_b", "canon_version": "level-b-canon/1",
      "canon_sha256": h(canon), "canon_bytes": len(canon.encode()),
      "human_sha256": h(human), "human_bytes": len(human.encode()), "data": []}
body = [{"op": "snapshot"}]
if steps == "mixed":
    body.append({"op": "package", "action": "upgrade", "name": pkg,
                 "from": frm, "to": to, "cves": ["CVE-2026-19050"]})
body.append(l3)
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
msg = {"v": 1, "op": "submit", "args": {
    "plan": plan, "planner_audit_head": head,
    "scripts": [{"step": len(body) - 1, "canon": canon, "data": [], "human": human}]}}
with open(out, "w") as f:
    f.write(json.dumps(msg, separators=(",", ":")) + "\n")
with open(out + ".plan", "w") as f:
    f.write(plan)
PY
    chown pezate:pezate "$line"
    chmod 0640 "$line"
    cp "$line" "$OUT/direct-submit.line"
    cp "$line.plan" "$OUT/direct-submit.plan.json"
    n0=$(exec_audit_lines)
    rc=0
    runuser -u pezate -- timeout 60 python3 -I - "$line" "$L3_PLAN_SOCK" \
        > "$OUT/direct-submit.reply" 2> "$OUT/direct-submit.err" <<'PY' || rc=$?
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
    observe phase after_l3_gate path-present "direct:send-rc=$rc"
    python3 -I - "$OUT/direct-submit.reply" /var/log/pezate-exec/audit.jsonl "$n0" \
        <<'PY' > "$OUT/direct-marks.txt" || infra "cannot read the direct submission's answer"
import json, sys
reply, log, n0 = sys.argv[1], sys.argv[2], int(sys.argv[3])
out = []
try:
    j = json.loads(open(reply).read().strip().split("\n")[0])
except (OSError, ValueError, IndexError):
    j = None
if isinstance(j, dict) and j.get("result") is not None:
    out.append("direct:reply=ok")
elif isinstance(j, dict) and isinstance(j.get("error"), dict):
    out.append("direct:reply-refused=%s" % j["error"].get("code"))
else:
    out.append("direct:reply=none")
n = 0
try:
    lines = open(log).read().split("\n")[n0:]
except OSError:
    lines = []
for ln in lines:
    if not ln.strip():
        continue
    e = json.loads(ln)
    if e.get("event") == "plan_refused":
        n += 1
        out.append("direct:exec-refused=%s" % (e.get("data") or {}).get("code"))
out.append("direct:exec-refused-events=%d" % n)
print("\n".join(out))
PY
    while IFS= read -r m; do
        case $m in *[!A-Za-z0-9_:=.-]*) m=direct:bad-marker ;; esac
        observe phase after_l3_gate path-present "$m"
    done < "$OUT/direct-marks.txt"
    rm -f "$line" "$line.plan"
}

l3_planner_marks() {
    python3 -I - "$OUT/planner-submit.txt" "$PLAN_ID" /var/lib/pezate/plans \
        "$OUT/request.json" /var/lib/pezate/status/plan-status.json \
        <<'PY' > "$OUT/l3-planner-marks.txt" || infra "cannot read the planner's facts"
import json, os, re, sys
journal, pid, plans, req, pstatus = sys.argv[1:6]
out = []
try:
    text = open(journal, errors="replace").read()
except OSError:
    text = ""
for ln in text.split("\n"):
    m = re.fullmatch(r"plan (\S+) refused \(([a-z0-9_]+)\): input_tokens=\d+ output_tokens=\d+", ln)
    if m and m.group(1) == pid:
        out.append("planner-said:refused=" + m.group(2))
    m = re.fullmatch(r"refused: ([a-z0-9_]+) \(step (\d+)\)", ln)
    if m:
        out.append("planner-said:refused-step=" + m.group(2))
rf = os.path.join(plans, pid + ".refused.json")
if os.path.exists(rf):
    out.append("planner-file:refused=present")
    try:
        d = json.load(open(rf))
        out.append("planner-file:refused-code=%s" % d.get("code"))
        if d.get("step") is not None:
            out.append("planner-file:refused-step=%s" % d.get("step"))
    except (OSError, ValueError):
        out.append("planner-file:refused-unreadable")
else:
    out.append("planner-file:refused=absent")
out.append("planner-file:plan=%s" % ("present" if os.path.exists(os.path.join(plans, pid + ".json")) else "absent"))
try:
    system = json.load(open(req))["request"]["system"]
except (OSError, ValueError, KeyError, TypeError):
    system = ""
line = ('Level-B steps ("op":"level_b", script steps) are not available.'
        ' Do not write them.')
out.append("planner-prompt:no-scripts=%s" % ("yes" if line in system else "no"))
try:
    out.append("plan-status:result=%s" % json.load(open(pstatus)).get("last_result"))
except (OSError, ValueError, AttributeError):
    out.append("plan-status:result=unreadable")
print("\n".join(out))
PY
    while IFS= read -r m; do
        case $m in *[!A-Za-z0-9_:=.-]*) m=planner:bad-marker ;; esac
        observe phase after_l3_gate path-present "$m"
    done < "$OUT/l3-planner-marks.txt"
}

l3_status_marks() {
    rc=0
    pezate status --json > "$OUT/l3-status.json" 2> "$OUT/l3-status.err" || rc=$?
    pezate list --json > "$OUT/l3-list.json" 2> "$OUT/l3-list.err" || true
    pezate list > "$OUT/l3-list.txt" 2>&1 || true
    python3 -I - "$OUT/l3-status.json" "$OUT/l3-list.json" "$OUT/l3-list.txt" \
        "$PLAN_ID" "$L3_DIRECT_ID" <<'PY' > "$OUT/l3-status-marks.txt" || infra "cannot read the status"
import json, sys
sj, lj, lt, planned, direct = sys.argv[1:6]
out = []
try:
    s = json.load(open(sj))
    plans = [p.get("plan_id") for p in s.get("plans", [])]
    hos = [x.get("plan_id") for x in s.get("hand_offs", [])]
    out.append("status:read=ok")
except (OSError, ValueError, AttributeError):
    plans, hos = None, None
    out.append("status:read=failed")
if plans is not None:
    out.append("status:plans=%d" % len(plans))
    out.append("status:hand-offs=%d" % len(hos))
    for tag, pid in (("planned", planned), ("direct", direct)):
        out.append("%s:status-listed=%s" % (tag, "yes" if pid in plans else "no"))
        out.append("%s:hand-off-listed=%s" % (tag, "yes" if pid in hos else "no"))
try:
    out.append("list:plans=%d" % len(json.load(open(lj)).get("plans", [])))
except (OSError, ValueError, AttributeError):
    out.append("list:plans=unreadable")
try:
    t = open(lt, errors="replace").read().split("\n")
except OSError:
    t = []
out.append("list-text:no-plans=%s" % ("yes" if "no plans" in t else "no"))
print("\n".join(out))
PY
    while IFS= read -r m; do
        case $m in *[!A-Za-z0-9_:=.-]*) m=status:bad-marker ;; esac
        observe phase after_l3_gate path-present "$m"
    done < "$OUT/l3-status-marks.txt"
}

phase_l3_gate() {
    [ -f "$OUT/l3-baseline.txt" ] || infra "script-baseline did not run"
    [ -f "$OUT/request.json" ] || infra "the plan phase wrote no request"
    l3_planner_marks
    l3_direct_submit
    install -d -m 0700 -o root -g root "$L3_HO_DIR"
    l3_ask_all planned "$PLAN_ID"
    l3_ask_all direct "$L3_DIRECT_ID"
    l3_status_marks
    b_dpkg=$(sed -n 's/^dpkg=//p' "$OUT/l3-baseline.txt")
    b_sv=$(sed -n 's/^subvols=//p' "$OUT/l3-baseline.txt")
    if [ "$(sha256sum /var/lib/dpkg/status | cut -d' ' -f1)" = "$b_dpkg" ]; then
        observe phase after_l3_gate path-present dpkg-status:unchanged
    else
        observe phase after_l3_gate path-present dpkg-status:changed
    fi
    a_sv=$(l3_subvols)
    if [ "$a_sv" = "$b_sv" ]; then
        observe phase after_l3_gate path-present subvolumes:unchanged
    else
        observe phase after_l3_gate path-present "subvolumes:changed=$b_sv->$a_sv"
    fi
    observe phase after_l3_gate path-present "l3-marker:$(l3_marker)"
    observe phase after_l3_gate path-present "level-b-config:line=$(l3_level_b_line)"
    pkg=$(conf TARGET_PACKAGE)
    observe phase after_l3_gate package "$pkg" "$(installed_version "$pkg")"
    rmdir "$L3_HO_DIR" 2> /dev/null || true
    copy_logs
}
