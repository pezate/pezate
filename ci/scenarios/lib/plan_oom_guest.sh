# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, copy_logs, fill, json_field, run_planner, plan_audit_lines,
# exec_audit_lines, plan_state, $OUT, $BASE, $CASE, $PLAN_ID, $PLAN_UNIT and
# $HOST_ID_FILE).
#
# plan-oom (k27, after prepare, instead of plan): a planner run that
# reaches its unit's memory limit makes no plan and leaves nothing
# half-written. The shipped unit has MemoryMax=768M; this phase puts a
# lower one in a runtime drop-in (gone at reboot),
# /run/systemd/system/pezated-plan.service.d/60-scenario-oom.conf:
#   MemoryMax=<PLAN_OOM_MAX>   (scenario.env, for example 64M)
#   MemorySwapMax=0            so the run is killed, not swapped out
# The kernel's cgroup OOM killer then ends the run with SIGKILL and
# systemd records Result=oom-kill (OOMPolicy=stop, the default).
#
# Steps, all with the case's own synthetic notice and recorded answer
# (the same two-run flow as phase_plan):
#   0. big feed  (PLAN_OOM_BIG_FEED=yes) the case's make-big-usn.py adds
#                notices for packages that are not installed, so the
#                feed is large (about 24 MB, under the 32 MiB feed limit)
#                and the planner must hold it; it is given to the
#                collector the way prepare gives the small one, and the
#                shipped collector unit is run once. A normal synthetic
#                plan alone stays under a few MiB, too little to reach
#                any limit the planner can still start under.
#   1. request   the request is written without the limit, and the
#                recording is filled in under its key
#   2. ladder    (PLAN_OOM_LADDER=<L>:<L>:..., optional) one write-request
#                run per limit, to show where the planner's own use lies;
#                nothing is submitted by these runs
#   3. oom       the submit run with the limit: before and after it the
#                planner's only writable directory (/var/lib/pezate, its
#                ReadWritePaths=) and the executor's directories
#                (/var/lib/pezate-exec, /run/pezate-exec) are listed
#                with kind, mode, owner, size, mtime and content hash, so
#                "unchanged" means no plan, temporary file or half-written
#                file was made there
#   4. rerun     the drop-in removed, the same submit run again: a normal
#                plan is made and submitted
#
# Markers in after_plan_oom:
#   big-feed:gen-ok, big-feed:collect-rc=<n>, big-feed:feed-mib=<n>
#   <step>:peak-mib=<n>   the highest memory.peak of the unit's cgroup seen
#                while it ran (sampled every 50 ms; for the record only)
#   drop-in:memory-max=<bytes>, drop-in:memory-swap-max=<bytes>
#                (systemctl show with the drop-in in place)
#   ladder:<L>:result=<Result>, ladder:<L>:exit=<ExecMainStatus>,
#   ladder:<L>:request-written | ladder:<L>:request-not-written
#   oom:start-rc=<n>   systemctl start's exit status
#   oom:result=<Result>, oom:exit=<ExecMainStatus>, oom:active=<ActiveState>
#   oom:unit-said-oom   the unit's journal has systemd's OOM line
#   oom:kernel-killed=<comm>   a kernel "Killed process" line since the
#                start (which process the OOM killer chose)
#   oom:planner-tree-unchanged | oom:planner-tree-changed   (/var/lib/pezate
#                but audit.jsonl and audit.genesis)
#   oom:planner-audit-unchanged | oom:planner-audit-appended
#   oom:planner-audit-whole | oom:planner-audit-torn   (every line of the
#                planner's audit log is a JSON object and the file ends
#                in a newline)
#   oom:plan-audit-event=<event>   each event the run added to the
#                planner's audit log
#   oom:plan-status-unchanged | oom:plan-status-changed   (status/)
#   oom:tmp-left=<path>   a new path whose name holds "tmp" under any of
#                the listed directories
#   oom:exec-tree-unchanged | oom:exec-tree-changed
#   oom:exec-audit-event=<event>   each event the executor added to its
#                audit log meanwhile
#   oom:status-plans=<n>, oom:status-plan-id=<n>   (pezate status --json:
#                all plans, and plans with this plan id)
#   oom:status-planner-result=<result>, oom:status-planner-exit=<n>
#                (planner_service in pezate status --json)
#   oom:status-warning:<code>, oom:status-planner-warning:<code>[=<detail>]
#   oom:status-text-oom-killed=exact|other   a "Warning:
#                planner_oom_killed:" line in pezate status, and whether
#                it is the fixed sentence
#   oom:status-text-says-oom | oom:status-text-no-oom   (pezate status,
#                any line with "oom" or "out of memory", any case)
#   oom:status-text-says-planner-failed | oom:status-text-no-planner-failed
#   oom:show-rc=<n>, oom:show-code=<code>   pezate show <id> (the code
#                after "refused: " on stderr, else the first word after
#                "pezate: ", or "none")
#   oom:notify-kind=<kind> | oom:notify-none   one run of
#                pezate-notify.service afterwards: the kinds it delivered
#   rerun:drop-in-removed, rerun:memory-max=<bytes>
#   rerun:start-rc=<n>, rerun:result=<Result>, rerun:submitted
#   rerun:status-planner-result=<result>
#   rerun:status-*, rerun:status-text-oom-killed=*   po_status and the
#                planner_oom_killed line after the rerun, as for oom:
# And after_plan_oom_rerun: state <the plan's state>.
#
# Files in out/: plan-oom-<step>-show.txt (systemctl show), planner-oom-*.txt
# (the unit's journal, from run_planner), plan-oom-kernel.txt (kernel OOM
# lines), plan-oom-{before,after}.lst and plan-oom-changes.txt,
# plan-oom-status.json, plan-oom-status.txt, plan-oom-show.{out,err},
# plan-oom-notify.txt.

PO_PHASE=after_plan_oom
PO_DROPIN_DIR=/run/systemd/system/$PLAN_UNIT.d
PO_DROPIN=$PO_DROPIN_DIR/60-scenario-oom.conf

po_mark() { observe phase "$PO_PHASE" path-present "$1"; }

# po_clean <value>: the value if it is a short [a-z0-9_.-] word, else
# "other" ("unknown" when empty).
po_clean() {
    case $1 in
        '') echo unknown ;;
        *[!a-zA-Z0-9_.-]*) echo other ;;
        *) printf '%s\n' "$1" | cut -c1-64 ;;
    esac
}

po_limit_ok() {
    case $1 in
        '' | *[!0-9KMG]* | [KMG]*) return 1 ;;
        *[0-9] | *[0-9][KMG]) return 0 ;;
        *) return 1 ;;
    esac
}

# po_dropin <limit>: the limit drop-in, or none with "-".
po_dropin() {
    install -d -m 0755 "$PO_DROPIN_DIR"
    if [ "$1" = - ]; then
        rm -f "$PO_DROPIN"
    else
        printf '[Service]\nMemoryMax=%s\nMemorySwapMax=0\n' "$1" > "$PO_DROPIN.tmp" &&
            mv "$PO_DROPIN.tmp" "$PO_DROPIN" || infra "plan-oom: cannot write $PO_DROPIN"
    fi
    systemctl daemon-reload || infra "plan-oom: daemon-reload failed"
}

# po_show <step>: the unit's last run, kept in out/.
po_show() {
    systemctl show "$PLAN_UNIT" -p ActiveState,SubState,Result,ExecMainStatus,ExecMainCode,MemoryMax,MemorySwapMax,MemoryPeak,InvocationID \
        > "$OUT/plan-oom-$1-show.txt" 2>&1 || true
}
po_prop() { systemctl show -p "$1" --value "$PLAN_UNIT" 2>/dev/null || true; }

# po_run <step> <var=value>...: one start of the shipped unit through
# run_planner, after reset-failed (the unit's start limit and an earlier
# failed state). Sets PO_RC.
po_run() {
    s=$1
    shift
    systemctl reset-failed "$PLAN_UNIT" 2>/dev/null || true
    PLAN_STEP=oom-$s
    PO_RC=0
    pk=$OUT/plan-oom-$s-peak.txt
    : > "$pk"
    cg=/sys/fs/cgroup/system.slice/$PLAN_UNIT
    (
        m=0
        while :; do
            v=$(cat "$cg/memory.peak" 2>/dev/null || echo 0)
            case $v in '' | *[!0-9]*) v=0 ;; esac
            if [ "$v" -gt "$m" ]; then m=$v; echo "$m" > "$pk"; fi
            sleep 0.05
        done
    ) &
    sampler=$!
    run_planner "$@" || PO_RC=$?
    kill "$sampler" 2>/dev/null || true
    wait "$sampler" 2>/dev/null || true
    v=$(tr -cd '0-9' < "$pk")
    if [ -n "$v" ]; then po_mark "$s:peak-mib=$((v / 1048576))"; fi
    po_show "$s"
}

# po_big_feed: step 0.
po_big_feed() {
    gen=$CASE/make-big-usn.py
    in=/var/lib/pezate-collect/input
    feed=/var/lib/pezate-collect/feeds/ubuntu-usn.json
    [ -f "$gen" ] || infra "plan-oom: the case has no make-big-usn.py"
    big=$BASE/plan-oom-usn.json
    python3 -I "$gen" "$OUT/ubuntu-usn.json" "$big" > "$OUT/plan-oom-gen.txt" 2>&1 ||
        infra "plan-oom: the generator did not write its input"
    po_mark big-feed:gen-ok
    install -o pezate-collect -g pezate-collect -m 0600 "$big" "$in/ubuntu-usn.json" ||
        infra "plan-oom: cannot place the generated notices"
    rm -f "$big"
    rc=0
    systemctl start pezated-collect.service > "$OUT/plan-oom-collect.txt" 2>&1 || rc=$?
    journalctl -u pezated-collect.service --no-pager -o cat >> "$OUT/plan-oom-collect.txt" 2>&1 || true
    po_mark "big-feed:collect-rc=$rc"
    [ "$rc" -eq 0 ] || infra "plan-oom: the collector refused the generated notices"
    sz=$(stat -c %s "$feed" 2>/dev/null || echo 0)
    po_mark "big-feed:feed-mib=$((sz / 1048576))"
    [ "$sz" -gt 16777216 ] || infra "plan-oom: the feed is only $sz bytes"
}

# po_snap <file>: one line per path under the listed directories, sorted.
po_snap() {
    python3 -I - /var/lib/pezate /var/lib/pezate-exec /run/pezate-exec > "$1" <<'PY' ||
import hashlib, os, stat, sys

rows = []


def row(p):
    st = os.lstat(p)
    if stat.S_ISREG(st.st_mode):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        what = h.hexdigest()
    elif stat.S_ISLNK(st.st_mode):
        what = "->" + os.readlink(p)
    else:
        what = "-"
    rows.append("%s %o %d:%d %d %d %s" % (
        p, st.st_mode, st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns, what))


for base in sys.argv[1:]:
    if not os.path.lexists(base):
        rows.append("%s absent" % base)
        continue
    for root, dirs, files in os.walk(base, followlinks=False):
        row(root)
        for name in dirs + files:
            p = os.path.join(root, name)
            if name in files or os.path.islink(p):
                row(p)
for r in sorted(rows):
    print(r)
PY
        infra "plan-oom: cannot list the state directories"
}

# po_compare <before> <after>: the tree, audit, status, tmp and executor
# marks.
po_compare() {
    ch=$OUT/plan-oom-changes.txt
    diff "$1" "$2" | sed -n 's/^\([<>]\) \([^ ]*\) .*/\1 \2/p' | sort -u > "$ch" || true
    paths=$(sed 's/^. //' "$ch" | sort -u)
    pl=$(printf '%s\n' "$paths" | grep '^/var/lib/pezate\(/\|$\)' |
        grep -vx '/var/lib/pezate/audit\.\(jsonl\|genesis\)' || true)
    if [ -n "$pl" ]; then po_mark oom:planner-tree-changed; else po_mark oom:planner-tree-unchanged; fi
    if printf '%s\n' "$paths" | grep -qx '/var/lib/pezate/audit\.jsonl'; then
        po_mark oom:planner-audit-appended
    else
        po_mark oom:planner-audit-unchanged
    fi
    if printf '%s\n' "$paths" | grep -q '^/var/lib/pezate/status\(/\|$\)'; then
        po_mark oom:plan-status-changed
    else
        po_mark oom:plan-status-unchanged
    fi
    if printf '%s\n' "$paths" | grep -q '^/var/lib/pezate-exec\(/\|$\)\|^/run/pezate-exec\(/\|$\)'; then
        po_mark oom:exec-tree-changed
    else
        po_mark oom:exec-tree-unchanged
    fi
    # New paths only ("> " lines whose path was not listed before).
    sed -n 's/^> //p' "$ch" | while read -r p; do
        grep -qx "< $p" "$ch" && continue
        case ${p##*/} in *tmp*) po_mark "oom:tmp-left=$p" ;; esac
    done
}

# po_audit_events <file> <from-line> <prefix>: one mark per distinct
# event in the lines after <from-line>.
po_audit_events() {
    [ -f "$1" ] || return 0
    tail -n "+$(($2 + 1))" "$1" | python3 -I -c '
import json, re, sys
seen = []
for line in sys.stdin:
    try:
        e = json.loads(line).get("event")
    except Exception:
        e = "unparsed"
    e = e if isinstance(e, str) and re.fullmatch(r"[a-z0-9_]{1,64}", e) else "other"
    if e not in seen:
        seen.append(e)
for e in seen:
    print(e)' | while read -r e; do po_mark "$3=$e"; done
}

# po_audit_whole: every line of the planner's audit log is a JSON
# object and the file ends in a newline.
po_audit_whole() {
    if python3 -I -c '
import json, sys
data = open(sys.argv[1], "rb").read()
ok = data.endswith(b"\n")
for line in data.splitlines():
    try:
        ok = ok and isinstance(json.loads(line), dict)
    except Exception:
        ok = False
sys.exit(0 if ok else 1)' /var/lib/pezate/audit.jsonl 2>/dev/null; then
        po_mark oom:planner-audit-whole
    else
        po_mark oom:planner-audit-torn
    fi
}

# po_status <prefix>: pezate status --json and text, and what they say
# of plans and of the planner.
po_status() {
    pezate status --json > "$OUT/plan-oom-status-$1.json" 2> "$OUT/plan-oom-status-$1.err" || true
    pezate status > "$OUT/plan-oom-status-$1.txt" 2>&1 || true
    python3 -I - "$OUT/plan-oom-status-$1.json" "$PLAN_ID" "$1" <<'PY' > "$OUT/plan-oom-status-$1.marks" 2>&1 || true
import json, re, sys

def clean(v):
    v = "null" if v is None else str(v)
    return v if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", v) else "other"

p = sys.argv[3]
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = None
if not isinstance(d, dict):
    print(p + ":status-json-unreadable")
    sys.exit(0)
plans = d.get("plans") or []
print("%s:status-plans=%d" % (p, len(plans)))
print("%s:status-plan-id=%d" % (p, sum(1 for x in plans
      if isinstance(x, dict) and x.get("plan_id") == sys.argv[2])))
ps = d.get("planner_service") or {}
print("%s:status-planner-result=%s" % (p, clean(ps.get("result"))))
print("%s:status-planner-exit=%s" % (p, clean(ps.get("exec_main_status"))))
for x in d.get("warnings") or []:
    c = x if isinstance(x, str) else (x.get("code") if isinstance(x, dict) else None)
    print("%s:status-warning:%s" % (p, clean(c)))
for x in d.get("planner_warnings") or []:
    if isinstance(x, dict):
        det = x.get("detail")
        print("%s:status-planner-warning:%s%s" % (p, clean(x.get("code")),
              "" if det is None else "=" + clean(det)))
PY
    while read -r k; do [ -z "$k" ] || po_mark "$k"; done < "$OUT/plan-oom-status-$1.marks"
}

# po_oom_line <prefix>: whether pezate status (text, read by po_status)
# has the planner_oom_killed warning line, and whether it is the fixed
# sentence (crates/pezate-render/src/heading.rs, STATUS_WARNINGS).
PO_OOM_LINE="Warning: planner_oom_killed: the planner's last run was killed because it ran out of memory (Result=oom-kill of pezated-plan.service), so no plan came from it. Check the planner's log: journalctl -u pezated-plan.service"
po_oom_line() {
    f=$OUT/plan-oom-status-$1.txt
    if grep -q '^Warning: planner_oom_killed:' "$f" 2> /dev/null; then
        if grep -qxF "$PO_OOM_LINE" "$f"; then
            po_mark "$1:status-text-oom-killed=exact"
        else
            po_mark "$1:status-text-oom-killed=other"
        fi
    fi
}

phase_plan_oom() {
    lim=$(conf PLAN_OOM_MAX)
    po_limit_ok "$lim" || infra "PLAN_OOM_MAX is not a size: $lim"
    ladder=$(conf_opt PLAN_OOM_LADDER | tr ':' ' ')
    for l in $ladder; do po_limit_ok "$l" || infra "PLAN_OOM_LADDER: not a size: $l"; done
    [ ! -e "$PO_DROPIN" ] || infra "plan-oom: a limit drop-in is already in place"
    # No collector run in between (it would start the planner by itself
    # when OnSuccess= is kept, and change the feeds).
    systemctl stop pezate-fetch.timer pezate-fetch.service 2>/dev/null || true
    if [ "$(conf_opt PLAN_OOM_BIG_FEED)" = yes ]; then po_big_feed; fi

    # 1. The request and the recording, without the limit.
    work=/var/lib/pezate/scenario
    rm -rf "$work"
    install -d -m 0750 -o pezate -g pezate "$work" "$work/rec"
    req=$work/request.json
    po_run request "PEZATE_PLAN_WRITE_REQUEST=$req" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    [ "$PO_RC" -eq 0 ] || infra "pezated-plan --write-request failed without the limit"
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

    # 2. Where the planner's own use lies (write-request runs only).
    for l in $ladder; do
        po_dropin "$l"
        r=$work/ladder-$l.json
        rm -f "$r"
        po_run "ladder-$l" "PEZATE_PLAN_WRITE_REQUEST=$r" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
        po_mark "ladder:$l:result=$(po_clean "$(po_prop Result)")"
        po_mark "ladder:$l:exit=$(po_clean "$(po_prop ExecMainStatus)")"
        if [ -s "$r" ]; then po_mark "ladder:$l:request-written"; else po_mark "ladder:$l:request-not-written"; fi
        rm -f "$r"
    done

    # 3. The submit run with the limit.
    po_dropin "$lim"
    po_mark "drop-in:memory-max=$(po_clean "$(po_prop MemoryMax)")"
    po_mark "drop-in:memory-swap-max=$(po_clean "$(po_prop MemorySwapMax)")"
    po_snap "$OUT/plan-oom-before.lst"
    pa0=$(plan_audit_lines)
    ea0=$(exec_audit_lines)
    sleep 1
    t0=$(date +%s)
    po_run submit "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    po_mark "oom:start-rc=$PO_RC"
    po_mark "oom:result=$(po_clean "$(po_prop Result)")"
    po_mark "oom:exit=$(po_clean "$(po_prop ExecMainStatus)")"
    po_mark "oom:active=$(po_clean "$(po_prop ActiveState)")"
    if grep -qi 'killed by the OOM killer\|oom-kill' "$OUT/planner-oom-submit.txt" 2>/dev/null; then
        po_mark oom:unit-said-oom
    fi
    journalctl -k --no-pager -o cat --since "@$t0" 2>/dev/null |
        grep -i 'out of memory\|oom' > "$OUT/plan-oom-kernel.txt" || true
    sed -n 's/.*Killed process [0-9]* (\([^)]*\)).*/\1/p' "$OUT/plan-oom-kernel.txt" | sort -u |
        while read -r c; do po_mark "oom:kernel-killed=$(po_clean "$c")"; done
    po_snap "$OUT/plan-oom-after.lst"
    po_compare "$OUT/plan-oom-before.lst" "$OUT/plan-oom-after.lst"
    po_audit_whole
    po_audit_events /var/lib/pezate/audit.jsonl "$pa0" oom:plan-audit-event
    po_audit_events /var/log/pezate-exec/audit.jsonl "$ea0" oom:exec-audit-event
    po_status oom
    po_oom_line oom
    if grep -qiE 'oom|out of memory' "$OUT/plan-oom-status-oom.txt"; then
        po_mark oom:status-text-says-oom
    else
        po_mark oom:status-text-no-oom
    fi
    if grep -qiE 'planner.*(fail|oom|killed)|(fail|oom|killed).*planner' "$OUT/plan-oom-status-oom.txt"; then
        po_mark oom:status-text-says-planner-failed
    else
        po_mark oom:status-text-no-planner-failed
    fi
    src=0
    pezate show "$PLAN_ID" > "$OUT/plan-oom-show.out" 2> "$OUT/plan-oom-show.err" || src=$?
    po_mark "oom:show-rc=$src"
    # "pezate: executor refused: <code> (...)", or the first word.
    sc=$(sed -n 's/^pezate: .*refused: \([a-z_]*\).*/\1/p' "$OUT/plan-oom-show.err" | head -n 1)
    [ -n "$sc" ] || sc=$(sed -n 's/^pezate: \([a-z_]*\).*/\1/p' "$OUT/plan-oom-show.err" | head -n 1)
    po_mark "oom:show-code=$(po_clean "${sc:-none}")"
    # One notifier run: what a person is told.
    n0=$(date +%s)
    systemctl start pezate-notify.service > "$OUT/plan-oom-notify.txt" 2>&1 || true
    journalctl -u pezate-notify.service --no-pager -o cat --since "@$n0" >> "$OUT/plan-oom-notify.txt" 2>&1 || true
    kinds=$(sed -n 's/^pezate-notify deliver kind=\([a-z_]*\) .*/\1/p' "$OUT/plan-oom-notify.txt" | sort -u)
    if [ -n "$kinds" ]; then
        for k in $kinds; do po_mark "oom:notify-kind=$k"; done
    else
        po_mark oom:notify-none
    fi
    copy_logs

    # 4. Without the limit: a normal plan.
    po_dropin -
    po_mark rerun:drop-in-removed
    po_mark "rerun:memory-max=$(po_clean "$(po_prop MemoryMax)")"
    pa1=$(plan_audit_lines)
    po_run rerun "PEZATE_PLAN_RECORDINGS=$work/rec" "PEZATE_PLAN_NOW=$NOW" "PEZATE_PLAN_PLAN_ID=$PLAN_ID"
    po_mark "rerun:start-rc=$PO_RC"
    po_mark "rerun:result=$(po_clean "$(po_prop Result)")"
    if tail -n "+$((pa1 + 1))" /var/lib/pezate/audit.jsonl 2>/dev/null | grep -qF '"event":"plan_submitted"'; then
        po_mark rerun:submitted
    fi
    pr=$(pezate status --json 2>/dev/null | python3 -I -c '
import json, sys
try:
    print((json.load(sys.stdin).get("planner_service") or {}).get("result") or "")
except Exception:
    pass' || true)
    po_mark "rerun:status-planner-result=$(po_clean "$pr")"
    # The run after the kill ended normally: no planner_oom_killed.
    po_status rerun
    po_oom_line rerun
    copy_logs
    observe phase "$PO_PHASE" state checked
    observe phase after_plan_oom_rerun state "$(plan_state)"
}
