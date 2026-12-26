# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# record_phase, plan_field, plan_state, wait_verifying, snap_numbers,
# btrfs_bin, keep_out, $OUT, $BASE, sign_tty, $KEY, $PLAN_ID, $STATE_TIMEOUT).
#
# The rollback helper's result directory removed while a plan waits for
# its second health check (s91-ub24-top-result-dir-missing).
#
# /var/lib/pezate-exec/rollback is made by systemd-tmpfiles
# (packaging/tmpfiles.d/pezate.conf), never by the root helper
# pezate-rollback: when it is missing, the helper stops with
# result_dir_invalid (detail missing, exit 8) before it changes anything,
# and the executor, which then finds the job failed with no result,
# records rollback_result_missing: the plan needs attention, the executor
# pauses, status and the needs_attention notification carry the code,
# and the helper is not started again on its own. A person makes the
# directory again (systemd-tmpfiles --create) and rolls the plan back
# with a signed pezate rollback.
#
# rdir-remove (after approve): waits until the plan is verifying, keeps
#   the snapper snapshot numbers, the default subvolume and the package
#   list, then removes the (empty) directory. Markers in after_rdir_remove:
#     rdir:before-mode=<octal>, rdir:before-owner=<user>:<group>
#     rdir:removed
# rdir-check (after run): what the refused rollback left, then a wait
#   (RDIR_WAIT seconds, default 90), pezate resume, an executor restart
#   and another 30 s, to see that nothing starts the helper again.
#   Markers in after_rdir_check:
#     rdir:still-missing          the helper did not make the directory
#     rdir:snapper-unchanged | rdir:snapper-changed
#     rdir:default-unchanged | rdir:default-changed
#     rdir:packages-unchanged | rdir:packages-changed  (dpkg list against
#                                 the one kept before the removal)
#     rdir:no-tombstone | rdir:tombstone   /var/lib/pezate-runner/rolled_back/<plan>
#     rdir:helper-starts=<n>      distinct invocations of
#                                 pezate-rollback@<plan>.service in the journal
#     rdir:rollback-results=<n>, rdir:rolling-back=<n>   the executor's
#                                 audit events for the plan
#     status-text:executor-paused  `Executor: paused` heads pezate status
#     status-text:plan-line       `  <plan>  needs_attention  reason=rollback_result_missing`
#     status-json:paused=<true|false>, status-json:state=<s>,
#     status-json:reason=<code>   from pezate status --json, the plan's entry
#     notice:kind=<kind>          each spooled notification of the plan
#                                 (/run/pezate-exec/notify/*.json)
#     notice:needs_attention:code=<code>   the codes of its needs_attention one
#     notice:journal-line         the executor's journal line for it
#     resume:exit=<n>, resume:ok | resume:refused:<code>
#     rdir:after-wait:helper-starts=<n>, rdir:after-wait:rollback-results=<n>,
#     rdir:after-wait:rolling-back=<n>, rdir:after-wait:state=<s>
#                                 the same, after the wait and the restart
# rdir-recover (after rdir-check): systemd-tmpfiles --create, then a
#   signed pezate rollback of the plan (a pseudo-terminal, as approve).
#   Markers in after_rdir_recover:
#     rdir:tmpfiles-exit=<n>, rdir:recreated, rdir:recreated-mode=<octal>,
#     rdir:recreated-owner=<user>:<group>
#     manual-rollback:exit=<n>, manual-rollback:refused:<code>
#   When the plan is then awaiting_reboot, the results are kept and the
#   phase exits 10 (reboot, then after-reboot).

RDIR=/var/lib/pezate-exec/rollback
RDIR_SAVE=$BASE/rdir

rdir_mark() { observe phase "$1" path-present "$2"; }

rdir_mode_owner() {
    # <phase> <prefix>: mode and owner of $RDIR as markers.
    m=$(stat -c %a -- "$RDIR" 2>/dev/null || echo unknown)
    o=$(stat -c %U:%G -- "$RDIR" 2>/dev/null || echo unknown)
    case $m in '' | *[!0-7]*) m=unknown ;; esac
    case $o in '' | *[!a-z0-9_:-]*) o=unknown ;; esac
    rdir_mark "$1" "$2-mode=$m"
    rdir_mark "$1" "$2-owner=$o"
}

rdir_packages() {
    dpkg-query -W -f='${Package} ${Version} ${db:Status-Abbrev}\n' 2>/dev/null | sort
}

rdir_default() {
    if b=$(btrfs_bin); then
        "$b" subvolume get-default / 2>&1 || true
    fi
}

# rdir_counts <phase> <prefix>: helper invocations and audit events.
rdir_counts() {
    journalctl -u "pezate-rollback@$PLAN_ID.service" --no-pager -o json \
        > "$RDIR_SAVE/helper-journal.json" 2>/dev/null || true
    n=$(python3 -I -c '
import json, sys
ids = set()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        j = json.loads(line)
    except ValueError:
        continue
    v = j.get("_SYSTEMD_INVOCATION_ID") or j.get("INVOCATION_ID")
    if isinstance(v, str) and v:
        ids.add(v)
print(len(ids))' "$RDIR_SAVE/helper-journal.json" 2>/dev/null || echo unknown)
    rdir_mark "$1" "$2helper-starts=$n"
    if [ -f /var/log/pezate-exec/audit.jsonl ]; then
        python3 -I -c '
import json, sys
plan = sys.argv[2]
res = rb = 0
for line in open(sys.argv[1], encoding="utf-8"):
    if not line.strip():
        continue
    j = json.loads(line)
    d = j.get("data") or {}
    if d.get("plan_id", plan) != plan:
        continue
    if j.get("event") == "rollback_result":
        res += 1
    elif j.get("event") == "state_changed" and d.get("to") == "rolling_back":
        rb += 1
print("rollback-results=%d" % res)
print("rolling-back=%d" % rb)' /var/log/pezate-exec/audit.jsonl "$PLAN_ID" 2>/dev/null |
            while read -r m; do rdir_mark "$1" "$2$m"; done
    fi
}

phase_rdir_remove() {
    wait_verifying "the result directory could be removed"
    install -d -m 0700 "$RDIR_SAVE"
    [ -d "$RDIR" ] && [ ! -L "$RDIR" ] || infra "$RDIR is not a directory before the removal"
    rdir_mode_owner after_rdir_remove rdir:before
    snap_numbers > "$RDIR_SAVE/snapper-before.txt" || infra "snapper list failed"
    rdir_default > "$RDIR_SAVE/default-before.txt"
    rdir_packages > "$RDIR_SAVE/packages-before.txt"
    ls -A "$RDIR" > "$OUT/rdir-before.txt" 2>&1 || true
    rmdir "$RDIR" || infra "cannot remove $RDIR (not empty? out/rdir-before.txt)"
    [ ! -e "$RDIR" ] || infra "$RDIR is still there"
    rdir_mark after_rdir_remove rdir:removed
    record_phase after_rdir_remove "$(plan_state)"
}

phase_rdir_check() {
    p=after_rdir_check
    [ -f "$RDIR_SAVE/snapper-before.txt" ] || infra "rdir-remove did not run"
    if [ ! -e "$RDIR" ] && [ ! -L "$RDIR" ]; then
        rdir_mark $p rdir:still-missing
    fi
    snap_numbers > "$OUT/rdir-snapper-after.txt" || infra "snapper list failed"
    cp "$RDIR_SAVE/snapper-before.txt" "$OUT/rdir-snapper-before.txt"
    if cmp -s "$RDIR_SAVE/snapper-before.txt" "$OUT/rdir-snapper-after.txt"; then
        rdir_mark $p rdir:snapper-unchanged
    else
        rdir_mark $p rdir:snapper-changed
    fi
    rdir_default > "$OUT/rdir-default-after.txt"
    cp "$RDIR_SAVE/default-before.txt" "$OUT/rdir-default-before.txt"
    if cmp -s "$RDIR_SAVE/default-before.txt" "$OUT/rdir-default-after.txt"; then
        rdir_mark $p rdir:default-unchanged
    else
        rdir_mark $p rdir:default-changed
    fi
    rdir_packages > "$RDIR_SAVE/packages-after.txt"
    if cmp -s "$RDIR_SAVE/packages-before.txt" "$RDIR_SAVE/packages-after.txt"; then
        rdir_mark $p rdir:packages-unchanged
    else
        rdir_mark $p rdir:packages-changed
        diff "$RDIR_SAVE/packages-before.txt" "$RDIR_SAVE/packages-after.txt" \
            > "$OUT/rdir-packages-diff.txt" 2>&1 || true
    fi
    if [ -e "/var/lib/pezate-runner/rolled_back/$PLAN_ID" ]; then
        rdir_mark $p rdir:tombstone
    else
        rdir_mark $p rdir:no-tombstone
    fi
    rdir_counts $p rdir:
    # pezate status, as a person reads it and as JSON.
    pezate status > "$OUT/rdir-status.txt" 2>&1 || true
    if head -n 5 "$OUT/rdir-status.txt" | grep -q '^Executor: paused'; then
        rdir_mark $p status-text:executor-paused
    fi
    if grep -qE "^  $PLAN_ID  needs_attention  reason=rollback_result_missing(  |\$)" "$OUT/rdir-status.txt"; then
        rdir_mark $p status-text:plan-line
    fi
    pezate status --json > "$OUT/rdir-status.json" 2>/dev/null || true
    python3 -I -c '
import json, re, sys
try:
    s = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    print("status-json:unreadable")
    sys.exit(0)
def code(v):
    return v if isinstance(v, str) and re.fullmatch(r"[a-z0-9_]{1,64}", v) else "none"
print("status-json:paused=" + ("true" if s.get("paused") is True else "false"))
for p in s.get("plans") or []:
    if p.get("plan_id") == sys.argv[2]:
        print("status-json:state=" + code(p.get("state")))
        print("status-json:reason=" + code(p.get("reason")))' "$OUT/rdir-status.json" "$PLAN_ID" |
        while read -r m; do rdir_mark $p "$m"; done
    # The notification: the spooled payloads and the executor's journal line.
    install -d -m 0700 "$OUT/rdir-notify"
    for f in /run/pezate-exec/notify/*.json; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        head -c 8192 "$f" > "$OUT/rdir-notify/$(basename "$f")" 2>/dev/null || true
    done
    python3 -I -c '
import json, os, re, sys
d, plan = sys.argv[1], sys.argv[2]
out = set()
for n in sorted(os.listdir(d)):
    try:
        j = json.load(open(os.path.join(d, n)))
    except (OSError, ValueError):
        continue
    if j.get("plan_id") != plan:
        continue
    k = j.get("kind")
    if not (isinstance(k, str) and re.fullmatch(r"[a-z_]{1,64}", k)):
        continue
    out.add("notice:kind=" + k)
    if k == "needs_attention":
        for c in j.get("codes") or []:
            if isinstance(c, str) and re.fullmatch(r"[a-z0-9_]{1,64}", c):
                out.add("notice:needs_attention:code=" + c)
print("\n".join(sorted(out)))' "$OUT/rdir-notify" "$PLAN_ID" |
        while read -r m; do [ -z "$m" ] || rdir_mark $p "$m"; done
    journalctl -u pezated-exec.service --no-pager -o cat > "$RDIR_SAVE/exec-journal.txt" 2>/dev/null || true
    if grep -qE "pezated-exec notify kind=needs_attention plan_id=$PLAN_ID id=[0-9]+ " "$RDIR_SAVE/exec-journal.txt"; then
        rdir_mark $p notice:journal-line
    fi
    grep -E "pezated-exec notify .*plan_id=$PLAN_ID " "$RDIR_SAVE/exec-journal.txt" \
        > "$OUT/rdir-notify-journal.txt" 2>/dev/null || true
    # Nothing may start the helper again: a wait, resume, a restart.
    w=$(conf_opt RDIR_WAIT)
    w=${w:-90}
    case $w in '' | *[!0-9]*) infra "RDIR_WAIT is not a number of seconds: $w" ;; esac
    sleep "$w"
    rc=0
    pezate resume > "$OUT/rdir-resume.txt" 2>&1 || rc=$?
    rdir_mark $p "resume:exit=$rc"
    if [ "$rc" -eq 0 ]; then
        rdir_mark $p resume:ok
    else
        c=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/rdir-resume.txt" | head -n 1)
        rdir_mark $p "resume:refused:${c:-none}"
    fi
    systemctl restart pezated-exec.service || infra "cannot restart the executor"
    sleep 30
    w=0
    until pezate status --json > /dev/null 2>&1; do
        [ "$w" -lt 90 ] || break
        sleep 1
        w=$((w + 1))
    done
    s=$(plan_state)
    case $s in '' | *[!a-z_]*) s=unknown ;; esac
    rdir_mark $p "rdir:after-wait:state=$s"
    rdir_counts $p rdir:after-wait:
    record_phase $p "$s"
}

phase_rdir_recover() {
    p=after_rdir_recover
    rc=0
    systemd-tmpfiles --create > "$OUT/rdir-tmpfiles.txt" 2>&1 || rc=$?
    rdir_mark $p "rdir:tmpfiles-exit=$rc"
    if [ -d "$RDIR" ] && [ ! -L "$RDIR" ]; then
        rdir_mark $p rdir:recreated
        rdir_mode_owner $p rdir:recreated
    fi
    rc=0
    sign_tty y pezate rollback "$PLAN_ID" --key "$KEY" \
        > "$OUT/rdir-rollback.txt" 2>&1 || rc=$?
    rdir_mark $p "manual-rollback:exit=$rc"
    c=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/rdir-rollback.txt" | head -n 1)
    [ -z "$c" ] || rdir_mark $p "manual-rollback:refused:$c"
    w=0
    while :; do
        s=$(plan_state)
        case $s in
            rolling_back) ;;
            *) break ;;
        esac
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
