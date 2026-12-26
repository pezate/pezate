# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# record_phase, plan_field, plan_state, wait_verifying, btrfs_bin,
# conf_opt, $OUT, sign_tty, $KEY, $PLAN_ID, $STATE_TIMEOUT).
#
# The rollback tombstone directory removed while a plan waits for its
# second health check (s91-ub24-top-tombstone-dir-missing).
#
# /var/lib/pezate-runner/rolled_back is made by systemd-tmpfiles
# (packaging/tmpfiles.d/pezate.conf), never by the root helper
# pezate-rollback. Just before it switches the default subvolume, the
# helper leaves the tombstone rolled_back/<plan id>; when it cannot (the
# directory missing), it records tombstone_unwritten=<reason> in its
# result file and on its journal line, and the rollback goes on. The
# helper unit lists the directory as an optional writable path, so a
# missing directory does not keep the unit from starting.
# This file records what happens as facts; expect.json decides.
#
# tdir-remove (after approve): waits until the plan is verifying, keeps
#   the default subvolume (out/tdir-default-before.txt), then removes the
#   (empty) directory. Markers in after_tdir_remove:
#     tdir:before-mode=<octal>, tdir:before-owner=<user>:<group>
#     tdir:removed
# BEFORE_REBOOT=tombstone-check (in phase_run, when the plan is
#   awaiting_reboot): tdir_facts before_reboot.
# tdir-after (after run; after the reboot when there was one):
#   tdir_facts after_tdir_after, then systemd-tmpfiles --create when the
#   directory is missing, and, only when the plan is needs_attention, a
#   signed pezate rollback of the plan (a pseudo-terminal, as approve;
#   no reboot follows). Markers in after_tdir_after, besides tdir_facts:
#     tdir:tmpfiles-exit=<n>, tdir:recreated, tdir:recreated-mode=<octal>,
#     tdir:recreated-owner=<user>:<group>
#     manual-rollback:exit=<n>, manual-rollback:refused:<code>,
#     manual-rollback:state=<s>, manual-rollback:helper-code=<code>
#     tdir:after-done
#
# tdir_facts <phase> markers:
#   tdir:dir-present | tdir:dir-missing      the rolled_back directory
#   tdir:tombstone | tdir:no-tombstone       rolled_back/<plan id>
#   tdir:default-changed | tdir:default-unchanged | tdir:default-before-unknown
#                                            btrfs get-default against
#                                            the one kept by tdir-remove
#   tdir:helper-started=yes|no               the helper wrote its
#                                            pezate-rollback line (journal)
#   tdir:unit-result=<r>, tdir:unit-exec-status=<n>, tdir:unit-exec-code=<c>
#   tdir:helper-code=<code>, tdir:helper-detail=<d>
#                                            the last pezate-rollback line
#                                            of the plan's helper unit
#   tdir:tombstone-unwritten=<reason>|none   on that journal line
#   tdir:result-code=<code>, tdir:result-tombstone-unwritten=<reason>|none,
#   tdir:result-file-missing                 /var/lib/pezate-exec/rollback/<plan>.result
#   tdir:audit-code=<code>, tdir:audit-tombstone-unwritten=<reason>|none
#                                            the plan's last rollback_result
#                                            in the executor's audit log
#   tdir:status-state=<s>, tdir:status-reason=<code>   pezate status --json
#   tombstone-report=<v>                     derived:
#     ok-tombstone                           a tombstone is there
#     not-switched                           no tombstone, default unchanged
#     switched-unwritten-reported            default changed, no tombstone,
#                                            tombstone_unwritten in the
#                                            journal line or the result file
#     switched-without-tombstone-unreported  default changed, no tombstone,
#                                            and neither says why
#     unknown                                the default before is unknown

TDIR=/var/lib/pezate-runner/rolled_back

tdir_mark() { observe phase "$1" path-present "$2"; }

tdir_mode_owner() {
    # <phase> <prefix>: mode and owner of $TDIR as markers.
    m=$(stat -c %a -- "$TDIR" 2>/dev/null || echo unknown)
    o=$(stat -c %U:%G -- "$TDIR" 2>/dev/null || echo unknown)
    case $m in '' | *[!0-7]*) m=unknown ;; esac
    case $o in '' | *[!a-z0-9_:-]*) o=unknown ;; esac
    tdir_mark "$1" "$2-mode=$m"
    tdir_mark "$1" "$2-owner=$o"
}

tdir_default() {
    if b=$(btrfs_bin); then
        "$b" subvolume get-default / 2>&1 | head -n 1 || true
    fi
}

tdir_facts() {
    p=$1
    if [ -d "$TDIR" ] && [ ! -L "$TDIR" ]; then
        tdir_mark "$p" tdir:dir-present
    else
        tdir_mark "$p" tdir:dir-missing
    fi
    if [ -e "$TDIR/$PLAN_ID" ] || [ -L "$TDIR/$PLAN_ID" ]; then
        tb=yes
        tdir_mark "$p" tdir:tombstone
    else
        tb=no
        tdir_mark "$p" tdir:no-tombstone
    fi
    tdir_default > "$OUT/tdir-default-$p.txt"
    if [ -s "$OUT/tdir-default-before.txt" ]; then
        if cmp -s "$OUT/tdir-default-before.txt" "$OUT/tdir-default-$p.txt"; then
            sw=no
            tdir_mark "$p" tdir:default-unchanged
        else
            sw=yes
            tdir_mark "$p" tdir:default-changed
        fi
    else
        sw=unknown
        tdir_mark "$p" tdir:default-before-unknown
    fi
    # The helper unit as systemd keeps it, and its journal.
    u=$OUT/tdir-unit-$p.txt
    systemctl show "pezate-rollback@$PLAN_ID.service" -p Result -p ExecMainStatus \
        -p ExecMainCode -p ExecMainStartTimestampMonotonic > "$u" 2>&1 || true
    v=$(sed -n 's/^Result=\([a-z-]*\)$/\1/p' "$u")
    tdir_mark "$p" "tdir:unit-result=${v:-none}"
    v=$(sed -n 's/^ExecMainStatus=\([0-9]*\)$/\1/p' "$u")
    tdir_mark "$p" "tdir:unit-exec-status=${v:-none}"
    v=$(sed -n 's/^ExecMainCode=\([0-9]*\)$/\1/p' "$u")
    tdir_mark "$p" "tdir:unit-exec-code=${v:-none}"
    journalctl -u "pezate-rollback@$PLAN_ID.service" --no-pager -o cat \
        > "$OUT/tdir-helper-journal-$p.txt" 2>&1 || true
    # A unit that ended well and went inactive shows a zero start time in
    # systemctl show, so whether the helper ran is read from its own line.
    if grep -q '^pezate-rollback code=' "$OUT/tdir-helper-journal-$p.txt"; then
        tdir_mark "$p" tdir:helper-started=yes
    else
        tdir_mark "$p" tdir:helper-started=no
    fi
    journalctl -u 'pezate-rollback@*' --no-pager -o short-iso \
        > "$OUT/tdir-rollback-journal-$p.txt" 2>&1 || true
    rf=/var/lib/pezate-exec/rollback/$PLAN_ID.result
    if [ -f "$rf" ] && [ ! -L "$rf" ]; then
        head -c 65536 "$rf" > "$OUT/tdir-result-$p.json" 2>/dev/null || true
    else
        rm -f "$OUT/tdir-result-$p.json"
        tdir_mark "$p" tdir:result-file-missing
    fi
    pezate status --json > "$OUT/tdir-status-$p.json" 2>/dev/null || true
    python3 -I - "$PLAN_ID" "$OUT/tdir-helper-journal-$p.txt" "$OUT/tdir-result-$p.json" \
        /var/log/pezate-exec/audit.jsonl "$OUT/tdir-status-$p.json" "$tb" "$sw" \
        <<'PY' > "$OUT/tdir-marks-$p.txt" || infra "cannot read the tombstone facts"
import json, re, sys
plan, journal, result, audit, status, tb, sw = sys.argv[1:8]
CODE = re.compile(r"^[a-z0-9_]{1,64}$")
def code(v):
    return v if isinstance(v, str) and CODE.match(v) else "none"
out = []
reported = False
last = None
try:
    for line in open(journal, errors="replace"):
        if "pezate-rollback code=" in line:
            last = line
except OSError:
    pass
if last:
    kv = dict(re.findall(r"([a-z_]+)=(\"[^\"]*\"|\S+)", last))
    out.append("tdir:helper-code=" + code(kv.get("code")))
    if kv.get("detail"):
        out.append("tdir:helper-detail=" + code(kv.get("detail")))
    t = code(kv.get("tombstone_unwritten"))
    out.append("tdir:tombstone-unwritten=" + t)
    reported = reported or t != "none"
else:
    out.append("tdir:helper-code=none")
    out.append("tdir:tombstone-unwritten=none")
try:
    r = json.loads(open(result, encoding="utf-8").read())
    if isinstance(r, dict):
        out.append("tdir:result-code=" + code(r.get("code")))
        t = code(r.get("tombstone_unwritten"))
        out.append("tdir:result-tombstone-unwritten=" + t)
        reported = reported or t != "none"
except (OSError, ValueError):
    pass
ev = None
try:
    for line in open(audit, encoding="utf-8", errors="replace"):
        if not line.strip():
            continue
        try:
            j = json.loads(line)
        except ValueError:
            continue
        d = j.get("data") or {}
        if j.get("event") == "rollback_result" and d.get("plan_id", plan) == plan:
            ev = d
except OSError:
    pass
if ev is not None:
    out.append("tdir:audit-code=" + code(ev.get("code")))
    out.append("tdir:audit-tombstone-unwritten=" + code(ev.get("tombstone_unwritten")))
try:
    s = json.load(open(status))
    for e in s.get("plans") or []:
        if e.get("plan_id") == plan:
            out.append("tdir:status-state=" + code(e.get("state")))
            out.append("tdir:status-reason=" + code(e.get("reason")))
except (OSError, ValueError, AttributeError):
    pass
if tb == "yes":
    out.append("tombstone-report=ok-tombstone")
elif sw == "no":
    out.append("tombstone-report=not-switched")
elif sw == "yes":
    out.append("tombstone-report=" + ("switched-unwritten-reported" if reported
                                      else "switched-without-tombstone-unreported"))
else:
    out.append("tombstone-report=unknown")
print("\n".join(out))
PY
    while read -r k; do
        [ -z "$k" ] || tdir_mark "$p" "$k"
    done < "$OUT/tdir-marks-$p.txt"
}

phase_tdir_remove() {
    wait_verifying "the tombstone directory could be removed"
    [ -d "$TDIR" ] && [ ! -L "$TDIR" ] || infra "$TDIR is not a directory before the removal"
    tdir_mode_owner after_tdir_remove tdir:before
    tdir_default > "$OUT/tdir-default-before.txt"
    [ -s "$OUT/tdir-default-before.txt" ] || infra "cannot read the default subvolume"
    ls -A "$TDIR" > "$OUT/tdir-before.txt" 2>&1 || true
    rmdir "$TDIR" || infra "cannot remove $TDIR (not empty? out/tdir-before.txt)"
    [ ! -e "$TDIR" ] || infra "$TDIR is still there"
    tdir_mark after_tdir_remove tdir:removed
    record_phase after_tdir_remove "$(plan_state)"
}

phase_tdir_after() {
    p=after_tdir_after
    tdir_facts $p
    if [ ! -d "$TDIR" ]; then
        rc=0
        systemd-tmpfiles --create > "$OUT/tdir-tmpfiles.txt" 2>&1 || rc=$?
        tdir_mark $p "tdir:tmpfiles-exit=$rc"
        if [ -d "$TDIR" ] && [ ! -L "$TDIR" ]; then
            tdir_mark $p tdir:recreated
            tdir_mode_owner $p tdir:recreated
        fi
    fi
    s=$(plan_state)
    if [ "$s" = needs_attention ]; then
        rc=0
        sign_tty y pezate rollback "$PLAN_ID" --key "$KEY" \
            > "$OUT/tdir-rollback.txt" 2>&1 || rc=$?
        tdir_mark $p "manual-rollback:exit=$rc"
        c=$(sed -n 's/.*executor refused: \([a-z0-9_]*\).*/\1/p' "$OUT/tdir-rollback.txt" | head -n 1)
        [ -z "$c" ] || tdir_mark $p "manual-rollback:refused:$c"
        w=0
        while :; do
            s=$(plan_state)
            [ "$s" = rolling_back ] || break
            [ "$w" -lt "$STATE_TIMEOUT" ] || infra "the plan stayed rolling_back"
            sleep 5
            w=$((w + 5))
        done
        case $s in '' | *[!a-z_]*) s=unknown ;; esac
        tdir_mark $p "manual-rollback:state=$s"
        journalctl -u "pezate-rollback@$PLAN_ID.service" --no-pager -o cat \
            > "$OUT/tdir-helper-journal-manual.txt" 2>&1 || true
        c=$(sed -n 's/.*pezate-rollback code=\([a-z0-9_]*\).*/\1/p' \
            "$OUT/tdir-helper-journal-manual.txt" | tail -n 1)
        tdir_mark $p "manual-rollback:helper-code=${c:-none}"
    fi
    tdir_mark $p tdir:after-done
    record_phase $p "$(plan_state)"
}
