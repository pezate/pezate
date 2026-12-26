# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# conf, conf_opt, plan_state, installed_version,
# snap_numbers, copy_logs, $OUT, $BASE, $ROUND, $SUF and $PLAN_ID).
#
# What a person is told of a procedure that needs attention, and the
# refusal of a run after dpkg was left part-way.
#
# ATTENTION_MARKS=yes: in every record_phase, the display class of a
# needs_attention procedure as pezate shows it (pezate-exec lib.rs
# RestoreClass and RESTORE_CLASSES; pezate-render heading.rs
# NEEDS_ATTENTION; man pezate(1), status). The fixed sentences are
# written out here, so a change of the product's text shows up.
# Markers in the phase:
#   attention-lines=<n>     "Needs attention: " lines of pezate status
#   attention-line:<plan|other>:<class>:<fixed|other-text>   each one,
#                           "Needs attention: <plan_id> <class>: <sentence>";
#                           plan when <plan_id> is this round's plan
#   attention-line:unparsed a line of another form
#   attention-one:<class>:<fixed|other-text>   pezate status <plan_id>,
#                           "Needs attention: <class>: <sentence>"
#   attention-one:none      pezate status <plan_id> has no such line
#   attention-journal:<class>:<fixed|other-text>   the executor's notify
#                           line for this plan, kind needs_attention, this
#                           boot (class= and class_text=)
#   attention-journal:no-class   such a line without class=
#   attention-audit:<class>:<fixed|other-text>   state_changed to
#                           needs_attention for this plan's hash
#                           (restore_class, restore_class_text)
#   attention-audit:no-class     such an event without restore_class
#   reboot-warning:auto-updates-named   pezate status <plan_id> has the fixed
#                           WARNING line of a rollback awaiting the reboot
#                           that names updates installed automatically
#                           (heading.rs REBOOT_WARNING)
#   unattended-upgrades:installed|not-installed   dpkg's view of the
#                           package, as a fact of the image
#
# Phases dpkg-break and dpkg-fix (DPKG_BREAK=<step>:<step>:..., one step
# a round): pezate-exec lib.rs DPKG_INTERRUPTED and DPKG_STATE_UNCHECKED,
# pezated-exec dbus.rs DPKG_UPDATES_UNREADABLE; man pezate(1),
# dpkg_interrupted. dpkg's states are taken from dpkg(1) only:
#   unpacked        a synthetic empty package, pezate-scenario-dpkg-probe,
#                   made here with dpkg-deb and given to dpkg --unpack,
#                   which unpacks without configuring (dpkg(1),
#                   --unpack): its status is "install ok unpacked".
#                   Fixed by dpkg --configure -a (dpkg(1), --configure).
#   updates-entry   an empty file in dpkg's updates journal directory,
#                   /var/lib/dpkg/updates/ (pezate counts every entry).
#                   The fix runs dpkg --configure -a, as the refusal
#                   sentence says, and records whether that cleared the
#                   entry; an entry left is then removed by hand.
#   updates-mode    the updates directory made group-writable, which
#                   pezate does not read: dpkg_updates_unreadable
#                   (heading.rs DPKG_UPDATES_UNREADABLE_REFUSED). Its
#                   mode is put back.
# dpkg-break (after approve, while paused) markers in after_dpkg_break$SUF:
#   dpkg-break:<step>       the step was made
#   dpkg-break:probe-status=<unpacked|...>   (unpacked) dpkg-query's view
#   dpkg-audit:lists=yes|no dpkg --audit printed anything
# dpkg-fix (after run) markers in after_dpkg_fix$SUF:
#   dpkg-text:all=yes|no    pezate status has the fixed refusal sentence
#                           (heading.rs DPKG_INTERRUPTED_REFUSED), indented,
#                           right under this round's plan
#   dpkg-text:one=yes|no    pezate status <plan_id> has it
#   unreadable-text:all=yes|no   the same for the fixed sentence of
#   unreadable-text:one=yes|no   dpkg_updates_unreadable
#   snapshots:unchanged|changed   snapper's numbers against dpkg-break
#   target:unchanged|changed      TARGET_PACKAGE's version against it
#   audit:no-new-step|new-step    step_started events against it
#   fix:<step>              the step was undone
#   configure-a:rc=<n>      (updates-entry) exit code of dpkg --configure -a
#   configure-a:cleared|kept   (updates-entry) whether the entry was gone
#                           after it (kept: then removed by hand)
#   dpkg-audit:clean|lists  dpkg --audit after the fix
# Then the next round starts (round file), as k40 does.

ATT_RR="pezate did not switch the system back, and the system may be partly changed. Check it and decide; pezate applies nothing until then."
ATT_RF="A rollback was tried, but the system did not land where it was recorded, or the helper refused before changing anything. Check the system by hand; pezate applies nothing until then."
ATT_SU="pezate cannot tell whether the system was switched or where it is now. Check it by hand (see Recovery in the README for the restore method in use); pezate applies nothing until then."
ATT_REBOOT="WARNING: the rollback is set to take effect at the next reboot, whatever causes it (an automatic kernel update included). pezate checks after the boot whether the snapshot was started. Changes made to the system since the snapshot, by hand or by updates installed automatically (for example by unattended-upgrades), are then undone."
DPKG_REFUSED="pezate did not apply this plan: dpkg reports packages that are not fully installed or configured (half-installed, unpacked, half-configured, waiting for triggers, or needing reinstallation), or updates it has not finished. pezate changed nothing for this plan. Check with dpkg --audit and repair the packages it lists. If it lists nothing, dpkg may still have updates it has not finished; sudo dpkg --configure -a usually finishes them. If files remain in /var/lib/dpkg/updates after that, check them by hand. Then a new plan is needed."
DPKG_UNREADABLE="pezate did not apply this plan: it could not read /var/lib/dpkg/updates, so it cannot tell whether dpkg has updates it has not finished. pezate changed nothing for this plan. Check the owner and permissions of /var/lib/dpkg/updates; then a new plan is needed."
export ATT_RR ATT_RF ATT_SU ATT_REBOOT DPKG_REFUSED DPKG_UNREADABLE

record_attention_marks() {
    [ "$(conf_opt ATTENTION_MARKS)" = yes ] || return 0
    ap=$1
    pezate status > "$OUT/attention-status-$ap.txt" 2>&1 || true
    pezate status "$PLAN_ID" > "$OUT/attention-one-$ap.txt" 2>&1 || true
    journalctl -b --no-pager -o cat -u pezated-exec.service 2> /dev/null |
        grep -F ' notify kind=needs_attention ' > "$OUT/attention-journal-$ap.txt" || true
    python3 -I - "$OUT/attention-status-$ap.txt" "$OUT/attention-one-$ap.txt" \
        "$OUT/attention-journal-$ap.txt" /var/log/pezate-exec/audit.jsonl \
        "$OUT/plan.json" "$PLAN_ID" <<'PY' > "$OUT/attention-marks-$ap.txt" || infra "cannot read the attention lines"
import json, os, re, sys
text, one, journal, audit, planf, plan_id = sys.argv[1:7]
FIXED = {"recovery_required": os.environ["ATT_RR"],
         "rollback_failed": os.environ["ATT_RF"],
         "state_unknown": os.environ["ATT_SU"]}
word = re.compile(r"[a-z_]+")
out = []

def lines(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []

def judged(cls, sentence):
    c = cls if word.fullmatch(cls) else "unsafe"
    return "%s:%s" % (c, "fixed" if FIXED.get(cls) == sentence else "other-text")

n = 0
for l in lines(text):
    if not l.startswith("Needs attention: "):
        continue
    n += 1
    m = re.fullmatch(r"Needs attention: (\S+) ([a-z_]+): (.*)", l)
    if not m:
        out.append("attention-line:unparsed")
        continue
    who = "plan" if m.group(1) == plan_id else "other"
    out.append("attention-line:%s:%s" % (who, judged(m.group(2), m.group(3))))
out.append("attention-lines=%d" % n)
if os.environ["ATT_REBOOT"] in lines(one):
    out.append("reboot-warning:auto-updates-named")
found = False
for l in lines(one):
    m = re.fullmatch(r"Needs attention: ([a-z_]+): (.*)", l)
    if m:
        found = True
        out.append("attention-one:" + judged(m.group(1), m.group(2)))
if not found:
    out.append("attention-one:none")
for l in lines(journal):
    if (" plan_id=%s " % plan_id) not in l:
        continue
    m = re.search(r' class=([a-z_]+) class_text="([^"]*)"$', l)
    out.append("attention-journal:" + (judged(m.group(1), m.group(2)) if m else "no-class"))
try:
    own = json.load(open(planf)).get("plan_hash")
except (OSError, ValueError, AttributeError):
    own = None
for raw in lines(audit):
    try:
        ev = json.loads(raw)
    except ValueError:
        continue
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if ev.get("event") != "state_changed" or d.get("to") != "needs_attention":
        continue
    if own is not None and own not in json.dumps(d):
        continue
    c = d.get("restore_class")
    if not isinstance(c, str):
        out.append("attention-audit:no-class")
    else:
        out.append("attention-audit:" + judged(c, str(d.get("restore_class_text"))))
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
PY
    if dpkg-query -W -f '${Status}' unattended-upgrades 2> /dev/null | grep -q 'install ok installed'; then
        echo unattended-upgrades:installed >> "$OUT/attention-marks-$ap.txt"
    else
        echo unattended-upgrades:not-installed >> "$OUT/attention-marks-$ap.txt"
    fi
    while read -r k; do
        [ -z "$k" ] || observe phase "$ap" path-present "$k"
    done < "$OUT/attention-marks-$ap.txt"
}

DPKG_UPD=/var/lib/dpkg/updates
DPKG_PROBE=pezate-scenario-dpkg-probe
DPKG_ENTRY=$DPKG_UPD/pezate-scenario-entry

# The step of this round from DPKG_BREAK.
dpkg_step() {
    s=$(conf_opt DPKG_BREAK | cut -d: -f"$ROUND")
    case $s in unpacked | updates-entry | updates-mode) printf '%s\n' "$s" ;; *) infra "no DPKG_BREAK step for round $ROUND" ;; esac
}

# The number of step_started events in the executor's audit log.
dpkg_steps() {
    n=$(grep -c '"event":"step_started"' /var/log/pezate-exec/audit.jsonl 2> /dev/null || true)
    printf '%s\n' "${n:-0}"
}

dpkg_mark() { observe phase "$1" path-present "$2"; }

dpkg_audit_lists() {
    o=$(dpkg --audit 2> /dev/null || true)
    [ -n "$o" ]
}

phase_dpkg_break() {
    st=$(dpkg_step)
    p=after_dpkg_break$SUF
    observe phase "$p" state "$(plan_state)"
    snap_numbers > "$OUT/dpkg-snaps-$ROUND.txt" || infra "cannot list the snapshots"
    installed_version "$(conf TARGET_PACKAGE)" > "$OUT/dpkg-target-$ROUND.txt"
    dpkg_steps > "$OUT/dpkg-steps-$ROUND.txt"
    case $st in
        unpacked)
            d=$BASE/dpkg-probe
            rm -rf "$d"
            install -d -m 0755 "$d/root/DEBIAN" || infra "cannot make the probe package folder"
            printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: pezate scenario tests <noreply@example.invalid>\nDescription: empty package for a pezate scenario test\n' \
                "$DPKG_PROBE" > "$d/root/DEBIAN/control"
            dpkg-deb --root-owner-group --build "$d/root" "$d/probe.deb" > "$OUT/dpkg-probe-build.txt" 2>&1 ||
                infra "dpkg-deb could not build the probe package"
            dpkg --unpack "$d/probe.deb" > "$OUT/dpkg-probe-unpack.txt" 2>&1 || infra "dpkg --unpack failed"
            rm -rf "$d"
            ps=$(dpkg-query -W -f '${Status}' "$DPKG_PROBE" 2> /dev/null | awk '{print $3}')
            dpkg_mark "$p" "dpkg-break:probe-status=${ps:-none}"
            ;;
        updates-entry)
            [ -d "$DPKG_UPD" ] || infra "no $DPKG_UPD"
            [ -z "$(ls -A "$DPKG_UPD")" ] || infra "$DPKG_UPD is not empty before the step"
            : > "$DPKG_ENTRY" || infra "cannot write $DPKG_ENTRY"
            ;;
        updates-mode)
            stat -c %a "$DPKG_UPD" > "$OUT/dpkg-updates-mode.txt" || infra "cannot stat $DPKG_UPD"
            chmod g+w "$DPKG_UPD" || infra "cannot change the mode of $DPKG_UPD"
            ;;
    esac
    dpkg_mark "$p" "dpkg-break:$st"
    if dpkg_audit_lists; then dpkg_mark "$p" dpkg-audit:lists=yes; else dpkg_mark "$p" dpkg-audit:lists=no; fi
    copy_logs
}

# dpkg_text_marks <phase> <marker> <sentence>: <marker>:all=yes when
# pezate status has the sentence, indented, on the line right under this
# round's plan (the plans of earlier rounds are listed too), and
# <marker>:one=yes when pezate status <plan_id> has it as a line.
dpkg_text_marks() {
    if awk -v id="  $PLAN_ID " -v want="    $3" \
        'f { found = ($0 == want); exit } index($0, id) == 1 { f = 1 } END { exit !found }' \
        "$OUT/dpkg-status-all-$ROUND.txt"; then
        dpkg_mark "$1" "$2:all=yes"
    else
        dpkg_mark "$1" "$2:all=no"
    fi
    if grep -qxF "$3" "$OUT/dpkg-status-one-$ROUND.txt"; then
        dpkg_mark "$1" "$2:one=yes"
    else
        dpkg_mark "$1" "$2:one=no"
    fi
}

phase_dpkg_fix() {
    st=$(dpkg_step)
    p=after_dpkg_fix$SUF
    observe phase "$p" state "$(plan_state)"
    pezate status > "$OUT/dpkg-status-all-$ROUND.txt" 2>&1 || true
    pezate status "$PLAN_ID" > "$OUT/dpkg-status-one-$ROUND.txt" 2>&1 || true
    dpkg_text_marks "$p" dpkg-text "$DPKG_REFUSED"
    dpkg_text_marks "$p" unreadable-text "$DPKG_UNREADABLE"
    snap_numbers > "$OUT/dpkg-snaps-$ROUND-after.txt" || infra "cannot list the snapshots"
    if cmp -s "$OUT/dpkg-snaps-$ROUND.txt" "$OUT/dpkg-snaps-$ROUND-after.txt"; then
        dpkg_mark "$p" snapshots:unchanged
    else
        dpkg_mark "$p" snapshots:changed
    fi
    if [ "$(installed_version "$(conf TARGET_PACKAGE)")" = "$(cat "$OUT/dpkg-target-$ROUND.txt")" ]; then
        dpkg_mark "$p" target:unchanged
    else
        dpkg_mark "$p" target:changed
    fi
    n=$(dpkg_steps)
    if [ "$n" = "$(cat "$OUT/dpkg-steps-$ROUND.txt")" ]; then
        dpkg_mark "$p" audit:no-new-step
    else
        dpkg_mark "$p" audit:new-step
    fi
    case $st in
        unpacked)
            dpkg --configure -a > "$OUT/dpkg-configure-a.txt" 2>&1 || infra "dpkg --configure -a failed"
            ps=$(dpkg-query -W -f '${Status}' "$DPKG_PROBE" 2> /dev/null | awk '{print $3}')
            [ "$ps" = installed ] || infra "the probe package is $ps after dpkg --configure -a"
            ;;
        updates-entry)
            [ -f "$DPKG_ENTRY" ] && [ ! -s "$DPKG_ENTRY" ] || infra "$DPKG_ENTRY is not the file written"
            # What the refusal sentence suggests when dpkg --audit lists
            # nothing; whether it clears the entry is recorded.
            rc=0
            dpkg --configure -a > "$OUT/dpkg-configure-a-$ROUND.txt" 2>&1 || rc=$?
            dpkg_mark "$p" "configure-a:rc=$rc"
            if [ -e "$DPKG_ENTRY" ]; then
                dpkg_mark "$p" configure-a:kept
                rm -f -- "$DPKG_ENTRY"
            else
                dpkg_mark "$p" configure-a:cleared
            fi
            ls -A "$DPKG_UPD" > "$OUT/dpkg-updates-after-$ROUND.txt" 2>&1 || true
            ;;
        updates-mode)
            chmod "$(cat "$OUT/dpkg-updates-mode.txt")" "$DPKG_UPD" || infra "cannot put back the mode of $DPKG_UPD"
            ;;
    esac
    dpkg_mark "$p" "fix:$st"
    if dpkg_audit_lists; then dpkg_mark "$p" dpkg-audit:lists; else dpkg_mark "$p" dpkg-audit:clean; fi
    copy_logs
    rm -f "$OUT/submit-refused" "$OUT/approve-refused" "$OUT/hand-off-stored" \
        "$OUT/plan-skipped" "$OUT/show-hand-off.txt"
    printf '%s\n' "$((ROUND + 1))" > "$OUT/round"
}
