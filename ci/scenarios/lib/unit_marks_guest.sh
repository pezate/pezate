# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, conf_opt, $OUT, $CASE and $PLAN_ID).
#
# The procedure's unit_inactive check on real units (u01 to u08). The
# check reads the unit through LoadUnit and its properties and calls
# GetUnitProcesses (org.freedesktop.systemd1(5)); a pass with marks, or
# whose process list was not read (processes_read not_loaded), is logged
# as check_marks; its marks are kept with the plan for pezate status.
#
# unit-mark-setup (after prepare, before plan). UNIT_MARK_SETUP lists,
# colon-separated, what to set up; the units of SCENARIO_UNITS are in
# place and started by then. Records after_unit_mark_setup.
#   socket        put the case's UNIT_MARK_SOCKET (a scenario-*.socket
#                 file of the case, listening on a path under /run) in
#                 /etc/systemd/system and start it, so it is in the
#                 TriggeredBy of its service (the service of the same
#                 name is stopped for the start and started again after
#                 it). Markers
#                 setup:socket:active=<ActiveState> and
#                 setup:triggered-by:<service>=<unit> for each unit of the
#                 service's TriggeredBy (UNIT_MARK_UNITS)
#   mask-runtime  systemctl mask --runtime UNIT_MARK_MASKED (a
#                 scenario-*.service no case file names, so the mask is
#                 the only file for it; gone at reboot). Markers
#                 setup:masked:load-state=<LoadState>,
#                 setup:masked:active-state=<ActiveState>
#   alias         link /etc/systemd/system/UNIT_MARK_ALIAS (a
#                 scenario-*.service name no case file has) to the unit
#                 file UNIT_MARK_ALIAS_OF of SCENARIO_UNITS, so the first
#                 is an alias of the second (systemd.unit(5)). Markers
#                 setup:alias:id=<Id of the alias name>
# Then, also after each setup, failed-units=<n>: how many units
# systemctl list-units --state=failed lists.
# Then, for each unit of UNIT_MARK_UNITS, the gup markers below (the
# running unit, as a control that the call works).
#
# unit-marks (after run). Records after_unit_marks for each unit of
# UNIT_MARK_UNITS (colon-separated):
#   gup:<who>:<unit>:rc=<n>     busctl's exit status for
#                 GetUnitProcesses(s unit) on the manager, <who> root or
#                 pezate-exec (the executor's user, as the executor calls
#                 it); the whole reply goes to unit-marks-gup.txt
#   gup:<who>:<unit>:count=<n>  the reply's array length ("a(sus) <n>")
#   gup:<who>:<unit>:said=<words>   on an error, busctl's message,
#                 lowercased, only [a-z0-9-], at most 60 bytes
#   prop:<unit>:load-state=, :active-state=, :sub-state=, :result=,
#                 :triggered-by=<unit> (systemctl show, each a plain word)
#   failed-units=<n>            as in unit-mark-setup, after the run
#   audit:check-marks-events=<n>    check_marks events in the executor's
#                 audit log
#   audit:check-marks:<unit>:events=<n>, :mark=<m> (each mark of each
#                 event), :check=<c>, :active-state=, :sub-state=,
#                 :result=, :processes-read=<word> (when the event has
#                 it), :plan-hash=sha256|absent|other
#                 (sha256 for sha256:<64 hex>)
#   audit:check-marks:<unit>:by:<check>:events=<n>, :mark=<m>,
#                 :active-state=, :result=, :plan-hash=   the same, apart
#                 for each check word (unit_stop for the stop step's own
#                 event, unit_inactive for the procedure's check)
#   audit:failed-units-excused-events=<n>   failed_units_excused events
#   audit:failed-units-excused:check=<c>, :decision=<d>, :unit=<unit>,
#                 :failed-before=<n>, :failed-now=<n>, :failed-counted=<n>,
#                 :plan-hash=sha256|absent|other   each value of any of
#                 them (crates/pezated-exec event_kind.rs)
#   notice:kind=<kind>, notice:<kind>:code=<c>, notice:<kind>:codes=<c>+<c>
#                 (in order, or none), notice:<kind>:last-code=<c>   the
#                 executor's spooled payloads of the plan
#                 (/run/pezate-exec/notify/*.json, kept in
#                 unit-marks-notify/); notice:<kind>:names-unit when a
#                 payload's bytes hold the name of a unit of
#                 UNIT_MARK_UNITS (the payload never carries unit names);
#                 notice:none when no payload names the plan
#   status-one:rc=<n>, status-one:line:<mark>:<unit>   pezate status <id>
#                 printed the fixed sentence of the mark for the unit as a
#                 whole line (pezate-cli status.rs mark_sentence);
#                 status-one:other-unit-warning for a line with
#                 "Warning: unit_" that is not one of them
#   status-one:reason=<code>    its "Reason: <code>" line
#   status-all:rc=<n>, status-all:line:<mark>:<unit>   the same for
#                 pezate status, where the line is indented by 4 spaces
#                 under its plan; status-all:other-unit-warning;
#                 status-all:plan-reason=<code> from the plan's line
#                 ("  <id>  <state>  reason=<code>")
#   status-one-json:check-marks:<unit>=<m>+<m>   check_marks of pezate
#                 status <id> --json, each entry; status-one-json:check-
#                 marks=none (empty array) or =absent (no key)
#   status-one-json:check-marks:<unit>:processes_read=<value>   that
#                 entry's processes_read, when it has one (an entry with
#                 no marks is listed when it has processes_read)
#   status-one-json:check-marks-items=<n>   the number of entries
#   status-all-json:...         the same for this plan's object in the
#                 plans of pezate status --json
#   Before anything loads the unit again (unit-marks only, in this order;
#   every reply goes to unit-marks-probe.txt):
#   pre:<unit>:getunit=ok|error:<name>   GetUnit, which does not load a
#                 unit (it fails for a name not loaded,
#                 org.freedesktop.systemd1(5))
#   pre:<unit>:load-state=, :active-state=, :sub-state=   busctl
#                 get-property on the path GetUnit gave, when it gave one
#   dbus-send:<who>:<unit>:error=<name> | :count=<n>   GetUnitProcesses
#                 with dbus-send --print-reply, which prints the D-Bus
#                 error name ("Error <name>: <message>")
#   gdbus:<who>:<unit>:error=<name> | :ok   the same with gdbus call;
#                 gdbus:absent when the image has no gdbus
#   seq:<unit>:loadunit=ok|error:<name>, then seq:<unit>:gup1=... and
#                 seq:<unit>:gup2=... (count=<n> or error=<name>):
#                 LoadUnit and then GetUnitProcesses twice, each a new
#                 dbus-send process (a new bus connection) started at once
#                 after the one before, to see whether systemd drops the
#                 unit again between the calls
#   The prop: markers (systemctl show, which loads the unit) come after.
#   pre:<unit>:control-group=<path>   the service's ControlGroup, read
#                 on that path; pre:<unit>:cgroup-procs=<n> and
#                 pre:<unit>:cgroup-comm=<comm> (each process) from
#                 /sys/fs/cgroup/system.slice/<unit>/cgroup.procs, or
#                 pre:<unit>:cgroup=absent
#   journal:<unit>:lines=<n>, :failed-result=<n>, :exit-status=<n>
#                 the unit's journal of this boot (journalctl -u <unit>
#                 -b -o cat, kept in unit-marks-journal.txt): how many
#                 lines, how many with "Failed with result", and how many
#                 with "status=<n>" for each exit status a line names (a
#                 record of how the stop ended once systemd has released
#                 the unit and its state with it; the wording is
#                 systemd's log text, recorded, never judged)
#   cleanup:<unit>:procs-after=<n>   UNIT_MARK_KILL (colon-separated):
#                 at the end each is sent SIGKILL with systemctl kill (all
#                 of its cgroup) and the processes left are counted
#   UNIT_MARK_NOTIFY_JOURNAL=yes only (after the status markers): the
#   journal lines about the plan's done notification. One run of
#   pezate-notify.service, then a wait (at most 120 s, the service
#   started again every 30 s) for its done line of the plan. The
#   notifier's journal of this boot goes to
#   unit-marks-notify-journal.txt, the pezate* and pezated* units'
#   journal to unit-marks-exec-journal.txt, the done lines of both (with
#   their unit) to unit-marks-done-lines.txt. <src> is notifier for
#   "pezate-notify deliver kind=done plan_id=<id> id=<n> channel=journal"
#   (crates/pezate-notify channel.rs journal_line) and exec for
#   "pezated-exec notify kind=done plan_id=<id> id=<n> audit_seq=<n>"
#   (crates/pezated-exec notify.rs journal_line), each with this plan's
#   id; the line may end with a suffix.
#   notify-journal:waited=<s> | notify-journal:timed-out
#   notify-journal:<src>:done-lines=<n>   lines that start that way
#   For the last such line of each <src>:
#   notify-journal:<src>:done:suffix=none   nothing after the fixed part
#   notify-journal:<src>:done:suffix=warnings-<n>-own-plan   the rest is
#                 exactly ' warnings=<n> see="pezate status <this id>"'
#   notify-journal:<src>:done:suffix=other   anything else
#   notify-journal:<src>:done:ends-warnings-1-own-plan=yes|no   the rest
#                 is exactly ' warnings=1 see="pezate status <this id>"'
#   notify-journal:<src>:done:tolerant-grep=yes|no   the line matches the
#                 suffix-tolerant shape lib/guest.sh greps notify lines
#                 with: '<fixed part>( warnings=[0-9]+ see="[^"]*")?$'
# Unit names in markers keep only [A-Za-z0-9@._:-].
#
# stopjob-probe (after unit-marks, a record only). For each unit of
# STOPJOB_PROBE_UNITS (colon-separated; a unit file of the case not yet
# in /etc/systemd/system is put there first), three times: the unit is
# started with systemctl start, then lib/stopjob_probe.py, on one bus
# connection, subscribes to the manager's signals, calls
# StopUnit(<unit>, "replace"), waits at most 10 s for the JobRemoved of
# the job path it returned, and at once reads the unit with GetUnit and
# Properties.Get, then with LoadUnit (org.freedesktop.systemd1(5)).
# Records after_stopjob_probe; each message seen goes to
# stopjob-probe.txt. Markers, each probe:stopjob:<unit>:r<n>:<what>
# with <what> as listed at the top of lib/stopjob_probe.py, plus
#   probe:stopjob:<unit>:r<n>:start=ok|failed   the systemctl start
#   probe:stopjob:<unit>:r<n>:rc=<n>            the probe's exit status
#   probe:stopjob:systemd=<n>   the version systemctl --version names
#   probe:stopjob:ran           at the end
# (these markers also keep "=").

um_mark() { observe phase "$UM_PHASE" path-present "$1"; }

um_clean() { printf '%s' "$1" | tr -cd 'A-Za-z0-9@._:-' | cut -c1-120; }

um_word() {
    case $1 in '' | *[!a-z0-9-]*) echo other ;; *) echo "$1" ;; esac
}

um_units() { conf_opt UNIT_MARK_UNITS | tr ':' ' '; }

um_check_unit() {
    case $1 in
        scenario-*.service | scenario-*.socket) ;;
        *) infra "unit-marks: not a scenario unit name: $1" ;;
    esac
}

# um_gup <unit>: GetUnitProcesses as root and as pezate-exec.
um_gup() {
    for who in root pezate-exec; do
        rc=0
        if [ "$who" = root ]; then
            out=$(busctl --system --allow-interactive-authorization=no \
                call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                org.freedesktop.systemd1.Manager GetUnitProcesses s "$1" 2>&1) || rc=$?
        else
            out=$(runuser -u pezate-exec -- busctl --system --allow-interactive-authorization=no \
                call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                org.freedesktop.systemd1.Manager GetUnitProcesses s "$1" 2>&1) || rc=$?
        fi
        printf '%s %s %s rc=%s\n%s\n' "$UM_PHASE" "$who" "$1" "$rc" "$out" >> "$OUT/unit-marks-gup.txt"
        um_mark "gup:$who:$1:rc=$rc"
        if [ "$rc" = 0 ]; then
            n=$(printf '%s\n' "$out" | sed -n 's/^a(sus) \([0-9][0-9]*\).*/\1/p' | head -n 1)
            um_mark "gup:$who:$1:count=${n:-unparsed}"
        else
            said=$(printf '%s\n' "$out" | head -n 1 | tr 'A-Z' 'a-z' | tr ' ' '-' | tr -cd 'a-z0-9-' | cut -c1-60)
            um_mark "gup:$who:$1:said=${said:-empty}"
        fi
    done
}

um_props() {
    for p in LoadState ActiveState SubState Result; do
        v=$(systemctl show -p "$p" --value "$1" 2>/dev/null || true)
        k=$(printf '%s' "$p" | sed 's/\([a-z]\)\([A-Z]\)/\1-\2/g' | tr 'A-Z' 'a-z')
        [ -z "$v" ] || um_mark "prop:$1:$k=$(um_word "$v")"
    done
    for t in $(systemctl show -p TriggeredBy --value "$1" 2>/dev/null || true); do
        um_mark "prop:$1:triggered-by=$(um_clean "$t")"
    done
}

um_failed() {
    n=$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | grep -c . || true)
    systemctl list-units --state=failed --no-legend --plain > "$OUT/unit-marks-failed-$UM_PHASE.txt" 2>&1 || true
    um_mark "failed-units=${n:-unread}"
}

um_ename() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._' | cut -c1-80; }

um_log() { printf '%s\n' "$*" >> "$OUT/unit-marks-probe.txt"; }

# um_ds <who> <method> <unit>: one dbus-send call on the manager; sets
# UM_ERR (the error name, empty when it answered) and UM_OUT.
um_ds() {
    rc=0
    if [ "$1" = root ]; then
        UM_OUT=$(dbus-send --system --print-reply --dest=org.freedesktop.systemd1 \
            /org/freedesktop/systemd1 "org.freedesktop.systemd1.Manager.$2" "string:$3" 2>&1) || rc=$?
    else
        UM_OUT=$(runuser -u pezate-exec -- dbus-send --system --print-reply --dest=org.freedesktop.systemd1 \
            /org/freedesktop/systemd1 "org.freedesktop.systemd1.Manager.$2" "string:$3" 2>&1) || rc=$?
    fi
    um_log "$1 $2 $3 rc=$rc"
    um_log "$UM_OUT"
    UM_ERR=""
    if [ "$rc" != 0 ]; then
        UM_ERR=$(um_ename "$(printf '%s\n' "$UM_OUT" | sed -n 's/^Error \([^:]*\):.*/\1/p' | head -n 1)")
        UM_ERR=${UM_ERR:-unparsed}
    fi
}

# The number of (sus) entries in a dbus-send reply to GetUnitProcesses.
um_ds_count() { printf '%s\n' "$UM_OUT" | grep -c '^ *struct {' || true; }

um_probe() {
    u=$1
    rc=0
    out=$(busctl --system call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager GetUnit s "$u" 2>&1) || rc=$?
    um_log "root GetUnit(busctl) $u rc=$rc"
    um_log "$out"
    path=$(printf '%s\n' "$out" | sed -n 's|^o "\(/org/freedesktop/systemd1/unit/[A-Za-z0-9_]*\)"$|\1|p')
    if [ "$rc" = 0 ] && [ -n "$path" ]; then
        um_mark "pre:$u:getunit=ok"
        for p in LoadState ActiveState SubState; do
            v=$(busctl --system get-property org.freedesktop.systemd1 "$path" \
                org.freedesktop.systemd1.Unit "$p" 2>/dev/null | sed -n 's/^s "\([a-z-]*\)"$/\1/p')
            k=$(printf '%s' "$p" | sed 's/\([a-z]\)\([A-Z]\)/\1-\2/g' | tr 'A-Z' 'a-z')
            um_mark "pre:$u:$k=${v:-unread}"
        done
        cg=$(busctl --system get-property org.freedesktop.systemd1 "$path" \
            org.freedesktop.systemd1.Service ControlGroup 2>/dev/null | sed -n 's/^s "\(.*\)"$/\1/p')
        um_log "ControlGroup $u: $cg"
        um_mark "pre:$u:control-group=$(um_clean "${cg:-none}")"
    else
        # busctl gives only the message; dbus-send gives the name.
        um_ds root GetUnit "$u"
        um_mark "pre:$u:getunit=error:${UM_ERR:-none}"
    fi
    # The unit's cgroup as the kernel shows it (cgroup v2), read
    # directly: the pids in it and each one's comm.
    procs=/sys/fs/cgroup/system.slice/$u/cgroup.procs
    if [ -r "$procs" ]; then
        um_mark "pre:$u:cgroup-procs=$(grep -c . "$procs" || true)"
        while read -r pid; do
            c=$(cat "/proc/$pid/comm" 2>/dev/null || echo gone)
            um_log "cgroup.procs $u: $pid $c"
            um_mark "pre:$u:cgroup-comm=$(um_clean "$c")"
        done < "$procs"
    else
        um_mark "pre:$u:cgroup=absent"
    fi
    for who in root pezate-exec; do
        um_ds "$who" GetUnitProcesses "$u"
        if [ -n "$UM_ERR" ]; then
            um_mark "dbus-send:$who:$u:error=$UM_ERR"
        else
            um_mark "dbus-send:$who:$u:count=$(um_ds_count)"
        fi
    done
    if command -v gdbus > /dev/null 2>&1; then
        for who in root pezate-exec; do
            rc=0
            if [ "$who" = root ]; then
                out=$(gdbus call --system --dest org.freedesktop.systemd1 --object-path /org/freedesktop/systemd1 \
                    --method org.freedesktop.systemd1.Manager.GetUnitProcesses "$u" 2>&1) || rc=$?
            else
                out=$(runuser -u pezate-exec -- gdbus call --system --dest org.freedesktop.systemd1 \
                    --object-path /org/freedesktop/systemd1 \
                    --method org.freedesktop.systemd1.Manager.GetUnitProcesses "$u" 2>&1) || rc=$?
            fi
            um_log "$who GetUnitProcesses(gdbus) $u rc=$rc"
            um_log "$out"
            if [ "$rc" = 0 ]; then
                um_mark "gdbus:$who:$u:ok"
            else
                n=$(um_ename "$(printf '%s\n' "$out" | sed -n 's/.*GDBus\.Error:\([^:]*\):.*/\1/p' | head -n 1)")
                um_mark "gdbus:$who:$u:error=${n:-unparsed}"
            fi
        done
    else
        um_mark "gdbus:absent"
    fi
    um_ds pezate-exec LoadUnit "$u"
    um_mark "seq:$u:loadunit=$([ -z "$UM_ERR" ] && echo ok || echo "error:$UM_ERR")"
    for i in 1 2; do
        um_ds pezate-exec GetUnitProcesses "$u"
        if [ -n "$UM_ERR" ]; then
            um_mark "seq:$u:gup$i=error=$UM_ERR"
        else
            um_mark "seq:$u:gup$i=count=$(um_ds_count)"
        fi
    done
}

um_journal() {
    j=$(journalctl -u "$1" -b -o cat --no-pager 2>/dev/null || true)
    printf '%s %s\n%s\n' "$UM_PHASE" "$1" "$j" >> "$OUT/unit-marks-journal.txt"
    um_mark "journal:$1:lines=$(printf '%s\n' "$j" | grep -c . || true)"
    um_mark "journal:$1:failed-result=$(printf '%s\n' "$j" | grep -c 'Failed with result' || true)"
    for st in $(printf '%s\n' "$j" | sed -n 's/.*status=\([0-9][0-9]*\).*/\1/p' | sort -u | head -n 8); do
        um_mark "journal:$1:exit-status=$st"
    done
}

phase_unit_mark_setup() {
    UM_PHASE=after_unit_mark_setup
    observe phase "$UM_PHASE" state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    for s in $(conf_opt UNIT_MARK_SETUP | tr ':' ' '); do
        case $s in
            socket)
                sock=$(conf_opt UNIT_MARK_SOCKET)
                case $sock in scenario-*.socket) ;; *) infra "UNIT_MARK_SOCKET: not a scenario-*.socket name: $sock" ;; esac
                [ -f "$CASE/$sock" ] || infra "no socket file $sock in the case"
                install -m 0644 "$CASE/$sock" "/etc/systemd/system/$sock" || infra "cannot place $sock"
                cp "$CASE/$sock" "$OUT/unit-$sock"
                systemctl daemon-reload || infra "daemon-reload failed"
                # systemd does not start a socket while its service is
                # already running: the service is stopped for the start
                # and started again after it.
                svc=${sock%.socket}.service
                systemctl stop "$svc" > "$OUT/unit-mark-socket.txt" 2>&1 || infra "cannot stop $svc"
                systemctl start "$sock" >> "$OUT/unit-mark-socket.txt" 2>&1 || infra "$sock did not start"
                systemctl start "$svc" >> "$OUT/unit-mark-socket.txt" 2>&1 && systemctl is-active --quiet "$svc" ||
                    infra "$svc did not start again"
                st=$(systemctl show -p ActiveState --value "$sock" 2>/dev/null || true)
                um_mark "setup:socket:active=$(um_word "$st")"
                ;;
            mask-runtime)
                m=$(conf_opt UNIT_MARK_MASKED)
                case $m in scenario-*.service) ;; *) infra "UNIT_MARK_MASKED: not a scenario-*.service name: $m" ;; esac
                [ ! -e "/etc/systemd/system/$m" ] || infra "$m has a unit file in /etc"
                systemctl mask --runtime "$m" > "$OUT/unit-mark-mask.txt" 2>&1 || infra "cannot mask $m"
                systemctl daemon-reload || infra "daemon-reload failed"
                ls=$(systemctl show -p LoadState --value "$m" 2>/dev/null || true)
                as=$(systemctl show -p ActiveState --value "$m" 2>/dev/null || true)
                um_mark "setup:masked:load-state=$(um_word "$ls")"
                um_mark "setup:masked:active-state=$(um_word "$as")"
                ;;
            alias)
                a=$(conf_opt UNIT_MARK_ALIAS)
                t=$(conf_opt UNIT_MARK_ALIAS_OF)
                case $a in scenario-*.service) ;; *) infra "UNIT_MARK_ALIAS: not a scenario-*.service name: $a" ;; esac
                case $t in scenario-*.service) ;; *) infra "UNIT_MARK_ALIAS_OF: not a scenario-*.service name: $t" ;; esac
                [ ! -e "/etc/systemd/system/$a" ] || infra "$a already exists in /etc"
                [ -f "/etc/systemd/system/$t" ] || infra "$t is not in /etc/systemd/system"
                ln -s "/etc/systemd/system/$t" "/etc/systemd/system/$a" || infra "cannot link $a"
                systemctl daemon-reload || infra "daemon-reload failed"
                id=$(systemctl show -p Id --value "$a" 2>/dev/null || true)
                um_mark "setup:alias:id=$(um_clean "${id:-none}")"
                ;;
            *) infra "UNIT_MARK_SETUP: unknown step: $s" ;;
        esac
    done
    for u in $(um_units); do
        um_check_unit "$u"
        for t in $(systemctl show -p TriggeredBy --value "$u" 2>/dev/null || true); do
            um_mark "setup:triggered-by:$u=$(um_clean "$t")"
        done
        um_gup "$u"
    done
    um_failed
    copy_logs
}

# um_status_lines <label> <file> <indent>: the fixed Warning lines.
um_status_lines() {
    label=$1 file=$2 indent=$3
    for u in $(um_units); do
        for m in unit_stopped_failed unit_masked unit_can_be_triggered; do
            case $m in
                unit_can_be_triggered)
                    s="unit $u is stopped, but a socket, path or timer unit can start it again; to keep it stopped, make a plan that also stops that unit" ;;
                unit_stopped_failed)
                    s="unit $u is stopped, but stopping it ended in the failed state" ;;
                unit_masked)
                    s="unit $u is stopped and masked; the plan did not mask it" ;;
            esac
            if grep -qxF "${indent}Warning: $m: $s" "$file"; then
                um_mark "$label:line:$m:$u"
            fi
        done
    done
    python3 -I -c '
import sys
units = sys.argv[3].split()
marks = ("unit_stopped_failed", "unit_masked", "unit_can_be_triggered")
fixed = {
    "unit_can_be_triggered": "is stopped, but a socket, path or timer unit can start it again; to keep it stopped, make a plan that also stops that unit",
    "unit_stopped_failed": "is stopped, but stopping it ended in the failed state",
    "unit_masked": "is stopped and masked; the plan did not mask it",
}
want = set()
for u in units:
    for m in marks:
        want.add(sys.argv[2] + "Warning: %s: unit %s %s" % (m, u, fixed[m]))
with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    for line in f.read().splitlines():
        if "Warning: unit_" in line and line not in want:
            print("other")
            break
' "$file" "$indent" "$(um_units)" | while read -r _; do
        um_mark "$label:other-unit-warning"
    done
}

# um_json_marks <label> <file> <plan id or empty>: check_marks entries.
um_json_marks() {
    python3 -I -c '
import json, re, sys
try:
    doc = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    print("check-marks=unreadable"); sys.exit(0)
if sys.argv[2]:
    plans = [p for p in doc.get("plans", []) if isinstance(p, dict) and p.get("plan_id") == sys.argv[2]]
    if len(plans) != 1:
        print("check-marks=no-plan"); sys.exit(0)
    doc = plans[0]
if "check_marks" not in doc:
    print("check-marks=absent"); sys.exit(0)
cm = doc["check_marks"]
if not isinstance(cm, list):
    print("check-marks=other"); sys.exit(0)
if not cm:
    print("check-marks=none")
clean = lambda s: re.sub(r"[^A-Za-z0-9@._:-]", "", str(s))[:120]
for e in cm:
    if not isinstance(e, dict):
        print("check-marks=other-entry"); continue
    ms = e.get("marks")
    ms = "+".join(clean(m) for m in ms) if isinstance(ms, list) else "other"
    print("check-marks:%s=%s" % (clean(e.get("unit")), ms))
    if e.get("processes_read") is not None:
        print("check-marks:%s:processes_read=%s" % (clean(e.get("unit")), clean(e.get("processes_read"))))
print("check-marks-items=%d" % len(cm))
' "$2" "$3" | while read -r x; do
        um_mark "$1:$x"
    done
}

um_audit() {
    python3 -I -c '
import json, re, sys
clean = lambda s: re.sub(r"[^A-Za-z0-9@._:-]", "", str(s))[:120]
word = lambda s: s if isinstance(s, str) and re.fullmatch(r"[a-z0-9_-]{1,32}", s) else "other"
num = lambda s: str(s) if isinstance(s, int) and not isinstance(s, bool) and 0 <= s < 10**6 else "other"
hash_word = lambda h: "absent" if h is None else (
    "sha256" if isinstance(h, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", h) else "other")
n = 0
per = {}
by = {}
out = []
xn = 0
xout = []
try:
    lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
except OSError:
    lines = []
for raw in lines:
    try:
        ev = json.loads(raw)
    except ValueError:
        continue
    d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
    if ev.get("event") == "failed_units_excused":
        xn += 1
        for k in ("check", "decision"):
            xout.append("%s=%s" % (k, word(d.get(k))))
        for u in d.get("units") if isinstance(d.get("units"), list) else ["other"]:
            xout.append("unit=%s" % clean(u))
        for k in ("failed_before", "failed_now", "failed_counted"):
            xout.append("%s=%s" % (k.replace("_", "-"), num(d.get(k))))
        xout.append("plan-hash=%s" % hash_word(d.get("plan_hash")))
        continue
    if ev.get("event") != "check_marks":
        continue
    n += 1
    u = clean(d.get("unit"))
    c = word(d.get("check"))
    per[u] = per.get(u, 0) + 1
    by[(u, c)] = by.get((u, c), 0) + 1
    ms = d.get("marks") if isinstance(d.get("marks"), list) else []
    for m in ms:
        out.append("%s:mark=%s" % (u, word(m)))
        out.append("%s:by:%s:mark=%s" % (u, c, word(m)))
    out.append("%s:check=%s" % (u, c))
    for k in ("active_state", "sub_state", "result", "processes_read"):
        if k in d:
            out.append("%s:%s=%s" % (u, k.replace("_", "-"), word(d[k])))
            out.append("%s:by:%s:%s=%s" % (u, c, k.replace("_", "-"), word(d[k])))
    out.append("%s:plan-hash=%s" % (u, hash_word(d.get("plan_hash"))))
    out.append("%s:by:%s:plan-hash=%s" % (u, c, hash_word(d.get("plan_hash"))))
print("check-marks-events=%d" % n)
for u, c in per.items():
    print("check-marks:%s:events=%d" % (u, c))
for (u, c), k in by.items():
    print("check-marks:%s:by:%s:events=%d" % (u, c, k))
for x in dict.fromkeys(out):
    print("check-marks:" + x)
print("failed-units-excused-events=%d" % xn)
for x in dict.fromkeys(xout):
    print("failed-units-excused:" + x)
' /var/log/pezate-exec/audit.jsonl | while read -r x; do
        um_mark "audit:$x"
    done
}

# um_notice: the executor's spooled payloads of the plan (each read with
# a size limit, links skipped).
um_notice() {
    nd=$OUT/unit-marks-notify
    install -d -m 0700 "$nd"
    for f in /run/pezate-exec/notify/*.json; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        head -c 16384 "$f" > "$nd/$(basename "$f")" 2>/dev/null || true
    done
    python3 -I -c '
import json, os, re, sys
d, plan, units = sys.argv[1], sys.argv[2], sys.argv[3].split()
code = lambda s: s if isinstance(s, str) and re.fullmatch(r"[a-z0-9_]{1,64}", s) else "other"
out = []
for n in sorted(os.listdir(d)):
    try:
        raw = open(os.path.join(d, n), "rb").read()
        j = json.loads(raw)
    except (OSError, ValueError):
        continue
    if not isinstance(j, dict) or j.get("plan_id") != plan:
        continue
    k = code(j.get("kind"))
    out.append("kind=" + k)
    cs = j.get("codes") if isinstance(j.get("codes"), list) else []
    for c in cs:
        out.append("%s:code=%s" % (k, code(c)))
    out.append("%s:codes=%s" % (k, "+".join(code(c) for c in cs) or "none"))
    if cs:
        out.append("%s:last-code=%s" % (k, code(cs[-1])))
    if any(u.encode() in raw for u in units):
        out.append(k + ":names-unit")
if not out:
    out.append("none")
for x in dict.fromkeys(out):
    print("notice:" + x)
' "$nd" "$PLAN_ID" "$(um_units)" | while read -r x; do
        um_mark "$x"
    done
}

# um_done_line <src> <file> <fixed-part regex>: the markers of the last
# done line of the plan in <file> (see the top of this file).
um_done_line() {
    n=$(grep -cE "^$3" "$2" || true)
    um_mark "notify-journal:$1:done-lines=${n:-0}"
    line=$(grep -E "^$3" "$2" | tail -n 1)
    [ -n "$line" ] || return 0
    rest=$(printf '%s\n' "$line" | sed -E "s/^$3//")
    want=" warnings=1 see=\"pezate status $PLAN_ID\""
    if [ -z "$rest" ]; then
        um_mark "notify-journal:$1:done:suffix=none"
    elif printf '%s\n' "$rest" | grep -qxE " warnings=[0-9]+ see=\"pezate status $PLAN_ID\""; then
        wn=$(printf '%s\n' "$rest" | sed -E 's/^ warnings=([0-9]+) .*/\1/')
        um_mark "notify-journal:$1:done:suffix=warnings-$wn-own-plan"
    else
        um_mark "notify-journal:$1:done:suffix=other"
    fi
    if [ "$rest" = "$want" ]; then
        um_mark "notify-journal:$1:done:ends-warnings-1-own-plan=yes"
    else
        um_mark "notify-journal:$1:done:ends-warnings-1-own-plan=no"
    fi
    if printf '%s\n' "$line" | grep -qE "^$3( warnings=[0-9]+ see=\"[^\"]*\")?\$"; then
        um_mark "notify-journal:$1:done:tolerant-grep=yes"
    else
        um_mark "notify-journal:$1:done:tolerant-grep=no"
    fi
}

# um_notify_journal: UNIT_MARK_NOTIFY_JOURNAL=yes only.
um_notify_journal() {
    [ "$(conf_opt UNIT_MARK_NOTIFY_JOURNAL)" = yes ] || return 0
    nre="pezate-notify deliver kind=done plan_id=$PLAN_ID id=[0-9]+ channel=journal"
    ere="pezated-exec notify kind=done plan_id=$PLAN_ID id=[0-9]+ audit_seq=[0-9]+"
    nj=$OUT/unit-marks-notify-journal.txt
    ej=$OUT/unit-marks-exec-journal.txt
    systemctl start pezate-notify.service > "$OUT/unit-marks-notify-start.txt" 2>&1 || true
    w=0
    while :; do
        journalctl --sync > /dev/null 2>&1 || true
        journalctl -b --no-pager -o cat -u pezate-notify.service > "$nj" 2>/dev/null || true
        if grep -qE "^$nre" "$nj"; then
            um_mark "notify-journal:waited=$w"
            break
        fi
        if [ "$w" -ge 120 ]; then
            um_mark notify-journal:timed-out
            break
        fi
        sleep 5
        w=$((w + 5))
        [ $((w % 30)) -ne 0 ] || systemctl start pezate-notify.service >> "$OUT/unit-marks-notify-start.txt" 2>&1 || true
    done
    journalctl -b --no-pager -o cat -u 'pezate*' -u 'pezated*' > "$ej" 2>/dev/null || true
    journalctl -b --no-pager -o with-unit -u 'pezate*' -u 'pezated*' 2>/dev/null |
        grep -E "(pezate-notify deliver|pezated-exec notify) kind=done plan_id=$PLAN_ID " \
            > "$OUT/unit-marks-done-lines.txt" || true
    um_done_line notifier "$nj" "$nre"
    um_done_line exec "$ej" "$ere"
}

phase_unit_marks() {
    UM_PHASE=after_unit_marks
    observe phase "$UM_PHASE" state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    command -v dbus-send > /dev/null 2>&1 || blocked "no dbus-send in the image"
    for u in $(um_units); do
        um_check_unit "$u"
        um_probe "$u"
        um_gup "$u"
        um_props "$u"
        um_journal "$u"
    done
    um_failed
    um_audit
    um_notice
    rc=0
    pezate status "$PLAN_ID" > "$OUT/unit-marks-status-one.txt" 2>&1 || rc=$?
    um_mark "status-one:rc=$rc"
    um_status_lines status-one "$OUT/unit-marks-status-one.txt" ""
    r=$(sed -n 's/^Reason: \([a-z0-9_]*\)$/\1/p' "$OUT/unit-marks-status-one.txt" | head -n 1)
    [ -z "$r" ] || um_mark "status-one:reason=$r"
    rc=0
    pezate status > "$OUT/unit-marks-status-all.txt" 2>&1 || rc=$?
    um_mark "status-all:rc=$rc"
    um_status_lines status-all "$OUT/unit-marks-status-all.txt" "    "
    r=$(sed -n "s/^  $PLAN_ID  [a-z_]*  reason=\([a-z0-9_]*\)\( .*\)\{0,1\}\$/\1/p" "$OUT/unit-marks-status-all.txt" | head -n 1)
    [ -z "$r" ] || um_mark "status-all:plan-reason=$r"
    pezate status "$PLAN_ID" --json > "$OUT/unit-marks-status-one.json" 2>/dev/null || true
    um_json_marks status-one-json "$OUT/unit-marks-status-one.json" ""
    pezate status --json > "$OUT/unit-marks-status-all.json" 2>/dev/null || true
    um_json_marks status-all-json "$OUT/unit-marks-status-all.json" "$PLAN_ID"
    um_notify_journal
    # UNIT_MARK_KILL: units whose leftover processes are killed at the
    # end (systemctl kill sends to every process of the unit's cgroup).
    for u in $(conf_opt UNIT_MARK_KILL | tr ':' ' '); do
        um_check_unit "$u"
        systemctl kill --signal=KILL "$u" > /dev/null 2>&1 || true
        sleep 2
        procs=/sys/fs/cgroup/system.slice/$u/cgroup.procs
        n=0
        [ ! -r "$procs" ] || n=$(grep -c . "$procs" || true)
        um_mark "cleanup:$u:procs-after=$n"
    done
    copy_logs
}

phase_stopjob_probe() {
    UM_PHASE=after_stopjob_probe
    observe phase "$UM_PHASE" state checked
    v=$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')
    um_mark "probe:stopjob:systemd=${v:-unread}"
    for u in $(conf_opt STOPJOB_PROBE_UNITS | tr ':' ' '); do
        case $u in scenario-*.service) ;; *) infra "STOPJOB_PROBE_UNITS: not a scenario-*.service name: $u" ;; esac
        if [ ! -e "/etc/systemd/system/$u" ]; then
            [ -f "$CASE/$u" ] || infra "no unit file $u in the case"
            install -m 0644 "$CASE/$u" "/etc/systemd/system/$u" || infra "cannot place $u"
            cp "$CASE/$u" "$OUT/unit-$u"
            systemctl daemon-reload || infra "daemon-reload failed"
        fi
        for r in 1 2 3; do
            if systemctl start "$u" > /dev/null 2>&1 && systemctl is-active --quiet "$u"; then
                um_mark "probe:stopjob:$u:r$r:start=ok"
            else
                um_mark "probe:stopjob:$u:r$r:start=failed"
            fi
            printf '%s round %s\n' "$u" "$r" >> "$OUT/stopjob-probe.txt"
            rc=0
            res=$(timeout 30 python3 -I "$LIB/stopjob_probe.py" "$u" "$OUT/stopjob-probe.txt" 10 2>> "$OUT/stopjob-probe.txt") || rc=$?
            um_mark "probe:stopjob:$u:r$r:rc=$rc"
            for x in $res; do
                um_mark "probe:stopjob:$u:r$r:$(printf '%s' "$x" | tr -cd 'A-Za-z0-9@._:=-' | cut -c1-120)"
            done
            sleep 1
        done
    done
    um_mark "probe:stopjob:ran"
    copy_logs
}
