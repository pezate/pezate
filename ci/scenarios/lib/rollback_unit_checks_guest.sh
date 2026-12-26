# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, record_phase, plan_state, $OUT, $LIB, $PLAN_ID).
#
# Three checks of pezate-rollback@.service that need a real systemd,
# polkit and snapper (h21 to h24). Written from the man pages only:
# systemd.exec(5), systemd.unit(5), systemctl(1), busctl(1),
# capabilities(7), polkit(8), snapper(8).
#
# rollback-unit-facts (after prepare): what a process sees and may do in
#   the unit's sandbox. lib/rollback_unit_facts.py runs once as root
#   without a sandbox (the control) and once as the ExecStart of
#   pezate-rollback@scenario_facts.service, whose instance-only drop-in
#   replaces ExecStart and the output files and nothing else; the
#   sandbox properties systemd shows for that instance are compared with
#   those of an instance without the drop-in. Nothing is rolled back.
#   Markers in after_rollback_unit_facts:
#     unit-facts:props-same | unit-facts:props-differ
#     unit-facts:unit:result=<Result>, unit-facts:unit:exit-status=<n>
#     unit-facts:host:<key>=<value>, unit-facts:unit:<key>=<value>
#       the "facts:" lines of rollback_unit_facts.py (its keys are
#       listed there): capability sets, NoNewPrivs, Seccomp, what /proc
#       and /dev show, which mounts are read-only, the network
#       interfaces and socket families, and the errno of mount(2),
#       umount2(2), swapon(2) and unshare(2) on a path that does not
#       exist
#   Files: unit-facts-host.txt, unit-facts-unit.txt, unit-facts-unit.err,
#   unit-facts-props-shipped.txt, unit-facts-props-instance.txt,
#   unit-facts-result.txt.
#
# rollback-polkit-probe (after prepare): what polkit lets pezate-exec do
#   with systemd. First root asks polkit's CheckAuthorization (through
#   busctl, as the polkit-stop-probe phase does) whether a process of
#   pezate-exec may use an action, with the details "unit" and "verb"
#   systemd passes; nothing is started by that. Then pezate-exec itself
#   runs systemctl --no-ask-password: a start of
#   pezate-rollback@pp-probe-0009.service (allowed: the helper runs and
#   refuses a plan the executor's state does not hold, before it changes
#   anything), a stop of it, a start and a mask of
#   systemd-tmpfiles-clean.service and a daemon-reload (all refused; the
#   unit is unmasked as root afterwards in case it was not).
#   Markers in after_rollback_polkit_probe:
#     rb-polkit:subject:pezate-exec
#     rb-polkit:<label>:authorized|refused|error|bad-reply, and
#     rb-polkit:<label>:challenge when polkit would ask for a password
#     (the labels are in rbp_all below)
#     rb-polkit-real:<label>:ok|refused|timeout,
#     rb-polkit-real:<label>:reason=interactive-auth|access-denied|job-failed|other
#     rb-polkit-real:<label>:started=yes|no  (the unit got a new
#     invocation), rb-polkit-real:rollback-start:helper-code=<code>,
#     rb-polkit-real:tmpfiles-mask:masked=yes|no
#   Files: rb-polkit.txt, rb-polkit-real-<label>.txt.
#
# rollback-caps-check (after run): what a rollback left when the case's
#   drop-in (UNIT_DROPIN) took a capability from the unit.
#   Markers in after_rollback_caps_check:
#     caps:unit-bounding=<names, comma-separated>  CapabilityBoundingSet
#                               of the plan's instance, as systemd shows it
#     caps:snapper-rollback-backup=<n>, caps:snapper-writable-copy=<n>
#                               snapshots described "rollback backup..."
#                               and "writable copy of #..." (snapper
#                               rollback makes one of each)
#     caps:result-file=present|absent, caps:result-code=<code>,
#     caps:result-tmp-left=yes|no    the helper's result directory
#     caps:tombstone=present|absent  /var/lib/pezate-runner/rolled_back/<plan>
#   Files: caps-snapper-list.txt, caps-result-dir.txt.
RUC_DIR=/usr/local/libexec/pezate-scenario
RUC_RUN=/run/pezate-scenario-probe
RUC_PROPS=ProtectSystem,ProtectHome,ProtectProc,ProcSubset,PrivateTmp,PrivateDevices,PrivateNetwork,ReadWritePaths,CapabilityBoundingSet,AmbientCapabilities,NoNewPrivileges,SystemCallFilter,SystemCallErrorNumber,SystemCallArchitectures,RestrictAddressFamilies,RestrictNamespaces,RestrictRealtime,RestrictSUIDSGID,LockPersonality,MemoryDenyWriteExecute,ProtectKernelTunables,ProtectKernelModules,ProtectKernelLogs,ProtectControlGroups,ProtectClock,ProtectHostname,IPAddressDeny,UMask,User

# $1 who (host or unit), $2 the file with the "facts:" lines.
ruc_marks() {
    sed -n 's/^facts: \([A-Za-z0-9._:,+=-]*\)$/\1/p' "$2" |
        while read -r k; do
            observe phase after_rollback_unit_facts path-present "unit-facts:$1:$k"
        done
}

phase_rollback_unit_facts() {
    observe phase after_rollback_unit_facts state checked
    [ -f /usr/lib/systemd/system/pezate-rollback@.service ] ||
        failed "the package did not install pezate-rollback@.service"
    install -d -m 0755 "$RUC_DIR" "$RUC_RUN"
    install -m 0644 "$LIB/rollback_unit_facts.py" "$RUC_DIR/rollback_unit_facts.py"
    python3 -I "$RUC_DIR/rollback_unit_facts.py" > "$OUT/unit-facts-host.txt" 2>&1 ||
        infra "rollback_unit_facts.py failed as root"
    ruc_marks host "$OUT/unit-facts-host.txt"

    hu=pezate-rollback@scenario_facts.service
    install -d -m 0755 "/etc/systemd/system/$hu.d"
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I %s/rollback_unit_facts.py\nStandardOutput=truncate:%s/unit-facts.txt\nStandardError=truncate:%s/unit-facts.err\n' \
        "$RUC_DIR" "$RUC_RUN" "$RUC_RUN" > "/etc/systemd/system/$hu.d/50-scenario-facts.conf"
    systemctl daemon-reload || infra "daemon-reload failed"
    systemctl show pezate-rollback@scenario_ref.service -p "$RUC_PROPS" 2>&1 |
        LC_ALL=C sort > "$OUT/unit-facts-props-shipped.txt" || true
    systemctl show "$hu" -p "$RUC_PROPS" 2>&1 |
        LC_ALL=C sort > "$OUT/unit-facts-props-instance.txt" || true
    if [ -s "$OUT/unit-facts-props-shipped.txt" ] &&
        cmp -s "$OUT/unit-facts-props-shipped.txt" "$OUT/unit-facts-props-instance.txt"; then
        observe phase after_rollback_unit_facts path-present "unit-facts:props-same"
    else
        observe phase after_rollback_unit_facts path-present "unit-facts:props-differ"
    fi
    rm -f "$RUC_RUN/unit-facts.txt" "$RUC_RUN/unit-facts.err"
    systemctl start "$hu" > "$OUT/unit-facts-start.txt" 2>&1 || true
    systemctl show "$hu" -p Result -p ExecMainStatus > "$OUT/unit-facts-result.txt" 2>&1 || true
    r=$(sed -n 's/^Result=\([a-z-]*\)$/\1/p' "$OUT/unit-facts-result.txt")
    s=$(sed -n 's/^ExecMainStatus=\([0-9]*\)$/\1/p' "$OUT/unit-facts-result.txt")
    observe phase after_rollback_unit_facts path-present "unit-facts:unit:result=${r:-unknown}"
    observe phase after_rollback_unit_facts path-present "unit-facts:unit:exit-status=${s:-unknown}"
    cp "$RUC_RUN/unit-facts.txt" "$OUT/unit-facts-unit.txt" 2>/dev/null || : > "$OUT/unit-facts-unit.txt"
    cp "$RUC_RUN/unit-facts.err" "$OUT/unit-facts-unit.err" 2>/dev/null || : > "$OUT/unit-facts-unit.err"
    journalctl -u "$hu" -b --no-pager -o short-iso > "$OUT/unit-facts-journal.txt" 2>&1 || true
    ruc_marks unit "$OUT/unit-facts-unit.txt"
    rm -rf "/etc/systemd/system/$hu.d"
    systemctl daemon-reload || true
    systemctl reset-failed "$hu" > /dev/null 2>&1 || true
}

# rbp_check <label> <action> [<unit> <verb>]: CheckAuthorization for the
# subject in RBP_PID and RBP_START, no interaction allowed (flags 0).
rbp_check() {
    label=$1
    action=$2
    rc=0
    if [ $# -ge 4 ]; then
        out=$(busctl --system call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
            org.freedesktop.PolicyKit1.Authority CheckAuthorization '(sa{sv})sa{ss}us' \
            unix-process 2 pid u "$RBP_PID" start-time t "$RBP_START" \
            "$action" 2 unit "$3" verb "$4" 0 '' 2>&1) || rc=$?
    else
        out=$(busctl --system call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority \
            org.freedesktop.PolicyKit1.Authority CheckAuthorization '(sa{sv})sa{ss}us' \
            unix-process 2 pid u "$RBP_PID" start-time t "$RBP_START" \
            "$action" 0 0 '' 2>&1) || rc=$?
    fi
    printf '%s %s %s %s rc=%s %s\n' "$label" "$action" "${3:--}" "${4:--}" "$rc" "$out" >> "$OUT/rb-polkit.txt"
    if [ "$rc" != 0 ]; then
        observe phase after_rollback_polkit_probe path-present "rb-polkit:$label:error"
        return 0
    fi
    case $out in
        '(bba{ss}) true '*) r=authorized ;;
        '(bba{ss}) false true '*)
            r=refused
            observe phase after_rollback_polkit_probe path-present "rb-polkit:$label:challenge"
            ;;
        '(bba{ss}) false '*) r=refused ;;
        *) r=bad-reply ;;
    esac
    observe phase after_rollback_polkit_probe path-present "rb-polkit:$label:$r"
}

rbp_all() {
    mu=org.freedesktop.systemd1.manage-units
    rb=pezate-rollback@pp-20261122-0001.service
    # 64 bytes, the longest plan id; 65 bytes, one too long.
    id64=pp-0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmno
    # The one grant, and the same unit with every other verb.
    rbp_check rollback-start "$mu" "$rb" start
    rbp_check rollback-start-longest-id "$mu" "pezate-rollback@$id64.service" start
    rbp_check rollback-stop "$mu" "$rb" stop
    rbp_check rollback-restart "$mu" "$rb" restart
    rbp_check rollback-try-restart "$mu" "$rb" try-restart
    rbp_check rollback-reload "$mu" "$rb" reload
    rbp_check rollback-reload-or-restart "$mu" "$rb" reload-or-restart
    rbp_check rollback-kill "$mu" "$rb" kill
    rbp_check rollback-reset-failed "$mu" "$rb" reset-failed
    rbp_check rollback-set-property "$mu" "$rb" set-property
    rbp_check rollback-verb-upper "$mu" "$rb" START
    # Names near the granted one.
    rbp_check rollback-id-too-long "$mu" "pezate-rollback@${id64}p.service" start
    rbp_check rollback-id-upper "$mu" pezate-rollback@pp-ABC.service start
    rbp_check rollback-id-no-prefix "$mu" pezate-rollback@x-20261122-0001.service start
    rbp_check rollback-id-escaped "$mu" 'pezate-rollback@pp-a\x2fb.service' start
    rbp_check rollback-id-dot "$mu" pezate-rollback@pp-a.b.service start
    rbp_check rollback-no-instance "$mu" pezate-rollback@.service start
    rbp_check rollback-timer "$mu" pezate-rollback@pp-20261122-0001.timer start
    rbp_check rollback-name-longer "$mu" pezate-rollbackx@pp-20261122-0001.service start
    rbp_check rollback-name-upper "$mu" PEZATE-ROLLBACK@pp-20261122-0001.service start
    # Other units.
    rbp_check exec-start "$mu" pezated-exec.service start
    rbp_check exec-restart "$mu" pezated-exec.service restart
    rbp_check ssh-start "$mu" ssh.service start
    rbp_check rescue-start "$mu" rescue.target start
    rbp_check tmpfiles-start "$mu" systemd-tmpfiles-clean.service start
    # Other actions, without details.
    rbp_check manage-units-no-details "$mu"
    rbp_check manage-unit-files org.freedesktop.systemd1.manage-unit-files
    rbp_check reload-daemon org.freedesktop.systemd1.reload-daemon
    rbp_check login-reboot org.freedesktop.login1.reboot
    rbp_check login-power-off org.freedesktop.login1.power-off
    rbp_check login-set-self-linger org.freedesktop.login1.set-self-linger
}

# rbp_real <label> <unit to watch or -> <systemctl arguments...>: as
# pezate-exec, without a password prompt, under a timeout.
rbp_real() {
    label=$1
    watch=$2
    shift 2
    f=$OUT/rb-polkit-real-$label.txt
    before=""
    [ "$watch" = - ] || before=$(systemctl show -p InvocationID --value "$watch" 2>/dev/null || true)
    rc=0
    timeout -k 5 120 runuser -u pezate-exec -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C \
        systemctl --no-ask-password "$@" > "$f" 2>&1 || rc=$?
    printf 'rc=%s\n' "$rc" >> "$f"
    rbm() { observe phase after_rollback_polkit_probe path-present "rb-polkit-real:$label:$1"; }
    case $rc in
        0) rbm ok ;;
        124 | 137) rbm timeout ;;
        *)
            rbm refused
            if grep -qi 'interactive authentication required' "$f"; then
                r=interactive-auth
            elif grep -qi -e 'access denied' -e 'not authorized' -e 'permission denied' "$f"; then
                r=access-denied
            elif grep -qi -e 'job for .* failed' -e 'control process exited' "$f"; then
                r=job-failed
            else
                r=other
            fi
            rbm "reason=$r"
            ;;
    esac
    if [ "$watch" != - ]; then
        after=$(systemctl show -p InvocationID --value "$watch" 2>/dev/null || true)
        if [ -n "$after" ] && [ "$after" != "$before" ]; then
            rbm started=yes
        else
            rbm started=no
        fi
    fi
}

phase_rollback_polkit_probe() {
    observe phase after_rollback_polkit_probe state checked
    command -v busctl > /dev/null 2>&1 || blocked "no busctl in the image"
    command -v setpriv > /dev/null 2>&1 || blocked "no setpriv in the image"
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    id pezate-exec > /dev/null 2>&1 || failed "the package did not make the pezate-exec user"
    for f in /usr/share/polkit-1/rules.d/49-pezate-fixed.rules /usr/share/polkit-1/rules.d/90-pezate-deny.rules; do
        [ -f "$f" ] || failed "the package did not install $f"
    done
    uid=$(id -u pezate-exec)
    gid=$(id -g pezate-exec)
    setpriv --reuid "$uid" --regid "$gid" --clear-groups -- sleep 600 &
    RBP_PID=$!
    w=0
    while [ "$(cat "/proc/$RBP_PID/comm" 2>/dev/null)" != sleep ]; do
        [ "$w" -lt 20 ] || infra "the probe's subject did not start"
        sleep 0.1
        w=$((w + 1))
    done
    ruid=$(awk '$1 == "Uid:" {print $2}' "/proc/$RBP_PID/status" 2>/dev/null)
    [ "$ruid" = "$uid" ] || infra "the probe's subject does not run as pezate-exec"
    observe phase after_rollback_polkit_probe path-present "rb-polkit:subject:pezate-exec"
    # Field 22 of /proc/<pid>/stat, counted after the command name in
    # parentheses (proc(5)): the start time polkit compares.
    RBP_START=$(sed 's/^.*) //' "/proc/$RBP_PID/stat" | awk '{print $20}')
    case $RBP_START in '' | *[!0-9]*) infra "cannot read the subject's start time" ;; esac
    : > "$OUT/rb-polkit.txt"
    rbp_all
    kill "$RBP_PID" 2>/dev/null || true
    wait "$RBP_PID" 2>/dev/null || true

    # The same through systemd, as pezate-exec itself.
    [ "$(runuser -u pezate-exec -- id -u)" = "$uid" ] || infra "runuser does not run as pezate-exec"
    pu=pezate-rollback@pp-probe-0009.service
    rbp_real rollback-start "$pu" start "$pu"
    journalctl -u "$pu" -b --no-pager -o cat > "$OUT/rb-polkit-real-helper-journal.txt" 2>&1 || true
    code=$(sed -n 's/^.*pezate-rollback code=\([a-z_]*\).*$/\1/p' "$OUT/rb-polkit-real-helper-journal.txt" | tail -n 1)
    observe phase after_rollback_polkit_probe path-present "rb-polkit-real:rollback-start:helper-code=${code:-none}"
    rbp_real rollback-stop "$pu" stop "$pu"
    rbp_real rollback-restart "$pu" restart "$pu"
    rbp_real tmpfiles-start systemd-tmpfiles-clean.service start systemd-tmpfiles-clean.service
    rbp_real tmpfiles-mask - mask systemd-tmpfiles-clean.service
    m=$(systemctl is-enabled systemd-tmpfiles-clean.service 2>/dev/null || true)
    if [ "$m" = masked ]; then
        observe phase after_rollback_polkit_probe path-present "rb-polkit-real:tmpfiles-mask:masked=yes"
        systemctl unmask systemd-tmpfiles-clean.service > /dev/null 2>&1 || true
    else
        observe phase after_rollback_polkit_probe path-present "rb-polkit-real:tmpfiles-mask:masked=no"
    fi
    rbp_real daemon-reload - daemon-reload
    systemctl reset-failed "$pu" > /dev/null 2>&1 || true
}

phase_rollback_caps_check() {
    p=after_rollback_caps_check
    record_phase "$p" "$(plan_state)"
    b=$(systemctl show -p CapabilityBoundingSet --value "pezate-rollback@$PLAN_ID.service" 2>/dev/null |
        tr ' ' '\n' | sed -n 's/^cap_\([a-z_]*\)$/\1/p' | LC_ALL=C sort | tr '\n' ',' | sed 's/,$//')
    observe phase "$p" path-present "caps:unit-bounding=${b:-none}"
    n1=0
    n2=0
    if snapper --csvout -c root list --columns number,description > "$OUT/caps-snapper-list.txt" 2>&1; then
        n1=$(grep -c '^[0-9]*,rollback backup' "$OUT/caps-snapper-list.txt" || true)
        n2=$(grep -c '^[0-9]*,writable copy of #' "$OUT/caps-snapper-list.txt" || true)
    else
        observe phase "$p" path-present "caps:snapper-list-failed"
    fi
    observe phase "$p" path-present "caps:snapper-rollback-backup=$n1"
    observe phase "$p" path-present "caps:snapper-writable-copy=$n2"
    d=/var/lib/pezate-exec/rollback
    ls -la "$d" > "$OUT/caps-result-dir.txt" 2>&1 || true
    rf=""
    for f in "$d"/*"$PLAN_ID"*; do
        [ -f "$f" ] || continue
        rf=$f
    done
    if [ -n "$rf" ]; then
        observe phase "$p" path-present "caps:result-file=present"
        cp "$rf" "$OUT/caps-result-file.json" 2>/dev/null || true
        c=$(python3 -I -c 'import json,sys
v = json.load(open(sys.argv[1])).get("code")
print("".join(ch for ch in str(v) if ch.isalnum() or ch == "_"))' "$rf" 2>/dev/null || true)
        observe phase "$p" path-present "caps:result-code=${c:-unread}"
    else
        observe phase "$p" path-present "caps:result-file=absent"
    fi
    t=no
    for f in "$d"/.*.tmp; do
        if [ -e "$f" ]; then
            t=yes
        fi
    done
    observe phase "$p" path-present "caps:result-tmp-left=$t"
    if [ -e "/var/lib/pezate-runner/rolled_back/$PLAN_ID" ]; then
        observe phase "$p" path-present "caps:tombstone=present"
    else
        observe phase "$p" path-present "caps:tombstone=absent"
    fi
}
