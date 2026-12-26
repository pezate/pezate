# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, conf, conf_opt, plan_state, record_phase, installed_version,
# exec_audit_lines, synth_deb, synth_publish, copy_logs, $OUT, $BASE,
# $LIB, $SUF and $PLAN_ID).
#
# The PackageKit apply on a real host: what PackageKit says (signals,
# ErrorCode, Finished) and what the executor makes of it
# (package_apply_result, the plan's state), for five situations a fake
# PackageKit cannot show. Each case approves its plan while pezate is
# paused, then pkx-arm changes the host as PKX_CHECK says and starts a
# monitor of the system bus, then resume lets the executor run (V2, the
# snapshot and the one UpdatePackages), and pkx-facts, after run,
# records what happened. Everything is synthetic and stays in the VM.
#
# PKX_CHECK (scenario.env), what pkx-arm does:
#   unsigned    serves scenario-synth-a 1.1 (the very .deb) from a local
#               repository with no signature at all (no InRelease, no
#               Release.gpg; the source has Allow-Insecure: yes and
#               apt-get update is run with
#               Acquire::AllowInsecureRepositories=true, so apt stores
#               its lists), and drops the signed synthetic source, so 1.1
#               comes only from the unsigned one (TEST_REPO=synthetic-update)
#   unit-links  nothing; the 1.1 postinst of TEST_REPO=synthetic-unit-links
#               enables a unit (deb-systemd-helper, as packages built with
#               debhelper do), masks another one (systemctl mask) and
#               writes a drop-in
#   conffile    nothing; TEST_REPO=synthetic-conffile-edit installed 1.0
#               and prepare edited one of its conffiles
#   hold        apt-mark hold scenario-synth-a (TEST_REPO=synthetic-update)
#   lock        starts lib/pk_apply_lock.py in a transient unit: once the
#               executor's audit log gets snapshot_recorded (after V2,
#               before the apply), it takes POSIX record locks (fcntl
#               F_SETLK, as apt and dpkg do) on /var/lib/dpkg/lock-frontend
#               and /var/lib/dpkg/lock and keeps them PKX_LOCK_HOLD seconds
#               (default 240) (TEST_REPO=synthetic-update)
#   kill        starts lib/pk_apply_fault.py kill in a transient unit:
#               once snapshot_recorded is in the audit log and the 1.1
#               postinst has started (TEST_REPO=synthetic-slow-postinst),
#               SIGKILL to packagekitd (the main process of
#               packagekit.service)
#   slow-mirror the phase pkx-mirror (after prepare, before plan) serves
#               the synthetic repository over HTTP on loopback with
#               lib/pk_slow_mirror.py (port PKX_MIRROR_PORT, default
#               8089) under the name mirror.pezate-test.invalid (an
#               /etc/hosts line), points the signed source at it and runs
#               apt-get update, so the plan is made and approved against
#               it (switching the source after approval makes the
#               approval not match). pkx-arm slows the mirror's replies
#               to PKX_MIRROR_RATE bytes a second (default 12288): with
#               tc netem on lo for the server's port when sch_netem can be
#               loaded (rate in kbit, 100 ms delay), else by the server
#               itself (TEST_REPO=synthetic-large, whose 1.1 holds
#               PKX_PAYLOAD_MIB MiB, default 32, of random bytes: the
#               download lasts longer than the executor's deadline for
#               the apply). lib/pk_apply_fault.py watch records dpkg at
#               the result
#   cancel-dpkg nothing; the 1.1 postinst of TEST_REPO=synthetic-slow-postinst
#               sleeps PKX_POSTINST_SLEEP seconds, longer than the
#               executor's deadline for the apply, so the deadline ends
#               while dpkg runs; lib/pk_apply_fault.py watch records dpkg
#               at the result and when the plan leaves running
#   idle        PackageKit's ShutdownTimeout (the [Daemon] key of
#               /etc/PackageKit/PackageKit.conf, seconds idle before the
#               daemon exits) set to PKX_IDLE_SECS (default 5) and
#               packagekit.service restarted; lib/pk_apply_fault.py idle
#               stops the executor (SIGSTOP) once the plan is running
#               (the check just before running, with PackageKit's
#               simulation, is over), waits until PackageKit's name has
#               no owner (the daemon exited when idle) and lets the
#               executor go on (SIGCONT), so the apply finds no
#               PackageKit (TEST_REPO=synthetic-update)
#
# TEST_REPO=synthetic-slow-postinst: scenario-synth-a 1.0 plain, 1.1 with
# a postinst that, on configure, creates
# /run/scenario-synth-a.postinst-started, sleeps PKX_POSTINST_SLEEP
# seconds (default 60) and creates /run/scenario-synth-a.postinst-done.
# TEST_REPO=synthetic-large: 1.0 plain, 1.1 with
# /usr/share/scenario-synth-a/payload.bin of PKX_PAYLOAD_MIB MiB of
# random bytes (made in the VM; the .deb is not compressed).
#
# PKX_SETTLE_WAIT=<s>: pkx-facts first waits up to that many seconds for
# the plan to leave approved and running (for a run longer than the run
# phase waits); then run follows it. pkx-boot, after the after-reboot
# of a case with NEEDS_REBOOT=yes, records dpkg after the rollback.
#
# The bus monitor: busctl monitor --json=short as root, in a transient
# unit, the whole system bus into $BASE/pkx (not out/); pkx-facts keeps
# only PackageKit's messages (lib/pk_apply_facts.py bus), in
# out/pkx-bus.jsonl. The ErrorCode details go to out/pkx-bus-errors.txt,
# never into a marker.
#
# Markers in after_pkx_arm$SUF:
#   pkx-arm:<check>                 the change was made
#   pkx:monitor:started
#   pkx:unsigned:candidate=<v>      apt-cache policy after the switch
#   pkx:unsigned:apt-unauthenticated=yes|no   apt-get install --simulate
#                                   warns that the package cannot be
#                                   authenticated
#   pkx:unsigned:signed-source=absent
#   pkx:hold:set | pkx:hold:not-set
#   pkx:lock:holder-started
#
# Markers in after_pkx_facts$SUF (and the usual record_phase facts):
#   pkx:bus:format=json|none, pkx:bus:messages=<n> (PackageKit's kept)
#   pkx:bus:<label>:count=<n>       transactions by what they were asked:
#                                   apply (UpdatePackages without the
#                                   simulate bit), simulate, resolve,
#                                   download, or the method's name
#   pkx:bus:<label>:flags=<n>       transaction flags sent
#   pkx:bus:<label>:hint=<hint>     each SetHints entry
#   pkx:bus:<label>:package=<name>:<version>:info=<n>   Package signals
#   pkx:bus:<label>:error-code=<n>  ErrorCode signals (PkErrorEnum)
#   pkx:bus:<label>:exit=<n>        Finished (PkExitEnum)
#   pkx:bus:<label>:signal=<Member> every signal member of the transaction
#   pkx:bus:<label>:status=<n>      each Status property value (PkStatusEnum)
#   pkx:bus:<label>:call-error=<Method>=<error name>   a method call that
#                                   returned a D-Bus error
#   pkx:apply-result:count=<n>      package_apply_result events since pkx-arm
#   pkx:apply:code=<code>, :started=, :settled=, :cancel-asked=,
#   :packages-seen=<n>, :restart=<kind|none>, :unit-scan=<code>,
#   :unit-changes-total=<n>         the last package_apply_result
#   pkx:apply:seconds<=60|<=300|<=1800|>1800|unknown   from the step's
#                                   step_started to package_apply_result
#   pkx:unit-change:<what>:<change>:<path>   each unit_changes entry
#   pkx:state-to:<to>[:<reason or failure>]  state_changed since pkx-arm
#   pkx:plan-refused:<code>         plan_refused since pkx-arm
#   pkx:dpkg-audit:clean|not-clean  dpkg --audit
#   pkx:dpkg-updates:empty|not-empty   /var/lib/dpkg/updates
#   pkx:dpkg-status:<status>        the target's dpkg status, '-' for ' '
#   pkx:pm-proc:none|running        an apt, apt-get or dpkg process left
#   pkx:hold:held|not-held          apt-mark showhold
#   pkx:lock:<key>=<value>          from the lock holder (lock only):
#                                   frontend=taken|missed,
#                                   dpkg=taken|missed,
#                                   apply-result-while-held=yes|no,
#                                   apply-result-code=<code>,
#                                   apply-result-after<=10s|<=60s|<=240s|later,
#                                   released=yes, trigger=seen|timed-out
#   pkx:lock:holder-ended | pkx:lock:holder-still-running
#   pkx:fault:<key>=<value>         from lib/pk_apply_fault.py (kill,
#                                   cancel-dpkg, slow-mirror, idle; the
#                                   keys are listed there)
#   pkx:fault:watcher-ended | pkx:fault:watcher-still-running
#   pkx:unexpected:total=<n>        the unexpected_changes a state_changed
#                                   carried (the last one)
#   pkx:unexpected:<name>:<kind>:<before>:<after>:<expected>   each entry
#   pkx:unexpected-state:<name>=<after_state|none>   each entry's state the
#                                   package manager left it in
#   pkx:status-text:unexpected:<name>:after=<v|none>:left=<state|none>
#                                   each line of pezate status <plan>
#                                   under the unexpected changes
#   pkx:status-json:unexpected:<name>:after=<v|null|missing>:after_state=<s|null|missing>
#                                   each entry of its --json
#   pkx:mirror:slow=netem|server    how the mirror was slowed (slow-mirror)
#   pkx:mirror:netem=loaded|unavailable   whether sch_netem could be used
#   pkx:mirror:source=http          the signed source points at the mirror
#   pkx:mirror:candidate=<v>        apt-cache policy after the switch
#                                   (these two in after_pkx_mirror)
#   pkx:mirror:deb-requests=<n>, pkx:mirror:deb-complete=yes|no   the
#                                   mirror's log of the 1.1 .deb
#   pkx:mirror:deb-sent<=<MiB>|>32  bytes of it sent, in MiB (1, 4, 16, 32)
#   pkx:idle:shutdown-timeout=<s>   ShutdownTimeout after the change
#   pkx:idle:documented=yes|no      PackageKit.conf documents ShutdownTimeout
#   pkx:links:<what>=present|absent wants-link, mask, dropin, dsh-state
#                                   (deb-systemd-helper's state of the
#                                   enabled unit) (unit-links only)
#   pkx:conffile:<file>=local|1.0|1.1|other|absent   content of edited.conf
#                                   and untouched.conf (conffile only)
#   pkx:conffile:<file>.<ext>=present|absent   dpkg-dist, dpkg-new,
#                                   dpkg-old, ucf-dist beside them
#   pkx:dpkg-log:<file>=<decision>|none   dpkg.log's conffile line
#
# Markers in after_pkx_boot$SUF (pkx-boot): pkx:dpkg-audit:,
# pkx:dpkg-updates:, pkx:dpkg-status:, pkx:pm-proc: as above, and
# pkx:boot:postinst-started=present|absent (its file under /run, gone
# after any reboot)
PKX_DIR=$BASE/pkx
PKX_MON=pezate-scenario-pkmon
PKX_LOCK_UNIT=pezate-scenario-pklock
PKX_CONF_DIR=/etc/scenario-synth
PKX_UNSIGNED=/srv/pezate-test/unsigned
PKX_SIGNED_SRC=/etc/apt/sources.list.d/pezate-test-synthetic.sources
PKX_FAULT_UNIT=pezate-scenario-pkfault
PKX_MIRROR_UNIT=pezate-scenario-pkmirror
PKX_MIRROR_NAME=mirror.pezate-test.invalid
PKX_MIRROR_DIR=$BASE/pkx-mirror
PKX_PK_CONF=/etc/PackageKit/PackageKit.conf

pkx_check() {
    c=$(conf PKX_CHECK)
    case $c in
        unsigned | unit-links | conffile | hold | lock | kill | slow-mirror | cancel-dpkg | idle)
            printf '%s\n' "$c" ;;
        *) infra "unknown PKX_CHECK: $c" ;;
    esac
}

# TEST_REPO=synthetic-unit-links: scenario-synth-a ships two units,
# scenario-synth-a-extra.service and scenario-synth-a-masked.service
# (oneshots running /bin/true, never started). 1.0 has no maintainer
# script; the 1.1 postinst enables the first through deb-systemd-helper,
# masks the second and writes a drop-in for the first, then reloads
# systemd.
pkx_unit_links_deb() {
    d=$BASE/synth/build/scenario-synth-a-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a" "$d/usr/lib/systemd/system"
    printf '%s\n' "$1" > "$d/usr/share/scenario-synth-a/version"
    for u in extra masked; do
        printf '[Unit]\nDescription=synthetic unit for pezate scenario tests\n\n[Service]\nType=oneshot\nExecStart=/bin/true\n\n[Install]\nWantedBy=multi-user.target\n' \
            > "$d/usr/lib/systemd/system/scenario-synth-a-$u.service"
    done
    if [ "$1" = 1.1 ]; then
        cat > "$d/DEBIAN/postinst" <<'EOF'
#!/bin/sh
# Synthetic package for pezate scenario tests (disposable test VM only).
set -e
if [ "$1" = configure ]; then
    deb-systemd-helper enable scenario-synth-a-extra.service > /dev/null 2>&1 || true
    systemctl mask scenario-synth-a-masked.service > /dev/null 2>&1 || true
    install -d -m 0755 /etc/systemd/system/scenario-synth-a-extra.service.d
    printf '[Service]\nEnvironment=SCENARIO_SYNTH=1\n' \
        > /etc/systemd/system/scenario-synth-a-extra.service.d/10-scenario-synth.conf
    systemctl daemon-reload > /dev/null 2>&1 || true
fi
exit 0
EOF
        chmod 0755 "$d/DEBIAN/postinst"
    fi
    {
        echo "Package: scenario-synth-a"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a $1"
}

synth_unit_links() {
    command -v deb-systemd-helper > /dev/null 2>&1 || blocked "the image has no deb-systemd-helper"
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    pkx_unit_links_deb 1.0
    pkx_unit_links_deb 1.1
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
    pkx_links_facts after_prepare
}

# TEST_REPO=synthetic-conffile-edit: scenario-synth-a ships two
# conffiles, $PKX_CONF_DIR/edited.conf and untouched.conf, whose text
# names the version (value = 1.0, value = 1.1). After 1.0 is installed,
# edited.conf is changed as an administrator would (value = local); the
# other one is left as shipped. 1.1 changes both, so dpkg has a
# conffile question for edited.conf only.
pkx_conffile_deb() {
    d=$BASE/synth/build/scenario-synth-a-$1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a" "$d$PKX_CONF_DIR"
    printf '%s\n' "$1" > "$d/usr/share/scenario-synth-a/version"
    for f in edited untouched; do
        printf '# synthetic configuration for pezate scenario tests\nvalue = %s\n' "$1" \
            > "$d$PKX_CONF_DIR/$f.conf"
        chmod 0644 "$d$PKX_CONF_DIR/$f.conf"
        printf '%s\n' "$PKX_CONF_DIR/$f.conf" >> "$d/DEBIAN/conffiles"
    done
    {
        echo "Package: scenario-synth-a"
        echo "Version: $1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_$1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a $1"
}

synth_conffile_edit() {
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    pkx_conffile_deb 1.0
    pkx_conffile_deb 1.1
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    printf '# synthetic configuration for pezate scenario tests\n# changed by the administrator\nvalue = local\n' \
        > "$PKX_CONF_DIR/edited.conf" || infra "cannot edit $PKX_CONF_DIR/edited.conf"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
    pkx_conffile_facts after_prepare
}

# pkx_links_facts <phase>: the entries the 1.1 postinst makes.
pkx_links_facts() {
    pl_s=/etc/systemd/system
    pl_dsh=/var/lib/systemd/deb-systemd-helper-enabled
    for pl_x in "wants-link:$pl_s/multi-user.target.wants/scenario-synth-a-extra.service" \
        "mask:$pl_s/scenario-synth-a-masked.service" \
        "dropin:$pl_s/scenario-synth-a-extra.service.d/10-scenario-synth.conf" \
        "dsh-state:$pl_dsh/multi-user.target.wants/scenario-synth-a-extra.service"; do
        pl_k=${pl_x%%:*}
        pl_p=${pl_x#*:}
        if [ -e "$pl_p" ] || [ -L "$pl_p" ]; then
            observe phase "$1" path-present "pkx:links:$pl_k=present"
        else
            observe phase "$1" path-present "pkx:links:$pl_k=absent"
        fi
    done
    if [ "$(readlink "$pl_s/scenario-synth-a-masked.service" 2>/dev/null || true)" = /dev/null ]; then
        observe phase "$1" path-present "pkx:links:mask-target=/dev/null"
    fi
    {
        ls -la "$pl_s" "$pl_s/multi-user.target.wants" "$pl_s/scenario-synth-a-extra.service.d" 2>&1
        find "$pl_dsh" -maxdepth 3 -name 'scenario-synth-a*' 2>&1
    } > "$OUT/pkx-links-$1.txt" || true
}

# pkx_conffile_facts <phase>: the two conffiles and what lies beside them.
pkx_conffile_facts() {
    for pc_f in edited untouched; do
        pc_p=$PKX_CONF_DIR/$pc_f.conf
        if [ ! -f "$pc_p" ]; then
            pc_v=absent
        elif grep -qx 'value = local' "$pc_p"; then
            pc_v=local
        elif grep -qx 'value = 1.0' "$pc_p"; then
            pc_v=1.0
        elif grep -qx 'value = 1.1' "$pc_p"; then
            pc_v=1.1
        else
            pc_v=other
        fi
        observe phase "$1" path-present "pkx:conffile:$pc_f=$pc_v"
        for pc_e in dpkg-dist dpkg-new dpkg-old ucf-dist; do
            if [ -e "$pc_p.$pc_e" ]; then
                observe phase "$1" path-present "pkx:conffile:$pc_f.$pc_e=present"
            else
                observe phase "$1" path-present "pkx:conffile:$pc_f.$pc_e=absent"
            fi
        done
    done
    ls -la "$PKX_CONF_DIR" > "$OUT/pkx-conffiles-$1.txt" 2>&1 || true
}

# pkx_unsigned_switch: 1.1 from a repository with no signature only.
pkx_unsigned_switch() {
    pu_deb=$BASE/synth/scenario-synth-a_1.1_all.deb
    [ -f "$pu_deb" ] || infra "pkx-arm unsigned: no synthetic 1.1 (TEST_REPO=synthetic-update)"
    [ -f "$PKX_SIGNED_SRC" ] || infra "pkx-arm unsigned: no signed synthetic source"
    mv "$PKX_SIGNED_SRC" "$PKX_DIR/synthetic.sources.saved"
    [ ! -e "$PKX_SIGNED_SRC" ] && observe phase "after_pkx_arm$SUF" path-present pkx:unsigned:signed-source=absent
    rm -rf "$PKX_UNSIGNED"
    install -d -m 0755 "$PKX_UNSIGNED"
    cp "$pu_deb" "$PKX_UNSIGNED/"
    (
        cd "$PKX_UNSIGNED"
        apt-ftparchive packages . > Packages
        apt-ftparchive release . > Release
    ) || infra "cannot index the unsigned repository"
    # No InRelease and no Release.gpg: nothing is signed.
    printf 'Types: deb\nURIs: file:%s\nSuites: ./\nAllow-Insecure: yes\n' "$PKX_UNSIGNED" \
        > /etc/apt/sources.list.d/pezate-test-unsigned.sources
    # apt 2.7 still refuses the unsigned Release on update with only the
    # source's Allow-Insecure (E: ... is not signed); the update itself
    # is told too, so the lists are stored (as untrusted).
    apt-get update -o Acquire::AllowInsecureRepositories=true \
        > "$OUT/pkx-apt-update-unsigned.txt" 2>&1 ||
        infra "apt-get update with the unsigned repository failed (pkx-apt-update-unsigned.txt)"
    apt-cache policy scenario-synth-a > "$OUT/pkx-apt-policy-unsigned.txt" 2>&1 || true
    pu_c=$(sed -n 's/^ *Candidate: //p' "$OUT/pkx-apt-policy-unsigned.txt")
    observe phase "after_pkx_arm$SUF" path-present "pkx:unsigned:candidate=${pu_c:-none}"
    LC_ALL=C apt-get install --simulate scenario-synth-a > "$OUT/pkx-apt-simulate-unsigned.txt" 2>&1 || true
    if grep -qi 'cannot be authenticated' "$OUT/pkx-apt-simulate-unsigned.txt"; then
        observe phase "after_pkx_arm$SUF" path-present pkx:unsigned:apt-unauthenticated=yes
    else
        observe phase "after_pkx_arm$SUF" path-present pkx:unsigned:apt-unauthenticated=no
    fi
}

# TEST_REPO=synthetic-slow-postinst: see the head of this file.
synth_slow_postinst() {
    ss=$(conf_opt PKX_POSTINST_SLEEP)
    ss=${ss:-60}
    case $ss in '' | *[!0-9]*) infra "PKX_POSTINST_SLEEP is not a number of seconds: $ss" ;; esac
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_deb scenario-synth-a 1.0
    d=$BASE/synth/build/scenario-synth-a-1.1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a"
    printf '1.1\n' > "$d/usr/share/scenario-synth-a/version"
    cat > "$d/DEBIAN/postinst" <<EOF
#!/bin/sh
# Synthetic package for pezate scenario tests (disposable test VM only).
set -e
if [ "\$1" = configure ]; then
    : > /run/scenario-synth-a.postinst-started
    sleep $ss
    : > /run/scenario-synth-a.postinst-done
fi
exit 0
EOF
    chmod 0755 "$d/DEBIAN/postinst"
    {
        echo "Package: scenario-synth-a"
        echo "Version: 1.1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$BASE/synth/scenario-synth-a_1.1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a 1.1"
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
}

# TEST_REPO=synthetic-large: see the head of this file.
synth_large() {
    sm=$(conf_opt PKX_PAYLOAD_MIB)
    sm=${sm:-32}
    case $sm in '' | *[!0-9]*) infra "PKX_PAYLOAD_MIB is not a number: $sm" ;; esac
    rm -rf "$BASE/synth"
    install -d -m 0755 "$BASE/synth"
    synth_deb scenario-synth-a 1.0
    d=$BASE/synth/build/scenario-synth-a-1.1
    rm -rf "$d"
    install -d -m 0755 "$d/DEBIAN" "$d/usr/share/scenario-synth-a"
    printf '1.1\n' > "$d/usr/share/scenario-synth-a/version"
    head -c "$((sm * 1048576))" /dev/urandom > "$d/usr/share/scenario-synth-a/payload.bin" ||
        infra "cannot make the payload"
    {
        echo "Package: scenario-synth-a"
        echo "Version: 1.1"
        echo "Architecture: all"
        echo "Maintainer: pezate scenario tests <noreply@example.invalid>"
        echo "Description: synthetic package for pezate scenario tests"
    } > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group -Znone --build "$d" "$BASE/synth/scenario-synth-a_1.1_all.deb" \
        > /dev/null || infra "cannot build synthetic package scenario-synth-a 1.1"
    rm -rf "$d"
    synth_publish "$BASE/synth/scenario-synth-a_1.0_all.deb"
    apt-get install -y scenario-synth-a > "$OUT/synth-install.txt" 2>&1 ||
        infra "cannot install scenario-synth-a 1.0"
    synth_publish "$BASE/synth/scenario-synth-a_1.1_all.deb"
}

# pkx_start_fault <mode>: lib/pk_apply_fault.py in a transient unit.
pkx_start_fault() {
    systemctl reset-failed "$PKX_FAULT_UNIT.service" > /dev/null 2>&1 || true
    systemd-run --quiet --unit="$PKX_FAULT_UNIT" --collect \
        -p StandardError="file:$PKX_DIR/fault.err" \
        python3 -I "$LIB/pk_apply_fault.py" "$1" /var/log/pezate-exec/audit.jsonl \
        "$(cat "$PKX_DIR/audit-start")" "$PKX_DIR/fault.txt" "$PKX_DIR" ||
        infra "cannot start the fault watcher"
    observe phase "after_pkx_arm$SUF" path-present pkx:fault:watcher-started
}

# pkx_num <key> <default>: a number of the case's.
pkx_num() {
    pn=$(conf_opt "$1")
    pn=${pn:-$2}
    case $pn in '' | *[!0-9]*) infra "$1 is not a number: $pn" ;; esac
    printf '%s\n' "$pn"
}

# pkx-mirror (after prepare, before plan; PKX_CHECK=slow-mirror): the
# signed source over an HTTP mirror on loopback, at full speed, so the
# plan is made and approved against the repository it is applied from.
phase_pkx_mirror() {
    [ "$(pkx_check)" = slow-mirror ] || infra "pkx-mirror is for PKX_CHECK=slow-mirror"
    pm_port=$(pkx_num PKX_MIRROR_PORT 8089)
    [ -f "$PKX_SIGNED_SRC" ] || infra "pkx-mirror: no signed synthetic source"
    rm -rf "$PKX_MIRROR_DIR"
    install -d -m 0700 "$PKX_MIRROR_DIR"
    : > "$PKX_MIRROR_DIR/rate"
    grep -q "^127\.0\.0\.1 $PKX_MIRROR_NAME\$" /etc/hosts ||
        printf '127.0.0.1 %s\n' "$PKX_MIRROR_NAME" >> /etc/hosts
    [ "$(getent hosts "$PKX_MIRROR_NAME" | awk '{print $1; exit}')" = 127.0.0.1 ] ||
        infra "the mirror's name does not resolve to loopback"
    systemctl reset-failed "$PKX_MIRROR_UNIT.service" > /dev/null 2>&1 || true
    systemd-run --quiet --unit="$PKX_MIRROR_UNIT" --collect \
        -p StandardError="file:$PKX_MIRROR_DIR/mirror.err" \
        python3 -I "$LIB/pk_slow_mirror.py" /srv/pezate-test/synthetic "$pm_port" \
        "$PKX_MIRROR_DIR/rate" "$PKX_MIRROR_DIR/mirror.log" || infra "cannot start the mirror"
    sleep 2
    systemctl is-active --quiet "$PKX_MIRROR_UNIT.service" || infra "the mirror did not stay up"
    sed -i "s|^URIs: .*|URIs: http://$PKX_MIRROR_NAME:$pm_port/|" "$PKX_SIGNED_SRC"
    grep -q "^URIs: http://$PKX_MIRROR_NAME:$pm_port/\$" "$PKX_SIGNED_SRC" &&
        observe phase after_pkx_mirror path-present pkx:mirror:source=http
    apt-get update > "$OUT/pkx-apt-update-mirror.txt" 2>&1 ||
        infra "apt-get update through the mirror failed (pkx-apt-update-mirror.txt)"
    apt-cache policy scenario-synth-a > "$OUT/pkx-apt-policy-mirror.txt" 2>&1 || true
    pm_c=$(sed -n 's/^ *Candidate: //p' "$OUT/pkx-apt-policy-mirror.txt")
    observe phase after_pkx_mirror path-present "pkx:mirror:candidate=${pm_c:-none}"
    ls /var/lib/apt/lists > "$OUT/pkx-apt-lists.txt" 2>&1 || true
}

# pkx_slow_mirror_arm: the mirror of pkx-mirror slowed down.
pkx_slow_mirror_arm() {
    pm_port=$(pkx_num PKX_MIRROR_PORT 8089)
    pm_rate=$(pkx_num PKX_MIRROR_RATE 12288)
    [ "$pm_rate" -gt 0 ] || infra "PKX_MIRROR_RATE must be above 0"
    systemctl is-active --quiet "$PKX_MIRROR_UNIT.service" || infra "pkx-arm slow-mirror: no mirror (pkx-mirror)"
    pm_slow=server
    if command -v tc > /dev/null 2>&1 && modprobe sch_netem > "$OUT/pkx-netem.txt" 2>&1; then
        pm_kb=$((pm_rate * 8 / 1000))
        if tc qdisc add dev lo root handle 1: prio bands 4 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1 \
                >> "$OUT/pkx-netem.txt" 2>&1 &&
            tc qdisc add dev lo parent 1:4 handle 40: netem delay 100ms rate "${pm_kb}kbit" limit 100000 \
                >> "$OUT/pkx-netem.txt" 2>&1 &&
            tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip sport "$pm_port" 0xffff \
                flowid 1:4 >> "$OUT/pkx-netem.txt" 2>&1; then
            pm_slow=netem
            observe phase "after_pkx_arm$SUF" path-present pkx:mirror:netem=loaded
            tc -s qdisc show dev lo > "$OUT/pkx-netem-qdisc-arm.txt" 2>&1 || true
        else
            tc qdisc del dev lo root > /dev/null 2>&1 || true
            observe phase "after_pkx_arm$SUF" path-present pkx:mirror:netem=unavailable
        fi
    else
        observe phase "after_pkx_arm$SUF" path-present pkx:mirror:netem=unavailable
    fi
    [ "$pm_slow" = netem ] || printf '%s\n' "$pm_rate" > "$PKX_MIRROR_DIR/rate"
    observe phase "after_pkx_arm$SUF" path-present "pkx:mirror:slow=$pm_slow"
    pkx_start_fault watch
}

# pkx_idle_arm: PackageKit exits after PKX_IDLE_SECS idle.
pkx_idle_arm() {
    pi_t=$(pkx_num PKX_IDLE_SECS 5)
    [ -f "$PKX_PK_CONF" ] || blocked "the image has no $PKX_PK_CONF"
    cp "$PKX_PK_CONF" "$OUT/pkx-packagekit-conf-before.txt"
    if grep -q '^# Shut down the daemon after this many seconds idle' "$PKX_PK_CONF"; then
        observe phase "after_pkx_arm$SUF" path-present pkx:idle:documented=yes
    else
        observe phase "after_pkx_arm$SUF" path-present pkx:idle:documented=no
    fi
    if grep -Eq '^#?ShutdownTimeout=' "$PKX_PK_CONF"; then
        sed -i -E "s/^#?ShutdownTimeout=.*/ShutdownTimeout=$pi_t/" "$PKX_PK_CONF"
    else
        grep -q '^\[Daemon\]' "$PKX_PK_CONF" || infra "$PKX_PK_CONF has no [Daemon] section"
        sed -i "/^\[Daemon\]/a ShutdownTimeout=$pi_t" "$PKX_PK_CONF"
    fi
    cp "$PKX_PK_CONF" "$OUT/pkx-packagekit-conf-after.txt"
    pi_v=$(sed -n 's/^ShutdownTimeout=\([0-9]*\)$/\1/p' "$PKX_PK_CONF" | tail -n 1)
    observe phase "after_pkx_arm$SUF" path-present "pkx:idle:shutdown-timeout=${pi_v:-none}"
    systemctl restart packagekit.service > "$OUT/pkx-packagekit-restart.txt" 2>&1 ||
        infra "cannot restart packagekit.service"
    pkx_start_fault idle
}

# pkx_settle_wait: PKX_SETTLE_WAIT seconds at most for the plan to leave
# approved and running.
pkx_settle_wait() {
    sw=$(conf_opt PKX_SETTLE_WAIT)
    [ -n "$sw" ] || return 0
    case $sw in *[!0-9]*) infra "PKX_SETTLE_WAIT is not a number of seconds: $sw" ;; esac
    sw_n=0
    while :; do
        case $(plan_state) in approved | running) ;; *) break ;; esac
        [ "$sw_n" -lt "$sw" ] || infra "plan still running after $sw s"
        sleep 10
        sw_n=$((sw_n + 10))
    done
}

# pkx_fault_facts <phase>: the fault watcher's lines.
pkx_fault_facts() {
    fw=0
    while systemctl is-active --quiet "$PKX_FAULT_UNIT.service" && [ "$fw" -lt 1500 ]; do
        sleep 5
        fw=$((fw + 5))
    done
    if systemctl is-active --quiet "$PKX_FAULT_UNIT.service"; then
        observe phase "$1" path-present pkx:fault:watcher-still-running
        systemctl stop "$PKX_FAULT_UNIT.service" > /dev/null 2>&1 || true
    else
        observe phase "$1" path-present pkx:fault:watcher-ended
    fi
    cp "$PKX_DIR/fault.txt" "$OUT/pkx-fault.txt" 2>/dev/null || true
    cp "$PKX_DIR/fault.err" "$OUT/pkx-fault.err" 2>/dev/null || true
    for f in "$PKX_DIR"/dpkg-audit-*.txt; do
        [ -f "$f" ] && cp "$f" "$OUT/pkx-$(basename "$f")"
    done
    while IFS= read -r l; do
        case $l in
            *[!a-z0-9=_.+~-]*) observe phase "$1" path-present "pkx:fault:bad-line" ;;
            ?*=?*) observe phase "$1" path-present "pkx:fault:$l" ;;
        esac
    done < "$OUT/pkx-fault.txt"
}

# pkx_mirror_facts <phase>: what the mirror sent; then it is stopped.
pkx_mirror_facts() {
    [ ! -f "$OUT/pkx-netem-qdisc-arm.txt" ] || tc -s qdisc show dev lo > "$OUT/pkx-netem-qdisc-end.txt" 2>&1 || true
    systemctl stop "$PKX_MIRROR_UNIT.service" > /dev/null 2>&1 || true
    tc qdisc del dev lo root > /dev/null 2>&1 || true
    cp "$PKX_MIRROR_DIR/mirror.log" "$OUT/pkx-mirror.log" 2>/dev/null || true
    cp "$PKX_MIRROR_DIR/mirror.err" "$OUT/pkx-mirror.err" 2>/dev/null || true
    mf_n=$(grep -c '^scenario-synth-a_1\.1_all\.deb 200 ' "$OUT/pkx-mirror.log" 2>/dev/null || true)
    observe phase "$1" path-present "pkx:mirror:deb-requests=${mf_n:-0}"
    if grep -q '^scenario-synth-a_1\.1_all\.deb 200 sent=[0-9]* complete=yes$' "$OUT/pkx-mirror.log" 2>/dev/null; then
        observe phase "$1" path-present pkx:mirror:deb-complete=yes
    else
        observe phase "$1" path-present pkx:mirror:deb-complete=no
    fi
    mf_b=$(sed -n 's/^scenario-synth-a_1\.1_all\.deb 200 sent=\([0-9]*\) .*/\1/p' "$OUT/pkx-mirror.log" 2>/dev/null |
        sort -n | tail -n 1)
    mf_b=${mf_b:-0}
    for mf_m in 1 4 16 32; do
        if [ "$mf_b" -le "$((mf_m * 1048576))" ]; then
            observe phase "$1" path-present "pkx:mirror:deb-sent<=$mf_m"
            return 0
        fi
    done
    observe phase "$1" path-present "pkx:mirror:deb-sent>32"
}

# pkx_dpkg_facts <phase>: dpkg now.
pkx_dpkg_facts() {
    pkg=$(conf TARGET_PACKAGE)
    if [ -z "$(dpkg --audit 2>&1 | tee "$OUT/pkx-dpkg-audit-$1.txt")" ]; then
        observe phase "$1" path-present pkx:dpkg-audit:clean
    else
        observe phase "$1" path-present pkx:dpkg-audit:not-clean
    fi
    if [ -z "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
        observe phase "$1" path-present pkx:dpkg-updates:empty
    else
        observe phase "$1" path-present pkx:dpkg-updates:not-empty
    fi
    st=$(dpkg-query -W -f '${Status}' "$pkg" 2>/dev/null | tr ' ' '-' || true)
    observe phase "$1" path-present "pkx:dpkg-status:${st:-none}"
    if pgrep -x 'apt|apt-get|dpkg' > "$OUT/pkx-pm-proc-$1.txt" 2>&1; then
        observe phase "$1" path-present pkx:pm-proc:running
    else
        observe phase "$1" path-present pkx:pm-proc:none
    fi
}

# pkx-boot (after the after-reboot of a case with NEEDS_REBOOT=yes).
phase_pkx_boot() {
    pb=after_pkx_boot$SUF
    pkx_dpkg_facts "$pb"
    if [ -e /run/scenario-synth-a.postinst-started ]; then
        observe phase "$pb" path-present pkx:boot:postinst-started=present
    else
        observe phase "$pb" path-present pkx:boot:postinst-started=absent
    fi
    tail -n 60 /var/log/dpkg.log > "$OUT/pkx-dpkg-log-tail-boot.txt" 2>/dev/null || true
    record_phase "$pb" "$(plan_state)"
}

# pkx-arm (after approve, while paused).
phase_pkx_arm() {
    pkx_c=$(pkx_check)
    rm -rf "$PKX_DIR"
    install -d -m 0700 "$PKX_DIR"
    exec_audit_lines > "$PKX_DIR/audit-start"
    case $pkx_c in
        unsigned) pkx_unsigned_switch ;;
        hold)
            apt-mark hold "$(conf TARGET_PACKAGE)" > "$OUT/pkx-apt-mark.txt" 2>&1 ||
                infra "apt-mark hold failed"
            if apt-mark showhold | grep -qx "$(conf TARGET_PACKAGE)"; then
                observe phase "after_pkx_arm$SUF" path-present pkx:hold:set
            else
                observe phase "after_pkx_arm$SUF" path-present pkx:hold:not-set
            fi
            ;;
        unit-links) pkx_links_facts "after_pkx_arm$SUF" ;;
        conffile) pkx_conffile_facts "after_pkx_arm$SUF" ;;
        lock | kill | slow-mirror | cancel-dpkg | idle) ;;
    esac
    command -v busctl > /dev/null 2>&1 || blocked "the image has no busctl"
    sb=""
    command -v stdbuf > /dev/null 2>&1 && sb="stdbuf -oL"
    systemctl reset-failed "$PKX_MON.service" > /dev/null 2>&1 || true
    # shellcheck disable=SC2086
    systemd-run --quiet --unit="$PKX_MON" --collect \
        -p StandardOutput="file:$PKX_DIR/bus.json" -p StandardError="file:$PKX_DIR/bus.err" \
        $sb busctl --system monitor --json=short ||
        infra "cannot start the bus monitor"
    sleep 2
    systemctl is-active --quiet "$PKX_MON.service" || infra "the bus monitor did not stay up ($(head -c 200 "$PKX_DIR/bus.err" 2>/dev/null))"
    observe phase "after_pkx_arm$SUF" path-present pkx:monitor:started
    if [ "$pkx_c" = lock ]; then
        h=$(conf_opt PKX_LOCK_HOLD)
        h=${h:-240}
        case $h in '' | *[!0-9]*) infra "PKX_LOCK_HOLD is not a number of seconds: $h" ;; esac
        systemctl reset-failed "$PKX_LOCK_UNIT.service" > /dev/null 2>&1 || true
        systemd-run --quiet --unit="$PKX_LOCK_UNIT" --collect \
            -p StandardError="file:$PKX_DIR/lock.err" \
            python3 -I "$LIB/pk_apply_lock.py" /var/log/pezate-exec/audit.jsonl \
            "$(cat "$PKX_DIR/audit-start")" "$h" "$PKX_DIR/lock.txt" ||
            infra "cannot start the lock holder"
        observe phase "after_pkx_arm$SUF" path-present pkx:lock:holder-started
    fi
    case $pkx_c in
        kill) pkx_start_fault kill ;;
        cancel-dpkg) pkx_start_fault watch ;;
        slow-mirror) pkx_slow_mirror_arm ;;
        idle) pkx_idle_arm ;;
    esac
    observe phase "after_pkx_arm$SUF" path-present "pkx-arm:$pkx_c"
    record_phase "after_pkx_arm$SUF" "$(plan_state)"
}

# pkx-facts (after run).
phase_pkx_facts() {
    pkx_c=$(pkx_check)
    pkx_ph=after_pkx_facts$SUF
    [ -f "$PKX_DIR/audit-start" ] || infra "pkx-facts: pkx-arm did not run"
    pkx_settle_wait
    case $pkx_c in
        kill | cancel-dpkg | slow-mirror | idle) pkx_fault_facts "$pkx_ph" ;;
    esac
    [ "$pkx_c" != slow-mirror ] || pkx_mirror_facts "$pkx_ph"
    if [ "$pkx_c" = lock ]; then
        h=$(conf_opt PKX_LOCK_HOLD)
        h=${h:-240}
        w=0
        while systemctl is-active --quiet "$PKX_LOCK_UNIT.service" && [ "$w" -lt "$((h + 120))" ]; do
            sleep 5
            w=$((w + 5))
        done
        if systemctl is-active --quiet "$PKX_LOCK_UNIT.service"; then
            observe phase "$pkx_ph" path-present pkx:lock:holder-still-running
            systemctl stop "$PKX_LOCK_UNIT.service" > /dev/null 2>&1 || true
        else
            observe phase "$pkx_ph" path-present pkx:lock:holder-ended
        fi
        cp "$PKX_DIR/lock.txt" "$OUT/pkx-lock.txt" 2>/dev/null || true
        cp "$PKX_DIR/lock.err" "$OUT/pkx-lock.err" 2>/dev/null || true
        while IFS= read -r l; do
            case $l in
                *[!a-z0-9=_.\<\>-]*) observe phase "$pkx_ph" path-present "pkx:lock:bad-line" ;;
                ?*=?*) observe phase "$pkx_ph" path-present "pkx:lock:$l" ;;
            esac
        done < "$OUT/pkx-lock.txt"
    fi
    # Let PackageKit go idle before the monitor stops.
    sleep 5
    systemctl kill -s INT "$PKX_MON.service" > /dev/null 2>&1 || true
    sleep 2
    systemctl stop "$PKX_MON.service" > /dev/null 2>&1 || true
    cp "$PKX_DIR/bus.err" "$OUT/pkx-bus.err" 2>/dev/null || true
    python3 -I "$LIB/pk_apply_facts.py" bus "$PKX_DIR/bus.json" "$OUT/pkx-bus.jsonl" \
        "$OUT/pkx-bus-errors.txt" > "$OUT/pkx-bus-marks.txt" ||
        infra "cannot read the bus monitor's output"
    python3 -I "$LIB/pk_apply_facts.py" audit /var/log/pezate-exec/audit.jsonl \
        "$(cat "$PKX_DIR/audit-start")" > "$OUT/pkx-audit-marks.txt" ||
        infra "cannot read the executor's audit log"
    pezate status "$PLAN_ID" > "$OUT/pkx-status.txt" 2>&1 || true
    pezate status "$PLAN_ID" --json > "$OUT/pkx-status.json" 2> "$OUT/pkx-status-json.err" || true
    python3 -I "$LIB/pk_apply_facts.py" status "$OUT/pkx-status.txt" "$OUT/pkx-status.json" \
        > "$OUT/pkx-status-marks.txt" || infra "cannot read pezate status"
    cat "$OUT/pkx-bus-marks.txt" "$OUT/pkx-audit-marks.txt" "$OUT/pkx-status-marks.txt" | while IFS= read -r m; do
        [ -z "$m" ] || observe phase "$pkx_ph" path-present "$m"
    done
    journalctl -u packagekit.service -b --no-pager -o short-iso-precise \
        > "$OUT/pkx-packagekit-journal.txt" 2>&1 || true

    pkg=$(conf TARGET_PACKAGE)
    if [ -z "$(dpkg --audit 2>&1 | tee "$OUT/pkx-dpkg-audit.txt")" ]; then
        observe phase "$pkx_ph" path-present pkx:dpkg-audit:clean
    else
        observe phase "$pkx_ph" path-present pkx:dpkg-audit:not-clean
    fi
    if [ -z "$(ls -A /var/lib/dpkg/updates 2>/dev/null)" ]; then
        observe phase "$pkx_ph" path-present pkx:dpkg-updates:empty
    else
        observe phase "$pkx_ph" path-present pkx:dpkg-updates:not-empty
    fi
    st=$(dpkg-query -W -f '${Status}' "$pkg" 2>/dev/null | tr ' ' '-' || true)
    observe phase "$pkx_ph" path-present "pkx:dpkg-status:${st:-none}"
    if pgrep -x 'apt|apt-get|dpkg' > "$OUT/pkx-pm-proc.txt" 2>&1; then
        observe phase "$pkx_ph" path-present pkx:pm-proc:running
    else
        observe phase "$pkx_ph" path-present pkx:pm-proc:none
    fi
    if apt-mark showhold | grep -qx "$pkg"; then
        observe phase "$pkx_ph" path-present pkx:hold:held
    else
        observe phase "$pkx_ph" path-present pkx:hold:not-held
    fi
    case $pkx_c in
        unit-links) pkx_links_facts "$pkx_ph" ;;
        conffile)
            pkx_conffile_facts "$pkx_ph"
            grep ' conffile ' /var/log/dpkg.log > "$OUT/pkx-dpkg-log-conffile.txt" 2>/dev/null || true
            for f in edited untouched; do
                d=$(sed -n "s|.* conffile $PKX_CONF_DIR/$f.conf \([a-z]*\)\$|\1|p" \
                    "$OUT/pkx-dpkg-log-conffile.txt" | tail -n 1)
                observe phase "$pkx_ph" path-present "pkx:dpkg-log:$f=${d:-none}"
            done
            ;;
    esac
    tail -n 60 /var/log/dpkg.log > "$OUT/pkx-dpkg-log-tail.txt" 2>/dev/null || true
    record_phase "$pkx_ph" "$(plan_state)"
}
