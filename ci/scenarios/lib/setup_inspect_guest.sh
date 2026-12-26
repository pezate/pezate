# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs and $OUT, $LIB).
#
# setup-inspect (k44, after prepare with CONFIG_APPLY=skip): the
# inspector of the first-time setup, /usr/libexec/pezate/pezate-setup-
# inspect, run against the real host. It is started the way
# pezate-setup-root starts it (crate pezate-setup-root, real.rs): by
# root, through pezate-setup-lower inspect, as the user pezate-setup
# with no supplementary group, the environment PATH only, working
# directory /, stdin and stderr /dev/null and stdout a pipe; the helper
# checks the ids, calls setsid and PR_SET_NO_NEW_PRIVS and executes the
# inspector. lib/setup_inspect_drive.py does the spawning and reads the
# one JSON document (pezate-setup-facts/1, crate pezate-setup-inspect,
# lib.rs). If the installed package has no inspector yet, the phase
# stops as infra (inspector-missing), not as a failure. A step of the
# test itself that cannot be made (a bind mount, dpkg's locks while apt
# runs, the listener's port taken) stops as infra too.
#
# Rounds:
#   normal, normal-direct   a synthetic TCP listener (127.0.0.1:47044),
#     a UDP socket (127.0.0.1:47045) and a synthetic unit
#     pzt-k44-unit.service in /etc/systemd/system/pzt-k44.target.wants
#     (a link to a path that does not exist; no daemon-reload). Through
#     the helper, then the inspector run directly as pezate-setup.
#   fifo-fstab, fifo-fstab-open   a FIFO (mode 0644, in /run) bind-mounted
#     over /etc/fstab, with no writer, then held open for reading and
#     writing by a root process (a read would never end); 20 s limit;
#     unmounted after each run.
#   caps   1100 more links in /etc/systemd/system/pzt-k44-caps.target.wants
#     (the inspector keeps at most 1000 unit names), one name pezate
#     refuses (pezate-k44-refused.service, the prefix pezate), one name
#     of no unit type (pzt-k44-bad.notatype), and a .wants directory that
#     only root can read (pzt-k44-closed.target.wants, 0700). Compared
#     with the normal run.
#   args, tty-lower, tty-direct, stdout-file   an argument (direct, the
#     helper passes none); stdout the follower end of a pseudo-terminal,
#     through the helper and directly; stdout a regular file (only a
#     terminal is refused).
#   dpkg-too-large, dpkg-bad-field, dpkg-fifo   a file bind-mounted over
#     /var/lib/dpkg/status for one run, while this phase holds dpkg's
#     own locks (lock-frontend and lock, fcntl): a sparse file of
#     64 MiB + 1 byte (over pezate-pkgdb's MAX_INPUT), a copy of the real
#     file with a first line without a colon (bad_line), a FIFO.
#
# Markers in after_setup_inspect (<run> one of the runs above):
#   pkg:inspect:mode=<owner>:<group>:<octal>, pkg:inspect:no-setid |
#   pkg:inspect:setid, pkg:inspect:owned-by=<package>
#   user:exists
#   From the driver's run: <run>:finished | <run>:timed-out,
#   <run>:rc=<n> | <run>:rc=timeout | <run>:rc=signal-<n>,
#   <run>:out-bytes=<n>, <run>:spawn-failed (and <run>:spawn-error=<type>)
#   <run>:setup-procs-after=<n>   pezate-setup processes after the run
#   From the driver's facts (runs that exited 0):
#   <run>:json=one-document | json=empty | json=bad | json=not-object,
#   <run>:one-line | not-one-line, <run>:size-ok | size-over,
#   <run>:has-escape, <run>:shape-ok | <run>:shape-bad=<parts>,
#   <run>:schema=<value>, <run>:os:id=<v>, os:version_id=<v>,
#   os:version_codename=<v>, <run>:os:matches-os-release |
#   os:differs-from-os-release, <run>:apt=<b>, <run>:dnf=<b>,
#   <run>:packages=<n>, <run>:packages=some | none,
#   <run>:packages:subset-of-dpkg | packages:not-in-dpkg=<n> (each pair
#   is an installed package and version of dpkg-query),
#   <run>:packages:dpkg-installed=<n>, <run>:units=<n>, units=some | none,
#   <run>:unit-listed:<name> | unit-missing:<name>,
#   <run>:units:all-in-wants-dirs | units:not-in-wants-dirs=<n>,
#   <run>:snapper:matches-dir | differs-from-dir | no-dir,
#   <run>:snapper_configs=<n>, <run>:listening=<n>,
#   <run>:listen:<tcp|udp>:<port> | listen-missing:<tcp|udp>:<port>,
#   <run>:root-fs=<type>/<subvolume>, <run>:root-fs:type-matches |
#   type-differs (findmnt), <run>:fstab=<root_entry>/<root_type>,
#   <run>:swap=<w>, <run>:tool:<name>=<b>,
#   <run>:count:<dropped|refused|over_limit|unread_entries>.<key>=<n>,
#   <run>:unread=<word> (each) | <run>:unread=none,
#   <run>:no-address | <run>:address-found=<n> (no local address of
#   /proc/net/{tcp,tcp6,udp,udp6}, as hex or text, in the output),
#   <run>:no-hostname | hostname-found | hostname-not-checked (the host
#   name is also a value the output may hold)
#   <run>:no-output   stdout was empty (the refusals)
#   listener:ready, wants:synthetic-made
#   <run>:bind-made (fifo-fstab, fifo-fstab-open), fifo:fstab-restored |
#   fifo:fstab-not-restored, fifo-fstab-open:writer-held
#   caps:units-kept=<n>, caps:over-limit-units=<n>,
#   caps:over-limit-units=expected | caps:over-limit-units-want=<n>,
#   caps:refused-delta=<n>, caps:dropped-delta=<n>,
#   caps:unread-entries-delta=<n>, caps:refused-name-listed | not-listed,
#   caps:bad-name-listed | not-listed, caps:units-sorted-unique,
#   caps:removed
#   dpkg-<v>:lock-held, dpkg-<v>:restored | dpkg-<v>:not-restored (the real file's hash as
#   before and nothing mounted on it), dpkg:query-ok after the rounds
#   setup-inspect:done
# Raw outputs: setup-inspect-<run>.out (the inspector's stdout),
# setup-inspect-<run>.marks, setup-inspect-dpkg-list.txt.

SI_PHASE=after_setup_inspect
SI_INSPECT=/usr/libexec/pezate/pezate-setup-inspect
SI_LOWER=/usr/libexec/pezate/pezate-setup-lower
SI_USER=pezate-setup
SI_DRIVE=$LIB/setup_inspect_drive.py
SI_RUN=/run/pzt-k44
SI_WANTS=/etc/systemd/system/pzt-k44.target.wants
SI_CAPS=/etc/systemd/system/pzt-k44-caps.target.wants
SI_CLOSED=/etc/systemd/system/pzt-k44-closed.target.wants
SI_UNIT=pzt-k44-unit.service
SI_REFUSED=pezate-k44-refused.service
SI_BAD=pzt-k44-bad.notatype
SI_CAPS_N=1100
SI_TCP=47044
SI_UDP=47045
SI_STATUS=/var/lib/dpkg/status
SI_LISTEN_PID=""
SI_LOCK_PID=""
SI_WRITER_PID=""

si_mark() { observe phase "$SI_PHASE" path-present "$1"; }
si_marks() {
    while read -r k; do
        [ -z "$k" ] || si_mark "$k"
    done < "$1"
}
si_clean() { printf '%s' "$1" | tr -c 'A-Za-z0-9._,:/=+@-' '_'; }

# Whether something is mounted on the file $1.
si_mounted() { findmnt -n --mountpoint "$1" > /dev/null 2>&1; }

si_kill() {
    [ -n "$1" ] || return 0
    kill "$1" 2> /dev/null || true
    wait "$1" 2> /dev/null || true
}

si_cleanup() {
    while si_mounted /etc/fstab; do umount /etc/fstab 2> /dev/null || break; done
    while si_mounted "$SI_STATUS"; do umount "$SI_STATUS" 2> /dev/null || break; done
    si_kill "$SI_WRITER_PID"
    si_kill "$SI_LOCK_PID"
    si_kill "$SI_LISTEN_PID"
    SI_WRITER_PID=""
    SI_LOCK_PID=""
    SI_LISTEN_PID=""
    rm -rf -- "$SI_WANTS" "$SI_CAPS" "$SI_CLOSED" "$SI_RUN"
}

si_procs() { pgrep -u "$SI_USER" 2> /dev/null | wc -l; }

# si_run <run> <lower|direct> [driver options]: one start, its markers.
si_run() {
    r=$1
    shift
    python3 -I "$SI_DRIVE" run "$OUT" "$r" "$@" > "$OUT/setup-inspect-$r.marks" ||
        infra "the inspector driver failed in $r"
    si_marks "$OUT/setup-inspect-$r.marks"
    # A run past its limit was killed by the driver; give the kernel a
    # moment before counting.
    sleep 0.2
    si_mark "$r:setup-procs-after=$(si_procs)"
}

# si_facts <run> [driver facts options]: only for a run that exited 0.
si_facts() {
    r=$1
    shift
    f=$OUT/setup-inspect-$r.out
    if [ ! -s "$f" ]; then
        si_mark "$r:no-output"
        return 0
    fi
    grep -qx "$r:rc=0" "$OUT/setup-inspect-$r.marks" || return 0
    python3 -I "$SI_DRIVE" facts "$r" "$f" "$@" > "$OUT/setup-inspect-$r.facts" ||
        infra "the facts reader failed in $r"
    si_marks "$OUT/setup-inspect-$r.facts"
}

si_wait_ready() {
    i=0
    while [ "$i" -lt 100 ] && [ ! -s "$1" ]; do
        sleep 0.1
        i=$((i + 1))
    done
    [ -s "$1" ] && [ "$(head -n 1 "$1")" = ready ]
}

si_packaging() {
    [ -e "$SI_INSPECT" ] ||
        infra "inspector-missing: $SI_INSPECT is not in the installed pezate package"
    [ -x "$SI_LOWER" ] || failed "pezate-setup-lower is not installed"
    getent passwd "$SI_USER" > /dev/null || failed "the user pezate-setup does not exist"
    si_mark user:exists
    si_mark "pkg:inspect:mode=$(stat -c '%U:%G:%a' -- "$SI_INSPECT")"
    if [ -u "$SI_INSPECT" ] || [ -g "$SI_INSPECT" ]; then
        si_mark pkg:inspect:setid
    else
        si_mark pkg:inspect:no-setid
    fi
    o=$(dpkg-query -S "$SI_INSPECT" 2> /dev/null | cut -d: -f1 | head -n 1)
    si_mark "pkg:inspect:owned-by=$(si_clean "${o:-none}")"
}

# The facts options that compare with this host.
si_host_opts() {
    cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 > "$SI_RUN/addresses.txt" 2> /dev/null || true
    dpkg-query -W -f '${Package} ${Version} ${db:Status-Status}\n' 2> /dev/null |
        awk '$3 == "installed" { print $1, $2 }' > "$OUT/setup-inspect-dpkg-list.txt" || true
    SI_FSTYPE=$(findmnt -n -o FSTYPE / 2> /dev/null | head -n 1 || true)
    SI_HOST=$(hostname 2> /dev/null || true)
}

si_normal() {
    python3 -I "$SI_DRIVE" listen "$SI_RUN/listen.ready" "$SI_TCP" "$SI_UDP" 900 \
        < /dev/null > /dev/null 2>&1 &
    SI_LISTEN_PID=$!
    si_wait_ready "$SI_RUN/listen.ready" || infra "cannot start the synthetic listener on $SI_TCP"
    si_mark listener:ready
    mkdir -p "$SI_WANTS"
    ln -sfn /nonexistent/pzt-k44 "$SI_WANTS/$SI_UNIT" || infra "cannot make the synthetic .wants entry"
    si_mark wants:synthetic-made
    si_host_opts
    for r in normal normal-direct; do
        via=lower
        [ "$r" = normal ] || via=direct
        si_run "$r" "$via"
        si_facts "$r" --root / --os-release /etc/os-release \
            --dpkg-list "$OUT/setup-inspect-dpkg-list.txt" \
            --root-fs-type "${SI_FSTYPE:-none}" \
            --port "tcp:$SI_TCP" --port "udp:$SI_UDP" --unit "$SI_UNIT" \
            --hostname "${SI_HOST:-localhost}" --addresses "$SI_RUN/addresses.txt"
    done
}

si_refusals() {
    si_run args direct --arg x
    si_run tty-lower lower --stdout pty
    si_run tty-direct direct --stdout pty
    for r in args tty-lower tty-direct; do
        [ -s "$OUT/setup-inspect-$r.out" ] || si_mark "$r:no-output"
    done
    si_run stdout-file lower --stdout file
    si_facts stdout-file
}

si_fifo() {
    h0=$(sha256sum < /etc/fstab | cut -c1-64)
    mkfifo -m 0644 "$SI_RUN/fstab.fifo" || infra "cannot make the FIFO"
    for r in fifo-fstab fifo-fstab-open; do
        mount --bind "$SI_RUN/fstab.fifo" /etc/fstab 2> "$OUT/setup-inspect-$r.mount" ||
            infra "cannot bind-mount a FIFO over /etc/fstab"
        si_mark "$r:bind-made"
        if [ "$r" = fifo-fstab-open ]; then
            # Open for reading and writing: does not wait for a peer
            # (fifo(7)), and keeps a writer while the inspector runs.
            sh -c 'exec 3<> "$1"; exec sleep 120' sh "$SI_RUN/fstab.fifo" < /dev/null > /dev/null 2>&1 &
            SI_WRITER_PID=$!
            sleep 0.5
            if kill -0 "$SI_WRITER_PID" 2> /dev/null; then si_mark "$r:writer-held"; fi
        fi
        si_run "$r" lower --timeout 20
        umount /etc/fstab || infra "cannot unmount the FIFO from /etc/fstab"
        si_kill "$SI_WRITER_PID"
        SI_WRITER_PID=""
        si_facts "$r"
    done
    if ! si_mounted /etc/fstab && [ "$(sha256sum < /etc/fstab | cut -c1-64)" = "$h0" ]; then
        si_mark fifo:fstab-restored
    else
        si_mark fifo:fstab-not-restored
    fi
}

si_caps() {
    mkdir -p "$SI_CAPS" "$SI_CLOSED"
    python3 -I -c '
import os, sys
d, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    os.symlink("/nonexistent/pzt-k44", os.path.join(d, "pzt-k44-cap-%04d.service" % i))
' "$SI_CAPS" "$SI_CAPS_N" || infra "cannot make the synthetic .wants entries"
    ln -s /nonexistent/pzt-k44 "$SI_CAPS/$SI_REFUSED"
    ln -s /nonexistent/pzt-k44 "$SI_CAPS/$SI_BAD"
    ln -s /nonexistent/pzt-k44 "$SI_CLOSED/pzt-k44-closed.service"
    chmod 0700 "$SI_CLOSED"
    si_run caps lower
    si_facts caps
    if grep -qx 'normal:rc=0' "$OUT/setup-inspect-normal.marks" &&
        grep -qx 'caps:rc=0' "$OUT/setup-inspect-caps.marks"; then
        python3 -I "$SI_DRIVE" caps "$OUT/setup-inspect-normal.out" "$OUT/setup-inspect-caps.out" \
            "$SI_CAPS_N" "$SI_REFUSED" "$SI_BAD" > "$OUT/setup-inspect-caps.cmp" ||
            infra "the caps comparison failed"
        si_marks "$OUT/setup-inspect-caps.cmp"
    fi
    rm -rf -- "$SI_CAPS" "$SI_CLOSED"
    [ -e "$SI_CAPS" ] || [ -e "$SI_CLOSED" ] || si_mark caps:removed
}

# si_dpkg <variant> <file put over the status file>
si_dpkg() {
    v=$1
    src=$2
    r=dpkg-$v
    h0=$(sha256sum < "$SI_STATUS" | cut -c1-64)
    rm -f -- "$SI_RUN/lock.ready"
    python3 -I "$SI_DRIVE" hold-dpkg-lock "$SI_RUN/lock.ready" 300 < /dev/null > /dev/null 2>&1 &
    SI_LOCK_PID=$!
    i=0
    while [ "$i" -lt 1300 ] && [ ! -s "$SI_RUN/lock.ready" ]; do
        sleep 0.1
        i=$((i + 1))
    done
    [ "$(head -n 1 "$SI_RUN/lock.ready" 2> /dev/null)" = ready ] ||
        infra "cannot take the dpkg locks for $r (apt or dpkg busy)"
    si_mark "$r:lock-held"
    mount --bind "$src" "$SI_STATUS" 2> "$OUT/setup-inspect-$r.mount" ||
        infra "cannot bind-mount a file over $SI_STATUS for $r"
    si_run "$r" lower --timeout 60
    umount "$SI_STATUS" || infra "cannot unmount the copy over $SI_STATUS"
    si_kill "$SI_LOCK_PID"
    SI_LOCK_PID=""
    si_facts "$r"
    if ! si_mounted "$SI_STATUS" && [ "$(sha256sum < "$SI_STATUS" | cut -c1-64)" = "$h0" ]; then
        si_mark "$r:restored"
    else
        si_mark "$r:not-restored"
    fi
}

si_dpkg_rounds() {
    : > "$SI_RUN/status.large"
    truncate -s $((64 * 1024 * 1024 + 1)) "$SI_RUN/status.large" || infra "cannot make the large status file"
    { printf 'pzt-k44 a line without a colon\n'; cat "$SI_STATUS"; } > "$SI_RUN/status.bad" ||
        infra "cannot make the malformed status file"
    mkfifo -m 0644 "$SI_RUN/status.fifo" || infra "cannot make the status FIFO"
    chmod 0644 "$SI_RUN/status.large" "$SI_RUN/status.bad"
    si_dpkg too-large "$SI_RUN/status.large"
    si_dpkg bad-field "$SI_RUN/status.bad"
    si_dpkg fifo "$SI_RUN/status.fifo"
    if dpkg-query -W dpkg > /dev/null 2>&1; then si_mark dpkg:query-ok; fi
}

phase_setup_inspect() {
    observe phase "$SI_PHASE" state checked
    command -v findmnt > /dev/null 2>&1 || blocked "no findmnt in the image"
    si_packaging
    trap 'si_cleanup' EXIT
    rm -rf -- "$SI_RUN"
    install -d -o root -g root -m 0755 "$SI_RUN" || infra "cannot make $SI_RUN"

    si_normal
    si_refusals
    si_fifo
    si_caps
    si_dpkg_rounds

    si_cleanup
    trap - EXIT
    si_mark setup-inspect:done
    copy_logs
}
