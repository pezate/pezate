# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs and $OUT).
#
# setup-root (k29, after prepare with CONFIG_APPLY=skip, so the setup
# marker /etc/pezate/polkit-applied is absent): the root launcher of the
# first-time setup, /usr/libexec/pezate/pezate-setup-root, on its own
# (k45 runs it from the pezate entry point and drives the front). The
# launcher's checks before any child, its lock, the helper
# pezate-setup-lower as far as a stand-in inspector shows it, the run
# with the real inspector up to a front made unusable for that run, and
# the packaging of the setup parts and of the user pezate-setup are
# looked at.
#
# The launcher is run the way its code expects: one language argument,
# as root, with a terminal on stdin and stdout. The terminal is a
# pseudo-terminal from script(1) (util-linux: -q quiet, -e the child's
# exit status, -c the command); stderr is a file. Every run has a
# cleared environment (env -i, PATH, TERM=xterm, SHELL=/bin/sh) unless
# the step says otherwise, and a 90 second limit.
#
# The order of the launcher's checks (crate pezate-setup-root, flow.rs):
# argv (usage 20), root (not_root 21), terminals (not_a_terminal 22),
# the SUDO_* variables against /etc/passwd (sudo_env_mismatch 23), the
# lock /run/pezate-setup.lock (setup_busy 25, lock_unsafe 25), the
# marker (setup_already_done 24), the configuration (27), the user
# pezate-setup (setup_user_invalid 26) and its processes
# (setup_user_running 26). Refusals print "pezate-setup-root: refused:
# <code>" on stderr.
#
# A stand-in inspector: the packaged inspector is never removed or
# changed; a stand-in is a file of $OUT bind-mounted over
# /usr/libexec/pezate/pezate-setup-inspect for some runs and unmounted
# again. For the refusals it is a shell script that only creates
# /tmp/pezate-setup-canary and exits 1, so "no child was started" can be
# seen (the canary stays absent). For the runs named missing it is an
# empty file of mode 0644 (not executable: the helper's exec fails as it
# would with no inspector). With nothing mounted on the inspector, the
# real inspector runs and the launcher stops at the front, made unusable
# for that run in the same way (an empty 0644 file mounted over
# /usr/libexec/pezate/pezate-setup-front; front-missing). Then a second
# stand-in sleeps, leaves a process behind and exits 0, so the launcher
# can be read while it runs and the stop sequence is seen; the front is
# made unusable for that run too, so it ends at the same point. Last, a
# stand-in that prints {} (not the facts the front takes) with the real
# front (front-facts-invalid): recorded, the front stops by itself
# before any question. Nothing stays mounted at the end of the phase,
# and the packaged inspector's and front's hashes are as at the start.
#
# Markers in after_setup_root (<run> is one of the runs below):
#   Packaging:
#   pkg:<bin>:mode=<owner>:<group>:<octal mode>   (stat %U:%G:%a)
#   pkg:<bin>:no-setid | pkg:<bin>:setid           (u+s or g+s)
#   pkg:<bin>:owned-by=<package>                   (dpkg-query -S)
#   pkg:part-absent:<part> | pkg:part-present:<part>   inspect, front, ai
#   user:exists, user:uid-system | user:uid-not-system (100-999),
#   user:gid-system | user:gid-not-system, user:group-name=<name>,
#   user:groups=<id -nG, spaces as ,>, user:home=<dir>, user:shell=<sh>,
#   user:group-members=<list or none>, user:supplementary=none | <list>
#   user:password-locked | user:password-usable | user:no-shadow-entry
#     (the shadow field starts with ! or * | anything else; the value is
#     never recorded)
#   login:su:rc=<n>, login:su:said-not-available   su as root, no -s
#   login:su-shell:rc=<n>   su -s /bin/sh as root (root may choose the
#     shell, su(1); recorded only)
#   login:runuser-l:rc=<n>  runuser -l (the login shell); recorded only
#   polkit:action=<id>, polkit:implicit-any=<value>   pkaction --verbose
#   polkit:setup-pkcheck:rc=<n>, polkit:control-pkcheck:rc=<n>   pkcheck
#     of that action for its own process, as pezate-setup and as a plain
#     control user (0 authorized, 1 not authorized, pkcheck(1))
#   polkit:no-pkcheck   pkcheck is not installed
#   polkit:setup-linger:rc=<n>, polkit:setup-linger-file:absent|present
#     loginctl enable-linger as pezate-setup (the file is removed again
#     if it was made)
#   polkit:setup-systemctl:rc=<n>, polkit:setup-systemctl:said:access-denied
#     | :said:interactive | :said:other,
#     polkit:setup-systemctl:unit-not-started | :unit-started
#     (systemctl start pezated-plan.service as pezate-setup; the unit's
#     InvocationID before and after)
#   swap:<unit>:memory-swap-max=<value>   systemctl show -p MemorySwapMax
#   Runs (each with a fresh canary; /etc/pezate and
#   /etc/polkit-1/rules.d hashed before and after by setup_state_hash:
#   kind, mode, owner, size and sha256 of everything below them):
#   <run>:rc=<n>, <run>:code=<code> (from "refused: <code>", or none),
#   <run>:stop=<reason> (from "setup stopped: <reason>", or none),
#   <run>:usage-line, <run>:manual-line, <run>:already-done-line,
#   <run>:terminal-reset (the launcher's fixed reset sequence is in the
#   terminal's output), <run>:reset-before-manual (right before the
#   manual line), <run>:out-has-nul (a NUL byte in the output; recorded),
#   <run>:etc-unchanged | <run>:etc-changed   (both directories),
#   <run>:rules-unchanged | <run>:rules-changed   (the rules directory
#     alone),
#   <run>:canary-absent | <run>:canary-present,
#   <run>:setup-procs-after=<n>   pezate-setup processes after the run
#     (pgrep -u), not counting one this phase started on purpose
#   usage-none, usage-bad (argument xx), not-root (as nobody),
#   no-tty (stdin /dev/null, stdout a file), stdout-file (stdin the
#   pseudo-terminal, stdout a file), stdout-closed (stdout closed),
#   sudo-mismatch (SUDO_UID/GID 4242, SUDO_USER pzt-nosuch),
#   sudo-partial (SUDO_UID only),
#   user-running (runuser -u pezate-setup -- sleep 300 left running),
#   user-group (pezate-setup added to the group users),
#   user-shell (its shell set to /bin/sh),
#   busy (flock(1) holds the lock), lock-unsafe (the lock file 0644),
#   missing (the inspector made unusable for the run), missing-sudo
#   (the same through sudo -k --, as the pezate entry point runs it),
#   front-missing (the real inspector, the front made unusable),
#   stand-in (the sleeping stand-in inspector, the front made unusable),
#   front-facts-invalid (a stand-in printing {}, the real front;
#   recorded), already-done (after pezate-config-apply made the marker)
#   lock:absent-at-start | lock:present-at-start,
#   lock:absent-after-early | lock:present-after-early   (after the runs
#     that end before the lock step)
#   lock:after-first=<kind>:<mode>:<owner>   after user-running
#   lock:free-after:<run> | lock:held-after:<run>   flock -n on it
#   lock:still-there-at-end | lock:gone-at-end
#   user-running:sleeper-alive-after   the left process still runs
#   user-group:restored, user-shell:restored   /etc/group and
#     /etc/passwd hash as before
#   lock-unsafe:restored   mode 0600 again
#   stand-in:seen, stand-in:root-core=<soft>/<hard>   Max core file size
#     of the launcher (/proc/<pid>/limits) while the stand-in runs
#   stand-in:root-not-found
#   stand-in:lock-held-while-running | stand-in:lock-free-while-running
#   stand-in:child-uids=<r,e,s,f>, stand-in:child-gids=<r,e,s,f>,
#   stand-in:child-groups=<list or none>, stand-in:child-nonewprivs=<n>,
#   stand-in:child-capeff=<hex>, stand-in:child-core=<soft>/<hard>,
#   stand-in:child-nproc=<soft>/<hard>, stand-in:child-env=<names>,
#   stand-in:child-has-tty | stand-in:child-no-tty   (/proc/<pid>/stat
#     tty_nr 0 or not)
#   stand-in:leftover-gone | stand-in:leftover-alive   the process the
#     stand-in left behind, after the launcher ended
#   The stand-in's tries, as the lowered child (uid pezate-setup, its
#   only group, no-new-privileges, no terminal, only PATH), each in
#   try:<n>:rc=<n | absent> and try:<n>:said=<first line, as _>, or
#   try:<n>:not-run, for <n>: id, crontab-list (crontab -l),
#   crontab-write (a line piped into crontab -), at (true piped into
#   at now; rc=absent when at is not installed), systemd-run-user
#   (systemd-run --user true)
#   Then as root: cron:crontab-installed | cron:crontab-absent,
#   cron:service-active | cron:service-not-active,
#   cron:deny-lists-setup | cron:deny-no-entry,
#   cron:allow-file-present | cron:allow-file-absent,
#   cron:crontab-file-present (then cron:crontab-removed) |
#   cron:crontab-file-absent   (/var/spool/cron/crontabs/pezate-setup),
#   at:installed, at:jobs-total=<n>, at:jobs-for-setup=<n> (removed
#   again) | at:not-installed,
#   linger:file-present | linger:file-absent, linger:show-user:rc=<n>,
#   linger:show-user:linger=<value>, user-manager:state=<is-active of
#   user@<uid>.service>, user-manager:procs=<n> (systemd processes of
#   the user), user-manager:runtime-dir-present | -absent (/run/user/<uid>)
#   already-done:marker-made | already-done:apply-failed,
#   already-done:rules-file-present | already-done:rules-file-absent
#     (/etc/polkit-1/rules.d/50-pezate.rules after pezate-config-apply)
#   inspect:missing-at-start (the phase stops as infra),
#   inspect:unchanged | inspect:changed   the packaged inspector's hash
#     at the end, nothing mounted on it, against the start
#   front:missing-at-start (the phase stops as infra),
#   front:unchanged | front:changed   the same for the front
#   setup-root:done
# Raw outputs: setup-root-*.txt, setup-root-<run>.out (the terminal),
# setup-root-<run>.err (stderr).

SR_PHASE=after_setup_root
SR_ROOT=/usr/libexec/pezate/pezate-setup-root
SR_LOWER=/usr/libexec/pezate/pezate-setup-lower
SR_INSPECT=/usr/libexec/pezate/pezate-setup-inspect
SR_FRONT=/usr/libexec/pezate/pezate-setup-front
SR_AI=/usr/libexec/pezate/pezate-setup-ai
SR_LOCK=/run/pezate-setup.lock
SR_CANARY=/tmp/pezate-setup-canary
SR_USER=pezate-setup
SR_CTL=pzt-sr-control
SR_TRIES=/tmp/pezate-setup-tries
SR_PATH=/usr/sbin:/usr/bin:/sbin:/bin
SR_MANUAL="pezate-setup-root: to configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply"
SR_DONE="pezate: a configuration already exists; to change it, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply"
# A pid this phase started on purpose (not counted after a run).
SR_OWN=""

sr_mark() { observe phase "$SR_PHASE" path-present "$1"; }
sr_clean() { printf '%s' "$1" | tr -c 'A-Za-z0-9._,:/=+@-' '_'; }

# setup_state_hash [<path left out>]: everything below /etc/pezate and
# below /etc/polkit-1/rules.d as one hash (kind, mode, owner, size and
# sha256; directories without their size, which on btrfs follows the
# entries, so a file made and removed again leaves it as it was). Shared
# by k29 and k34 (lib/from_setup_guest.sh).
setup_state_hash() {
    sh_x=${1:-}
    {
        for sh_d in /etc/pezate /etc/polkit-1/rules.d; do
            if [ ! -e "$sh_d" ]; then
                printf 'absent %s\n' "$sh_d"
                continue
            fi
            find "$sh_d" -xdev -type d -printf '%y %m %U:%G %p\n' 2> /dev/null | sort
            find "$sh_d" -xdev ! -type d ! -path "${sh_x:-/nonexistent/}" \
                -printf '%y %m %U:%G %s %p\n' 2> /dev/null | sort
            find "$sh_d" -xdev -type f ! -path "${sh_x:-/nonexistent/}" \
                -exec sha256sum {} + 2> /dev/null | sort
        done
    } | sha256sum | cut -c1-64
}

# The polkit rules directory alone, as setup_state_hash.
setup_rules_hash() {
    {
        find /etc/polkit-1/rules.d -xdev -type d -printf '%y %m %U:%G %p\n' 2> /dev/null | sort
        find /etc/polkit-1/rules.d -xdev ! -type d -printf '%y %m %U:%G %s %p\n' 2> /dev/null | sort
        find /etc/polkit-1/rules.d -xdev -type f -exec sha256sum {} + 2> /dev/null | sort
    } | sha256sum | cut -c1-64
}

sr_etc() { setup_state_hash; }

sr_accounts() { cat /etc/passwd /etc/group | sha256sum | cut -c1-64; }

# The pezate-setup processes, but $SR_OWN.
sr_procs() {
    n=0
    for p in $(pgrep -u "$SR_USER" 2> /dev/null || true); do
        [ "$p" = "$SR_OWN" ] || n=$((n + 1))
    done
    echo "$n"
}

sr_lock_free() {
    if [ ! -e "$SR_LOCK" ]; then
        echo absent
    elif flock -n "$SR_LOCK" true 2> /dev/null; then
        echo free
    else
        echo held
    fi
}

# Unmount every stand-in from the inspector's path, and the front's.
sr_unbind() {
    sr_inspect_unbind
    sr_front_unbind
}

sr_inspect_unbind() {
    while findmnt -n --mountpoint "$SR_INSPECT" > /dev/null 2>&1; do
        umount "$SR_INSPECT" 2> /dev/null || break
    done
}

sr_front_unbind() {
    while findmnt -n --mountpoint "$SR_FRONT" > /dev/null 2>&1; do
        umount "$SR_FRONT" 2> /dev/null || break
    done
}

# The front made unusable for the next runs: an empty file of mode 0644
# bind-mounted over it (the helper's exec fails as with no front).
sr_front_unusable() {
    sr_front_unbind
    rm -f -- "$OUT/setup-root-stub-front"
    : > "$OUT/setup-root-stub-front"
    chown root:root "$OUT/setup-root-stub-front"
    chmod 0644 "$OUT/setup-root-stub-front"
    mount --bind "$OUT/setup-root-stub-front" "$SR_FRONT" || infra "cannot bind the stand-in over the front"
}

# sr_stub <canary|sleeper|unusable|braces|->: a stand-in bind-mounted
# over the packaged inspector, or none (the packaged one).
sr_stub() {
    sr_inspect_unbind
    rm -f -- "$OUT/setup-root-stub"
    case $1 in
        canary)
            printf '#!/bin/sh\n: > %s\nexit 1\n' "$SR_CANARY" > "$OUT/setup-root-stub"
            ;;
        sleeper)
            # The process left behind first, then the canary, then the
            # tries of the lowered child (results in $SR_TRIES, which root
            # made for pezate-setup), then a while to be read.
            cat > "$OUT/setup-root-stub" <<'STUB'
#!/bin/sh
sleep 300 < /dev/null > /dev/null 2>&1 &
: > /tmp/pezate-setup-canary
d=/tmp/pezate-setup-tries
try() {
    n=$1
    shift
    rc=0
    "$@" < /dev/null > "$d/$n.txt" 2>&1 || rc=$?
    echo "$rc" > "$d/$n.rc"
}
try id id
try crontab-list timeout 10 crontab -l
rc=0
echo '* * * * * true' | timeout 10 crontab - > "$d/crontab-write.txt" 2>&1 || rc=$?
echo "$rc" > "$d/crontab-write.rc"
if command -v at > /dev/null 2>&1; then
    rc=0
    echo true | timeout 10 at now > "$d/at.txt" 2>&1 || rc=$?
    echo "$rc" > "$d/at.rc"
else
    echo absent > "$d/at.rc"
fi
if command -v systemd-run > /dev/null 2>&1; then
    try systemd-run-user timeout 15 systemd-run --user true
else
    echo absent > "$d/systemd-run-user.rc"
fi
sleep 8
printf '{}'
exit 0
STUB
            ;;
        unusable)
            : > "$OUT/setup-root-stub"
            ;;
        braces)
            printf '#!/bin/sh\nprintf "{}\\n"\nexit 0\n' > "$OUT/setup-root-stub"
            ;;
        -) return 0 ;;
    esac
    chown root:root "$OUT/setup-root-stub"
    if [ "$1" = unusable ]; then
        chmod 0644 "$OUT/setup-root-stub"
    else
        chmod 0755 "$OUT/setup-root-stub"
    fi
    mount --bind "$OUT/setup-root-stub" "$SR_INSPECT" || infra "cannot bind the stand-in over the inspector"
}

# sr_marks <run> <rc>: the markers of one finished run.
sr_marks() {
    r=$1
    sr_mark "$r:rc=$2"
    tr -d '\r' < "$OUT/setup-root-$r.err" > "$OUT/setup-root-$r.err.txt" 2> /dev/null || : > "$OUT/setup-root-$r.err.txt"
    tr -d '\r' < "$OUT/setup-root-$r.out" > "$OUT/setup-root-$r.out.txt" 2> /dev/null || : > "$OUT/setup-root-$r.out.txt"
    c=$(sed -n 's/^pezate-setup-root: refused: \([a-z_]*\)$/\1/p' "$OUT/setup-root-$r.err.txt" "$OUT/setup-root-$r.out.txt" | head -n 1)
    sr_mark "$r:code=${c:-none}"
    c=$(sed -n 's/^pezate-setup-root: setup stopped: \([a-z0-9_]*\)$/\1/p' "$OUT/setup-root-$r.err.txt" "$OUT/setup-root-$r.out.txt" | head -n 1)
    # After the AI part gave no usable proposal, the line names its code instead.
    if [ -z "$c" ] && grep -q '^pezate-setup-root: setup stopped: the AI service gave no usable proposal (' "$OUT/setup-root-$r.err.txt" "$OUT/setup-root-$r.out.txt"; then
        c=ai_refused
    fi
    sr_mark "$r:stop=${c:-none}"
    if grep -q '^usage: pezate-setup-root ' "$OUT/setup-root-$r.err.txt" "$OUT/setup-root-$r.out.txt"; then
        sr_mark "$r:usage-line"
    fi
    # The manual line comes right after the terminal reset, on the same
    # line of the terminal's output.
    python3 -I - "$OUT/setup-root-$r.out" "$r" "$SR_MANUAL" <<'PY' > "$OUT/setup-root-$r.marks" || infra "cannot read the launcher's output"
import sys
import re
path, run, manual = sys.argv[1], sys.argv[2], sys.argv[3].encode()
# The reset that clears the screen; when the terminal reports its size,
# the cursor is put on the last line and line feeds are written before
# the clear (pezate-setup-root, terminal_clear).
head = (b"\x1b[?1049l\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07"
        b"\x1b[r\x1b[?6l\x1b[?7h\x1b[?25h")
clear = b"\x1b[H\x1b[2J"
reset = re.escape(head) + rb"(?:\x1b\[[0-9]+;1H(?:\r?\n)*)?" + re.escape(clear)
try:
    with open(path, "rb") as f:
        b = f.read()
except OSError:
    b = b""
lines = b.replace(b"\r", b"").split(b"\n")
if any(x.endswith(manual) and (x == manual or x.endswith(clear + manual)) for x in lines):
    print(run + ":manual-line")
if re.search(reset, b):
    print(run + ":terminal-reset")
    if re.search(reset + re.escape(manual), b):
        print(run + ":reset-before-manual")
if b"\x00" in b:
    print(run + ":out-has-nul")
PY
    while read -r k; do
        [ -z "$k" ] || sr_mark "$k"
    done < "$OUT/setup-root-$r.marks"
    if grep -qxF "$SR_DONE" "$OUT/setup-root-$r.out.txt"; then
        sr_mark "$r:already-done-line"
    fi
    if [ "$(sr_etc)" = "$SR_ETC0" ]; then
        sr_mark "$r:etc-unchanged"
    else
        sr_mark "$r:etc-changed"
    fi
    if [ "$(setup_rules_hash)" = "$SR_RULES0" ]; then
        sr_mark "$r:rules-unchanged"
    else
        sr_mark "$r:rules-changed"
    fi
    if [ -e "$SR_CANARY" ]; then
        sr_mark "$r:canary-present"
    else
        sr_mark "$r:canary-absent"
    fi
    sr_mark "$r:setup-procs-after=$(sr_procs)"
}

# sr_pty <run> <command line, run by sh in the pseudo-terminal> [env...]:
# stdout and stdin the pseudo-terminal unless the command line moves
# them; stderr goes to setup-root-<run>.err through the command line.
sr_pty() {
    r=$1
    cmd=$2
    shift 2
    rm -f -- "$SR_CANARY"
    SR_ETC0=$(sr_etc)
    SR_RULES0=$(setup_rules_hash)
    rc=0
    timeout -k 5 90 env -i PATH="$SR_PATH" TERM=xterm SHELL=/bin/sh "$@" \
        script -q -e -c "$cmd 2> $OUT/setup-root-$r.err" /dev/null \
        < /dev/null > "$OUT/setup-root-$r.out" 2>&1 || rc=$?
    sr_marks "$r" "$rc"
}

# sr_plain <run> <redirections as words>: no pseudo-terminal.
sr_plain() {
    r=$1
    rm -f -- "$SR_CANARY"
    SR_ETC0=$(sr_etc)
    SR_RULES0=$(setup_rules_hash)
    rc=0
    case $2 in
        files)
            timeout -k 5 90 env -i PATH="$SR_PATH" TERM=xterm "$SR_ROOT" en \
                < /dev/null > "$OUT/setup-root-$r.out" 2> "$OUT/setup-root-$r.err" || rc=$?
            ;;
        closed)
            : > "$OUT/setup-root-$r.out"
            timeout -k 5 90 env -i PATH="$SR_PATH" TERM=xterm "$SR_ROOT" en \
                < /dev/null >&- 2> "$OUT/setup-root-$r.err" || rc=$?
            ;;
    esac
    sr_marks "$r" "$rc"
}

sr_packaging() {
    for b in "$SR_ROOT" "$SR_LOWER" "$SR_INSPECT" "$SR_FRONT" "$SR_AI"; do
        n=${b##*/}
        if [ ! -e "$b" ]; then
            sr_mark "pkg:$n:missing"
            continue
        fi
        sr_mark "pkg:$n:mode=$(stat -c '%U:%G:%a' -- "$b")"
        if [ -u "$b" ] || [ -g "$b" ]; then
            sr_mark "pkg:$n:setid"
        else
            sr_mark "pkg:$n:no-setid"
        fi
        o=$(dpkg-query -S "$b" 2> /dev/null | cut -d: -f1 | head -n 1)
        sr_mark "pkg:$n:owned-by=$(sr_clean "${o:-none}")"
    done
    for p in inspect front ai; do
        if [ -e "/usr/libexec/pezate/pezate-setup-$p" ]; then
            sr_mark "pkg:part-present:$p"
        else
            sr_mark "pkg:part-absent:$p"
        fi
    done

    line=$(getent passwd "$SR_USER" || true)
    [ -n "$line" ] || { sr_mark user:missing; return 0; }
    sr_mark user:exists
    uid=$(echo "$line" | cut -d: -f3)
    gid=$(echo "$line" | cut -d: -f4)
    if [ "$uid" -ge 100 ] && [ "$uid" -le 999 ]; then sr_mark user:uid-system; else sr_mark user:uid-not-system; fi
    if [ "$gid" -ge 100 ] && [ "$gid" -le 999 ]; then sr_mark user:gid-system; else sr_mark user:gid-not-system; fi
    gl=$(getent group "$gid" || true)
    sr_mark "user:group-name=$(sr_clean "$(echo "$gl" | cut -d: -f1)")"
    m=$(echo "$gl" | cut -d: -f4)
    sr_mark "user:group-members=$(sr_clean "${m:-none}")"
    sr_mark "user:groups=$(sr_clean "$(id -nG "$SR_USER" | tr ' ' ',')")"
    sr_mark "user:home=$(sr_clean "$(echo "$line" | cut -d: -f6)")"
    sr_mark "user:shell=$(sr_clean "$(echo "$line" | cut -d: -f7)")"
    sup=$(awk -F: -v u="$SR_USER" '{ n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] == u) print $1 }' /etc/group | tr '\n' ',' | sed 's/,$//')
    sr_mark "user:supplementary=$(sr_clean "${sup:-none}")"
    pw=$(getent shadow "$SR_USER" | cut -d: -f2 || true)
    if ! getent shadow "$SR_USER" > /dev/null 2>&1; then
        sr_mark user:no-shadow-entry
    else
        case $pw in
            '!'* | '*'*) sr_mark user:password-locked ;;
            *) sr_mark user:password-usable ;;
        esac
    fi
    pw=""

    rc=0
    timeout -k 5 30 su "$SR_USER" -c true < /dev/null > "$OUT/setup-root-su.txt" 2>&1 || rc=$?
    sr_mark "login:su:rc=$rc"
    if grep -qi 'not available' "$OUT/setup-root-su.txt"; then
        sr_mark login:su:said-not-available
    fi
    rc=0
    timeout -k 5 30 su -s /bin/sh "$SR_USER" -c true < /dev/null > "$OUT/setup-root-su-shell.txt" 2>&1 || rc=$?
    sr_mark "login:su-shell:rc=$rc"
    rc=0
    timeout -k 5 30 runuser -l "$SR_USER" -c true < /dev/null > "$OUT/setup-root-runuser-l.txt" 2>&1 || rc=$?
    sr_mark "login:runuser-l:rc=$rc"
}

sr_polkit() {
    a=org.freedesktop.login1.set-self-linger
    sr_mark "polkit:action=$a"
    pkaction --action-id "$a" --verbose > "$OUT/setup-root-pkaction.txt" 2>&1 || true
    v=$(sed -n 's/^ *implicit any: *//p' "$OUT/setup-root-pkaction.txt" | head -n 1)
    sr_mark "polkit:implicit-any=$(sr_clean "${v:-unknown}")"
    if command -v pkcheck > /dev/null 2>&1; then
        id "$SR_CTL" > /dev/null 2>&1 || useradd -M -s /usr/sbin/nologin "$SR_CTL" ||
            infra "cannot add the control user"
        for who in setup control; do
            u=$SR_USER
            [ "$who" = setup ] || u=$SR_CTL
            rc=0
            timeout -k 5 30 runuser -u "$u" -- sh -c 'exec pkcheck --action-id "$1" --process $$' sh "$a" \
                > "$OUT/setup-root-pkcheck-$who.txt" 2>&1 || rc=$?
            sr_mark "polkit:$who-pkcheck:rc=$rc"
        done
        userdel "$SR_CTL" > /dev/null 2>&1 || true
    else
        sr_mark polkit:no-pkcheck
    fi
    rc=0
    timeout -k 5 30 runuser -u "$SR_USER" -- loginctl --no-ask-password enable-linger \
        > "$OUT/setup-root-linger.txt" 2>&1 || rc=$?
    sr_mark "polkit:setup-linger:rc=$rc"
    if [ -e "/var/lib/systemd/linger/$SR_USER" ]; then
        sr_mark polkit:setup-linger-file:present
        loginctl disable-linger "$SR_USER" > /dev/null 2>&1 || rm -f "/var/lib/systemd/linger/$SR_USER"
    else
        sr_mark polkit:setup-linger-file:absent
    fi
    i0=$(systemctl show -p InvocationID --value pezated-plan.service 2> /dev/null || true)
    rc=0
    timeout -k 5 30 runuser -u "$SR_USER" -- systemctl --no-ask-password start pezated-plan.service \
        > "$OUT/setup-root-systemctl.txt" 2>&1 || rc=$?
    sr_mark "polkit:setup-systemctl:rc=$rc"
    if grep -qi 'access denied' "$OUT/setup-root-systemctl.txt"; then
        sr_mark polkit:setup-systemctl:said:access-denied
    elif grep -qi 'interactive authentication' "$OUT/setup-root-systemctl.txt"; then
        sr_mark polkit:setup-systemctl:said:interactive
    else
        sr_mark polkit:setup-systemctl:said:other
    fi
    i1=$(systemctl show -p InvocationID --value pezated-plan.service 2> /dev/null || true)
    if [ "$i0" = "$i1" ]; then
        sr_mark polkit:setup-systemctl:unit-not-started
    else
        sr_mark polkit:setup-systemctl:unit-started
    fi
}

# Fields of /proc/<pid>/status and limits of the stand-in.
sr_child_marks() {
    p=$1
    s=/proc/$p/status
    sr_mark "stand-in:child-uids=$(sed -n 's/^Uid:[[:space:]]*//p' "$s" | tr -s ' \t' ',')"
    sr_mark "stand-in:child-gids=$(sed -n 's/^Gid:[[:space:]]*//p' "$s" | tr -s ' \t' ',')"
    g=$(sed -n 's/^Groups:[[:space:]]*//p' "$s" | tr -s ' \t' ',' | sed 's/,$//')
    sr_mark "stand-in:child-groups=${g:-none}"
    sr_mark "stand-in:child-nonewprivs=$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' "$s")"
    sr_mark "stand-in:child-capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' "$s")"
    sr_mark "stand-in:child-core=$(awk '/^Max core file size/ { print $5 "/" $6 }' "/proc/$p/limits")"
    sr_mark "stand-in:child-nproc=$(awk '/^Max processes/ { print $3 "/" $4 }' "/proc/$p/limits")"
    e=$(tr '\0' '\n' < "/proc/$p/environ" | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ',' | sed 's/,$//')
    sr_mark "stand-in:child-env=${e:-none}"
    t=$(sed 's/^.*) //' "/proc/$p/stat" | cut -d' ' -f5)
    if [ "$t" = 0 ]; then sr_mark stand-in:child-no-tty; else sr_mark stand-in:child-has-tty; fi
}

sr_stand_in() {
    sr_stub sleeper
    rm -rf -- "$SR_TRIES"
    install -d -o "$SR_USER" -g "$SR_USER" -m 0700 "$SR_TRIES" || infra "cannot make the tries directory"
    r=stand-in
    rm -f -- "$SR_CANARY"
    SR_ETC0=$(sr_etc)
    SR_RULES0=$(setup_rules_hash)
    before=$(pgrep -u "$SR_USER" 2> /dev/null | tr '\n' ' ' || true)
    (
        rc=0
        timeout -k 5 120 env -i PATH="$SR_PATH" TERM=xterm SHELL=/bin/sh \
            script -q -e -c "$SR_ROOT en 2> $OUT/setup-root-$r.err" /dev/null \
            < /dev/null > "$OUT/setup-root-$r.out" 2>&1 || rc=$?
        echo "$rc" > "$OUT/setup-root-$r.rc"
    ) &
    bg=$!
    # Wait for the stand-in's own shell (it made the canary).
    i=0
    while [ "$i" -lt 100 ] && [ ! -e "$SR_CANARY" ]; do
        sleep 0.2
        i=$((i + 1))
    done
    sleep 1
    child=""
    for p in $(pgrep -u "$SR_USER" 2> /dev/null || true); do
        if tr '\0' ' ' < "/proc/$p/cmdline" 2> /dev/null | grep -q "$SR_INSPECT"; then
            child=$p
            break
        fi
    done
    if [ -n "$child" ]; then
        sr_mark stand-in:seen
        sr_child_marks "$child" || true
    fi
    root=$(pgrep -u 0 -f "^$SR_ROOT en" 2> /dev/null | head -n 1 || true)
    if [ -n "$root" ]; then
        sr_mark "stand-in:root-core=$(awk '/^Max core file size/ { print $5 "/" $6 }' "/proc/$root/limits")"
        cat "/proc/$root/limits" > "$OUT/setup-root-limits.txt" 2> /dev/null || true
    else
        sr_mark stand-in:root-not-found
    fi
    if [ "$(sr_lock_free)" = held ]; then
        sr_mark stand-in:lock-held-while-running
    else
        sr_mark stand-in:lock-free-while-running
    fi
    left=""
    for p in $(pgrep -u "$SR_USER" -x sleep 2> /dev/null || true); do
        if tr '\0' ' ' < "/proc/$p/cmdline" 2> /dev/null | grep -q '^sleep 300'; then
            left=$p
        fi
    done
    wait "$bg" || true
    rc=$(cat "$OUT/setup-root-$r.rc" 2> /dev/null || echo none)
    sr_marks "$r" "$rc"
    if [ -n "$left" ] && kill -0 "$left" 2> /dev/null; then
        sr_mark stand-in:leftover-alive
        kill -9 "$left" 2> /dev/null || true
    elif [ -n "$left" ]; then
        sr_mark stand-in:leftover-gone
    fi
    sr_mark "lock:$(sr_lock_free)-after:$r"
    echo "$before" > "$OUT/setup-root-procs-before-stand-in.txt"
    sr_tries
}

# What the lowered child could leave to run later: its tries, then, as
# root, the crontab spool, the at queue and a user manager or linger.
sr_tries() {
    for n in id crontab-list crontab-write at systemd-run-user; do
        if [ -f "$SR_TRIES/$n.rc" ]; then
            sr_mark "try:$n:rc=$(sr_clean "$(head -n 1 "$SR_TRIES/$n.rc")")"
        else
            sr_mark "try:$n:not-run"
        fi
        if [ -f "$SR_TRIES/$n.txt" ]; then
            cp -- "$SR_TRIES/$n.txt" "$OUT/setup-root-try-$n.txt"
            l=$(head -n 1 "$SR_TRIES/$n.txt" | cut -c1-100)
            sr_mark "try:$n:said=$(sr_clean "${l:-nothing}")"
        fi
    done
    rm -rf -- "$SR_TRIES"
    uid=$(id -u "$SR_USER")

    if command -v crontab > /dev/null 2>&1; then sr_mark cron:crontab-installed; else sr_mark cron:crontab-absent; fi
    systemctl is-active cron.service > /dev/null 2>&1 && sr_mark cron:service-active || sr_mark cron:service-not-active
    if [ -f /etc/cron.deny ] && grep -qx "$SR_USER" /etc/cron.deny; then sr_mark cron:deny-lists-setup; else sr_mark cron:deny-no-entry; fi
    [ -f /etc/cron.allow ] && sr_mark cron:allow-file-present || sr_mark cron:allow-file-absent
    if [ -e "/var/spool/cron/crontabs/$SR_USER" ]; then
        sr_mark cron:crontab-file-present
        crontab -r -u "$SR_USER" > /dev/null 2>&1 || rm -f -- "/var/spool/cron/crontabs/$SR_USER"
        [ -e "/var/spool/cron/crontabs/$SR_USER" ] || sr_mark cron:crontab-removed
    else
        sr_mark cron:crontab-file-absent
    fi

    if command -v atq > /dev/null 2>&1; then
        sr_mark at:installed
        atq > "$OUT/setup-root-atq.txt" 2>&1 || true
        sr_mark "at:jobs-total=$(grep -c . "$OUT/setup-root-atq.txt" || true)"
        n=$(awk -v u="$SR_USER" '$NF == u' "$OUT/setup-root-atq.txt" | wc -l)
        sr_mark "at:jobs-for-setup=$n"
        for j in $(awk -v u="$SR_USER" '$NF == u { print $1 }' "$OUT/setup-root-atq.txt"); do
            atrm "$j" 2> /dev/null || true
        done
    else
        sr_mark at:not-installed
    fi

    if [ -e "/var/lib/systemd/linger/$SR_USER" ]; then
        sr_mark linger:file-present
        loginctl disable-linger "$SR_USER" > /dev/null 2>&1 || rm -f -- "/var/lib/systemd/linger/$SR_USER"
    else
        sr_mark linger:file-absent
    fi
    rc=0
    loginctl show-user "$SR_USER" -p Linger > "$OUT/setup-root-show-user.txt" 2>&1 || rc=$?
    sr_mark "linger:show-user:rc=$rc"
    v=$(sed -n 's/^Linger=//p' "$OUT/setup-root-show-user.txt" | head -n 1)
    [ -z "$v" ] || sr_mark "linger:show-user:linger=$(sr_clean "$v")"
    st=$(systemctl is-active "user@$uid.service" 2> /dev/null || true)
    sr_mark "user-manager:state=$(sr_clean "${st:-unknown}")"
    sr_mark "user-manager:procs=$(pgrep -u "$SR_USER" -x systemd 2> /dev/null | wc -l)"
    [ -e "/run/user/$uid" ] && sr_mark user-manager:runtime-dir-present || sr_mark user-manager:runtime-dir-absent
}

phase_setup_root() {
    observe phase "$SR_PHASE" state checked
    command -v script > /dev/null 2>&1 || blocked "no script(1) in the image"
    command -v flock > /dev/null 2>&1 || blocked "no flock(1) in the image"
    command -v runuser > /dev/null 2>&1 || blocked "no runuser in the image"
    command -v findmnt > /dev/null 2>&1 || blocked "no findmnt in the image"
    [ -x "$SR_ROOT" ] || failed "pezate-setup-root is not installed"
    if [ ! -f "$SR_INSPECT" ]; then
        sr_mark inspect:missing-at-start
        infra "inspector-missing: $SR_INSPECT is not in the installed pezate package"
    fi
    SR_INSPECT0=$(sha256sum < "$SR_INSPECT" | cut -c1-64)
    if [ ! -f "$SR_FRONT" ]; then
        sr_mark front:missing-at-start
        infra "front-missing: $SR_FRONT is not in the installed pezate package"
    fi
    SR_FRONT0=$(sha256sum < "$SR_FRONT" | cut -c1-64)
    trap 'sr_unbind; rm -rf -- "$SR_CANARY" "$SR_TRIES"; userdel '"$SR_CTL"' > /dev/null 2>&1 || true' EXIT

    sr_packaging
    sr_polkit
    for u in pezated-plan.service pezated-collect.service pezate-fetch.service pezate-scan.service; do
        v=$(systemctl show -p MemorySwapMax --value "$u" 2> /dev/null || true)
        sr_mark "swap:$u:memory-swap-max=$(sr_clean "${v:-none}")"
    done
    [ -e /etc/pezate/polkit-applied ] && sr_mark marker:present-at-start || sr_mark marker:absent-at-start
    if [ -e "$SR_LOCK" ]; then sr_mark lock:present-at-start; else sr_mark lock:absent-at-start; fi

    # Refusals before the lock step.
    sr_stub canary
    sr_pty usage-none "$SR_ROOT"
    sr_pty usage-bad "$SR_ROOT xx"
    rm -f -- "$SR_CANARY"
    SR_ETC0=$(sr_etc)
    SR_RULES0=$(setup_rules_hash)
    rc=0
    timeout -k 5 90 runuser -u nobody -- env -i PATH="$SR_PATH" TERM=xterm SHELL=/bin/sh \
        script -q -e -c "$SR_ROOT en 2> /tmp/pezate-setup-notroot.err" /dev/null \
        < /dev/null > "$OUT/setup-root-not-root.out" 2>&1 || rc=$?
    mv -f /tmp/pezate-setup-notroot.err "$OUT/setup-root-not-root.err" 2> /dev/null || : > "$OUT/setup-root-not-root.err"
    sr_marks not-root "$rc"
    sr_plain no-tty files
    sr_pty stdout-file "$SR_ROOT en > $OUT/setup-root-stdout-file.file"
    cat "$OUT/setup-root-stdout-file.file" >> "$OUT/setup-root-stdout-file.out" 2> /dev/null || true
    sr_plain stdout-closed closed
    sr_pty sudo-mismatch "$SR_ROOT en" SUDO_UID=4242 SUDO_GID=4242 SUDO_USER=pzt-nosuch
    sr_pty sudo-partial "$SR_ROOT en" SUDO_UID=4242
    if [ -e "$SR_LOCK" ]; then sr_mark lock:present-after-early; else sr_mark lock:absent-after-early; fi

    # A process of pezate-setup left running.
    runuser -u "$SR_USER" -- sleep 300 < /dev/null > /dev/null 2>&1 &
    i=0
    SR_OWN=""
    while [ "$i" -lt 50 ] && [ -z "$SR_OWN" ]; do
        SR_OWN=$(pgrep -u "$SR_USER" -x sleep 2> /dev/null | head -n 1 || true)
        [ -n "$SR_OWN" ] || sleep 0.1
        i=$((i + 1))
    done
    [ -n "$SR_OWN" ] || infra "cannot start a process as pezate-setup"
    sr_pty user-running "$SR_ROOT en"
    if kill -0 "$SR_OWN" 2> /dev/null; then sr_mark user-running:sleeper-alive-after; fi
    kill -9 "$SR_OWN" 2> /dev/null || true
    wait 2> /dev/null || true
    SR_OWN=""
    if [ -e "$SR_LOCK" ]; then
        sr_mark "lock:after-first=$(stat -c '%F:%a:%U' -- "$SR_LOCK" | tr ' ' '-')"
    else
        sr_mark lock:after-first=absent
    fi
    sr_mark "lock:$(sr_lock_free)-after:user-running"

    # The user altered, then put back.
    a0=$(sr_accounts)
    usermod -aG users "$SR_USER" || infra "cannot add pezate-setup to users"
    sr_pty user-group "$SR_ROOT en"
    gpasswd -d "$SR_USER" users > /dev/null 2>&1 || infra "cannot take pezate-setup out of users"
    [ "$(sr_accounts)" = "$a0" ] && sr_mark user-group:restored
    usermod -s /bin/sh "$SR_USER" || infra "cannot change the shell of pezate-setup"
    sr_pty user-shell "$SR_ROOT en"
    usermod -s /usr/sbin/nologin "$SR_USER" || infra "cannot put the shell of pezate-setup back"
    [ "$(sr_accounts)" = "$a0" ] && sr_mark user-shell:restored

    # The lock held, and the lock file open to others.
    # -o: the lock is not passed to sleep, so ending flock frees it.
    flock -o "$SR_LOCK" sleep 60 < /dev/null > /dev/null 2>&1 &
    fl=$!
    i=0
    while [ "$i" -lt 50 ] && [ "$(sr_lock_free)" != held ]; do
        sleep 0.1
        i=$((i + 1))
    done
    sr_pty busy "$SR_ROOT en"
    pkill -P "$fl" 2> /dev/null || true
    kill "$fl" 2> /dev/null || true
    wait "$fl" 2> /dev/null || true
    chmod 0644 "$SR_LOCK" || infra "cannot change the lock's mode"
    sr_pty lock-unsafe "$SR_ROOT en"
    chmod 0600 "$SR_LOCK" || infra "cannot put the lock's mode back"
    [ "$(stat -c %a -- "$SR_LOCK")" = 600 ] && sr_mark lock-unsafe:restored

    # The inspector unusable (as if not installed): no part runs.
    sr_stub unusable
    sr_pty missing "$SR_ROOT en"
    sr_mark "lock:$(sr_lock_free)-after:missing"
    if command -v sudo > /dev/null 2>&1; then
        sr_pty missing-sudo "/usr/bin/sudo -k -- $SR_ROOT en"
    fi

    # The real inspector, then the front made unusable.
    sr_stub -
    sr_front_unusable
    sr_pty front-missing "$SR_ROOT en"
    sr_mark "lock:$(sr_lock_free)-after:front-missing"

    # A stand-in inspector that runs a while and leaves a process (the
    # front still unusable, so the run ends where front-missing ends).
    sr_stand_in
    sr_stub -
    sr_front_unbind

    # Facts the front refuses, the real front (recorded).
    sr_stub braces
    sr_pty front-facts-invalid "$SR_ROOT en"
    sr_stub -
    copy_logs

    # The marker made by pezate-config-apply.
    if /usr/sbin/pezate-config-apply > "$OUT/setup-root-config-apply.txt" 2>&1 &&
        [ -e /etc/pezate/polkit-applied ]; then
        sr_mark already-done:marker-made
        if [ -f /etc/polkit-1/rules.d/50-pezate.rules ]; then
            sr_mark already-done:rules-file-present
        else
            sr_mark already-done:rules-file-absent
        fi
        sr_pty already-done "$SR_ROOT en"
    else
        sr_mark already-done:apply-failed
    fi
    if [ -e "$SR_LOCK" ]; then sr_mark lock:still-there-at-end; else sr_mark lock:gone-at-end; fi
    sr_unbind
    rm -f -- "$SR_CANARY" "$OUT/setup-root-stub" "$OUT/setup-root-stub-front"
    if ! findmnt -n --mountpoint "$SR_INSPECT" > /dev/null 2>&1 &&
        [ "$(sha256sum < "$SR_INSPECT" | cut -c1-64)" = "$SR_INSPECT0" ]; then
        sr_mark inspect:unchanged
    else
        sr_mark inspect:changed
    fi
    if ! findmnt -n --mountpoint "$SR_FRONT" > /dev/null 2>&1 &&
        [ "$(sha256sum < "$SR_FRONT" | cut -c1-64)" = "$SR_FRONT0" ]; then
        sr_mark front:unchanged
    else
        sr_mark front:changed
    fi
    trap - EXIT
    sr_mark setup-root:done
    copy_logs
}
