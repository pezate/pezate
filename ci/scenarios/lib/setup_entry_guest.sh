# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, $OUT and $LIB, and setup_state_hash,
# sr_procs, $SR_ROOT and $SR_INSPECT of lib/setup_root_guest.sh).
#
# setup-entry (k45, after prepare with CONFIG_APPLY=skip, so the done
# mark /etc/pezate/polkit-applied is absent): the entry of the
# first-time setup in /usr/bin/pezate (crate pezate-cli, setup.rs and
# main.rs; pezate(1), the setup command and EXIT STATUS): plain pezate
# and pezate setup. The mark is looked at with lstat: missing, not done;
# a regular file of root, done; any other error (EACCES when
# /etc/pezate cannot be searched), unknown. Not done and a terminal on
# stdin and stdout: the language menu (Enter is 1, three tries), the
# notice for a person, then one exec of
# /usr/bin/sudo -k -- /usr/libexec/pezate/pezate-setup-root <lang>, or
# as root the launcher itself. The launcher runs the inspector, then the
# front (crate pezate-setup-front) and the AI part (pezate-setup-ai),
# each lowered to pezate-setup. A run that reaches the front answers its
# first question, the API key, with Enter: the front ends with no_key,
# and the launcher with "setup stopped: no_key" (setup_stopped 29), the
# terminal reset and the line on configuring by hand; no AI is used.
#
# front-decline and front-send go further, as pzt-entry with plain
# pezate: Enter at the language, the password, then a key made at random
# for the run (test-key-not-real- and 32 hex digits from /dev/urandom,
# kept in a shell variable and passed to the driver in its environment,
# never on a command line or in a file), the endpoint
# https://ai.example.invalid/v1 (.invalid never resolves, RFC 6761) and
# the model pzt-test-model-1, then the protection level (the case's
# pezate.toml declares none, so the front asks it with no default; 1,
# the first choice, is Protect-0 whatever else is offered), then the
# consent screen: v (the exact
# bytes), then Enter (front-decline: the default is N, declined) or y
# (front-send: the AI part tries the name and refuses with its code).
# rootpty-decline and rootpty-send do the same as root on the same
# pseudo-terminal (no notice, no sudo). devtty-refused runs as root with
# the terminal reopened through /dev/tty (see Round 7 below).
# Around each, a netfilter rule counts every packet sent by a process
# of pezate-setup (nft, or iptables and ip6tables with the owner match),
# and another the TCP packets to port 443. At the end of the phase the
# keys are looked for in this boot's journal (journalctl -b -o export,
# every field), the audit logs (pezate's four and /var/log/audit), the
# sudo log, every file below /etc/pezate and /etc/polkit-1/rules.d,
# /tmp, /var/tmp and the results.
#
# A test user pzt-entry with a random password (in a root 0600 file in
# /run, never in the output) may run anything through sudo with its
# password (a file in /etc/sudoers.d, checked by visudo -c, that also
# sets sudo's logfile, so each command sudo runs is one new line; no
# wrapping). lib/setup_entry_drive.py runs each command, types the
# answers and the password into a pseudo-terminal, and reads the
# process tree below it every 20 ms (no auditd). /etc/pezate and
# /etc/polkit-1/rules.d are hashed around every run (setup_state_hash).
# The user, the sudoers file, the password file and the sudo log are
# removed at the end (the log copied to setup-entry-sudo.log first), and
# the netfilter rules after each run.
#
# Runs (user: pzt-entry unless root; pty unless said):
#   no marker:
#   args-socket  pezate --socket x setup; args-json  pezate --json setup;
#   args-extra  pezate setup x
#   no-tty  pezate with no terminal at all; stdout-file  stdout a file;
#   setup-no-tty  pezate setup with no terminal
#   lang-invalid  answers x, 9, 0; lang-enter  Enter, then the password;
#   lang-6  6 (Japanese), then the password; setup-enter  pezate setup,
#   Enter, the password (every run that reaches the front answers Enter
#   for the key)
#   root-plain  pezate as root, no SUDO_*; root-sudo-all  SUDO_UID,
#   SUDO_GID, SUDO_USER of pzt-entry; root-sudo-uid  only SUDO_UID;
#   root-sudo-abc  SUDO_UID=abc and the other two right
#   fd-root, fd-user, fd-user-sudo  descriptor 7 open on /etc/hostname
#   without close-on-exec: pezate as root; pezate as pzt-entry (through
#   sudo -k); sudo pezate as pzt-entry. As root the launcher inherits
#   it and refuses at its start (fds_inherited, 28, its fixed line on
#   stdout; nothing else starts); sudo closes it, so the two runs through
#   sudo go on to the front (no_key, 29) as lang-enter does.
#   facts-marker  as root, a synthetic .wants entry whose unit name holds
#   the AI part's data-block word PEZATE-UNTRUSTED-DATA in mixed case
#   (pzt-Pezate-Untrusted-Data.service, a link to /dev/null in
#   /etc/systemd/system/multi-user.target.wants, removed right after;
#   the inspector lists names found in .wants directories and opens no
#   file): the front refuses the facts before any question (facts_invalid,
#   29, its fixed line), no key question, no consent screen, no internet
#   socket
#   front-decline, front-send  (above)
#   rootpty-decline, rootpty-send  the same as root (no notice, no sudo)
#   devtty-refused  as root, stdin, stdout and stderr a new open of
#   /dev/tty: the launcher refuses it as not its controlling terminal
#   (front_failed, 28; the front does not start)
#   after pezate-config-apply made the mark:
#   done-plain  pezate on a terminal that reports no size: pezate
#   dashboard's line form (pzt-entry may not open the executor's socket,
#   so it ends as pezate status does); done-dash-root  pezate as root on
#   an 80x24 terminal: the live view, q ends it; done-setup  pezate
#   setup, the language chosen again (1; pzt-entry's home is /, so the
#   language file cannot be written: the not-saved line with
#   language_write_failed, as ~/.config cannot be made in /);
#   done-setup-home  the same as pzt-entryh, a user with its own home:
#   only ~/.config/pezate/language is written there; done-setup-no-tty
#   /etc/pezate 0750 root:root (pzt-entry cannot lstat the mark):
#   closed-plain  pezate; closed-setup  pezate setup, Enter, the password
#
# Markers in after_setup_entry (<run> one of the runs above):
#   pkg:part-present:<p> | pkg:part-absent:<p>   inspect, front, ai
#   marker:absent-at-start (else the phase stops as infra)
#   etc-pezate:at-start=<owner>:<group>:<mode>
#   user:made, sudoers:checked
#   From the driver (lib/setup_entry_drive.py):
#   <run>:rc=<n> | rc=timeout | rc=signal-<n>
#   <run>:language-menu | no-language-menu, <run>:language-prompts=<n>,
#   <run>:answers-sent=<n>, <run>:password-prompts=<n> (passwords typed)
#   <run>:notice | notice-absent | notice-partial,
#   <run>:notice-before-password, <run>:english-only-line,
#   <run>:not-a-terminal-line, <run>:no-command-line, <run>:usage-line,
#   <run>:setup-no-args-line, <run>:already-done-line (the same text from
#   pezate and from the launcher; the exit status tells which),
#   <run>:entry-code=<code | none>   "pezate: the setup did not start:"
#   <run>:root-code=<code | none>    "pezate-setup-root: refused:"
#   <run>:manual-line, <run>:terminal-reset, <run>:reset-before-manual
#   (as k29)
#   <run>:fds-inherited-line   the launcher's line on an inherited
#   descriptor; <run>:account-line=<passwd|group>:<n>:<malformed |
#   duplicate>   the launcher's line on a refused account line (k47)
#   <run>:seen:<name>   in the process tree: pezate, sudo,
#   pezate-setup-root, pezate-setup-lower, pezate-setup-inspect
#   <run>:fd7:<name>=present | absent   descriptor 7 of the first process
#   of that name seen
#   <run>:launcher-ran | launcher-not-run   (seen, or its own line)
#   <run>:sudo-ran | no-sudo   (seen, or a new sudo log line),
#   <run>:sudo-log-lines=<n>, <run>:sudo-command=<command, as _>,
#   <run>:sudo-auth-failure
#   <run>:termios=same | differs, <run>:echo-after=on | off   (the
#   pseudo-terminal's settings before and after)
#   <run>:root-stop=<reason | none>   "pezate-setup-root: setup stopped:"
#   The front: <run>:front-title, <run>:<q>-prompts=<n> for service
#   (the menu of AI services, answered 3), key, endpoint, model and
#   consent, <run>:service-menu, <run>:service-bad-lines=<n>,
#   <run>:service-before-key, <run>:change-later-line (after the model),
#   <run>:key-stars=<n> (the stars after the last key question; -1 when
#   none or the line holds anything else), <run>:key-stars-match |
#   key-stars-mismatch (with a key: as many stars as its characters),
#   <run>:no-key-line, <run>:not-sent-line,
#   <run>:facts-invalid-line,
#   <run>:front-manual-line, <run>:asking-line, <run>:ai-code=<code>,
#   <run>:level-prompts=<n>, <run>:level-range=1-<n>,
#   <run>:level-choice=<number>:<Protect-n> (each choice shown),
#   <run>:level-bad-lines=<n>, <run>:level-header, level-not-ai-line,
#   level-not-btrfs-line, level-no-snapper-line, level-invalid-line,
#   <run>:level-after-model, <run>:level-before-consent,
#   <run>:level-kept=<Protect-n>   (the line on a declared level),
#   <run>:ai-refused-sentence, <run>:ai-failed-line,
#   <run>:echo-at-key=on | off   (the terminal's ECHO when the key was
#   typed), <run>:key-shown | key-not-shown   (the key in the terminal's
#   bytes; the file has <key> in its place),
#   <run>:inet-sockets=<n>   internet sockets held by pezate-setup-*
#   processes, seen every 20 ms,
#   <run>:consent-screen, <run>:consent-endpoint=<e>, consent-host=<h>,
#   consent-model=<m>, consent-facts-header, consent-also-sent,
#   consent-system-prompt, consent-terms, consent-fact-lines=<n> (of 16),
#   <run>:exact-bytes-shown, exact-bytes-schema=<s>,
#   exact-bytes-keys=as-consent | other, exact-bytes-not-json,
#   <run>:consent-matches-exact | consent-differs-from-exact   (each
#   consent line as the front would make it from the exact bytes)
#   <run>:dash-no-size-lines=<n>, <run>:dash-keys-line,
#   <run>:alt-screen-entered, <run>:alt-screen-left,
#   <run>:exec-refused-line, <run>:not-saved-line=<code>,
#   <run>:pressed=<n>, <run>:level-what=<Protect-n>   (the description
#   under the choice line)
#   From this file:
#   <run>:etc-unchanged | <run>:etc-changed
#   <run>:home-changes=<n>, <run>:home-changed=<path below the home>
#   (done-dash-root: /root; done-setup-home: pzt-entryh's home),
#   <run>:language-file=<contents | absent>   (done-setup-home)
#   <run>:setup-procs-after=<n>   pezate-setup processes after the run
#   marker:made | marker:apply-failed, marker:kind=<stat %F:%a:%U>
#   closed:made, closed:user-cannot-stat | closed:user-can-stat,
#   closed:restored | closed:not-restored
#   <run>:net-watch=nft | iptables | none, <run>:net-packets=<n>,
#   <run>:net-tcp443-packets=<n>   (the four front runs)
#   key-canary:<run>:<place>-canary-absent | -present for journal,
#   audit-logs, sudo-log, etc, tmp, results; key-canary:<run>:journal-read
#   | journal-unread; key-canary:<run>:audit-log-dirs=<n>  (at the end)
#   setup-entry:done
# Raw outputs: setup-entry-<run>.out (the terminal), setup-entry-sudo.log,
# setup-entry-<run>.nft (the counters, with nft).

SE_PHASE=after_setup_entry
SE_USER=pzt-entry
# done-setup-home: a user with a home of its own.
SE_HUSER=pzt-entryh
SE_PW=/run/pzt-k45-password
SE_SUDOERS=/etc/sudoers.d/pzt-k45
SE_SUDOLOG=/var/log/pzt-k45-sudo.log
SE_PEZATE=/usr/bin/pezate
SE_MARK=/etc/pezate/polkit-applied
SE_MODE0=""
SE_SETUP_USER=pezate-setup
# facts-marker: a .wants entry whose name holds the data-block word.
SE_FACTS_UNIT=/etc/systemd/system/multi-user.target.wants/pzt-Pezate-Untrusted-Data.service
SE_ENDPOINT=https://ai.example.invalid/v1
SE_MODEL=pzt-test-model-1
# front-send: the AI part ends within 150 s (pezate_setup_ai::call::TOTAL).
SE_FRONT_TIMEOUT=200
SE_NFT=pzt_k45
SE_IPT=pzt-k45
SE_NET=""
# The keys of front-decline and front-send, for the check at the end.
SE_KEY=""
# "<run>=<key> ..." of the front runs, for the check at the end.
SE_KEYS=""

se_mark() { observe phase "$SE_PHASE" path-present "$1"; }

# se_home_state <dir>: every name below <dir> with its type, mode, owner
# and inode; files also with their size and modification time (a
# directory's time changes whenever a name in it does, so it is left
# out).
se_home_state() {
    find "$1" -xdev \( -type d -printf '%P|d|%m|%U|%i\n' \) -o \
        \( ! -type d -printf '%P|%y|%m|%U|%i|%s|%T@\n' \) 2> /dev/null | LC_ALL=C sort
}

# se_home_marks <run> <dir> <before file>: the names below <dir> that
# are new, gone or changed since <before file>.
se_home_marks() {
    se_home_state "$2" > "$OUT/setup-entry-$1.home-after"
    LC_ALL=C comm -3 "$3" "$OUT/setup-entry-$1.home-after" | sed 's/^[[:space:]]*//' |
        cut -d'|' -f1 | LC_ALL=C sort -u > "$OUT/setup-entry-$1.home-changed"
    se_mark "$1:home-changes=$(grep -c . "$OUT/setup-entry-$1.home-changed" || true)"
    while read -r hp; do
        [ -z "$hp" ] || se_mark "$1:home-changed=$hp"
    done < "$OUT/setup-entry-$1.home-changed"
}

# se_run <run> <driver options> -- <argv>: one run and its markers.
se_run() {
    r=$1
    shift
    h0=$(setup_state_hash)
    rc=0
    python3 -I "$LIB/setup_entry_drive.py" run "$OUT" "$r" \
        --password-file "$SE_PW" --sudo-log "$SE_SUDOLOG" "$@" \
        2> "$OUT/setup-entry-$r.driver" || rc=$?
    [ "$rc" = 0 ] || infra "the entry driver could not make the run $r (setup-entry-$r.driver)"
    while read -r k; do
        [ -z "$k" ] || se_mark "$k"
    done < "$OUT/setup-entry-$r.marks"
    if [ "$(setup_state_hash)" = "$h0" ]; then
        se_mark "$r:etc-unchanged"
    else
        se_mark "$r:etc-changed"
    fi
    # The launcher's stop sequence waits for its children; allow a moment.
    i=0
    while [ "$i" -lt 20 ] && [ "$(sr_procs)" != 0 ]; do
        sleep 0.25
        i=$((i + 1))
    done
    se_mark "$r:setup-procs-after=$(sr_procs)"
}

# se_net_start: count what pezate-setup sends, until se_net_end.
se_net_start() {
    se_net_stop
    u=$(id -u "$SE_SETUP_USER")
    if command -v nft > /dev/null 2>&1 && printf '%s\n' \
        "table inet $SE_NFT {" \
        "  chain out {" \
        "    type filter hook output priority 0; policy accept;" \
        "    meta skuid $u counter" \
        "    meta skuid $u meta l4proto tcp th dport 443 counter" \
        "  }" \
        "}" | nft -f - 2> "$OUT/setup-entry-nft.err"; then
        SE_NET=nft
        return 0
    fi
    if command -v iptables > /dev/null 2>&1 && command -v ip6tables > /dev/null 2>&1; then
        SE_NET=iptables
        for t in iptables ip6tables; do
            $t -w -I OUTPUT 1 -m owner --uid-owner "$u" -m comment --comment "$SE_IPT-all" &&
                $t -w -I OUTPUT 1 -m owner --uid-owner "$u" -p tcp --dport 443 \
                    -m comment --comment "$SE_IPT-443" || SE_NET=""
        done
        [ -z "$SE_NET" ] || return 0
        se_net_stop
    fi
    SE_NET=none
}

# se_net_count all | 443: packets counted since se_net_start.
se_net_count() {
    case $SE_NET in
        nft)
            nft list chain inet "$SE_NFT" out 2> /dev/null |
                sed -n 's/.* counter packets \([0-9]*\) .*/\1/p' |
                if [ "$1" = all ]; then sed -n 1p; else sed -n 2p; fi
            ;;
        iptables)
            for t in iptables ip6tables; do
                $t -w -L OUTPUT -v -n -x 2> /dev/null
            done | awk -v c="$SE_IPT-$1" 'index($0, "/* " c " */") { s += $1 } END { print s + 0 }'
            ;;
        *) echo none ;;
    esac
}

se_net_stop() {
    if command -v nft > /dev/null 2>&1; then
        nft delete table inet "$SE_NFT" 2> /dev/null || true
    fi
    for t in iptables ip6tables; do
        command -v "$t" > /dev/null 2>&1 || continue
        for c in all 443; do
            i=0
            while [ "$i" -lt 5 ] && $t -w -S OUTPUT 2> /dev/null | grep -q -- "$SE_IPT-$c"; do
                r=$($t -w -S OUTPUT | grep -- "$SE_IPT-$c" | head -n 1 | sed 's/^-A /-D /')
                # shellcheck disable=SC2086
                $t -w $r 2> /dev/null || break
                i=$((i + 1))
            done
        done
    done
}

se_net_end() {
    se_mark "$1:net-watch=$SE_NET"
    if [ "$SE_NET" != none ]; then
        n=$(se_net_count all)
        se_mark "$1:net-packets=${n:-unknown}"
        n=$(se_net_count 443)
        se_mark "$1:net-tcp443-packets=${n:-unknown}"
        if [ "$SE_NET" = nft ]; then
            nft list table inet "$SE_NFT" > "$OUT/setup-entry-$1.nft" 2>&1 || true
        fi
    fi
    se_net_stop
    SE_NET=""
}

# se_new_key: a key made at random for one run, in $SE_KEY.
se_new_key() {
    SE_KEY=test-key-not-real-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    case $SE_KEY in
        test-key-not-real-[0-9a-f]*) ;;
        *) infra "cannot make the key canary" ;;
    esac
    [ "${#SE_KEY}" -eq 50 ] || infra "the key canary is not 32 hex digits"
}

# se_front_run <run> <user> <devtty | -> <consent answers...>: plain
# pezate as <user> up to the consent screen and on, with a new key
# (added to $SE_KEYS). devtty: stdin, stdout and stderr a new open of
# /dev/tty (--stdio-devtty).
se_front_run() {
    fr=$1
    fu=$2
    ft=$3
    shift 3
    se_new_key
    SE_KEYS="$SE_KEYS $fr=$SE_KEY"
    for c in "$@"; do
        set -- "$@" --consent "$c"
        shift
    done
    se_net_start
    PZT_SE_KEY=$SE_KEY
    export PZT_SE_KEY
    if [ "$ft" = devtty ]; then
        set -- --stdio-devtty "$@"
    fi
    se_run "$fr" --user "$fu" --answer '' --key-env PZT_SE_KEY \
        --endpoint "$SE_ENDPOINT" --model "$SE_MODEL" --level 1 "$@" \
        --timeout "$SE_FRONT_TIMEOUT" -- "$SE_PEZATE"
    unset PZT_SE_KEY
    se_net_end "$fr"
}

# se_canary <run> <key>: where the key may be found (see the top). The
# key is passed in the environment and never written anywhere.
se_canary() {
    PZT_SE_CANARY=$2 python3 -I - "$1" "$OUT" "$SE_SUDOLOG" > "$OUT/setup-entry-canary.marks" <<'PY' ||
import os, subprocess, sys
run, out, sudo_log = sys.argv[1], sys.argv[2], sys.argv[3]
key = os.environ.pop("PZT_SE_CANARY", "").encode()
if not key.startswith(b"test-key-not-real-") or len(key) != 50:
    sys.exit(1)
AUDIT = ("/var/log/pezate-exec", "/var/lib/pezate-collect", "/var/lib/pezate",
         "/var/lib/pezate-audit", "/var/log/audit")
CHUNK = 1 << 20


def has(path):
    try:
        with open(path, "rb") as f:
            tail = b""
            while True:
                b = f.read(CHUNK)
                if not b:
                    return False
                if key in tail + b:
                    return True
                tail = b[-len(key):]
    except OSError:
        return False


def files(top):
    for d, _, names in os.walk(top):
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p


def mark(name, found):
    print("key-canary:%s:%s%s" % (run, name, "-canary-present" if found else "-canary-absent"))


p = subprocess.run(["journalctl", "-b", "-o", "export", "--no-pager"],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
print("key-canary:" + run + (":journal-read" if p.returncode == 0 and p.stdout else ":journal-unread"))
mark("journal", key in p.stdout)
dirs = [d for d in AUDIT if os.path.isdir(d)]
print("key-canary:%s:audit-log-dirs=%d" % (run, len(dirs)))
mark("audit-logs", any(has(f) for d in dirs for f in files(d)))
mark("sudo-log", has(sudo_log) or has(os.path.join(out, "setup-entry-sudo.log")))
mark("etc", any(has(f) for t in ("/etc/pezate", "/etc/polkit-1/rules.d") for f in files(t)))
mark("tmp", any(has(f) for t in ("/tmp", "/var/tmp") for f in files(t)))
mark("results", any(has(f) for f in files(out)))
PY
        infra "cannot look for the key canary"
    while read -r k; do
        [ -z "$k" ] || se_mark "$k"
    done < "$OUT/setup-entry-canary.marks"
    rm -f "$OUT/setup-entry-canary.marks"
}

se_cleanup() {
    if [ -n "$SE_MODE0" ]; then
        chown "${SE_MODE0%:*}" /etc/pezate 2> /dev/null || true
        chmod "${SE_MODE0##*:}" /etc/pezate 2> /dev/null || true
    fi
    pkill -KILL -u "$SE_USER" 2> /dev/null || true
    unset PZT_SE_KEY
    [ ! -L "$SE_FACTS_UNIT" ] || rm -f -- "$SE_FACTS_UNIT"
    se_net_stop
    rm -f -- "$SE_SUDOERS" "$SE_PW"
    [ ! -f "$SE_SUDOLOG" ] || cp -- "$SE_SUDOLOG" "$OUT/setup-entry-sudo.log" 2> /dev/null || true
    rm -f -- "$SE_SUDOLOG"
    rm -rf -- "/run/sudo/ts/$SE_USER"
    userdel "$SE_USER" > /dev/null 2>&1 || true
    pkill -KILL -u "$SE_HUSER" 2> /dev/null || true
    userdel -r "$SE_HUSER" > /dev/null 2>&1 || true
}

phase_setup_entry() {
    observe phase "$SE_PHASE" state checked
    command -v python3 > /dev/null 2>&1 || blocked "no python3 in the image"
    command -v visudo > /dev/null 2>&1 || blocked "no visudo in the image"
    command -v chpasswd > /dev/null 2>&1 || blocked "no chpasswd in the image"
    [ -x /usr/bin/sudo ] || blocked "no /usr/bin/sudo in the image"
    [ -x "$SE_PEZATE" ] || failed "pezate is not installed"
    [ -x "$SR_ROOT" ] || failed "pezate-setup-root is not installed"
    [ -f "$SR_INSPECT" ] || infra "inspector-missing: $SR_INSPECT is not in the installed pezate package"
    for p in inspect front ai; do
        if [ -e "/usr/libexec/pezate/pezate-setup-$p" ]; then
            se_mark "pkg:part-present:$p"
        else
            se_mark "pkg:part-absent:$p"
        fi
    done
    [ ! -e "$SE_MARK" ] || infra "the done mark is there before the phase (CONFIG_APPLY=skip expected)"
    se_mark marker:absent-at-start
    SE_MODE0=$(stat -c '%U:%G:%a' /etc/pezate)
    se_mark "etc-pezate:at-start=$SE_MODE0"
    trap se_cleanup EXIT

    # The test user, its password and sudo.
    useradd -M -d / -s /bin/sh -U "$SE_USER" || infra "cannot add the test user"
    (umask 077 && head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' > "$SE_PW") ||
        infra "cannot make the test password"
    [ -s "$SE_PW" ] || infra "the test password is empty"
    { printf '%s:' "$SE_USER"; cat "$SE_PW"; echo; } | chpasswd || infra "cannot set the test password"
    se_mark user:made
    t=$(mktemp /run/pzt-k45-sudoers.XXXXXX)
    {
        printf 'Defaults logfile=%s\n' "$SE_SUDOLOG"
        printf 'Defaults loglinelen=0\n'
        printf 'Defaults:%s lecture=never\n' "$SE_USER"
        printf '%s ALL=(ALL:ALL) ALL\n' "$SE_USER"
    } > "$t"
    visudo -cf "$t" > "$OUT/setup-entry-visudo.txt" 2>&1 || { rm -f "$t"; infra "visudo refused the test sudoers file"; }
    install -m 0440 -o root -g root "$t" "$SE_SUDOERS" || { rm -f "$t"; infra "cannot install the test sudoers file"; }
    rm -f "$t"
    visudo -c > "$OUT/setup-entry-visudo-all.txt" 2>&1 || infra "visudo -c fails with the test file"
    se_mark sudoers:checked
    uid=$(id -u "$SE_USER")
    gid=$(id -g "$SE_USER")

    # Round 6: setup after an option, or with an argument.
    se_run args-socket --user "$SE_USER" --timeout 30 -- "$SE_PEZATE" --socket x setup
    se_run args-json --user "$SE_USER" --timeout 30 -- "$SE_PEZATE" --json setup
    se_run args-extra --user "$SE_USER" --timeout 30 -- "$SE_PEZATE" setup x

    # Round 3: no mark, as the person.
    se_run no-tty --user "$SE_USER" --stdio null --timeout 30 -- "$SE_PEZATE"
    se_run stdout-file --user "$SE_USER" --stdio stdout-file --timeout 30 -- "$SE_PEZATE"
    se_run setup-no-tty --user "$SE_USER" --stdio null --timeout 30 -- "$SE_PEZATE" setup
    se_run lang-invalid --user "$SE_USER" --answer x --answer 9 --answer 0 --timeout 30 -- "$SE_PEZATE"
    se_run lang-enter --user "$SE_USER" --answer '' --key-empty -- "$SE_PEZATE"
    se_run lang-6 --user "$SE_USER" --answer 6 --key-empty -- "$SE_PEZATE"
    se_run setup-enter --user "$SE_USER" --answer '' --key-empty -- "$SE_PEZATE" setup

    # Round 4: no mark, as root.
    se_run root-plain --user root --answer '' --key-empty -- "$SE_PEZATE"
    se_run root-sudo-all --user root --answer '' --key-empty \
        --env "SUDO_UID=$uid" --env "SUDO_GID=$gid" --env "SUDO_USER=$SE_USER" -- "$SE_PEZATE"
    se_run root-sudo-uid --user root --answer '' --key-empty --env "SUDO_UID=$uid" -- "$SE_PEZATE"
    se_run root-sudo-abc --user root --answer '' --key-empty \
        --env SUDO_UID=abc --env "SUDO_GID=$gid" --env "SUDO_USER=$SE_USER" -- "$SE_PEZATE"

    # Round 5: descriptor 7 left open: the launcher refuses it as root;
    # sudo closes it.
    se_run fd-root --user root --answer '' --key-empty --extra-fd /etc/hostname -- "$SE_PEZATE"
    se_run fd-user --user "$SE_USER" --answer '' --key-empty --extra-fd /etc/hostname -- "$SE_PEZATE"
    se_run fd-user-sudo --user "$SE_USER" --answer '' --key-empty --extra-fd /etc/hostname -- /usr/bin/sudo "$SE_PEZATE"

    # Round 7: the real front up to the consent screen, with a key.
    se_front_run front-decline "$SE_USER" - v n
    se_front_run front-send "$SE_USER" - v y
    # As root on the pseudo-terminal itself (no notice, no sudo).
    se_front_run rootpty-decline root - v n
    se_front_run rootpty-send root - v y
    # As root with stdin, stdout and stderr a new open of /dev/tty: that
    # descriptor fstats as /dev/tty (5:0), not as the terminal tty_nr of
    # /proc/self/stat names, so the launcher's check that its stdin is
    # its controlling terminal refuses it (front_failed, 28) before the
    # front starts. No key is typed (the key question never comes).
    se_run devtty-refused --user root --stdio-devtty --answer '' --key-empty -- "$SE_PEZATE"
    # Round 8: a fact that holds the AI part's data-block word (any case):
    # the front refuses the facts before the key question. A key is made
    # for the run as in round 7, so that it is looked for at the end too
    # (it is never asked for, so never typed).
    [ ! -e "$SE_FACTS_UNIT" ] && [ ! -L "$SE_FACTS_UNIT" ] ||
        infra "the synthetic .wants entry is there before the run"
    ln -s /dev/null "$SE_FACTS_UNIT" || infra "cannot make the synthetic .wants entry"
    se_front_run facts-marker root - n
    rm -f -- "$SE_FACTS_UNIT"
    SE_KEY=""
    copy_logs

    # Round 1: the mark made by pezate-config-apply.
    if /usr/sbin/pezate-config-apply > "$OUT/setup-entry-config-apply.txt" 2>&1 && [ -e "$SE_MARK" ]; then
        se_mark marker:made
        se_mark "marker:kind=$(stat -c '%F:%a:%U' -- "$SE_MARK" | tr ' ' '-')"
    else
        se_mark marker:apply-failed
        infra "pezate-config-apply did not make the done mark (setup-entry-config-apply.txt)"
    fi
    se_run done-plain --user "$SE_USER" --timeout 30 -- "$SE_PEZATE"
    se_home_state /root > "$OUT/setup-entry-done-dash-root.home-before"
    se_run done-dash-root --user root --winsize 80x24 --press "q Quit=q" --timeout 30 -- "$SE_PEZATE"
    se_home_marks done-dash-root /root "$OUT/setup-entry-done-dash-root.home-before"
    se_run done-setup --user "$SE_USER" --answer 1 --timeout 30 -- "$SE_PEZATE" setup
    useradd -m -s /bin/sh -U "$SE_HUSER" || infra "cannot add the test user with a home"
    se_hhome=$(getent passwd "$SE_HUSER" | cut -d: -f6)
    [ -n "$se_hhome" ] && [ -d "$se_hhome" ] || infra "the test user with a home has no home"
    se_home_state "$se_hhome" > "$OUT/setup-entry-done-setup-home.home-before"
    se_run done-setup-home --user "$SE_HUSER" --answer 1 --timeout 30 -- "$SE_PEZATE" setup
    se_home_marks done-setup-home "$se_hhome" "$OUT/setup-entry-done-setup-home.home-before"
    if [ -f "$se_hhome/.config/pezate/language" ]; then
        se_mark "done-setup-home:language-file=$(tr -c 'a-z\n' _ < "$se_hhome/.config/pezate/language" | head -n 1)"
        se_mark "done-setup-home:language-file-kind=$(stat -c '%F:%a:%U' -- "$se_hhome/.config/pezate/language" | tr ' ' '-')"
    else
        se_mark done-setup-home:language-file=absent
    fi
    pkill -KILL -u "$SE_HUSER" 2> /dev/null || true
    userdel -r "$SE_HUSER" > /dev/null 2>&1 || true
    se_run done-setup-no-tty --user "$SE_USER" --stdio null --timeout 30 -- "$SE_PEZATE" setup

    # Round 2: /etc/pezate 0750 root:root, the mark there.
    chown root:root /etc/pezate && chmod 0750 /etc/pezate || infra "cannot close /etc/pezate"
    se_mark closed:made
    if runuser -u "$SE_USER" -- stat "$SE_MARK" > /dev/null 2>&1; then
        se_mark closed:user-can-stat
    else
        se_mark closed:user-cannot-stat
    fi
    se_run closed-plain --user "$SE_USER" --timeout 30 -- "$SE_PEZATE"
    se_run closed-setup --user "$SE_USER" --answer '' --key-empty -- "$SE_PEZATE" setup
    chown "${SE_MODE0%:*}" /etc/pezate && chmod "${SE_MODE0##*:}" /etc/pezate || true
    if [ "$(stat -c '%U:%G:%a' /etc/pezate)" = "$SE_MODE0" ]; then
        se_mark closed:restored
    else
        se_mark closed:not-restored
    fi

    se_cleanup
    SE_MODE0=""
    trap - EXIT
    copy_logs
    # Last, after every copy into the results: where the keys may be.
    for kv in $SE_KEYS; do
        se_canary "${kv%%=*}" "${kv#*=}"
    done
    SE_KEYS=""
    se_mark setup-entry:done
}
