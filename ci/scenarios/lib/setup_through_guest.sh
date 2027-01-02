# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, $OUT and $LIB, setup_state_hash and
# sr_procs of lib/setup_root_guest.sh, and se_net_start, se_net_end,
# se_net_stop, se_new_key, $SE_* and lib/setup_entry_drive.py of
# lib/setup_entry_guest.sh). Its st_* functions are also used by
# lib/setup_key_guest.sh (k47).
#
# setup-through (k46, after prepare with CONFIG_APPLY=skip, so the done
# mark /etc/pezate/polkit-applied is absent): the first-time setup
# driven through the AI step to a proposal, the person's choice, the
# approval key step, the root screen and the root write (crates
# pezate-setup-front, pezate-setup-root and pezate-config-apply
# --from-setup).
#
# The real AI part connects only to public addresses on port 443, so it
# never answers in a VM. A test-only stand-in
# (ci/scenarios/standins/setup-ai-standin.c, built on the host by
# lib/standin_run.sh and copied in as lib/setup-ai-standin.bin) speaks
# its protocol pezate-setup-ai/1 and answers from a reply file the
# scenario writes (REPLY_PATH, fixed at build time:
# /var/lib/pzt-standin/reply; the launcher gives the AI part no argument
# and no variable but PATH). For each round only, the stand-in, root:root
# 0755 in /var/lib/pzt-standin, is placed with mount --bind over the
# packaged /usr/libexec/pezate/pezate-setup-ai; the packaged file is
# never written. Under a bind mount, /proc/<pid>/exe of the AI part
# shows the packaged path the stand-in is mounted over, so the
# launcher's check of the AI part's executable path passes by that path
# alone: k46 does not exercise that check (it does not show that the
# launcher would refuse another program at that path). After the round:
# umount (still mounted after it: infra, and no further round), dpkg
# --verify pezate, and the packaged file's SHA-256 as at the start. The
# stand-in does not make the real AI part's checks of the request's
# content (the facts rule) or of the model's answer (the strict reader,
# the refusal of an answer that echoes the key): the unit tests of
# pezate-setup-ai cover those, not k46. The front reads the proposal
# again with the same strict reader, and that is what these rounds go
# through.
#
# A test user pzt-through, with a home of its own (/home/pzt-through,
# made by useradd -m) and a random password (in a root 0600 file in
# /run, never in the output), may run anything through sudo with its
# password (a file in /etc/sudoers.d, checked by visudo, that also sets
# sudo's logfile). The rounds of the person run plain pezate as
# pzt-through on a pseudo-terminal: the language menu, the notice, sudo
# -k and its password, the launcher (as k45). The root round runs plain
# pezate as root on the same kind of pseudo-terminal (no sudo, no
# SUDO_*, so no approval key step). The answers: Enter at the language,
# a key made at random for the round (test-key-not-real- and 32 hex
# digits, passed to the driver in its environment only), the endpoint
# https://ai.example.invalid/v1, the model pzt-test-model-1, y at the
# consent screen. Around each round a netfilter rule counts every packet
# sent by a process of pezate-setup (as k45), and a thread of the driver
# lists /etc/pezate/signers.d every millisecond and records every name
# seen there.
#
# The approval key step (crate pezate-setup-root, approver.rs; the
# getting-started guide, "Your approval key and the group") runs as the
# person after the proposal: with neither file at
# ~/.config/pezate/approval_ed25519{,.pub}, ssh-keygen -t ed25519 makes
# a pair as the person, asking for a passphrase on the terminal twice,
# then ssh-keygen -y checks it, asking once more. The driver answers
# each of these questions with a synthetic test passphrase made at
# random for the round (test-pass-not-real- and 32 hex digits, passed to
# the driver in its environment only and looked for like the keys); it
# is never a real secret, and never written to the output.
#
# Rounds, in this order (A last but one, since it makes the done mark):
#   through-B  as pzt-through: the stand-in answers RFSD
#              setup_ai_ask_refused: the front's refusal line and fixed
#              sentence, the launcher stops (ai_refused, 29), nothing
#              written, no key made
#   through-U  as pzt-through: the stand-in answers RFSD ai_unauthorized
#              status=401 (what the AI part sends when the service
#              answers HTTP 401): the launcher's sentence that the key
#              was refused and nothing was written, 29, /etc/pezate and
#              the person's home (the key place) unchanged, no key made
#   through-C  as pzt-through: the stand-in answers a malformed frame
#              (PROP with a length over the limit, and no payload): the
#              front's line for an AI part with no answer, ai_failed, 29,
#              nothing written, no key made
#   through-R  as root: the stand-in answers the proposal of A; Enter
#              for each change and for pezate's own change
#              (allow.packages_all_security = true, [WIDEN], added after
#              the AI's three); the root screen has no approval key or
#              group line, but the line on doing both by hand; n at its
#              first question (the marked line of
#              allow.packages_all_security): Nothing was written
#   through-K  as pzt-through: the proposal of A, Enter for each change
#              and for pezate's own change;
#              the key step makes a new pair with a passphrase, then,
#              while ssh-keygen -y waits for the passphrase (its third
#              question: pezate-setup-root took the private key's device
#              and inode before it started -y), the driver renames
#              another matching pair with the same passphrase (made in
#              ~/pzt-swap by ssh-keygen as the person before the round)
#              over both files. -y then reads the other private key and
#              agrees with the other .pub, but the private key is not the
#              file made: approval_key_mismatch (27) with the line that
#              the key was replaced, no root screen, nothing written. The
#              key place is removed after the round (and ~/.config when
#              the round made it), so A starts with neither file
#   through-A as pzt-through: the stand-in answers a valid proposal
#              (three changes without a mark: snapshot.retain_days 7,
#              healthcheck.settle 120, healthcheck.second_check_after
#              600) and pezate's own change after them
#              (allow.packages_all_security = true, [WIDEN]): Enter for
#              each; the key pair made with the passphrase; y for each
#              marked line of the root screen (allow.packages_all_security,
#              [WIDEN], asked first; the endpoint and the model the person
#              typed, [DESTINATION],
#              the key, [APPROVER], and the group, [GROUP]) and y for the
#              whole change; pezate.toml holds the proposal, pezate's own
#              change and what was typed, the key file holds the key, the done mark and the
#              polkit rules are written, signers.d holds the person's
#              public key once, and the person is in pezate-admin
#   through-again  pezate setup as root once the mark exists: exit 6 and
#              the already-done line, no launcher
#
# Markers in after_setup_through (<r> one of the rounds):
#   pkg:part-present:ai, marker:absent-at-start (else infra)
#   standin:build=static | dynamic, standin:installed
#   dpkg-verify:at-start-files=clean | changed,
#   dpkg-verify:at-start-conffiles=<n>
#   group-pezate-admin:at-start=present | absent,
#   signers-d:at-start-entries=<n> | absent
#   user:made, user:home=<owner>:<mode>
#   at-start:approve-rc=<n>, at-start:approve-key-code=<code | none>,
#   at-start:approve-first-line=<line, as _>   (pezate approve pp-1 as
#   the person, no --key, before any key exists)
#   <r>:standin-mounted (the packaged path's hash is the stand-in's
#   while mounted) | <r>:standin-not-mounted
#   <r>:standin-unmounted | <r>:standin-still-mounted (then infra)
#   <r>:dpkg-verify-files=clean | changed, <r>:dpkg-verify-conffiles=<n>
#   <r>:packaged-hash=same | changed
#   From the driver: as in lib/setup_entry_guest.sh, and
#   <r>:proposal-note, <r>:proposal-not-checked (the line right below
#   the note, lib/fixed_texts.py), <r>:proposal-note-pair (both, the
#   second right below the first), <r>:ai-blocks=<n>, <r>:mark-legend,
#   <r>:change=<k>/<n>:<line>, <r>:change-now=<k>/<n>:<value>,
#   <r>:change-proposed=<k>/<n>:<value>,
#   <r>:select-prompts=<n>, <r>:all-security-prompts=<n> (pezate's own
#   question on allow.packages_all_security, known by its heading),
#   <r>:result-header, <r>:handoff-line, <r>:proposal-invalid=<code>,
#   <r>:root-screen, <r>:root-key-line, <r>:root-mark-prompts=<n>,
#   <r>:root-whole-prompts=<n>, <r>:wrote=<path>, <r>:root-final-screen,
#   <r>:root-declined-line, <r>:seen:pezate-config-apply,
#   the executor's restart: <r>:root-restart-prompts=<n> (its marked line
#   is answered by --root-restart, not --root-mark),
#   <r>:root-restart-line, <r>:root-restarted-line,
#   <r>:root-restart-failed-line, and the last screen:
#   <r>:root-final-next | root-final-group (+ root-final-group-hour) |
#   root-final-old,
#   the key step: <r>:key-create-line, key-passphrase-line,
#   key-recheck-line, key-check-line, key-no-ssh-keygen-line,
#   key-unusable-line, key-mismatch-line, key-failed-line,
#   <r>:passphrase-prompts=<n> (new-, again-, other-prompts=<n>),
#   <r>:passphrases-typed=<n>, <r>:passphrase-shown | passphrase-not-shown,
#   <r>:echo-at-passphrase=on | off, <r>:key-replaced-line,
#   <r>:swap-pair=done | failed | not-reached (through-K),
#   the root screen: <r>:root-approver=<file>:<name>, <r>:approver-fp-note,
#   <r>:approver-passphrase-note,
#   <r>:root-approver-fp=<SHA256:...>, <r>:root-group=<name>,
#   <r>:by-hand-line, <r>:approver-already=<file>,
#   <r>:group-already=<name>, <r>:registered=<file>:<name>,
#   <r>:registered-fp=<fp>, <r>:group-added=<name>,
#   signers.d: <r>:sample-dir-samples=<n>, sample-dir-absent-samples=<n>,
#   sample-dir-names=<n>, sample-dir-seen=<name> for each name seen
#   <r>:root-unauthorized-line=<401 | 403> (the launcher's sentence on a
#   refused key, word for word),
#   From this file: <r>:etc-unchanged | etc-changed,
#   through-U:home-unchanged | home-changed (st_home_hash),
#   <r>:exec-invocation=changed | same (the InvocationID of
#   pezated-exec.service after the round against before it; its start
#   rate limit is flushed before each round), <r>:exec-state=<state>,
#   <r>:admin-unchanged | admin-changed (the pezate-admin line of
#   /etc/group and signers.d), <r>:setup-procs-after=<n>,
#   <r>:setup-any-procs-after=<n> (any user's pezate-setup-* processes),
#   <r>:ssh-keygen-procs-after=<n>, <r>:standin-procs-after=<n>,
#   <r>:net-watch, <r>:net-packets=<n>, <r>:net-tcp443-packets=<n>,
#   <r>:stat:<home | config | keydir | language | private | public>=
#   <kind>:<owner>:<group>:<mode> | absent   (the person's key place;
#   language is the display language file the entry point keeps in the
#   same directory once a language was chosen, so the directory exists
#   after the first round even when no key was made)
#   through-K: K:keyplace=other-pair | made-pair | other (the .pub at the
#   key place after the round: the pair renamed in, the pair the key
#   step made, or neither), K:config-made=yes | no
#   through-A: A:done-mark=present | absent,
#   A:toml:<key>=<value> for the keys checked, A:toml-matches-proposal |
#   A:toml-differs, A:before-setup-copy=same-as-case | other | absent,
#   A:key-file=holds-the-key | other | absent, A:key-file-mode=<stat>,
#   A:polkit-rules=<n> (files below /etc/polkit-1/rules.d whose name
#   holds pezate), A:group-pezate-admin=present | absent,
#   A:signers-d-entries=<n> | absent, A:journal-setup-applied=<n>,
#   A:journal-executor-restarted=<n> (setup_applied records with
#   executor_restarted=yes),
#   A:pub-type=<type>, A:pub-comment=<comment>,
#   A:signer-file=holds-the-key | other | absent,
#   A:signer-file-stat=<owner>:<group>:<mode>,
#   A:signers-with-the-key=<n>, A:fp-on-root-screen=same | other | absent,
#   A:fp-registered=same | other | absent, A:group-member=yes | no,
#   A:id-groups-admin=yes | no, and A:approve-rc, A:approve-key-code,
#   A:approve-first-line (pezate approve pp-1 as the person, no --key)
#   key-canary:<r>:<place>-canary-absent | -present for journal,
#   audit-logs, etc (through-A: but the key file), tmp, results, standin
#   (/var/lib/pzt-standin), home (/home); key-canary:<r>:journal-read |
#   journal-unread; the same for <r>-pass, the passphrase of a round
#   that had one. When the phase stops early (infra, failed or an
#   error), the EXIT trap still looks for the key of every round begun,
#   after the mount is removed and the logs are copied, with the same
#   markers, or records key-canary:<r>:not-checked for a round whose look
#   could not be made.
#   setup-through:done
# Raw outputs: setup-entry-through-<r>.out (the terminal, the key and the
# passphrase replaced), setup-through-dpkg-verify-<r>.txt,
# setup-through-A.toml (the written pezate.toml; it holds no key),
# setup-approve-<label>.txt, setup-through-sudo.log.

ST_PHASE=after_setup_through
ST_AI=/usr/libexec/pezate/pezate-setup-ai
ST_DIR=/var/lib/pzt-standin
ST_BIN=$ST_DIR/setup-ai-standin
ST_REPLY=$ST_DIR/reply
ST_KEYFILE=/etc/pezate/ai.d/api-key
ST_SIGNERS=/etc/pezate/signers.d
ST_SSH_KEYGEN=/usr/bin/ssh-keygen
ST_USER=pzt-through
ST_HOME=/home/pzt-through
ST_PW=/run/pzt-st-password
ST_SUDOERS=/etc/sudoers.d/pzt-st
ST_SUDOLOG=/var/log/pzt-st-sudo.log
ST_USER_MADE=no
# The passphrase st_round types at ssh-keygen's questions, when set, and
# whether it is looked for like the keys (no when the scenario itself
# gave it to a program on its command line, as k47 does to make a key).
ST_PASS=""
ST_PASS_CANARY=yes
# The answer st_round types at the language question (Enter: English;
# 6: Japanese in k65).
ST_ANSWER=""
ST_AI_SHA0=""
ST_MOUNTED=no
ST_TIMEOUT=300
# The round whose key is being looked for (see st_canary_all).
ST_CANARY_AT=""
# A function the EXIT trap calls first (k47: put ssh-keygen back).
ST_ON_EXIT_EXTRA=""
# The proposal of through-R and through-A (and of k47's rounds).
ST_PROPOSAL='{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"snapshot.retain_days","op":"set","value":7,"reason":"Keep the snapshots of the last seven days, the longest pezate rolls back to, so that a change found late can still be rolled back."},{"field":"healthcheck.settle","op":"set","value":120,"reason":"nginx is installed; give its services two minutes to settle before the health check."},{"field":"healthcheck.second_check_after","op":"set","value":600,"reason":"Run the second health check ten minutes after a change rather than thirty seconds."}],"summary":"Three changes that make rollback and the health checks more patient on this web server. Nothing is allowed that was not allowed before."}'

st_mark() { observe phase "$ST_PHASE" path-present "$1"; }

st_sha() { sha256sum < "$1" | cut -d' ' -f1; }

st_is_mounted() {
    awk -v p="$ST_AI" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo
}

# st_dpkg_verify <label>: dpkg --verify pezate; a line without the
# conffile flag c is a changed packaged file.
st_dpkg_verify() {
    f="$OUT/setup-through-dpkg-verify-$1.txt"
    dpkg --verify pezate > "$f" 2>&1 || true
    files=$(awk '$2 != "c"' "$f" | grep -c . || true)
    conf=$(awk '$2 == "c"' "$f" | grep -c . || true)
    if [ "$files" = 0 ]; then
        echo "clean $conf"
    else
        echo "changed $conf"
    fi
}

st_reply() {
    # $1 PROP | RFSD | RAW, the payload on stdin.
    t=$(mktemp "$ST_DIR/.reply.XXXXXX")
    { printf '%s\n' "$1"; cat; } > "$t"
    chmod 0644 "$t"
    mv -f -- "$t" "$ST_REPLY"
}

st_mount() {
    mount --bind "$ST_BIN" "$ST_AI" || infra "cannot bind the stand-in over $ST_AI"
    ST_MOUNTED=yes
    if st_is_mounted && [ "$(st_sha "$ST_AI")" = "$(st_sha "$ST_BIN")" ]; then
        st_mark "$1:standin-mounted"
    else
        st_mark "$1:standin-not-mounted"
    fi
}

st_umount() {
    i=0
    while st_is_mounted && [ "$i" -lt 5 ]; do
        umount "$ST_AI" 2> /dev/null || sleep 1
        i=$((i + 1))
    done
    if st_is_mounted; then
        st_mark "$1:standin-still-mounted"
        # No further round over a mount that would not go away.
        infra "the stand-in is still mounted over $ST_AI after the round $1"
    else
        ST_MOUNTED=no
        st_mark "$1:standin-unmounted"
    fi
    # shellcheck disable=SC2046
    set -- "$1" $(st_dpkg_verify "$1")
    st_mark "$1:dpkg-verify-files=$2"
    st_mark "$1:dpkg-verify-conffiles=$3"
    if [ "$(st_sha "$ST_AI")" = "$ST_AI_SHA0" ]; then
        st_mark "$1:packaged-hash=same"
    else
        st_mark "$1:packaged-hash=changed"
    fi
}

# Processes running the stand-in (through either path).
st_standin_procs() {
    n=0
    for d in /proc/[0-9]*; do
        e=$(readlink "$d/exe" 2> /dev/null || true)
        case $e in
            "$ST_AI" | "$ST_BIN") n=$((n + 1)) ;;
        esac
    done
    echo "$n"
}

# st_exe_procs <path prefix>: processes of any user whose executable
# starts with the prefix.
st_exe_procs() {
    n=0
    for d in /proc/[0-9]*; do
        e=$(readlink "$d/exe" 2> /dev/null || true)
        case $e in
            "$1"*) n=$((n + 1)) ;;
        esac
    done
    echo "$n"
}

# The pezate-admin line of /etc/group and signers.d, as one hash.
st_admin_state() {
    {
        getent group pezate-admin || echo no-group
        if [ -d "$ST_SIGNERS" ]; then
            find "$ST_SIGNERS" -printf '%y %m %U:%G %s %P\n' 2> /dev/null | sort
            find "$ST_SIGNERS" -type f -exec sha256sum {} + 2> /dev/null | sort
        else
            echo no-signers
        fi
    } | sha256sum | cut -c1-64
}

# st_new_pass: a synthetic passphrase for one round, in $ST_PASS.
st_new_pass() {
    ST_PASS=test-pass-not-real-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    case $ST_PASS in
        test-pass-not-real-[0-9a-f]*) ;;
        *) infra "cannot make the passphrase canary" ;;
    esac
    [ "${#ST_PASS}" -eq 51 ] || infra "the passphrase canary is not 32 hex digits"
}

# st_user_make: the test user $ST_USER with its home $ST_HOME, a random
# password and sudo with that password (as k45).
st_user_make() {
    command -v visudo > /dev/null 2>&1 || blocked "no visudo in the image"
    command -v chpasswd > /dev/null 2>&1 || blocked "no chpasswd in the image"
    [ -x /usr/bin/sudo ] || blocked "no /usr/bin/sudo in the image"
    useradd -m -d "$ST_HOME" -s /bin/sh -U "$ST_USER" || infra "cannot add the test user"
    ST_USER_MADE=yes
    (umask 077 && head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' > "$ST_PW") ||
        infra "cannot make the test password"
    [ -s "$ST_PW" ] || infra "the test password is empty"
    { printf '%s:' "$ST_USER"; cat "$ST_PW"; echo; } | chpasswd || infra "cannot set the test password"
    t=$(mktemp /run/pzt-st-sudoers.XXXXXX)
    {
        printf 'Defaults logfile=%s\n' "$ST_SUDOLOG"
        printf 'Defaults loglinelen=0\n'
        printf 'Defaults:%s lecture=never\n' "$ST_USER"
        printf '%s ALL=(ALL:ALL) ALL\n' "$ST_USER"
    } > "$t"
    visudo -cf "$t" > /dev/null 2>&1 || { rm -f "$t"; infra "visudo refused the test sudoers file"; }
    install -m 0440 -o root -g root "$t" "$ST_SUDOERS" || { rm -f "$t"; infra "cannot install the test sudoers file"; }
    rm -f "$t"
    visudo -c > /dev/null 2>&1 || infra "visudo -c fails with the test file"
    st_mark user:made
    st_mark "user:home=$(stat -c '%U:%a' "$ST_HOME")"
}

st_user_remove() {
    [ "$ST_USER_MADE" = yes ] || return 0
    pkill -KILL -u "$ST_USER" 2> /dev/null || true
    rm -f -- "$ST_SUDOERS" "$ST_PW"
    [ ! -f "$ST_SUDOLOG" ] || cp -- "$ST_SUDOLOG" "$OUT/setup-through-sudo.log" 2> /dev/null || true
    rm -f -- "$ST_SUDOLOG"
    rm -rf -- "/run/sudo/ts/$ST_USER"
    userdel -r "$ST_USER" > /dev/null 2>&1 || userdel "$ST_USER" > /dev/null 2>&1 || true
    rm -rf -- "$ST_HOME"
    ST_USER_MADE=no
}

# st_home_marks <label>: the person's approval key place.
st_home_marks() {
    for w in home config keydir language private public; do
        case $w in
            home) p=$ST_HOME ;;
            config) p=$ST_HOME/.config ;;
            keydir) p=$ST_HOME/.config/pezate ;;
            language) p=$ST_HOME/.config/pezate/language ;;
            private) p=$ST_HOME/.config/pezate/approval_ed25519 ;;
            public) p=$ST_HOME/.config/pezate/approval_ed25519.pub ;;
        esac
        if [ -e "$p" ] || [ -L "$p" ]; then
            st_mark "$1:stat:$w=$(stat -c '%F:%U:%G:%a' -- "$p" | tr ' ' '-')"
        else
            st_mark "$1:stat:$w=absent"
        fi
    done
}

# st_home_hash: everything below the person's home as one hash (kind,
# mode, owner, size and sha256, as setup_state_hash; directories without
# their size). Nothing of it is printed.
st_home_hash() {
    {
        find "$ST_HOME" -xdev -type d -printf '%y %m %U:%G %p\n' 2> /dev/null | sort
        find "$ST_HOME" -xdev ! -type d -printf '%y %m %U:%G %s %p\n' 2> /dev/null | sort
        find "$ST_HOME" -xdev -type f -exec sha256sum {} + 2> /dev/null | sort
    } | sha256sum | cut -c1-64
}

# st_approve <label> <user>: pezate approve pp-1 as <user>, no --key, no
# terminal. The default approval key is checked before anything is sent
# to the executor (pezate(1)), so the refusal code (or its absence) tells
# whether the key at the fixed place passes those checks.
st_approve() {
    f="$OUT/setup-approve-$1.txt"
    rc=0
    (cd / && runuser -u "$2" -- "$SE_PEZATE" approve pp-1 < /dev/null > "$f" 2>&1) || rc=$?
    st_mark "$1:approve-rc=$rc"
    c=$(sed -n 's/.*refusing to continue: \(approval_key_[a-z_]*\).*/\1/p' "$f" | head -n 1)
    st_mark "$1:approve-key-code=${c:-none}"
    l=$(head -n 1 "$f" | tr -c 'A-Za-z0-9._:/=,-' '_' | cut -c1-120)
    st_mark "$1:approve-first-line=${l:-empty}"
}

# st_round <r> <user> <driver options...>: one round with the stand-in
# mounted. <user> is root or $ST_USER (then through sudo with its
# password). $ST_PASS, when set, answers ssh-keygen's questions. Its own
# variables are named str_* (the se_* functions it calls set r and u).
st_round() {
    str_r=$1
    str_u=$2
    shift 2
    se_new_key
    SE_KEYS="$SE_KEYS $str_r=$SE_KEY"
    if [ -n "$ST_PASS" ]; then
        [ "$ST_PASS_CANARY" = no ] || SE_KEYS="$SE_KEYS $str_r-pass=$ST_PASS"
        PZT_ST_PASS=$ST_PASS
        export PZT_ST_PASS
        set -- --passphrase-env PZT_ST_PASS "$@"
    fi
    if [ "$str_u" != root ]; then
        set -- --password-file "$ST_PW" --sudo-log "$ST_SUDOLOG" "$@"
    fi
    se_net_start
    st_mount "$str_r"
    h0=$(setup_state_hash)
    g0=$(st_admin_state)
    # The executor's start rate limit counts every start; the rounds of
    # these cases may restart it more often than one setup does.
    systemctl reset-failed pezated-exec.service 2> /dev/null || true
    str_i0=$(systemctl show -p InvocationID --value pezated-exec.service 2> /dev/null || true)
    PZT_SE_KEY=$SE_KEY
    export PZT_SE_KEY
    rc=0
    # ST_CMD (words, split on purpose): a command instead of pezate.
    # shellcheck disable=SC2086
    python3 -I "$LIB/setup_entry_drive.py" run "$OUT" "$str_r" --user "$str_u" --answer "$ST_ANSWER" \
        --key-env PZT_SE_KEY --endpoint "$SE_ENDPOINT" --model "$SE_MODEL" --consent y \
        --sample-dir "$ST_SIGNERS" "$@" --timeout "$ST_TIMEOUT" -- ${ST_CMD:-$SE_PEZATE} \
        2> "$OUT/setup-entry-$str_r.driver" || rc=$?
    unset PZT_SE_KEY PZT_ST_PASS
    [ "$rc" = 0 ] || infra "the entry driver could not make the run $str_r (setup-entry-$str_r.driver)"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-entry-$str_r.marks"
    str_i1=$(systemctl show -p InvocationID --value pezated-exec.service 2> /dev/null || true)
    if [ -n "$str_i1" ] && [ "$str_i1" != "$str_i0" ]; then
        st_mark "$str_r:exec-invocation=changed"
    else
        st_mark "$str_r:exec-invocation=same"
    fi
    st_mark "$str_r:exec-state=$(systemctl is-active pezated-exec.service 2> /dev/null || true)"
    if [ "$(setup_state_hash)" = "$h0" ]; then
        st_mark "$str_r:etc-unchanged"
    else
        st_mark "$str_r:etc-changed"
    fi
    if [ "$(st_admin_state)" = "$g0" ]; then
        st_mark "$str_r:admin-unchanged"
    else
        st_mark "$str_r:admin-changed"
    fi
    i=0
    while [ "$i" -lt 20 ] && [ "$(sr_procs)" != 0 ]; do
        sleep 0.25
        i=$((i + 1))
    done
    st_mark "$str_r:setup-procs-after=$(sr_procs)"
    st_mark "$str_r:setup-any-procs-after=$(st_exe_procs /usr/libexec/pezate/pezate-setup-)"
    st_mark "$str_r:ssh-keygen-procs-after=$(st_exe_procs "$ST_SSH_KEYGEN")"
    st_mark "$str_r:standin-procs-after=$(st_standin_procs)"
    se_net_end "$str_r"
    st_umount "$str_r"
}

# The written configuration against the proposal and what was typed.
st_check_a() {
    if [ -e "$SE_MARK" ]; then st_mark A:done-mark=present; else st_mark A:done-mark=absent; fi
    [ ! -f /etc/pezate/pezate.toml ] || cp -- /etc/pezate/pezate.toml "$OUT/setup-through-A.toml"
    python3 -I - "$CASE/pezate.toml" "$SE_ENDPOINT" "$SE_MODEL" > "$OUT/setup-through-A.marks" <<'PY' ||
import sys, tomllib
case, endpoint, model = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open("/etc/pezate/pezate.toml", "rb") as f:
        new = tomllib.load(f)
except (OSError, ValueError):
    print("A:toml-unreadable")
    sys.exit(0)
with open(case, "rb") as f:
    old = tomllib.load(f)


def get(doc, key):
    for part in key.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return None
        doc = doc[part]
    return doc


want = {
    "ai.endpoint": endpoint,
    "ai.model": model,
    "snapshot.retain_days": 7,
    "healthcheck.settle": 120,
    "healthcheck.second_check_after": 600,
    # pezate's own change after the AI's, included by Enter.
    "allow.packages_all_security": True,
}
# Kept as in the case's file.
for k in ("allow.packages", "allow.units", "host.protection_level", "repositories.official"):
    want[k] = get(old, k)
ok = True
for k, v in want.items():
    got = get(new, k)
    print("A:toml:%s=%s" % (k, "".join(c if c.isalnum() or c in "._:/-" else "_" for c in str(got))))
    ok = ok and got == v
print("A:toml-matches-proposal" if ok else "A:toml-differs")
PY
        infra "cannot read the written configuration"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-through-A.marks"
    rm -f "$OUT/setup-through-A.marks"
    b=/etc/pezate/pezate.toml.before-setup
    if [ ! -e "$b" ]; then
        st_mark A:before-setup-copy=absent
    elif cmp -s "$b" "$CASE/pezate.toml"; then
        st_mark A:before-setup-copy=same-as-case
    else
        st_mark A:before-setup-copy=other
    fi
    if [ -f "$ST_KEYFILE" ]; then
        st_mark "A:key-file-mode=$(stat -c '%U:%G:%a' "$ST_KEYFILE")"
        # Compared in a child; the key is never printed.
        if PZT_ST_KEY=$SE_KEY python3 -I -c '
import os, sys
k = os.environ.pop("PZT_ST_KEY").encode()
with open(sys.argv[1], "rb") as f:
    b = f.read()
sys.exit(0 if b in (k, k + b"\n") else 1)' "$ST_KEYFILE"; then
            st_mark A:key-file=holds-the-key
        else
            st_mark A:key-file=other
        fi
    else
        st_mark A:key-file=absent
    fi
    n=$(find /etc/polkit-1/rules.d -maxdepth 1 -type f -name '*pezate*' 2> /dev/null | grep -c . || true)
    st_mark "A:polkit-rules=$n"
    st_group_signers A
    n=$(journalctl -b -o cat --no-pager 2> /dev/null | grep -c 'setup_applied' || true)
    st_mark "A:journal-setup-applied=$n"
    # The record says whether the setup restarted the executor.
    n=$(journalctl -b -o cat --no-pager 2> /dev/null | grep 'setup_applied' |
        grep -c ' executor_restarted=yes ' || true)
    st_mark "A:journal-executor-restarted=$n"
}

# st_check_key: the approval key pair made in through-A, its public key
# in signers.d, the group, and pezate approve with the default key.
st_check_key() {
    st_home_marks A
    pub=$ST_HOME/.config/pezate/approval_ed25519.pub
    kt=none
    kb=""
    kc=none
    if [ -f "$pub" ]; then
        # shellcheck disable=SC2046
        set -- $(head -n 1 "$pub")
        kt=${1:-none}
        kb=${2:-}
        kc=${3:-none}
    fi
    st_mark "A:pub-type=$kt"
    st_mark "A:pub-comment=$kc"
    sf=$ST_SIGNERS/$ST_USER.pub
    if [ ! -f "$sf" ]; then
        st_mark A:signer-file=absent
    elif [ -n "$kb" ] && printf '%s %s\n' "$kt" "$kb" | cmp -s - "$sf"; then
        st_mark A:signer-file=holds-the-key
    else
        st_mark A:signer-file=other
    fi
    [ ! -e "$sf" ] || st_mark "A:signer-file-stat=$(stat -c '%U:%G:%a' "$sf")"
    n=0
    if [ -n "$kb" ] && [ -d "$ST_SIGNERS" ]; then
        for f in "$ST_SIGNERS"/*; do
            [ -f "$f" ] || continue
            # shellcheck disable=SC2046
            set -- $(head -n 1 "$f")
            [ "${1:-}" != "$kt" ] || [ "${2:-}" != "$kb" ] || n=$((n + 1))
        done
    fi
    st_mark "A:signers-with-the-key=$n"
    fp=""
    [ ! -f "$pub" ] || fp=$(ssh-keygen -l -f "$pub" 2> /dev/null | awk '{print $2}')
    for w in root-approver-fp:fp-on-root-screen registered-fp:fp-registered; do
        shown=$(sed -n "s/^through-A:${w%%:*}=//p" "$OUT/setup-entry-through-A.marks" | head -n 1)
        if [ -z "$shown" ]; then
            st_mark "A:${w#*:}=absent"
        elif [ -n "$fp" ] && [ "$shown" = "$fp" ]; then
            st_mark "A:${w#*:}=same"
        else
            st_mark "A:${w#*:}=other"
        fi
    done
    if getent group pezate-admin | cut -d: -f4 | tr ',' '\n' | grep -qx "$ST_USER"; then
        st_mark A:group-member=yes
    else
        st_mark A:group-member=no
    fi
    if id -nG "$ST_USER" 2> /dev/null | tr ' ' '\n' | grep -qx pezate-admin; then
        st_mark A:id-groups-admin=yes
    else
        st_mark A:id-groups-admin=no
    fi
    st_approve A "$ST_USER"
}

# st_group_signers <label>: the pezate-admin group and the approval keys
# (signers.d).
st_group_signers() {
    if getent group pezate-admin > /dev/null 2>&1; then
        st_mark "$1:group-pezate-admin=present"
    else
        st_mark "$1:group-pezate-admin=absent"
    fi
    if [ -d "$ST_SIGNERS" ]; then
        st_mark "$1:signers-d-entries=$(find "$ST_SIGNERS" -mindepth 1 | grep -c . || true)"
    else
        st_mark "$1:signers-d-entries=absent"
    fi
}

# st_canary_try <r> <key> <skip>: where the key (or a round's passphrase)
# may be found; <skip> is a file left out of the /etc look (the key file
# of the round that placed the key), or -. Returns non-zero, with no
# marker, when the look could not be made.
st_canary_try() {
    PZT_ST_CANARY=$2 python3 -I - "$1" "$OUT" "$3" "$ST_DIR" > "$OUT/setup-through-canary.marks" <<'PY' || {
import os, subprocess, sys
run, out, skip, standin = sys.argv[1:5]
key = os.environ.pop("PZT_ST_CANARY", "").encode()
if not ((key.startswith(b"test-key-not-real-") and len(key) == 50)
        or (key.startswith(b"test-pass-not-real-") and len(key) == 51)):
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
            if os.path.isfile(p) and not os.path.islink(p) and p != skip:
                yield p


def mark(name, found):
    print("key-canary:%s:%s%s" % (run, name, "-canary-present" if found else "-canary-absent"))


p = subprocess.run(["journalctl", "-b", "-o", "export", "--no-pager"],
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
print("key-canary:" + run + (":journal-read" if p.returncode == 0 and p.stdout else ":journal-unread"))
mark("journal", key in p.stdout)
dirs = [d for d in AUDIT if os.path.isdir(d)]
mark("audit-logs", any(has(f) for d in dirs for f in files(d)))
mark("etc", any(has(f) for f in files("/etc")))
mark("tmp", any(has(f) for t in ("/tmp", "/var/tmp") for f in files(t)))
mark("results", any(has(f) for f in files(out)))
mark("standin", any(has(f) for f in files(standin)))
mark("home", any(has(f) for f in files("/home")))
PY
        rm -f "$OUT/setup-through-canary.marks"
        return 1
    }
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-through-canary.marks"
    rm -f "$OUT/setup-through-canary.marks"
}

# st_canary_all strict | quiet: st_canary_try for every round in
# $SE_KEYS, each taken off the list as its look starts (the key file is
# left out for through-A, ja-A, full-Y and nu-A (k74), the rounds that
# write it).
# strict: a look that cannot be made is infra (the EXIT trap then
# records that round as not checked, through $ST_CANARY_AT, and looks
# for the rest); quiet (from
# the EXIT trap): key-canary:<r>:not-checked instead.
st_canary_all() {
    for kv in $SE_KEYS; do
        cr=${kv%%=*}
        cs=-
        case $cr in through-A | ja-A | full-Y | nu-A) cs=$ST_KEYFILE ;; esac
        ST_CANARY_AT=$cr
        SE_KEYS=${SE_KEYS#" $kv"}
        if ! st_canary_try "$cr" "${kv#*=}" "$cs"; then
            [ "$1" = quiet ] || infra "cannot look for the key canary"
            st_mark "key-canary:$cr:not-checked"
        fi
        ST_CANARY_AT=""
    done
}

# st_cleanup [keep]: the mount and the netfilter rules; the stand-in's
# directory too unless keep (it is looked at for the key last).
st_cleanup() {
    unset PZT_SE_KEY PZT_ST_PASS
    if [ "$ST_MOUNTED" = yes ] || st_is_mounted; then
        umount "$ST_AI" 2> /dev/null || umount -l "$ST_AI" 2> /dev/null || true
        ST_MOUNTED=no
    fi
    se_net_stop
    [ "${1:-}" = keep ] || rm -rf -- "$ST_DIR"
}

# The EXIT trap: what $ST_ON_EXIT_EXTRA names, the mount and the
# netfilter rules; then, when the phase stopped before its own look for
# the key (a round begun, its key not looked for), the logs and that look
# (quiet); then the test user and the stand-in's directory. The exit
# status is kept.
st_on_exit() {
    trap - EXIT
    [ -z "$ST_ON_EXIT_EXTRA" ] || "$ST_ON_EXIT_EXTRA" || true
    st_cleanup keep || true
    if [ -n "$ST_CANARY_AT" ] || [ -n "$(printf '%s' "$SE_KEYS" | tr -d ' ')" ]; then
        copy_logs || true
        if [ -n "$ST_CANARY_AT" ]; then
            st_mark "key-canary:$ST_CANARY_AT:not-checked" || true
            ST_CANARY_AT=""
        fi
        st_canary_all quiet || true
    fi
    st_user_remove || true
    rm -rf -- "$ST_DIR"
}

# st_begin: the checks and the stand-in, shared with k47. Sets the EXIT
# trap.
st_begin() {
    observe phase "$ST_PHASE" state checked
    SE_PHASE=$ST_PHASE
    command -v python3 > /dev/null 2>&1 || blocked "no python3 in the image"
    command -v dpkg > /dev/null 2>&1 || blocked "no dpkg in the image"
    [ -x "$ST_SSH_KEYGEN" ] || blocked "no $ST_SSH_KEYGEN in the image"
    [ -x "$SE_PEZATE" ] || failed "pezate is not installed"
    [ -x "$SR_ROOT" ] || failed "pezate-setup-root is not installed"
    [ -f "$ST_AI" ] || failed "pezate-setup-ai is not in the installed pezate package"
    st_mark pkg:part-present:ai
    [ -f "$LIB/setup-ai-standin.bin" ] && [ -f "$LIB/setup-ai-standin.build" ] ||
        infra "no stand-in binary: run the VM runner through lib/standin_run.sh"
    [ ! -e "$SE_MARK" ] || infra "the done mark is there before the phase (CONFIG_APPLY=skip expected)"
    st_mark marker:absent-at-start
    kind=$(sed -n 's/^kind=\([a-z]*\) .*/\1/p' "$LIB/setup-ai-standin.build")
    st_mark "standin:build=${kind:-unknown}"
    ST_AI_SHA0=$(st_sha "$ST_AI")
    # shellcheck disable=SC2046
    set -- $(st_dpkg_verify at-start)
    st_mark "dpkg-verify:at-start-files=$1"
    st_mark "dpkg-verify:at-start-conffiles=$2"
    st_group_signers at-start
    trap st_on_exit EXIT
    rm -rf -- "$ST_DIR"
    mkdir -m 0755 "$ST_DIR" && chown root:root "$ST_DIR" || infra "cannot make $ST_DIR"
    install -m 0755 -o root -g root "$LIB/setup-ai-standin.bin" "$ST_BIN" ||
        infra "cannot install the stand-in"
    st_mark standin:installed
}

# st_end <done marker>: the user, the logs, the look for the keys, the
# rest.
st_end() {
    st_cleanup keep
    pkill -KILL -u "$ST_USER" 2> /dev/null || true
    [ ! -f "$ST_SUDOLOG" ] || cp -- "$ST_SUDOLOG" "$OUT/setup-through-sudo.log" 2> /dev/null || true
    SE_KEY=""
    ST_PASS=""
    copy_logs
    # Last, after every copy into the results, and before the home goes.
    st_canary_all strict
    SE_KEYS=""
    st_user_remove
    st_cleanup
    trap - EXIT
    st_mark "$1"
}

phase_setup_through() {
    st_begin
    st_user_make
    st_approve at-start "$ST_USER"

    # Round B: a refusal.
    printf 'setup_ai_ask_refused' | st_reply RFSD
    st_round through-B "$ST_USER"
    st_home_marks through-B
    # Round U: the AI part's refusal of the key by the service (HTTP 401,
    # as pezate-setup-ai reports it: ai_unauthorized status=401). The
    # launcher says nothing was written; /etc/pezate (setup_state_hash,
    # in st_round) and the person's home are compared before and after.
    printf 'ai_unauthorized status=401' | st_reply RFSD
    uh0=$(st_home_hash)
    st_round through-U "$ST_USER"
    st_home_marks through-U
    if [ "$(st_home_hash)" = "$uh0" ]; then
        st_mark through-U:home-unchanged
    else
        st_mark through-U:home-changed
    fi
    # Round C: a frame the front refuses (a length over its limit).
    printf 'PROP\000\001\000\001' | st_reply RAW
    st_round through-C "$ST_USER"
    st_home_marks through-C
    # Round R: as root, a valid proposal; declined on the root screen.
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_round through-R root --select '' --select '' --select '' --select '' --root-mark n
    # Round K: the new pair replaced by another matching pair while
    # ssh-keygen -y waits for the passphrase.
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    # The passphrase is on ssh-keygen's command line here (a test
    # fixture), so it is not looked for like the keys (as in k47).
    ST_PASS_CANARY=no
    kconf=no
    [ -e "$ST_HOME/.config" ] || kconf=yes
    kswap=$ST_HOME/pzt-swap
    rm -rf -- "$kswap"
    install -d -m 0700 -o "$ST_USER" -g "$ST_USER" "$kswap" || infra "cannot make $kswap"
    (cd / && runuser -u "$ST_USER" -- "$ST_SSH_KEYGEN" -q -t ed25519 -N "$ST_PASS" -C pzt-swap \
        -f "$kswap/approval_ed25519" < /dev/null > /dev/null 2>&1) ||
        infra "cannot make the other key pair"
    cp -- "$kswap/approval_ed25519.pub" "$kswap/other.pub" || infra "cannot keep the other .pub"
    st_round through-K "$ST_USER" --select '' --select '' --select '' --select '' \
        --root-mark n --swap-pair "3:$kswap:$ST_HOME/.config/pezate"
    ST_PASS=""
    ST_PASS_CANARY=yes
    st_home_marks through-K
    st_group_signers through-K
    kpub=$ST_HOME/.config/pezate/approval_ed25519.pub
    if [ -f "$kpub" ] && cmp -s "$kpub" "$kswap/other.pub"; then
        st_mark K:keyplace=other-pair
    elif [ -f "$kpub" ] && grep -q ' pezate-approval$' "$kpub"; then
        st_mark K:keyplace=made-pair
    else
        st_mark K:keyplace=other
    fi
    st_mark "K:config-made=$kconf"
    rm -rf -- "$kswap" "$ST_HOME/.config/pezate"
    [ "$kconf" = no ] || rm -rf -- "$ST_HOME/.config"

    # Round A: a valid proposal, a new approval key, chosen and written.
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    st_round through-A "$ST_USER" --select '' --select '' --select '' --select '' \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark y \
        --root-restart y --root-whole y
    ST_PASS=""
    st_check_a
    st_check_key

    # Once done: pezate setup says so (exit 6), no launcher.
    rc=0
    python3 -I "$LIB/setup_entry_drive.py" run "$OUT" through-again --user root \
        --timeout 30 -- "$SE_PEZATE" setup 2> "$OUT/setup-entry-through-again.driver" || rc=$?
    [ "$rc" = 0 ] || infra "the entry driver could not make the run through-again"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-entry-through-again.marks"

    st_end setup-through:done
}

# setup-ja (k65, after prepare with CONFIG_APPLY=skip): round A of k46 in
# Japanese. pzt-through chooses 6 at the language question; the
# stand-in answers the proposal of A; y for each change, Enter for
# pezate's own change (its question is known by its heading, not by the
# Japanese words), the key pair
# made with a passphrase, y for each marked line of the root screen, for
# the executor's restart and for the whole change. The driver reads the
# Japanese table, which lib/standin_run.sh copies to lib/i18n-ja.txt
# (crates/pezate-i18n/ja.txt; no translated text is written in ci/), to
# recognise the questions and to mark the texts on the screen.
# Markers in after_setup_ja: those of st_round for ja-A and, with --lang-table and
# --ai-text-file (lib/setup_entry_drive.py lang_marks):
# ja-A:lang-line=<key> for each key of the table whose text is on the
# screen ({name} matching any text on the line),
# ja-A:lang-lines-prefixed=<n> (such lines that start with "AI>"),
# ja-A:lang-prompts:<word>=<n>, ja-A:ai-lines=<n>,
# ja-A:ai-texts-shown=<k>/<n>, ja-A:ai-blocks-foreign=<n>; those of
# st_check_a (A:done-mark, A:toml:<key>=<value>, A:toml-matches-proposal
# | A:toml-differs, ...); key-canary:ja-A:* and key-canary:ja-A-pass:*
# as in k46; setup-ja:done.
ST_JA_PROPOSAL=/run/pzt-st-ja-proposal.json

phase_setup_ja() {
    [ -f "$LIB/i18n-ja.txt" ] ||
        infra "no lib/i18n-ja.txt: run the VM runner through lib/standin_run.sh"
    ST_PHASE=after_setup_ja
    st_begin
    st_user_make
    printf '%s' "$ST_PROPOSAL" > "$ST_JA_PROPOSAL" || infra "cannot write $ST_JA_PROPOSAL"
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    ST_ANSWER=6
    st_round ja-A "$ST_USER" --lang-table "$LIB/i18n-ja.txt" --ai-text-file "$ST_JA_PROPOSAL" \
        --select y --select y --select y --select y \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark y \
        --root-restart y --root-whole y
    ST_ANSWER=""
    ST_PASS=""
    rm -f -- "$ST_JA_PROPOSAL"
    st_check_a
    st_end setup-ja:done
}

# setup-full (k73, after prepare with CONFIG_APPLY=skip): the setup's
# last screen on a full-screen terminal, as root with the stand-in's
# proposal of k46. The front is answered in line form (the terminal
# reports no size until its last answer, --resize-after all-security);
# then the terminal is 80x24 (the draw-only role needs at least 80x24:
# crate pezate-setup-root, draw.rs MIN_COLUMNS and MIN_ROWS, so a
# narrower terminal stays in line form), the role shows the review read
# only, G goes to its end, Tab and Enter take "Continue to the final
# check", and root prints its last check and asks once
# (lib/setup_entry_drive.py final_marks: every page of the check fits
# the 80x24 terminal; the terminal's line settings when it asks,
# final-tio:*):
#   full-N        Enter alone: nothing is written
#   full-resized  with ST_PROPOSAL_LONG: the check needs two pages on
#                 80x24; the test makes the terminal 132x60 (TIOCSWINSZ on the
#                 pseudo-terminal) while the role's page is shown, as a
#                 program on it could; the check is still paged for the
#                 80x24 the person has. Y (capital): nothing is written
#   full-ja       the same as full-N in Japanese (6 at the language
#                 question): the translated question and page line fit
#   env-big, env-sudo, env-abc, env-0x0, env-99999x99999
#                 as full-N with PEZATE_SETUP_DRAW_SIZE set by the person
#                 (see phase_setup_full): the check still fits 80x24
#   full-Y        y: written as round A of k46 writes (done mark, the
#                 AI key not shown anywhere)
# Markers: those of st_round for each run, full-Y:done-mark=present |
# absent, key-canary:* as in k46, setup-full:done.
ST_FULL_SIZE=80x24
# The role's lines name the keys PgDn and Left/Right in every language
# (READ_ON and CHOOSE, draw.read_on and draw.choose of the tables).
ST_FULL_PRESS_END="PgDn=G"
# Tab to "Continue to the final check", then, once the role drew its
# choices again, Enter (the role reads keys from the terminal in raw
# mode: CR). Sent as two presses, as a person types them: the role
# took only the Tab of the two sent in one write.
ST_FULL_PRESS_GO="Left/Right=$(printf '\t')"
ST_FULL_PRESS_TAKE="Left/Right=$(printf '\r')"

# st_full_round <r> <driver options...>: one round as root on the full
# screen. --root-mark n ends a round at once that got the line form
# instead (no marked line is asked on its own after the draw-only role).
st_full_round() {
    sfr_r=$1
    shift
    if [ "${ST_FULL_LONG:-}" = yes ]; then
        printf '%s' "$ST_PROPOSAL_LONG" | st_reply PROP
        set -- --select '' --select '' --select '' --select '' --select '' "$@"
    else
        printf '%s' "$ST_PROPOSAL" | st_reply PROP
    fi
    st_round "$sfr_r" root --select '' --select '' --select '' --select '' \
        --resize-after "all-security=$ST_FULL_SIZE" \
        --press "$ST_FULL_PRESS_END" --press "$ST_FULL_PRESS_GO" --press "$ST_FULL_PRESS_TAKE" \
        --root-mark n "$@"
}

# k46's proposal and five more packages that widen what is allowed
# (installed in the VM: the front refuses a name not in its inventory), each
# asked again in root's last check: that check is then taller than 24
# rows, so on 80x24 it is paged (the page line and Enter) and on a
# taller terminal it is not. ST_FULL_LONG=yes uses it.
ST_PROPOSAL_LONG=$(printf '%s' "$ST_PROPOSAL" | python3 -I -c '
import json, sys
p = json.load(sys.stdin)
p["changes"] += [{"field": f, "op": "add", "value": v, "reason": r} for f, v, r in [
    ("allow.packages", "openssh-server", "The server is reached over ssh."),
    ("allow.packages", "openssh-client", "ssh is used from this server."),
    ("allow.packages", "bash", "Shell updates are security updates too."),
    ("allow.packages", "coreutils", "The base tools get their fixes."),
    ("allow.packages", "systemd", "The init system gets its fixes."),
]]
print(json.dumps(p, separators=(",", ":")))')

phase_setup_full() {
    ST_PHASE=after_setup_full
    st_begin
    # The draw-only role's program, which the launcher starts only when
    # it is installed (pezate-setup-root real.rs program_ok).
    if [ -f /usr/libexec/pezate/pezate-setup-draw ]; then
        st_mark pkg:part-present:draw
    else
        st_mark pkg:part-absent:draw
    fi
    st_user_make
    st_full_round full-N --root-final ''
    # The long check: paged for the 80x24 read before the role started,
    # though the terminal is 132x60 by then.
    ST_FULL_LONG=yes
    st_full_round full-resized --resize-on "PgDn=132x60" --root-final Y
    ST_FULL_LONG=""
    [ -f "$LIB/i18n-ja.txt" ] ||
        infra "no lib/i18n-ja.txt: run the VM runner through lib/standin_run.sh"
    ST_ANSWER=6
    st_full_round full-ja --lang-table "$LIB/i18n-ja.txt" --root-final ''
    ST_ANSWER=""
    # PEZATE_SETUP_DRAW_SIZE, the size the launcher reads before the
    # role starts and hands to pezate-config-apply (pezate-setup-root
    # hand_off_env): a value set by the person is not passed on (the
    # launcher builds the child's environment), whether through the
    # entry, through sudo or in root's own environment; the check is
    # still paged for the real 80x24.
    # With the long check, so that a larger size would show as one page.
    ST_FULL_LONG=yes
    st_full_round env-big --env PEZATE_SETUP_DRAW_SIZE=200x80 --root-final ''
    ST_CMD="/usr/bin/sudo PEZATE_SETUP_DRAW_SIZE=200x80 /usr/libexec/pezate/pezate-setup-root en"
    st_full_round env-sudo --root-final ''
    for v in abc 0x0 99999x99999; do
        ST_CMD="/usr/bin/env PEZATE_SETUP_DRAW_SIZE=$v /usr/libexec/pezate/pezate-setup-root en"
        st_full_round "env-$v" --root-final ''
    done
    ST_CMD=""
    ST_FULL_LONG=""
    st_full_round full-Y --root-final y
    if [ -e "$SE_MARK" ]; then st_mark full-Y:done-mark=present; else st_mark full-Y:done-mark=absent; fi
    st_end setup-full:done
}
