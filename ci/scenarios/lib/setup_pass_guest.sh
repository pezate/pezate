# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, record_phase, plan_state, $OUT, $LIB and
# $PLAN_ID, the st_* functions and $ST_* of lib/setup_through_guest.sh,
# the sk_* functions of lib/setup_key_guest.sh and, through them, those
# of lib/setup_entry_guest.sh and lib/setup_root_guest.sh).
#
# The approval key's passphrase in the first-time setup (crate
# pezate-setup-root, flow.rs make_key, existing_key_usable and key_step;
# approver.rs; pezate(1)): pezate refuses an approval key without a
# passphrase. Each round runs plain pezate as the test user through
# sudo on a pseudo-terminal, with the stand-in for the AI part mounted
# as in k46 (st_round; start the VM runner through lib/standin_run.sh).
# Key pairs are synthetic test keys made in the VM by ssh-keygen as the
# person; passphrases are synthetic values made at random for a round
# (st_new_pass).
#
# setup-key-pass (k60, after prepare with CONFIG_APPLY=skip), as pzt-kp
# (home /home/pzt-kp):
#   kp-new-empty-good  no key: Enter alone at both questions of the
#                      first new key; the key is deleted, the retry line
#                      "try 2 of 3", ssh-keygen asks again (no key file
#                      there when it does); the synthetic passphrase at
#                      both questions and at ssh-keygen -y; the root
#                      screen with [APPROVER] and its passphrase note;
#                      y for pezate's own [WIDEN] line of
#                      allow.packages_all_security and the two
#                      [DESTINATION] lines, n at [APPROVER]: declined, 14
#   kp-new-empty-3     no key: Enter alone for three new keys: the
#                      retry lines for tries 2 and 3, the stop line,
#                      approval_key_no_passphrase 36; no key file left,
#                      no root screen
#   kp-existing-nopass a matching pair without a passphrase: before the
#                      AI key question and before any setup part, the
#                      line with ssh-keygen -p, 36; the key untouched
#   kp-existing-swapped-late  a matching pair with a passphrase (the
#                      early check passes); right before the first
#                      answer to a proposed change, both files renamed
#                      over by a matching pair without one: the key step
#                      checks again, the same line, 36, no passphrase
#                      asked, no root screen
#   kp-existing-sk     a pair with a passphrase whose .pub says
#                      sk-ssh-ed25519@openssh.com:
#                      approval_key_kind_not_supported 37 before the AI
#                      key question; the key untouched
#   kp-helper-uid      a matching pair; /usr/bin/ssh-keygen replaced for
#                      the round (bind mount) by lib/ssh_keygen_standin.sh,
#                      which records its arguments and ids and then
#                      waits 30 seconds: the check's child runs as the
#                      person (all uids and gids the person's, no
#                      supplementary group, NoNewPrivs 1, no capability,
#                      no controlling terminal) with -y -P '' -f <key>;
#                      the setup stops waiting after 10 seconds:
#                      approval_key_failed 28 with the line that
#                      ssh-keygen did not finish, before the AI key
#                      question; the key untouched
#   kp-helper-signal   the same, the stand-in ends itself with SIGKILL:
#                      approval_key_failed 28
# Markers in after_setup_key_pass, besides those of st_round and
# sk_round (lib/setup_through_guest.sh, lib/setup_key_guest.sh; <r> one
# of the rounds):
#   <r>:key-retry-lines=<n>, <r>:key-retry=<k>/<n>,
#   <r>:passphrases-empty-typed=<n>, <r>:keyfiles-at-new-<i>=none |
#   private | public | both, <r>:key-no-passphrase-stop-line,
#   <r>:key-existing-no-passphrase-line, <r>:key-kind-line,
#   <r>:approver-passphrase-note (from the driver)
#   kp-new-empty-good:made-key=passphrase | no-passphrase | absent
#   (ssh-keygen -y -P '' as the person on the key made)
#   kp-existing-swapped-late:keyplace=nopass-pair | other
#   keygen-standin:installed, keygen:restored | keygen:not-restored
#   <r>:keypass-runs=<n> (stand-in runs seen), <r>:keypass-uid=person |
#   other, <r>:keypass-gid=person | other, <r>:keypass-groups=none |
#   some, <r>:keypass-nnp=<0 | 1>, <r>:keypass-caps=none | some,
#   <r>:keypass-tty=yes | no, <r>:keypass-argv=as-expected | other,
#   <r>:waited=10s-or-more | less (the round's time)
#   setup-key-pass:done
#
# setup-pass (k61, after prepare with CONFIG_APPLY=skip): the round
# through-A of k46 as pzt-pass (home /home/pzt-pass), with Enter alone
# at both questions of the first new key: the retry line, the synthetic
# passphrase, the root screen with [APPROVER] and its notes, y for every
# marked line, the restart and the whole change; the markers of k46's
# round A (st_check_a, st_check_key) in after_setup_pass, and
# A:made-key=passphrase | no-passphrase | absent. The passphrase is kept
# for setup-pass-approve in /run/pzt-k61/pass (root 0600; /run is not
# looked at for the canary), and the user stays.
#   setup-pass:done
#
# setup-pass-approve (k61, after plan and pause, the plan pending): in a
# new login of the person (runuser -l --session-command), pezate
# approve <plan> with no
# --key (the default key, ~/.config/pezate/approval_ed25519), on a
# pseudo-terminal (lib/sign_tty.py: y at each [y/N] question, the
# passphrase at each passphrase question), then pezate approve
# --dangerous <plan> the same way. Markers in after_setup_pass_approve,
# for <t> approve and dangerous:
#   <t>:exit=<n>, <t>:refused:<code>, <t>:executor-refused:<code>,
#   <t>:passphrase-asked=<n>, <t>:said:stage-1 | :said:stage-2,
#   <t>:state=<state>, approve:key-arg=none (no --key on its line)
#   pass-file-bytes=<n>, check-u:exit=<n>, check-l:exit=<n> (ssh-keygen -y
#   on the key with the kept passphrase typed, through runuser -u and
#   runuser -l --session-command, before pezate)
#   key-canary:approve-pass:* (the passphrase looked for as in k46)
#   setup-pass-approve:done
# Raw outputs: setup-pass-<t>.txt (the screen).

KP_STANDIN_DIR=/var/lib/pzt-k60-standin
KP_STANDIN=$KP_STANDIN_DIR/ssh-keygen
KP_KEYGEN_MOUNTED=no
KP_KEYGEN_SHA=""
SP_PASS_DIR=/run/pzt-k61
SP_PASS_FILE=$SP_PASS_DIR/pass

kp_keygen_is_mounted() {
    awk -v p="$ST_SSH_KEYGEN" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo
}

kp_keygen_umount() {
    i=0
    while kp_keygen_is_mounted && [ "$i" -lt 5 ]; do
        umount "$ST_SSH_KEYGEN" 2> /dev/null || sleep 1
        i=$((i + 1))
    done
    kp_keygen_is_mounted && return 1
    KP_KEYGEN_MOUNTED=no
}

# Called first by the EXIT trap of lib/setup_through_guest.sh.
kp_on_exit() {
    if [ "$KP_KEYGEN_MOUNTED" = yes ] || kp_keygen_is_mounted; then
        umount "$ST_SSH_KEYGEN" 2> /dev/null || umount -l "$ST_SSH_KEYGEN" 2> /dev/null || true
    fi
    rm -rf -- "$KP_STANDIN_DIR"
}

# kp_made_key <label> <private key>: whether the key opens with the
# empty passphrase (ssh-keygen(1), -y -P), as the person.
kp_made_key() {
    if [ ! -f "$2" ]; then
        st_mark "$1:made-key=absent"
    elif (cd / && runuser -u "$ST_USER" -- "$ST_SSH_KEYGEN" -y -P '' -f "$2" \
        < /dev/null > /dev/null 2>&1); then
        st_mark "$1:made-key=no-passphrase"
    else
        st_mark "$1:made-key=passphrase"
    fi
}

# kp_helper_round <r> <mode>: a matching pair, the stand-in mounted over
# ssh-keygen for the round, <mode> (sleep or kill) in its mode file.
kp_helper_round() {
    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    rm -rf -- "$KP_STANDIN_DIR/seen"
    install -d -m 0700 -o "$ST_USER" -g "$ST_USER" "$KP_STANDIN_DIR/seen" ||
        infra "cannot make the stand-in's directory"
    printf '%s\n' "$2" > "$KP_STANDIN_DIR/mode"
    chmod 0644 "$KP_STANDIN_DIR/mode"
    mount --bind "$KP_STANDIN" "$ST_SSH_KEYGEN" || infra "cannot bind the stand-in over ssh-keygen"
    KP_KEYGEN_MOUNTED=yes
    kt0=$(date +%s)
    sk_round "$1" --
    kt1=$(date +%s)
    kp_keygen_umount || infra "the ssh-keygen stand-in is still mounted after $1"
    if [ "$(st_sha "$ST_SSH_KEYGEN")" = "$KP_KEYGEN_SHA" ]; then
        st_mark "$1:keygen:restored"
    else
        st_mark "$1:keygen:not-restored"
        infra "ssh-keygen is not as before after $1"
    fi
    if [ $((kt1 - kt0)) -ge 10 ]; then
        st_mark "$1:waited=10s-or-more"
    else
        st_mark "$1:waited=less"
    fi
    kuid=$(id -u "$ST_USER")
    kgid=$(id -g "$ST_USER")
    n=0
    for f in "$KP_STANDIN_DIR"/seen/keypass-*; do
        [ -f "$f" ] || continue
        n=$((n + 1))
        # The first run is the one judged.
        [ "$n" = 1 ] || continue
        python3 -I - "$f" "$1" "$kuid" "$kgid" "$sk_d/approval_ed25519" \
            > "$OUT/setup-key-pass-$1.marks" <<'PY' || infra "cannot read what the stand-in saw"
import sys
path, r, uid, gid, key = sys.argv[1:6]
args, f = [], {}
for line in open(path, encoding="utf-8", errors="replace").read().split("\n"):
    if line.startswith("arg=[") and line.endswith("]"):
        args.append(line[5:-1])
    elif ":" in line:
        k, v = line.split(":", 1)
        f[k] = v.split()
    elif line.startswith("tty="):
        f["tty"] = [line[4:]]
out = []
out.append("%s:keypass-uid=%s" % (r, "person" if f.get("Uid") == [uid] * 4 else "other"))
out.append("%s:keypass-gid=%s" % (r, "person" if f.get("Gid") == [gid] * 4 else "other"))
out.append("%s:keypass-groups=%s" % (r, "none" if f.get("Groups") == [] else "some"))
out.append("%s:keypass-nnp=%s" % (r, "".join(f.get("NoNewPrivs", ["unknown"]))))
caps = f.get("CapEff", []) + f.get("CapPrm", [])
out.append("%s:keypass-caps=%s" % (
    r, "none" if len(caps) == 2 and all(int(c, 16) == 0 for c in caps) else "some"))
out.append("%s:keypass-tty=%s" % (r, "".join(f.get("tty", ["unknown"]))))
out.append("%s:keypass-argv=%s" % (
    r, "as-expected" if args == ["-y", "-P", "", "-f", key] else "other"))
print("\n".join(out))
PY
        while read -r k; do
            [ -z "$k" ] || st_mark "$k"
        done < "$OUT/setup-key-pass-$1.marks"
        rm -f "$OUT/setup-key-pass-$1.marks"
    done
    st_mark "$1:keypass-runs=$n"
}

phase_setup_key_pass() {
    ST_PHASE=after_setup_key_pass
    ST_USER=pzt-kp
    ST_HOME=/home/pzt-kp
    ST_ON_EXIT_EXTRA=kp_on_exit
    st_begin
    st_user_make
    KP_KEYGEN_SHA=$(st_sha "$ST_SSH_KEYGEN")
    rm -rf -- "$KP_STANDIN_DIR"
    install -d -m 0755 -o root -g root "$KP_STANDIN_DIR" || infra "cannot make $KP_STANDIN_DIR"
    install -m 0755 -o root -g root "$LIB/ssh_keygen_standin.sh" "$KP_STANDIN" ||
        infra "cannot install the ssh-keygen stand-in"
    st_mark keygen-standin:installed
    sk_d=$(sk_dir)
    printf '%s' "$ST_PROPOSAL" | st_reply PROP

    # A new key, Enter alone for the first one: asked again.
    sk_reset
    st_new_pass
    # y for pezate's own [WIDEN] allow.packages_all_security line (asked
    # first) and the two [DESTINATION] lines, n at [APPROVER] (each
    # marked line is shown only when it is asked).
    sk_round kp-new-empty-good -- --passphrase-empty 1 --key-dir "$sk_d" \
        --select '' --select '' --select '' --select '' \
        --root-mark y --root-mark y --root-mark y --root-mark n
    ST_PASS=""
    kp_made_key kp-new-empty-good "$sk_d/approval_ed25519"

    # Enter alone three times: no key, 36.
    sk_reset
    st_new_pass
    sk_round kp-new-empty-3 -- --passphrase-empty 3 --key-dir "$sk_d" \
        --select '' --select '' --select '' --select '' --root-mark n
    ST_PASS=""

    # A pair without a passphrase that is already there.
    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    sk_round kp-existing-nopass --

    # A pair with a passphrase, replaced by one without after the early
    # check. The passphrase is on ssh-keygen's command line here (a test
    # fixture), so it is not looked for like the keys (as in k47).
    sk_reset
    st_new_pass
    ST_PASS_CANARY=no
    sk_pair "$sk_d/approval_ed25519" "$ST_PASS"
    install -d -m 0700 -o "$ST_USER" -g "$ST_USER" "$ST_HOME/pzt-keys/nopass" ||
        infra "cannot make the spare key directory"
    sk_pair "$ST_HOME/pzt-keys/nopass/approval_ed25519"
    cp -- "$ST_HOME/pzt-keys/nopass/approval_ed25519.pub" "$ST_HOME/pzt-keys/nopass.pub" ||
        infra "cannot keep the spare .pub"
    sk_round kp-existing-swapped-late -- --swap-pair-before-select \
        "1:$ST_HOME/pzt-keys/nopass:$sk_d" \
        --select '' --select '' --select '' --select '' --root-mark n
    ST_PASS=""
    ST_PASS_CANARY=yes
    if [ -f "$sk_d/approval_ed25519.pub" ] &&
        cmp -s "$sk_d/approval_ed25519.pub" "$ST_HOME/pzt-keys/nopass.pub"; then
        st_mark kp-existing-swapped-late:keyplace=nopass-pair
    else
        st_mark kp-existing-swapped-late:keyplace=other
    fi

    # A security key's .pub (the private key an ed25519 key with a
    # passphrase, so the passphrase check passes first).
    sk_reset
    st_new_pass
    ST_PASS_CANARY=no
    sk_pair "$sk_d/approval_ed25519" "$ST_PASS"
    ST_PASS=""
    ST_PASS_CANARY=yes
    kb=$(awk '{ print $2; exit }' "$sk_d/approval_ed25519.pub")
    [ -n "$kb" ] || infra "cannot read the test .pub"
    printf 'sk-ssh-ed25519@openssh.com %s pzt-test\n' "$kb" > "$sk_d/approval_ed25519.pub"
    sk_round kp-existing-sk --

    # The check's child, seen through a stand-in for ssh-keygen.
    kp_helper_round kp-helper-uid sleep
    kp_helper_round kp-helper-signal kill

    rm -rf -- "$KP_STANDIN_DIR"
    st_end setup-key-pass:done
}

# sp_end <done marker>: st_end without removing the person (k61 goes on
# with the person's key).
sp_end() {
    st_cleanup keep
    pkill -KILL -u "$ST_USER" 2> /dev/null || true
    [ ! -f "$ST_SUDOLOG" ] || cp -- "$ST_SUDOLOG" "$OUT/setup-through-sudo.log" 2> /dev/null || true
    SE_KEY=""
    ST_PASS=""
    copy_logs
    st_canary_all strict
    SE_KEYS=""
    st_cleanup
    trap - EXIT
    st_mark "$1"
}

phase_setup_pass() {
    ST_PHASE=after_setup_pass
    ST_USER=pzt-pass
    ST_HOME=/home/pzt-pass
    st_begin
    st_user_make
    printf '%s' "$ST_PROPOSAL" | st_reply PROP
    st_new_pass
    rm -rf -- "$SP_PASS_DIR"
    install -d -m 0700 -o root -g root "$SP_PASS_DIR" || infra "cannot make $SP_PASS_DIR"
    (umask 077 && printf '%s\n' "$ST_PASS" > "$SP_PASS_FILE") || infra "cannot keep the passphrase"
    st_round through-A "$ST_USER" --passphrase-empty 1 --key-dir "$ST_HOME/.config/pezate" \
        --select '' --select '' --select '' --select '' \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark y \
        --root-restart y --root-whole y
    ST_PASS=""
    st_check_a
    st_check_key
    kp_made_key A "$ST_HOME/.config/pezate/approval_ed25519"
    sp_end setup-pass:done
}

sp_approve_on_exit() {
    trap - EXIT
    rm -rf -- "$SP_PASS_DIR"
    ST_USER_MADE=yes
    st_user_remove || true
}

# sp_try <t> <pezate arguments>: one command in a new login of the
# person, on a pseudo-terminal. runuser(1) -c starts the command in a
# new session, which has no controlling terminal; a person's login has
# one, and ssh-keygen reads the passphrase from /dev/tty (without it,
# from its standard input, which pezate gives the bytes to sign). So
# --session-command, which keeps the session of sign_tty.py, whose
# pseudo-terminal is the controlling terminal.
sp_try() {
    t=$1
    shift
    f=$OUT/setup-pass-$t.txt
    rc=0
    python3 -I "$LIB/sign_tty.py" --pass-file "$SP_PASS_FILE" --answer y --limit 300 -- \
        runuser -l "$ST_USER" --session-command "LANG=C.UTF-8 pezate $*" > "$f" 2>&1 || rc=$?
    st_mark "$t:exit=$rc"
    c=$(sed -n 's/^pezate: refusing to continue: \([a-z0-9_]*\).*/\1/p' "$f" | tr -d '\r' | head -n 1)
    [ -z "$c" ] || st_mark "$t:refused:$c"
    c=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\).*/\1/p' "$f" | tr -d '\r' | head -n 1)
    [ -z "$c" ] || st_mark "$t:executor-refused:$c"
    n=$(grep -c 'Enter passphrase' "$f" || true)
    st_mark "$t:passphrase-asked=${n:-0}"
    ! grep -q 'Approved (stage 1)\. The second stage is needed' "$f" || st_mark "$t:said:stage-1"
    ! grep -q 'Approved (stage 2)\.' "$f" || st_mark "$t:said:stage-2"
    st_mark "$t:state=$(plan_state)"
}

phase_setup_pass_approve() {
    ST_PHASE=after_setup_pass_approve
    ST_USER=pzt-pass
    ST_HOME=/home/pzt-pass
    trap sp_approve_on_exit EXIT
    [ -f "$SP_PASS_FILE" ] || infra "no passphrase kept by setup-pass"
    id "$ST_USER" > /dev/null 2>&1 || infra "the person of setup-pass is gone"
    [ -f "$ST_HOME/.config/pezate/approval_ed25519" ] || infra "the person has no approval key"
    # Before pezate: the kept passphrase opens the key with ssh-keygen -y
    # (ssh-keygen(1)), as the person through runuser -u and in a new login
    # (runuser -l --session-command), each on a pseudo-terminal:
    # <c>:exit=<n> for check-u and check-l, and pass-file-bytes=<n>.
    st_mark "pass-file-bytes=$(wc -c < "$SP_PASS_FILE" | tr -d ' ')"
    rc=0
    python3 -I "$LIB/sign_tty.py" --pass-file "$SP_PASS_FILE" --answer n --limit 60 -- \
        runuser -u "$ST_USER" -- "$ST_SSH_KEYGEN" -y -f "$ST_HOME/.config/pezate/approval_ed25519" \
        > "$OUT/setup-pass-check-u.txt" 2>&1 || rc=$?
    st_mark "check-u:exit=$rc"
    rc=0
    python3 -I "$LIB/sign_tty.py" --pass-file "$SP_PASS_FILE" --answer n --limit 60 -- \
        runuser -l "$ST_USER" --session-command \
        "ssh-keygen -y -f .config/pezate/approval_ed25519" \
        > "$OUT/setup-pass-check-l.txt" 2>&1 || rc=$?
    st_mark "check-l:exit=$rc"
    sp_try approve approve "$PLAN_ID"
    st_mark approve:key-arg=none
    sp_try dangerous approve --dangerous "$PLAN_ID"
    copy_logs
    p=$(head -n 1 "$SP_PASS_FILE")
    st_canary_try approve-pass "$p" - || infra "cannot look for the passphrase"
    p=""
    record_phase after_setup_pass_approve "$(plan_state)"
    sp_approve_on_exit
    st_mark setup-pass-approve:done
}
