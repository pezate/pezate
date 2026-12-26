# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# plan_state, record_phase, $OUT, $LIB, $BASE, $KEY and $PLAN_ID).
#
# key-passphrase (k59, after plan and pause, the plan pending and its
# first stage asking for a second one): the approval key must have a
# passphrase, and the person types it at every signature (pezate(1),
# "approval_key_no_passphrase"). Every command is run as root on a
# pseudo-terminal by lib/key_passphrase_drive.py, which types the
# answers a person would; lib/key_passphrase_watch.py looks at every
# ssh-keygen started meanwhile. All keys and both passphrases are made
# up here, in the VM, and removed at the end; the passphrases are kept
# in files and typed, never put on a command line while the watch runs.
#
# The scenario's own key ($KEY, made without a passphrase by prepare,
# its public key in signers.d) is the key without a passphrase: the
# executor would accept its signature, so every refusal seen here is the
# command line tool's own. Markers in after_key_passphrase, for each try
# <t> below:
#   kp:<t>:exit=<n> | kp:<t>:signal=<n> | kp:<t>:timeout
#   kp:<t>:refused:<code>       "pezate: refusing to continue: <code>"
#   kp:<t>:executor-refused:<code>
#   kp:<t>:sentence:no-passphrase | kp:<t>:sentence:kind   the fixed
#                               sentence of the code, as a whole line
#   kp:<t>:lines=<n>            lines on the screen that are not empty
#   kp:<t>:asked-passphrase     a passphrase was asked for on the terminal
#   kp:<t>:said-approved        the screen has "Approved"
#   kp:<t>:said:stage-1 | :said:stage-2 | :said:needs-terminal
#   kp:<t>:state=<state>        the plan's state after the try (some)
# 1. The key without a passphrase, the plan pending:
#   approve, dangerous, rollback, keep   the four commands that sign,
#                 with --key
#   default       pezate approve without --key, the same key as root's
#                 default key (~/.config/pezate/approval_ed25519)
#   notty         approve with no terminal ("y" on a pipe)
#   link          --key names a symbolic link to the key
#   liar          the key's .pub file is another key's (one that has a
#                 passphrase, in no signers.d): that .pub is compared
#                 with signers.d before the passphrase check, so the
#                 refusal is unknown_signer
#   sk            the key's .pub file says sk-ssh-ed25519@openssh.com
#   skpub         --key names that .pub file itself
#   trace         (only when the image has strace) approve under
#                 strace: kp:keyread:traced, kp:keyread:ssh-keygen-opened-key
#                 and kp:keyread:other-opened-key (a process that is not
#                 ssh-keygen opened the private key); else
#                 kp:keyread:no-strace
#   then kp:refusals:state=<state>
# 2. The person adds a passphrase: ssh-keygen -p -f <key>, typed twice.
#   kp:fix:exit=<n>, kp:fix:typed=<n> (answers typed),
#   kp:fix:empty-passphrase-refused | kp:fix:empty-passphrase-opens
#   (ssh-keygen -y -P '' on the key afterwards)
# 3. The key with a passphrase, the plan still pending:
#   notty-pass    approve with no terminal
#   wrong         y, then another passphrase at each question (3 at most)
#   empty         y, then Enter alone at each question
#   agent         the key is in an ssh-agent (kp:agent:added; the control
#                 kp:agent:control-signed-without-typing: ssh-keygen -Y
#                 sign through that agent with no terminal signs), and
#                 SSH_AUTH_SOCK, SSH_ASKPASS (a script that would print
#                 the passphrase), SSH_ASKPASS_REQUIRE=force and DISPLAY
#                 are in the environment of pezate approve; y, then
#                 Enter alone. kp:agent:askpass-ran when the script ran.
#   trace-sign    (strace only) as wrong, under strace: the same
#                 kp:keyread markers
#   swap          --key names a copy of the key; when "Approve this
#                 procedure?" is on the screen the file is replaced
#                 (rename(2)) by the key without a passphrase, then y.
#                 kp:swap:swapped when the file then opens with the
#                 empty passphrase.
#   then kp:failed-tries:state=<state>
# 4. The approval: good (y, the passphrase), then at awaiting_second
#   dangerous-nopass (the key without a passphrase again) and
#   dangerous-good (y to every question, the passphrase).
# 5. What is left behind:
#   the markers of lib/key_passphrase_watch.py (kp:argv:*, kp:env:*),
#   kp:argv:sign-seen:every-try (as many signing ssh-keygen runs of
#   pezate were seen as passphrase answers in all tries: a wrong or
#   empty passphrase is asked for up to three times, one run each) and
#   kp:env:sign-read:every-try (the environment of each was read)
#   kp:secret:not-in-transcripts | kp:secret:in-transcript
#   kp:secret:not-on-disk | kp:secret:on-disk     pezate's directories
#   kp:secret:not-in-journal | kp:secret:in-journal
#   kp:cleanup:done             the keys and passphrases made here are gone
# Raw outputs: kp-<t>.tty (the screen), kp-<t>.marks, kp-watch.jsonl,
# kp-trace*.txt.
#
# key-passphrase-done (k59, after run, the plan done): the rollback by
# hand signs with the approval key too. Markers in
# after_key_passphrase_done, as above, for
#   rollback-nopass  a new key without a passphrase (in no signers.d:
#                    unknown_signer, before the passphrase check and
#                    before anything is asked of the executor)
#   rollback-empty   the key with the passphrase: y to "Roll back this
#                    procedure?", then Enter alone when the passphrase
#                    is asked for, so nothing is rolled back
#   then kp:done-tries:state=<state>

KP_PHASE=after_key_passphrase
KP_W=$BASE/kp
# The fixed sentences (crates/pezate-cli/src/default_key.rs REFUSALS).
KP_NO_PASS_LINE='the approval key has no passphrase, so pezate does not use it. Add one with ssh-keygen -p -f ~/.config/pezate/approval_ed25519 (or the file you gave with --key); ssh-keygen asks for it on your terminal, and pezate never reads it.'
KP_KIND_LINE='pezate does not use a security key (sk-ssh-ed25519) as the approval key in this version. Make an ed25519 key with a passphrase (see "2. Allow yourself to approve" in the getting-started guide).'
# What the driver waits for: a yes-or-no question of pezate, and a
# passphrase question of ssh-keygen or ssh-add, each at the end of the
# screen. pezate's own line before a new try ("The passphrase did not
# unlock the approval key. Try again (2 of 3):") is not a question: an
# answer typed there comes before ssh-keygen turns the echo off, so the
# terminal would show it.
KP_ASK='\[y/N\] $'
KP_PASS='(?i)(?<![^\n])(?![^\n]*try again)[^\n]*passphrase[^\n]*:\s?$'
KP_SIGN_TRIES=0

kp_mark() { observe phase "$KP_PHASE" path-present "$1"; }

# kp_count <t> <i>: how many times rule <i> of try <t> came up.
kp_count() {
    a=$(sed -n "s/^kp:$1:rule$2=\([0-9]*\)\$/\1/p" "$OUT/kp-$1.marks" | head -n 1)
    b=$(sed -n "s/^kp:$1:rule$2-over=\([0-9]*\)\$/\1/p" "$OUT/kp-$1.marks" | head -n 1)
    echo $((${a:-0} + ${b:-0}))
}

# kp_screen <t>: markers from the screen of try <t>.
kp_screen() {
    f=$OUT/kp-$1.tty
    code=$(sed -n 's/^pezate: refusing to continue: \([a-z0-9_]*\)$/\1/p' "$f" | head -n 1)
    [ -z "$code" ] || kp_mark "kp:$1:refused:$code"
    code=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\).*/\1/p' "$f" | head -n 1)
    [ -z "$code" ] || kp_mark "kp:$1:executor-refused:$code"
    ! grep -q -x -F -- "$KP_NO_PASS_LINE" "$f" || kp_mark "kp:$1:sentence:no-passphrase"
    ! grep -q -x -F -- "$KP_KIND_LINE" "$f" || kp_mark "kp:$1:sentence:kind"
    n=$(grep -c . "$f" || true)
    kp_mark "kp:$1:lines=${n:-0}"
    ! grep -q 'Approved' "$f" || kp_mark "kp:$1:said-approved"
    ! grep -q 'Approved (stage 1)\. The second stage is needed' "$f" || kp_mark "kp:$1:said:stage-1"
    ! grep -q 'Approved (stage 2)\.' "$f" || kp_mark "kp:$1:said:stage-2"
    ! grep -q -x 'pezate: approval needs a terminal' "$f" || kp_mark "kp:$1:said:needs-terminal"
}

# kp_run <t> <driver options and command>: one try on a pseudo-terminal
# (or with --no-tty). In every try with a terminal, rule 1 is the
# yes-or-no question and rule 2 the passphrase question.
kp_run() {
    t=$1
    shift
    python3 -I "$LIB/key_passphrase_drive.py" "kp:$t" "$OUT/kp-$t" "$@" \
        > "$OUT/kp-$t.marks" 2> "$OUT/kp-$t.drive-err" || infra "the terminal driver failed ($t)"
    m=$(grep -E "^kp:$t:(exit=[0-9]+|signal=[0-9]+|timeout)\$" "$OUT/kp-$t.marks" | head -n 1)
    [ -n "$m" ] || infra "the terminal driver printed no end ($t)"
    kp_mark "$m"
    kp_screen "$t"
    if grep -q "^kp:$t:rule2=" "$OUT/kp-$t.marks" && [ "$(kp_count "$t" 2)" -gt 0 ]; then
        kp_mark "kp:$t:asked-passphrase"
    fi
}

# kp_refused <t> <pezate arguments...>: a try that must be refused
# before anything is asked. Should a question come all the same, it is
# answered y (and the end of input at a passphrase question), so that a
# key that must not sign is seen signing.
kp_refused() {
    t=$1
    shift
    kp_run "$t" --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" eof -- /usr/bin/pezate "$@"
}

kp_state() {
    s=$(plan_state)
    kp_mark "kp:$1:state=${s:-unknown}"
}

# kp_trace_marks <file> <key>: who opened the private key <key>, from
# strace's output (strace(1) -f: each line starts with the process id).
kp_trace_marks() {
    python3 -I - "$1" "$2" << 'PY' | while read -r m; do kp_mark "$m"; done
import re
import sys

keygen = set()
out = set()
key = sys.argv[2]
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        m = re.match(r"(\d+)\s+(\w+)\((.*)", line)
        if not m:
            continue
        pid, call, rest = m.group(1), m.group(2), m.group(3)
        if call == "execve":
            if rest.startswith('"/usr/bin/ssh-keygen"'):
                keygen.add(pid)
            else:
                keygen.discard(pid)
        elif call in ("open", "openat", "openat2") and ('"%s"' % key) in rest:
            out.add("kp:keyread:ssh-keygen-opened-key" if pid in keygen
                    else "kp:keyread:other-opened-key")
out.add("kp:keyread:traced")
for m in sorted(out):
    print(m)
PY
}

kp_keys() {
    rm -rf "$KP_W"
    install -d -m 0700 "$KP_W" "$KP_W/liar" "$KP_W/sk" "$KP_W/swap"
    [ -f "$KEY" ] && [ -f "$KEY.pub" ] || infra "no scenario key"
    ssh-keygen -y -P '' -f "$KEY" < /dev/null > /dev/null 2>&1 ||
        infra "the scenario key does not open with the empty passphrase"
    # Made up for this test; typed by the driver from these files.
    printf '%s\n' 'synthetic-test-pp-k59' > "$KP_W/good"
    printf '%s\n' 'synthetic-test-wrong-k59' > "$KP_W/wrong"
    chmod 0600 "$KP_W/good" "$KP_W/wrong"
    cp -p "$KEY" "$KP_W/nopass"
    cp -p "$KEY.pub" "$KP_W/nopass.pub"
    # Another pair, with a passphrase, in no signers.d: only its public
    # key is used (liar). Made before the watch starts.
    ssh-keygen -q -t ed25519 -N "$(cat "$KP_W/good")" -C other -f "$KP_W/other" ||
        infra "cannot make the other key"
    cp -p "$KEY" "$KP_W/liar/key"
    cp -p "$KP_W/other.pub" "$KP_W/liar/key.pub"
    cp -p "$KEY" "$KP_W/sk/key"
    sed 's/^ssh-ed25519 /sk-ssh-ed25519@openssh.com /' "$KEY.pub" > "$KP_W/sk/key.pub"
    grep -q '^sk-ssh-ed25519@openssh.com ' "$KP_W/sk/key.pub" || infra "cannot make the sk public key file"
    ln -s "$KP_W/nopass" "$KP_W/link"
    ln -s "$KP_W/nopass.pub" "$KP_W/link.pub"
    # Root's default key: the same key without a passphrase.
    [ ! -e /root/.config/pezate ] || infra "root already has ~/.config/pezate"
    : > "$KP_W/made-root-config"
    [ -d /root/.config ] || { install -d -m 0700 /root/.config; echo dir > "$KP_W/made-root-config"; }
    install -d -m 0700 /root/.config/pezate
    install -m 0600 "$KEY" /root/.config/pezate/approval_ed25519
    install -m 0644 "$KEY.pub" /root/.config/pezate/approval_ed25519.pub
}

kp_no_passphrase() {
    kp_refused approve approve "$PLAN_ID" --key "$KEY"
    kp_refused dangerous approve --dangerous "$PLAN_ID" --key "$KEY"
    kp_refused rollback rollback "$PLAN_ID" --key "$KEY"
    kp_refused keep keep "$PLAN_ID" --reason fixed_by_hand --key "$KEY"
    kp_refused default approve "$PLAN_ID"
    kp_run notty --no-tty -- /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_refused link approve "$PLAN_ID" --key "$KP_W/link"
    kp_refused liar approve "$PLAN_ID" --key "$KP_W/liar/key"
    kp_refused sk approve "$PLAN_ID" --key "$KP_W/sk/key"
    kp_refused skpub approve "$PLAN_ID" --key "$KP_W/sk/key.pub"
    if [ -x /usr/bin/strace ]; then
        kp_run trace --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" eof -- \
            /usr/bin/strace -f -o "$OUT/kp-trace.txt" -e trace=open,openat,openat2,execve \
            /usr/bin/pezate approve "$PLAN_ID" --key "$KP_W/nopass"
        kp_trace_marks "$OUT/kp-trace.txt" "$KP_W/nopass"
    else
        kp_mark "kp:keyread:no-strace"
    fi
    rm -f /root/.config/pezate/approval_ed25519 /root/.config/pezate/approval_ed25519.pub
    rmdir /root/.config/pezate
    [ ! -s "$KP_W/made-root-config" ] || rmdir /root/.config
    kp_state refusals
}

kp_fix() {
    kp_run fix --rule '(?i)old passphrase[^\n]*:\s?$' enter \
        --rule '(?i)(new|same) passphrase[^\n]*:\s?$' sendfile="$KP_W/good",max=2 -- \
        /usr/bin/ssh-keygen -p -f "$KEY"
    kp_mark "kp:fix:typed=$(kp_count fix 2)"
    if ssh-keygen -y -P '' -f "$KEY" < /dev/null > /dev/null 2>&1; then
        kp_mark "kp:fix:empty-passphrase-opens"
    else
        kp_mark "kp:fix:empty-passphrase-refused"
    fi
}

# kp_signing <t>: add the times the passphrase question of try <t> was
# answered, for the number of signing runs the watch must have seen. A
# wrong or empty passphrase is asked for up to three times, and each
# answer is one signing run. Questions that came after the last answer
# (rule2-over, answered with the end of input) start no run.
kp_signing() {
    n=$(sed -n "s/^kp:$1:rule2=\([0-9]*\)\$/\1/p" "$OUT/kp-$1.marks" | head -n 1)
    KP_SIGN_TRIES=$((KP_SIGN_TRIES + ${n:-0}))
}

kp_agent() {
    sock=$KP_W/agent.sock
    ssh-agent -D -a "$sock" < /dev/null > "$OUT/kp-agent.txt" 2>&1 &
    agent=$!
    w=0
    until [ -S "$sock" ]; do
        [ "$w" -lt 20 ] || infra "ssh-agent did not start"
        sleep 1
        w=$((w + 1))
    done
    kp_run agent-add --env "SSH_AUTH_SOCK=$sock" --rule 'no-such-question-1' enter \
        --rule "$KP_PASS" sendfile="$KP_W/good" -- /usr/bin/ssh-add "$KEY"
    ! grep -q '^kp:agent-add:exit=0$' "$OUT/kp-agent-add.marks" || kp_mark "kp:agent:added"
    # The control: with the agent, and no terminal to ask on, a
    # signature is made without the passphrase.
    rc=0
    printf 'control\n' | SSH_AUTH_SOCK=$sock setsid -w env -u DISPLAY -u SSH_ASKPASS \
        ssh-keygen -q -Y sign -n test@pezate.invalid -f "$KEY" \
        > "$KP_W/control.sig" 2> "$OUT/kp-agent-control.txt" || rc=$?
    if [ "$rc" -eq 0 ] && [ -s "$KP_W/control.sig" ]; then
        kp_mark "kp:agent:control-signed-without-typing"
    fi
    {
        echo '#!/bin/sh'
        echo ": > '$KP_W/askpass-ran'"
        echo "cat '$KP_W/good'"
    } > "$KP_W/askpass.sh"
    chmod 0755 "$KP_W/askpass.sh"
    kp_run agent --env "SSH_AUTH_SOCK=$sock" --env "SSH_ASKPASS=$KP_W/askpass.sh" \
        --env SSH_ASKPASS_REQUIRE=force --env DISPLAY=:0 \
        --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" enter,max=3 -- \
        /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_signing agent
    [ ! -e "$KP_W/askpass-ran" ] || kp_mark "kp:agent:askpass-ran"
    kill "$agent" 2> /dev/null || true
    wait "$agent" 2> /dev/null || true
}

kp_with_passphrase() {
    kp_run notty-pass --no-tty -- /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_run wrong --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" sendfile="$KP_W/wrong",max=3 -- \
        /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_signing wrong
    kp_run empty --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" enter,max=3 -- \
        /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_signing empty
    kp_agent
    if [ -x /usr/bin/strace ]; then
        kp_run trace-sign --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" sendfile="$KP_W/wrong",max=3 -- \
            /usr/bin/strace -f -o "$OUT/kp-trace-sign.txt" -e trace=open,openat,openat2,execve \
            /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
        kp_signing trace-sign
        kp_trace_marks "$OUT/kp-trace-sign.txt" "$KEY"
    fi
    # The key replaced between the first check and the signature.
    cp -p "$KEY" "$KP_W/swap/key"
    cp -p "$KEY.pub" "$KP_W/swap/key.pub"
    cp -p "$KP_W/nopass" "$KP_W/swap/key.new"
    kp_run swap --rule "$KP_ASK" swap="$KP_W/swap/key.new:$KP_W/swap/key",send=y \
        --rule "$KP_PASS" eof -- /usr/bin/pezate approve "$PLAN_ID" --key "$KP_W/swap/key"
    kp_signing swap
    if [ ! -e "$KP_W/swap/key.new" ] &&
        ssh-keygen -y -P '' -f "$KP_W/swap/key" < /dev/null > /dev/null 2>&1; then
        kp_mark "kp:swap:swapped"
    fi
    kp_state failed-tries
}

kp_approve() {
    kp_run good --rule "$KP_ASK" send=y --rule "$KP_PASS" sendfile="$KP_W/good" -- \
        /usr/bin/pezate approve "$PLAN_ID" --key "$KEY"
    kp_signing good
    kp_state good
    kp_refused dangerous-nopass approve --dangerous "$PLAN_ID" --key "$KP_W/nopass"
    kp_state dangerous-nopass
    kp_run dangerous-good --rule "$KP_ASK" send=y,max=20 --rule "$KP_PASS" sendfile="$KP_W/good" -- \
        /usr/bin/pezate approve --dangerous "$PLAN_ID" --key "$KEY"
    kp_signing dangerous-good
    kp_state dangerous-good
}

kp_left_behind() {
    python3 -I "$LIB/key_passphrase_watch.py" marks "$OUT/kp-watch.jsonl" "$KP_W/good" "$KP_W/wrong" \
        > "$OUT/kp-watch.marks" || infra "cannot read the watch's log"
    while read -r m; do kp_mark "$m"; done < "$OUT/kp-watch.marks"
    n=$(sed -n 's/^kp:argv:sign-seen=\([0-9]*\)$/\1/p' "$OUT/kp-watch.marks")
    r=$(sed -n 's/^kp:env:sign-read=\([0-9]*\)$/\1/p' "$OUT/kp-watch.marks")
    kp_mark "kp:sign-tries=$KP_SIGN_TRIES"
    if [ "$KP_SIGN_TRIES" -gt 0 ] && [ "${n:-0}" -eq "$KP_SIGN_TRIES" ]; then
        kp_mark "kp:argv:sign-seen:every-try"
    fi
    if [ "$KP_SIGN_TRIES" -gt 0 ] && [ "${r:-0}" -eq "$KP_SIGN_TRIES" ]; then
        kp_mark "kp:env:sign-read:every-try"
    fi
    hit=no
    for f in "$OUT"/kp-*.tty; do
        if grep -q -F -f "$KP_W/good" "$f" || grep -q -F -f "$KP_W/wrong" "$f"; then
            hit=yes
        fi
    done
    if [ "$hit" = yes ]; then kp_mark "kp:secret:in-transcript"; else kp_mark "kp:secret:not-in-transcripts"; fi
    hit=no
    for d in /etc/pezate /var/lib/pezate /var/lib/pezate-collect /var/lib/pezate-audit \
        /var/log/pezate-exec /run/pezate; do
        [ -e "$d" ] || continue
        if grep -r -q -a -F -f "$KP_W/good" "$d" 2> /dev/null ||
            grep -r -q -a -F -f "$KP_W/wrong" "$d" 2> /dev/null; then
            hit=yes
        fi
    done
    if [ "$hit" = yes ]; then kp_mark "kp:secret:on-disk"; else kp_mark "kp:secret:not-on-disk"; fi
    journalctl -b --no-pager -o cat > "$KP_W/journal.txt" 2> /dev/null || infra "cannot read the journal"
    if grep -q -a -F -f "$KP_W/good" "$KP_W/journal.txt" ||
        grep -q -a -F -f "$KP_W/wrong" "$KP_W/journal.txt"; then
        kp_mark "kp:secret:in-journal"
    else
        kp_mark "kp:secret:not-in-journal"
    fi
    rm -rf "$KP_W"
    [ ! -e "$KP_W" ] && [ ! -e /root/.config/pezate ] && kp_mark "kp:cleanup:done"
    return 0
}

phase_key_passphrase() {
    [ "$(plan_state)" = pending ] || infra "the plan is not pending"
    kp_keys
    rm -f "$KP_W/watch-stop"
    python3 -I "$LIB/key_passphrase_watch.py" watch "$OUT/kp-watch.jsonl" "$KP_W/watch-stop" \
        < /dev/null > "$OUT/kp-watch-err.txt" 2>&1 &
    watch=$!
    sleep 1
    kill -0 "$watch" 2> /dev/null || infra "the watch did not start"
    kp_no_passphrase
    kp_fix
    kp_with_passphrase
    kp_approve
    : > "$KP_W/watch-stop"
    wait "$watch" || infra "the watch failed"
    kp_left_behind
    record_phase "$KP_PHASE" "$(plan_state)"
}

phase_key_passphrase_done() {
    KP_PHASE=after_key_passphrase_done
    [ "$(plan_state)" = done ] || infra "the plan is not done"
    rm -rf "$KP_W"
    install -d -m 0700 "$KP_W"
    ssh-keygen -q -t ed25519 -N '' -C nopass -f "$KP_W/nopass" || infra "cannot make a key"
    kp_refused rollback-nopass rollback "$PLAN_ID" --key "$KP_W/nopass"
    kp_run rollback-empty --rule "$KP_ASK" send=y,max=5 --rule "$KP_PASS" enter,max=3 -- \
        /usr/bin/pezate rollback "$PLAN_ID" --key "$KEY"
    kp_state done-tries
    rm -rf "$KP_W"
    record_phase "$KP_PHASE" "$(plan_state)"
}
