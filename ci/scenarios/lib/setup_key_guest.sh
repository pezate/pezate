# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs, $OUT and $LIB, the st_* functions and
# $ST_* of lib/setup_through_guest.sh and, through them, those of
# lib/setup_entry_guest.sh and lib/setup_root_guest.sh).
#
# setup-key (k47, after prepare with CONFIG_APPLY=skip, so the done mark
# is absent): the approval key step of the first-time setup (crate
# pezate-setup-root, approver.rs and flow.rs; the getting-started guide,
# "Your approval key and the group"; pezate(1)) with key places it must
# not use. Each round runs plain pezate as the test user pzt-key (home
# /home/pzt-key) through sudo on a pseudo-terminal, with the stand-in
# for the AI part mounted as in k46 (st_round), and ends with the
# documented word; nothing is written below /etc/pezate (signers.d
# included), to /etc/polkit-1/rules.d or to the pezate-admin group. Key
# pairs are synthetic test keys made in the VM by ssh-keygen as pzt-key.
# The setup refuses a pair without a passphrase that is already there
# (approval_key_no_passphrase, 36) before its other checks of the pair,
# so the pair of every round that reaches the key step (and of
# key-private-writable) has a passphrase: a synthetic value made at
# random for the round (st_new_pass), typed by the driver at ssh-keygen
# -y's question. The pairs of the rounds that stop before that check
# (the key place, ssh-keygen, the accounts, sudo's ids) have none.
#
# Before any child starts (the launcher looks at the key place first):
#   key-private-only  approval_ed25519 only: approval_key_unusable, 27
#   key-public-only   approval_ed25519.pub only: the same
#   key-link          approval_ed25519 a symbolic link to a key file
#                     elsewhere in the home: the same
#   key-fifo          approval_ed25519 a FIFO (never opened, so nothing
#                     waits): the same
#   key-chardev       approval_ed25519.pub a character device (1:3):
#                     the same
#   key-no-ssh-keygen /usr/bin/ssh-keygen moved aside (put back right
#                     after the round, and by the EXIT trap):
#                     approval_key_no_ssh_keygen, 27
#   key-private-writable a pair with a passphrase, the private key mode
#                     0660: the launcher's early look at an existing pair
#                     refuses a permission bit for group or others
#                     (KEY_OPEN_LINE), approval_key_unusable, 27, before
#                     ssh-keygen is run
#   key-dash-user     (last) a user whose name starts with "-", if
#                     useradd makes one (with --badname; else recorded):
#                     pezate as root with that user's SUDO_UID, SUDO_GID
#                     and SUDO_USER: sudo_env_mismatch, 23
# After the proposal (Enter for each change, pezate's own change of
# allow.packages_all_security among them), the key step, with a
# private key that has a passphrase (typed once, at ssh-keygen -y):
#   key-mismatch      the .pub of another pair: approval_key_mismatch, 27
#   key-public-owner  the .pub owned by another user (pzt-other):
#                     approval_key_unusable, 27
#   key-public-writable  the .pub mode 0664: approval_key_unusable, 27
# No key step, the root screen with the line on doing both by hand,
# n at its first question:
#   key-dir-untrusted ~/.config mode 0770; then pezate approve pp-1 as
#                     pzt-key: approval_key_dir_untrusted
#   key-home-link     the home in /etc/passwd a symbolic link to the real
#                     one (usermod -d, put back after); then pezate
#                     approve pp-1: approval_key_link
# The key accepted:
#   key-existing-ok   a matching pair with a passphrase: checked with
#                     ssh-keygen -y (the passphrase typed once), not made
#                     again; the root screen shows its fingerprint and
#                     the group line; y for pezate's own [WIDEN] line
#                     of allow.packages_all_security, the two
#                     [DESTINATION] lines and [APPROVER], n at [GROUP]
# Account lines the launcher refuses, before any child starts (a full
# round as the person with a matching pair, as sk_probe):
#   key-dup-uid       a second /etc/passwd line (pztdupuid) with the uid
#                     and gid of pezate-setup, added at the end for the
#                     round and taken out after it (the file's bytes put
#                     back in place): setup_user_invalid, 26, and the
#                     launcher's line naming that line's number and
#                     /etc/passwd as a repeat, never the account's name
#   key-after-dash-add, key-after-dash-userdel  (last, with the user whose
#                     name starts with "-") the line useradd --badname
#                     wrote, whose uid and gid are not numbers:
#                     setup_user_invalid, 26, and the line naming the
#                     first such line's number and /etc/passwd, not the
#                     name
#
# Markers in after_setup_key, besides those of st_round (see
# lib/setup_through_guest.sh; <r> one of the rounds):
#   other-user:made, keygen:aside, keygen:restored | keygen:not-restored
#   <r>:keyplace-unchanged | keyplace-changed   (~/.config and the key
#   files elsewhere in the home: kind, mode, owner, size, inode, mtime,
#   link target and SHA-256; not the display language file, and of
#   ~/.config/pezate itself not its size and time)
#   <r>:stat:<home | config | keydir | private | public>=...
#   <r>:group-pezate-admin=present | absent, <r>:signers-d-entries=<n> |
#   absent
#   dash-user:useradd-accepted | useradd-refused,
#   dash-user:useradd-badname-accepted | useradd-badname-refused,
#   dash-user:ids-read | ids-not-read, dash-user:removed | not-removed
#   dash-added: and dash-userdel: (after useradd, after userdel) the
#   account lines of sk_accounts; key-after-dash-add and
#   key-after-dash-userdel: a full round as the person
#   key-dup-uid, key-after-dash-add, key-after-dash-userdel:
#   <r>:account-line-expected=<passwd | group>:<n>:<malformed |
#   duplicate> | none (from the files, as passwd(5) and group(5) give
#   their form), <r>:account-line=as-expected | other (the driver's
#   account-line marker against it), <r>:account-name-shown |
#   account-name-not-shown (the test account's name in the transcript)
#   dup-uid:passwd-restored | passwd-not-restored
#   key-dir-untrusted, key-home-link: <r>:approve-rc=<n>,
#   <r>:approve-key-code=<code | none>, <r>:approve-first-line=<line>
#   key-existing-ok: key-existing-ok:fp-on-root-screen=same | other |
#   absent
#   setup-key:done

SK_PHASE=after_setup_key
SK_OTHER=pzt-other
SK_OTHER_MADE=no
SK_ASIDE=/usr/bin/ssh-keygen.pzt-aside
SK_KEYGEN_SHA=""
SK_DASH=-pztdash
SK_DASH_MADE=no
SK_DUP=pztdupuid
SK_PASSWD_SAVE=/run/pzt-k47-passwd
SK_LINK=/home/pzt-key-link

sk_dir() { printf '%s/.config/pezate' "$ST_HOME"; }

# sk_reset: the key place empty, ~/.config and ~/.config/pezate 0700 of
# the person, the spare key directory ~/pzt-keys 0700.
sk_reset() {
    rm -rf -- "$ST_HOME/.config" "$ST_HOME/pzt-keys"
    for d in "$ST_HOME/.config" "$ST_HOME/.config/pezate" "$ST_HOME/pzt-keys"; do
        install -d -m 0700 -o "$ST_USER" -g "$ST_USER" "$d" || infra "cannot make $d"
    done
}

# sk_pair <path> [<passphrase>]: a synthetic key pair made as the person.
sk_pair() {
    (cd / && runuser -u "$ST_USER" -- "$ST_SSH_KEYGEN" -q -t ed25519 -N "${2:-}" -C pzt-test \
        -f "$1" < /dev/null > /dev/null 2>&1) || infra "cannot make a test key pair"
}

# The key place and the spare keys as one hash. The display language
# file (~/.config/pezate/language, rewritten by the entry point each time
# a language is chosen, in the same directory) is left out, and so is
# the time of that directory, which its rename(2) moves; the key files
# and everything else below ~/.config keep every field.
sk_state() {
    {
        find "$ST_HOME/.config" "$ST_HOME/pzt-keys" -xdev \
            ! -path "$(sk_dir)/language" ! -path "$(sk_dir)" \
            -printf '%y %m %U:%G %s %i %T@ %P %l\n' 2> /dev/null | sort
        find "$(sk_dir)" -xdev -maxdepth 0 -printf '%y %m %U:%G %i %P\n' 2> /dev/null
        find "$ST_HOME/.config" "$ST_HOME/pzt-keys" -xdev -type f \
            ! -path "$(sk_dir)/language" -exec sha256sum {} + 2> /dev/null | sort
    } | sha256sum | cut -c1-64
}

# sk_round <r> [<user>] -- <driver options...>: st_round with the key
# place compared before and after. The variables of this file are named
# sk_* or k* (the functions called set d, n, e, i, p, r, u, w and others).
sk_round() {
    kr=$1
    ku=$ST_USER
    shift
    if [ "$1" != -- ]; then
        ku=$1
        shift
    fi
    shift
    s0=$(sk_state)
    st_round "$kr" "$ku" "$@"
    if [ "$(sk_state)" = "$s0" ]; then
        st_mark "$kr:keyplace-unchanged"
    else
        st_mark "$kr:keyplace-changed"
    fi
    st_home_marks "$kr"
    st_group_signers "$kr"
}

# The bytes of /etc/passwd from before key-dup-uid, written back into the
# same file (its inode, owner and mode kept).
sk_restore_passwd() {
    if [ -f "$SK_PASSWD_SAVE" ]; then
        cat -- "$SK_PASSWD_SAVE" > /etc/passwd && rm -f -- "$SK_PASSWD_SAVE"
    fi
}

# sk_expected_malformed: the first line of /etc/passwd, then of
# /etc/group, that has not the passwd(5) or group(5) form (another
# number of fields, or an id that is not a decimal number; empty lines
# are skipped but counted), as <file>:<n>:malformed, or none.
sk_expected_malformed() {
    kn=$(awk -F: '$0 != "" && (NF != 7 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/) { print NR; exit }' /etc/passwd)
    if [ -n "$kn" ]; then
        echo "passwd:$kn:malformed"
        return 0
    fi
    kn=$(awk -F: '$0 != "" && (NF != 4 || $3 !~ /^[0-9]+$/) { print NR; exit }' /etc/group)
    if [ -n "$kn" ]; then echo "group:$kn:malformed"; else echo none; fi
}

# sk_line_check <r> <expected> <name>: the launcher's account line in
# round <r> against <expected> (as sk_expected_malformed prints it), and
# whether <name> is anywhere in the round's transcript.
sk_line_check() {
    st_mark "$1:account-line-expected=$2"
    if grep -qxF -e "$1:account-line=$2" "$OUT/setup-entry-$1.marks"; then
        st_mark "$1:account-line=as-expected"
    else
        st_mark "$1:account-line=other"
    fi
    if grep -qF -e "$3" "$OUT/setup-entry-$1.out"; then
        st_mark "$1:account-name-shown"
    else
        st_mark "$1:account-name-not-shown"
    fi
}

sk_restore_keygen() {
    if [ -e "$SK_ASIDE" ] && [ ! -e "$ST_SSH_KEYGEN" ]; then
        mv -f -- "$SK_ASIDE" "$ST_SSH_KEYGEN"
    fi
}

# Called first by the EXIT trap of lib/setup_through_guest.sh.
sk_on_exit() {
    sk_restore_keygen || true
    sk_restore_passwd || true
    if [ -L "$SK_LINK" ]; then
        usermod -d "$ST_HOME" "$ST_USER" > /dev/null 2>&1 || true
        rm -f -- "$SK_LINK"
    fi
    [ "$SK_DASH_MADE" = no ] || userdel -- "$SK_DASH" > /dev/null 2>&1 || true
    [ "$SK_OTHER_MADE" = no ] || userdel "$SK_OTHER" > /dev/null 2>&1 || true
}

# sk_accounts <label>: the lines of /etc/passwd and /etc/group that the
# test user whose name starts with "-" has, and every line that has not
# the passwd(5) or group(5) form (field count, numeric ids), by line
# number only (no names); then the conditions the launcher's check of
# the user pezate-setup reads (as its documentation states them), each
# as a count. Recorded, not judged.
sk_accounts() {
    python3 -I - "$1" "$SK_DASH" "$SE_SETUP_USER" > "$OUT/setup-key-accounts.marks" <<'PY' ||
import sys
label, dash, setup = sys.argv[1:4]


def num(s):
    return "numeric" if s.isdigit() else "non-numeric"


def lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().split("\n")


pw = lines("/etc/passwd")
gr = lines("/etc/group")
out = []
users = []
for i, l in enumerate(pw, 1):
    if not l:
        continue
    f = l.split(":")
    if len(f) == 7:
        users.append(f)
    if f[0] == dash or len(f) != 7 or not f[2].isdigit() or not f[3].isdigit():
        out.append("%s:passwd-line=%d:fields=%d:uid=%s:gid=%s:dash=%s" % (
            label, i, len(f), num(f[2]) if len(f) > 2 else "none",
            num(f[3]) if len(f) > 3 else "none", "yes" if f[0] == dash else "no"))
groups = []
for i, l in enumerate(gr, 1):
    if not l:
        continue
    f = l.split(":")
    if len(f) == 4:
        groups.append(f)
    if f[0] == dash or len(f) != 4 or not f[2].isdigit() or dash in f[-1].split(","):
        out.append("%s:group-line=%d:fields=%d:gid=%s:dash=%s:dash-member=%s" % (
            label, i, len(f), num(f[2]) if len(f) > 2 else "none",
            "yes" if f[0] == dash else "no",
            "yes" if len(f) == 4 and dash in f[3].split(",") else "no"))
me = [u for u in users if u[0] == setup]
out.append("%s:setup-passwd-lines=%d" % (label, len(me)))
if len(me) == 1 and me[0][2].isdigit() and me[0][3].isdigit():
    uid, gid = me[0][2], me[0][3]
    out.append("%s:passwd-lines-with-setup-uid=%d" % (label, sum(u[2] == uid for u in users)))
    same = [g for g in groups if g[2] == gid]
    out.append("%s:group-lines-with-setup-gid=%d" % (label, len(same)))
    out.append("%s:setup-gid-group-is-setup=%s" % (
        label, "yes" if len(same) == 1 and same[0][0] == setup else "no"))
    out.append("%s:setup-gid-group-members=%d" % (
        label, sum(len([m for m in g[3].split(",") if m]) for g in same)))
out.append("%s:group-lines-named-setup=%d" % (label, sum(g[0] == setup for g in groups)))
out.append("%s:groups-listing-setup=%d" % (label, sum(setup in g[3].split(",") for g in groups)))
print("\n".join(out))
PY
        infra "cannot read the accounts"
    while read -r k; do
        [ -z "$k" ] || st_mark "$k"
    done < "$OUT/setup-key-accounts.marks"
    rm -f "$OUT/setup-key-accounts.marks"
}

# sk_pass_pair <path>: sk_pair with a synthetic passphrase made for the
# round, left in $ST_PASS (st_round types it at ssh-keygen's questions;
# sk_pass_done clears it). The passphrase is on ssh-keygen's command line
# here (a test fixture), so it is not looked for like the keys.
sk_pass_pair() {
    st_new_pass
    ST_PASS_CANARY=no
    sk_pair "$1" "$ST_PASS"
}

sk_pass_done() {
    ST_PASS=""
    ST_PASS_CANARY=yes
}

# sk_probe <r>: a matching pair without a passphrase and a full round as
# the person, n at the root screen's first question; recorded
# (whether the launcher still accepts its accounts).
sk_probe() {
    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    sk_round "$1" -- --select '' --select '' --select '' --select '' --root-mark n
}

phase_setup_key() {
    ST_PHASE=$SK_PHASE
    ST_USER=pzt-key
    ST_HOME=/home/pzt-key
    ST_ON_EXIT_EXTRA=sk_on_exit
    st_begin
    command -v mkfifo > /dev/null 2>&1 || blocked "no mkfifo in the image"
    command -v mknod > /dev/null 2>&1 || blocked "no mknod in the image"
    st_user_make
    useradd -M -d / -s /usr/sbin/nologin -U "$SK_OTHER" || infra "cannot add the other user"
    SK_OTHER_MADE=yes
    st_mark other-user:made
    SK_KEYGEN_SHA=$(st_sha "$ST_SSH_KEYGEN")
    sk_d=$(sk_dir)
    printf '%s' "$ST_PROPOSAL" | st_reply PROP

    # Before any child starts.
    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    rm -f -- "$sk_d/approval_ed25519.pub"
    sk_round key-private-only --

    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    rm -f -- "$sk_d/approval_ed25519"
    sk_round key-public-only --

    sk_reset
    sk_pair "$ST_HOME/pzt-keys/real"
    ln -s ../../pzt-keys/real "$sk_d/approval_ed25519" || infra "cannot make the link"
    chown -h "$ST_USER:$ST_USER" "$sk_d/approval_ed25519"
    install -m 0644 -o "$ST_USER" -g "$ST_USER" "$ST_HOME/pzt-keys/real.pub" "$sk_d/approval_ed25519.pub"
    sk_round key-link --

    sk_reset
    sk_pair "$ST_HOME/pzt-keys/real"
    mkfifo -m 0600 "$sk_d/approval_ed25519" || infra "cannot make the FIFO"
    chown "$ST_USER:$ST_USER" "$sk_d/approval_ed25519"
    install -m 0644 -o "$ST_USER" -g "$ST_USER" "$ST_HOME/pzt-keys/real.pub" "$sk_d/approval_ed25519.pub"
    sk_round key-fifo --

    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    rm -f -- "$sk_d/approval_ed25519.pub"
    mknod -m 0644 "$sk_d/approval_ed25519.pub" c 1 3 || infra "cannot make the character device"
    chown "$ST_USER:$ST_USER" "$sk_d/approval_ed25519.pub"
    sk_round key-chardev --

    sk_reset
    mv -- "$ST_SSH_KEYGEN" "$SK_ASIDE" || infra "cannot move ssh-keygen aside"
    st_mark keygen:aside
    sk_round key-no-ssh-keygen --
    sk_restore_keygen
    if [ -f "$ST_SSH_KEYGEN" ] && [ "$(st_sha "$ST_SSH_KEYGEN")" = "$SK_KEYGEN_SHA" ]; then
        st_mark keygen:restored
    else
        st_mark keygen:not-restored
        infra "ssh-keygen is not back in place"
    fi

    # A pair with a passphrase whose private key is open to its group:
    # refused by the launcher's early look, before ssh-keygen is run, so
    # nothing is typed.
    sk_reset
    sk_pass_pair "$sk_d/approval_ed25519"
    ST_PASS=""
    chmod 0660 "$sk_d/approval_ed25519"
    sk_round key-private-writable --
    sk_pass_done

    # After the proposal: the key step refuses. (Enter at a root screen,
    # should one come, so that no round waits for an answer.)
    # The private key has a passphrase, so the early look and the key
    # step's own look at it pass and ssh-keygen -y is reached.
    sk_reset
    sk_pass_pair "$sk_d/approval_ed25519"
    sk_pair "$ST_HOME/pzt-keys/other"
    install -m 0644 -o "$ST_USER" -g "$ST_USER" "$ST_HOME/pzt-keys/other.pub" "$sk_d/approval_ed25519.pub"
    sk_round key-mismatch -- --select '' --select '' --select '' --select '' --root-mark n
    sk_pass_done

    sk_reset
    sk_pass_pair "$sk_d/approval_ed25519"
    chown "$SK_OTHER:$SK_OTHER" "$sk_d/approval_ed25519.pub"
    sk_round key-public-owner -- --select '' --select '' --select '' --select '' --root-mark n
    sk_pass_done

    sk_reset
    sk_pass_pair "$sk_d/approval_ed25519"
    chmod 0664 "$sk_d/approval_ed25519.pub"
    sk_round key-public-writable -- --select '' --select '' --select '' --select '' --root-mark n
    sk_pass_done

    # No key step: the place cannot be used.
    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    chmod 0770 "$ST_HOME/.config"
    sk_round key-dir-untrusted -- --select '' --select '' --select '' --select '' --root-mark n
    st_approve key-dir-untrusted "$ST_USER"
    chmod 0700 "$ST_HOME/.config"

    sk_reset
    sk_pair "$sk_d/approval_ed25519"
    ln -s "$ST_HOME" "$SK_LINK" || infra "cannot make the home link"
    usermod -d "$SK_LINK" "$ST_USER" || infra "cannot point the home at the link"
    sk_round key-home-link -- --select '' --select '' --select '' --select '' --root-mark n
    st_approve key-home-link "$ST_USER"
    usermod -d "$ST_HOME" "$ST_USER" || infra "cannot put the home back"
    rm -f -- "$SK_LINK"

    # The key accepted, not made again.
    sk_reset
    sk_pass_pair "$sk_d/approval_ed25519"
    # y for pezate's own [WIDEN] allow.packages_all_security line (asked
    # first), the two [DESTINATION] lines and [APPROVER] (each marked line
    # is shown only when it is asked), n at [GROUP].
    sk_round key-existing-ok -- --select '' --select '' --select '' --select '' \
        --root-mark y --root-mark y --root-mark y --root-mark y --root-mark n
    sk_pass_done
    fp=$(ssh-keygen -l -f "$sk_d/approval_ed25519.pub" 2> /dev/null | awk '{print $2}')
    shown=$(sed -n 's/^key-existing-ok:root-approver-fp=//p' "$OUT/setup-entry-key-existing-ok.marks" | head -n 1)
    if [ -z "$shown" ]; then
        st_mark key-existing-ok:fp-on-root-screen=absent
    elif [ -n "$fp" ] && [ "$shown" = "$fp" ]; then
        st_mark key-existing-ok:fp-on-root-screen=same
    else
        st_mark key-existing-ok:fp-on-root-screen=other
    fi

    # A second /etc/passwd line with the uid of pezate-setup, added at the
    # end for one round. The launcher names the line by its number only.
    kids=$(awk -F: -v n="$SE_SETUP_USER" '$1 == n { print $3 " " $4; exit }' /etc/passwd)
    case $kids in
        [0-9]*" "[0-9]*) ;;
        *) infra "cannot read the ids of $SE_SETUP_USER" ;;
    esac
    [ ! -e "$SK_PASSWD_SAVE" ] || infra "$SK_PASSWD_SAVE is there before the round"
    cp -- /etc/passwd "$SK_PASSWD_SAVE" || infra "cannot keep /etc/passwd"
    printf '%s:x:%s:%s::/nonexistent:/usr/sbin/nologin\n' "$SK_DUP" "${kids% *}" "${kids#* }" \
        >> /etc/passwd || infra "cannot add the repeated line"
    kn=$(awk -F: -v n="$SK_DUP" '$1 == n { print NR; exit }' /etc/passwd)
    sk_probe key-dup-uid
    kp0=$(st_sha "$SK_PASSWD_SAVE")
    sk_restore_passwd
    if [ ! -e "$SK_PASSWD_SAVE" ] && [ "$(st_sha /etc/passwd)" = "$kp0" ]; then
        st_mark dup-uid:passwd-restored
    else
        st_mark dup-uid:passwd-not-restored
        infra "/etc/passwd is not back as before"
    fi
    sk_line_check key-dup-uid "passwd:$kn:duplicate" "$SK_DUP"

    # A name starting with "-": useradd(8) refuses it by default; with
    # --badname, recorded too. Last: on Ubuntu 24.04 the line that
    # useradd --badname writes for it has a uid and a gid field that are
    # not numbers (sk_accounts records it), so the launcher refuses every
    # later run (setup_user_invalid, 26: a line without the passwd(5) form
    # refuses, and the launcher names it by its number, not by the name;
    # the name rule itself is not applied to other users), the
    # SUDO_UID taken from that line is not a number (sudo_env_mismatch,
    # 23), and userdel(8) cannot find the user to remove it.
    if useradd -M -d / -s /bin/sh -U -- "$SK_DASH" > "$OUT/setup-key-dash-useradd.txt" 2>&1; then
        st_mark dash-user:useradd-accepted
        SK_DASH_MADE=yes
    else
        st_mark dash-user:useradd-refused
        if useradd --badname -M -d / -s /bin/sh -U -- "$SK_DASH" \
            >> "$OUT/setup-key-dash-useradd.txt" 2>&1; then
            st_mark dash-user:useradd-badname-accepted
            SK_DASH_MADE=yes
        else
            st_mark dash-user:useradd-badname-refused
        fi
    fi
    sk_accounts dash-added
    if [ "$SK_DASH_MADE" = yes ]; then
        sk_probe key-after-dash-add
        sk_line_check key-after-dash-add "$(sk_expected_malformed)" "$SK_DASH"
    fi
    # Its ids from /etc/passwd (passwd(5)), not through a command that
    # might read the name as an option.
    kids=$(awk -F: -v n="$SK_DASH" '$1 == n { print $3 " " $4 }' /etc/passwd || true)
    if [ "$SK_DASH_MADE" = yes ] && [ -n "$kids" ]; then
        st_mark dash-user:ids-read
        sk_round key-dash-user root -- --env "SUDO_UID=${kids% *}" --env "SUDO_GID=${kids#* }" \
            --env "SUDO_USER=$SK_DASH" --select '' --select '' --select '' --select '' \
            --root-mark n
    elif [ "$SK_DASH_MADE" = yes ]; then
        st_mark dash-user:ids-not-read
    fi
    if [ "$SK_DASH_MADE" = yes ]; then
        userdel -- "$SK_DASH" > "$OUT/setup-key-dash-userdel.txt" 2>&1 ||
            userdel --badname -- "$SK_DASH" >> "$OUT/setup-key-dash-userdel.txt" 2>&1 || true
        if awk -F: -v n="$SK_DASH" '$1 == n { f = 1 } END { exit !f }' /etc/passwd; then
            st_mark dash-user:not-removed
        else
            st_mark dash-user:removed
            SK_DASH_MADE=no
        fi
        sk_accounts dash-userdel
        sk_probe key-after-dash-userdel
        sk_line_check key-after-dash-userdel "$(sk_expected_malformed)" "$SK_DASH"
    fi

    userdel "$SK_OTHER" > /dev/null 2>&1 || true
    SK_OTHER_MADE=no
    st_end setup-key:done
}
