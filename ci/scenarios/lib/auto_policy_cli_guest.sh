# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs, exec_answer_wait, $OUT, $BASE, $LIB, $HOST_ID_FILE, and
# ap_status, ap_wait, ap_audit and $AP_WORK of lib/auto_policy_guest.sh).
# Inside a disposable test VM only.
#
# ap-cli (k49, after prepare on a host declared Protect-0 with
# approval.mode = "auto-low-risk"): the policy made the documented way,
# `sudo pezate-config-apply --auto-policy` (pezate-config-apply(8),
# "Automatic approval"), driven on a pseudo-terminal by
# lib/auto_policy_drive.py. A test user is made here (pztapuser, its own
# group, in pezate-admin, a login shell) with an approval key made as that
# user with ssh-keygen in ~/.config/pezate/approval_ed25519 (ed25519, a
# passphrase made here at random), its public half in
# /etc/pezate/signers.d, and a sudoers drop-in that lets it run
# `/usr/sbin/pezate-config-apply --auto-policy` only. A second key without
# a passphrase is made beside it for the nopass run (below). The
# passphrase and the private keys stay in root-only or the user's own
# files outside $OUT and are removed at the end; the last step looks for
# them in every file of $OUT.
#
# Runs, in this order (driver markers "<run>:..." are listed at the top
# of lib/auto_policy_drive.py):
#   decline      as the user through sudo, Enter at the question: nothing
#                written
#   sign         as the user through sudo, from a shell that has fd 7 open
#                on a canary file (sudo closes it): y, the ssh-keygen
#                child's /proc entries recorded at its passphrase
#                question, the passphrase typed; placed
#   nopass       as the user through sudo, the key without a passphrase
#                in place of the user's key (put back after), y:
#                approval_key_no_passphrase (33), nothing written
#   root-fd      as root without sudo, SUDO_UID, SUDO_USER and SUDO_GID of
#                the user set by hand and fd 3 open on /dev/null:
#                auto_fd_inherited (3), nothing asked, nothing written
#   root-nofd    the same without fd 3, n at the question (the replace
#                question, a policy being in place): nothing written
#   not-pl0      pezate.toml declaring PL1 (the file put back after), as
#                the user through sudo: auto_not_pl0 (16), nothing written
#
# Markers in after_ap_cli, besides the driver's:
#   user:made, user:in-pezate-admin, key:made, key:alt-made,
#   key:registered, sudoers:ok
#   <run>:dir=unchanged | <run>:dir=changed   /etc/pezate/auto-approval
#     (names, owner, mode, sha256) before and after the run
#   <run>:dir=absent-after                    no directory after the run
#   sign:file:policy=root:root:644, sign:file:sig=root:root:644,
#   sign:dir=root:root:755, sign:dir-entries=2
#   sign:file=shown            policy.json is the line shown on the screen
#   sign:placed-hash=file      the placed line names policy.json's SHA-256
#   sign:placed-fp=user-key    the placed line names the user key's
#                              fingerprint (ssh-keygen -l -E sha256)
#   sign:sig=user-key          ssh-keygen -Y verify with the user's public
#                              key as the only allowed signer, namespace
#                              pezate-policy/1, accepts it
#   sign:journal:auto_policy_placed, sign:journal:sudo_uid=user|other,
#   sign:journal:replaced=no|yes   the tool's line in the journal
#   placed:...                 ap_wait/ap_status after the policy was
#                              placed (lib/auto_policy_guest.sh)
#   audit:...                  ap_audit (the signer is the user's key)
#   not-pl0:config-restored
#   canary:passphrase=absent|found, canary:private-key=absent|found,
#   canary:alt-private-key=absent|found   in every file of $OUT
#   cleanup:done, ap-cli:done

AC_W=$BASE/ap-cli
AC_USER=pztapuser
AC_CANARY=/var/tmp/pzt-ap-fd7-canary
AC_SUDOERS=/etc/sudoers.d/90-pezate-scenario-ap-cli
AC_DIR=/etc/pezate/auto-approval
AC_CONF=/etc/pezate/pezate.toml

ac_mark() { observe phase after_ap_cli path-present "$1"; }

# The policy directory: names, kind, owner, mode, size and sha256.
ac_dir_state() {
    if [ ! -e "$AC_DIR" ]; then
        echo absent
        return 0
    fi
    stat -c '%n %F %U:%G %a' "$AC_DIR"
    find "$AC_DIR" -mindepth 1 | LC_ALL=C sort | while IFS= read -r f; do
        if [ -f "$f" ] && [ ! -L "$f" ]; then
            printf '%s %s\n' "$(stat -c '%n %F %U:%G %a %s' "$f")" "$(sha256sum < "$f" | cut -d ' ' -f 1)"
        else
            stat -c '%n %F %U:%G %a' "$f"
        fi
    done
}

# ac_drive <run> [driver options] -- <argv>: the driver, its markers, and
# whether the policy directory changed.
ac_drive() {
    r=$1
    shift
    ac_dir_state > "$AC_W/dir-before-$r"
    python3 -I "$LIB/auto_policy_drive.py" "$r" "$OUT/ap-cli-$r" "$@" > "$AC_W/marks-$r" 2> "$OUT/ap-cli-$r.driver-err" ||
        infra "the pty driver failed for $r"
    while read -r x; do
        ac_mark "$x"
    done < "$AC_W/marks-$r"
    ac_dir_state > "$AC_W/dir-after-$r"
    if cmp -s "$AC_W/dir-before-$r" "$AC_W/dir-after-$r"; then
        ac_mark "$r:dir=unchanged"
    else
        ac_mark "$r:dir=changed"
    fi
    [ -e "$AC_DIR" ] || ac_mark "$r:dir=absent-after"
}

# As the user, in a shell with fd 7 open on the canary (sudo closes it):
# runuser -u <user> -- /bin/sh $AC_RUN $AC_CANARY. The script is written
# by phase_ap_cli (root, 0755, outside $OUT).
AC_RUN=/var/tmp/pzt-ap-sudo-run.sh

ac_cleanup() {
    rm -f "$AC_SUDOERS" "$AC_CANARY" "$AC_RUN" /etc/pezate/signers.d/pztapuser.pub \
        /etc/pezate/signers.d/pztapuser-alt.pub
    if [ -f "$AC_W/pezate.toml.orig" ]; then
        install -m 0644 -o root -g root "$AC_W/pezate.toml.orig" "$AC_CONF" 2> /dev/null || true
    fi
    if id "$AC_USER" > /dev/null 2>&1; then
        userdel -r "$AC_USER" > /dev/null 2>&1 || true
    fi
    rm -rf "$AC_W"
}

# Look for the passphrase and the private keys' bodies in every file of
# $OUT; prints the markers.
ac_canaries() {
    python3 -I - "$OUT" "$AC_W/pass" "$1" "$2" <<'PY'
import os, sys
out, pfile, key, alt = sys.argv[1:5]
def body(path):
    try:
        lines = open(path, "rb").read().split(b"\n")
    except OSError:
        return []
    return [l.strip() for l in lines if l.strip() and not l.startswith(b"-----") and len(l.strip()) >= 20]
needles = {"passphrase": [open(pfile, "rb").read().strip()],
           "private-key": body(key), "alt-private-key": body(alt)}
found = {k: False for k in needles}
for root, _, files in os.walk(out):
    for n in files:
        try:
            data = open(os.path.join(root, n), "rb").read()
        except OSError:
            continue
        for k, ns in needles.items():
            if any(x and x in data for x in ns):
                found[k] = True
for k in sorted(found):
    print("canary:%s=%s" % (k, "found" if found[k] else "absent"))
PY
}

phase_ap_cli() {
    P=after_ap_cli
    observe phase $P state checked
    exec_answer_wait $P
    [ -s "$HOST_ID_FILE" ] || infra "no host id file"
    [ -x /usr/bin/sudo ] && [ -x /usr/sbin/runuser ] || infra "sudo or runuser missing"
    rm -rf "$AC_W" "$AP_WORK"
    install -d -m 0700 "$AC_W" "$AP_WORK"
    : > "$AP_WORK/not-after"
    : > "$AP_WORK/shas"
    trap 'ac_cleanup' EXIT
    cp -p "$AC_CONF" "$AC_W/pezate.toml.orig"
    grep -q '^protection_level = "PL0"$' "$AC_CONF" || infra "the case's pezate.toml must declare PL0"
    ap_status $P before

    # The test user and its keys (made as the user; the passphrase is
    # random, kept in a root-only file).
    id "$AC_USER" > /dev/null 2>&1 && infra "$AC_USER exists already"
    useradd -m -U -s /bin/bash "$AC_USER" > "$OUT/ap-cli-useradd.txt" 2>&1 || infra "useradd failed"
    ac_mark user:made
    usermod -aG pezate-admin "$AC_USER" || infra "cannot add $AC_USER to pezate-admin"
    id -nG "$AC_USER" | tr ' ' '\n' | grep -qx pezate-admin && ac_mark user:in-pezate-admin
    AC_UID=$(id -u "$AC_USER")
    AC_GID=$(id -g "$AC_USER")
    AC_HOME=$(getent passwd "$AC_USER" | cut -d: -f6)
    python3 -I -c 'import secrets; print(secrets.token_urlsafe(18))' > "$AC_W/pass"
    chmod 0600 "$AC_W/pass"
    AC_KEY=$AC_HOME/.config/pezate/approval_ed25519
    AC_ALT=$AC_HOME/.pzt-alt/approval_ed25519
    runuser -u "$AC_USER" -- sh -c 'umask 077 && mkdir -p "$HOME/.config/pezate" "$HOME/.pzt-alt" && chmod 0700 "$HOME/.config/pezate" "$HOME/.pzt-alt"' ||
        infra "cannot make the key directory as $AC_USER"
    runuser -u "$AC_USER" -- ssh-keygen -q -t ed25519 -N "$(cat "$AC_W/pass")" -C pzt-ap-test -f "$AC_KEY" \
        > /dev/null 2>&1 || infra "ssh-keygen failed as $AC_USER"
    [ -f "$AC_KEY" ] && [ -f "$AC_KEY.pub" ] && ac_mark key:made
    runuser -u "$AC_USER" -- ssh-keygen -q -t ed25519 -N '' -C pzt-ap-test-alt -f "$AC_ALT" \
        > /dev/null 2>&1 || infra "ssh-keygen failed as $AC_USER (alt)"
    [ -f "$AC_ALT" ] && ac_mark key:alt-made
    install -m 0644 -o root -g root "$AC_KEY.pub" /etc/pezate/signers.d/pztapuser.pub ||
        infra "cannot register the key"
    install -m 0644 -o root -g root "$AC_ALT.pub" /etc/pezate/signers.d/pztapuser-alt.pub ||
        infra "cannot register the alt key"
    ac_mark key:registered
    cp "$AC_KEY.pub" "$AP_WORK/signer.pub"
    printf '%s ALL=(root) NOPASSWD: /usr/sbin/pezate-config-apply --auto-policy\n' "$AC_USER" > "$AC_W/sudoers"
    visudo -cf "$AC_W/sudoers" > /dev/null 2>&1 || infra "the sudoers drop-in does not parse"
    install -m 0440 -o root -g root "$AC_W/sudoers" "$AC_SUDOERS" || infra "cannot place the sudoers drop-in"
    ac_mark sudoers:ok
    printf 'pzt-ap-fd7-canary\n' > "$AC_CANARY"
    chmod 0644 "$AC_CANARY"
    printf '%s\n' 'exec 7<"$1" || exit 99' \
        'exec /usr/bin/sudo -n /usr/sbin/pezate-config-apply --auto-policy' > "$AC_RUN"
    chmod 0755 "$AC_RUN"
    set -- /usr/sbin/runuser -u "$AC_USER" -- /bin/sh "$AC_RUN" "$AC_CANARY"

    # Enter at the question: nothing written.
    ac_drive decline --answer ENTER -- "$@"

    # y, with fd 7 open in the shell that runs sudo.
    since=$(date +%s)
    ac_drive sign --answer y --pass-file "$AC_W/pass" --canary "$AC_CANARY" --key "$AC_KEY" \
        --uid "$AC_UID" --gid "$AC_GID" -- "$@"
    run=sign
    if [ -f "$AC_DIR/policy.json" ]; then
        ap_now > "$AP_WORK/changed"
        sha256sum "$AC_DIR/policy.json" | cut -d ' ' -f 1 >> "$AP_WORK/shas"
        sed -n 's/.*"not_after":"\([0-9TZ:-]*\)".*/\1/p' "$AC_DIR/policy.json" > "$AP_WORK/not-after"
        ac_mark "$run:file:policy=$(stat -c '%U:%G:%a' "$AC_DIR/policy.json")"
        [ ! -f "$AC_DIR/policy.json.sig" ] || ac_mark "$run:file:sig=$(stat -c '%U:%G:%a' "$AC_DIR/policy.json.sig")"
        ac_mark "$run:dir=$(stat -c '%U:%G:%a' "$AC_DIR")"
        ac_mark "$run:dir-entries=$(find "$AC_DIR" -mindepth 1 | wc -l)"
        if [ -f "$OUT/ap-cli-$run.shown" ] && cmp -s "$OUT/ap-cli-$run.shown" "$AC_DIR/policy.json"; then
            ac_mark "$run:file=shown"
        fi
        fsha=$(sha256sum < "$AC_DIR/policy.json" | cut -d ' ' -f 1)
        fp=$(ssh-keygen -l -E sha256 -f "$AP_WORK/signer.pub" 2> /dev/null | awk '{print $2}')
        if [ -f "$OUT/ap-cli-$run.placed" ]; then
            read -r ph pfp pu < "$OUT/ap-cli-$run.placed" || true
            case $ph in *"$fsha"*) ac_mark "$run:placed-hash=file" ;; *) ac_mark "$run:placed-hash=other" ;; esac
            if [ -n "$fp" ] && [ "$pfp" = "$fp" ]; then
                ac_mark "$run:placed-fp=user-key"
            else
                ac_mark "$run:placed-fp=other"
            fi
        fi
        printf '%s %s\n' "$AC_USER" "$(cut -d ' ' -f 1,2 "$AP_WORK/signer.pub")" > "$AC_W/allowed"
        if [ -f "$AC_DIR/policy.json.sig" ] &&
            ssh-keygen -Y verify -f "$AC_W/allowed" -I "$AC_USER" -n pezate-policy/1 \
                -s "$AC_DIR/policy.json.sig" < "$AC_DIR/policy.json" > "$OUT/ap-cli-verify.txt" 2>&1; then
            ac_mark "$run:sig=user-key"
        else
            ac_mark "$run:sig=not-verified"
        fi
        journalctl --since "@$since" --no-pager -o cat 2> /dev/null |
            grep '^auto_policy_placed ' > "$OUT/ap-cli-journal.txt" || true
        if [ -s "$OUT/ap-cli-journal.txt" ]; then
            ac_mark "$run:journal:auto_policy_placed"
            l=$(head -n 1 "$OUT/ap-cli-journal.txt")
            case " $l " in *" sudo_uid=$AC_UID "*) ac_mark "$run:journal:sudo_uid=user" ;; *) ac_mark "$run:journal:sudo_uid=other" ;; esac
            case " $l " in *" replaced=no "*) ac_mark "$run:journal:replaced=no" ;; *" replaced=yes "*) ac_mark "$run:journal:replaced=yes" ;; esac
        fi
        # The executor reads it (at least every minute).
        ap_wait $P placed
    fi

    # The key without a passphrase in place of the user's (the user's is
    # kept aside and put back after): y, then approval_key_no_passphrase.
    runuser -u "$AC_USER" -- sh -c 'cd "$HOME" && cp -p .config/pezate/approval_ed25519 .pzt-alt/saved && cp -p .config/pezate/approval_ed25519.pub .pzt-alt/saved.pub && cp .pzt-alt/approval_ed25519 .config/pezate/approval_ed25519 && cp .pzt-alt/approval_ed25519.pub .config/pezate/approval_ed25519.pub' ||
        infra "cannot put the alt key in place"
    ac_drive nopass --answer y -- "$@"
    runuser -u "$AC_USER" -- sh -c 'cd "$HOME" && mv .pzt-alt/saved .config/pezate/approval_ed25519 && mv .pzt-alt/saved.pub .config/pezate/approval_ed25519.pub' ||
        infra "cannot put the user's key back"

    # Root without sudo, with sudo's variables set by hand and fd 3 open.
    ac_drive root-fd --answer n \
        --env "SUDO_UID=$AC_UID" --env "SUDO_USER=$AC_USER" --env "SUDO_GID=$AC_GID" -- \
        /bin/sh -c 'exec 3</dev/null && exec /usr/sbin/pezate-config-apply --auto-policy'
    # The same without fd 3, n at the question.
    ac_drive root-nofd --answer n \
        --env "SUDO_UID=$AC_UID" --env "SUDO_USER=$AC_USER" --env "SUDO_GID=$AC_GID" -- \
        /usr/sbin/pezate-config-apply --auto-policy

    # Not Protect-0: the file declares PL1 for this run only.
    sed 's/^protection_level = "PL0"$/protection_level = "PL1"/' "$AC_W/pezate.toml.orig" > "$AC_W/pl1.toml"
    install -m 0644 -o root -g root "$AC_W/pl1.toml" "$AC_CONF" || infra "cannot put the PL1 file in place"
    ac_drive not-pl0 --answer n -- "$@"
    install -m 0644 -o root -g root "$AC_W/pezate.toml.orig" "$AC_CONF" || infra "cannot put pezate.toml back"
    cmp -s "$AC_W/pezate.toml.orig" "$AC_CONF" && ac_mark not-pl0:config-restored

    ap_status $P end
    ap_audit $P
    ac_canaries "$AC_KEY" "$AC_ALT" > "$AC_W/canary-marks" || infra "cannot look for the canaries"
    while read -r x; do
        ac_mark "$x"
    done < "$AC_W/canary-marks"
    ac_cleanup
    trap - EXIT
    rm -rf "$AP_WORK"
    ac_mark cleanup:done
    ac_mark ap-cli:done
    copy_logs
}
