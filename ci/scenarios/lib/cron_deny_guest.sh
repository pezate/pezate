# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs, $OUT, $BASE and $CASE).
#
# cron-deny (k30, after prepare with CONFIG_APPLY=skip): the line the
# package keeps for the setup user pezate-setup in /etc/cron.deny
# (packaging/README "The setup launcher"; postinst cron_deny_add, postrm
# cron_deny_remove). The postinst adds the line once at every configure,
# making the file root:root 0644 with only that line if there is none,
# and never writes through a cron.deny that is not a plain file (it
# warns and the install goes on). The postrm removes exactly that line
# on purge only, through a file beside it that takes the mode and owner,
# and removes the file if nothing else was in it. crontab(1) refuses a
# user listed in cron.deny when there is no cron.allow.
#
# The steps, in order, on one machine:
#   fresh     the file the install in prepare left; dpkg -S on it
#   try       as pezate-setup, without no_new_privs (setpriv(1) from
#             root: --reuid, --regid, --clear-groups; env -i PATH),
#             crontab -l and a line piped into crontab -; the same as a
#             control user not in the file
#   at        whether at is installed (recorded only)
#   purge1    dpkg --purge pezate with only the package's line in the file
#   kept      /etc/cron.deny written with the line someuser, root:adm
#             0644, then pezate installed again with dpkg -i of dist/
#             (a first install) and once more (a configure of the same
#             version); crontab -l as pezate-setup again
#   purge2    dpkg --purge pezate with someuser in the file
#   link      /etc/cron.deny a symbolic link to a file under /root, then
#             dpkg -i and dpkg --purge
# Before each purge the executor is restarted, so its busy marker is
# written again (the postinst removes it at every configure and the
# prerm refuses a removal while the executor runs without it).
#
# Markers in after_cron_deny (<f> is fresh, kept, again, purge2, ...):
#   deny:<f>:kind=file|link|absent|other
#   deny:<f>:mode=<owner>:<group>:<octal>     (stat %U:%G:%a)
#   deny:<f>:lines=<n>, deny:<f>:setup-lines=<n> (lines exactly
#     pezate-setup), deny:<f>:someuser-lines=<n>
#   deny:<f>:content=<lines joined by ,>  (the whole file, as _ if odd)
#   deny:<f>:ends-newline | deny:<f>:no-final-newline
#   dpkg-S:rc=<n>, dpkg-S:stdout-empty | dpkg-S:stdout-names-a-package
#   setup-proc:nonewprivs=<n>, setup-proc:uid=<n>, setup-proc:gid=<n>,
#   setup-proc:groups=<id -G>   (the process the tries run in)
#   <who>:<try>:rc=<n>, <who>:<try>:said=<first line, as _>,
#   <who>:<try>:deny-refusal | <who>:<try>:no-deny-refusal
#     (the output says "not allowed to use this program", the words of
#     the cron in the image for a user it refuses, read from the run;
#     crontab(1)), for <who> setup (the fresh install), setup2 (after
#     the reinstall with someuser), control (pzt-cd-control, not in the
#     file), setup-purged (pezate-setup after purge1, its line gone);
#     <try> list (crontab -l) or write (a line piped into crontab -)
#   cron:allow-file-present | cron:allow-file-absent
#   cron:spool:<who>=present (then removed) | cron:spool:<who>=absent
#     (/var/spool/cron/crontabs/<user> after the tries)
#   cron:man-crontab=present | absent   (the page is kept as a file)
#   at:present | at:absent   (command -v at)
#   <step>:rc=<n> for purge1, install1, install2, purge2, link-install,
#     link-purge; <step>:installed | <step>:not-installed
#     (dpkg-query db:Status-Abbrev ii or not)
#   <step>:warned-list (the postinst's line "could not list"),
#   <step>:warned-remove (the postrm's line "could not remove")
#   purge1:user-kept   pezate-setup still exists after the purge
#   tmp:<step>:none | tmp:<step>:left=<names>   /etc/*.pezate-tmp
#   link:<step>:target-unchanged | link:<step>:target-changed
#     (sha256, mode and owner of the target), link:<step>:still-link
#     (readlink as made) | link:<step>:link-changed
#   cron-deny:done
# Raw outputs: cron-deny-*.txt.

CD_PHASE=after_cron_deny
CD_USER=pezate-setup
CD_CTL=pzt-cd-control
CD_FILE=/etc/cron.deny
CD_TARGET=/root/pzt-cron-deny-target
CD_PATH=/usr/sbin:/usr/bin:/sbin:/bin
CD_DENY_WORDS="not allowed to use this program"
CD_LIST_WARN="pezate: could not list pezate-setup in /etc/cron.deny"
CD_REMOVE_WARN="pezate: could not remove pezate-setup from /etc/cron.deny; remove that line by hand"

cd_mark() { observe phase "$CD_PHASE" path-present "$1"; }
cd_clean() { printf '%s' "$1" | tr -c 'A-Za-z0-9._,:/=+@-' '_'; }

# cd_file <f>: the state of /etc/cron.deny.
cd_file() {
    f=$1
    if [ -L "$CD_FILE" ]; then
        cd_mark "deny:$f:kind=link"
        return 0
    elif [ ! -e "$CD_FILE" ]; then
        cd_mark "deny:$f:kind=absent"
        return 0
    elif [ ! -f "$CD_FILE" ]; then
        cd_mark "deny:$f:kind=other"
        return 0
    fi
    cd_mark "deny:$f:kind=file"
    cp -- "$CD_FILE" "$OUT/cron-deny-file-$f.txt"
    cd_mark "deny:$f:mode=$(stat -c %U:%G:%a -- "$CD_FILE")"
    cd_mark "deny:$f:lines=$(awk 'END { print NR }' "$CD_FILE")"
    cd_mark "deny:$f:setup-lines=$(grep -cx -- "$CD_USER" "$CD_FILE" || true)"
    cd_mark "deny:$f:someuser-lines=$(grep -cx -- someuser "$CD_FILE" || true)"
    c=$(awk 'NR > 1 { printf "," } { printf "%s", $0 }' "$CD_FILE" | cut -c1-120)
    cd_mark "deny:$f:content=$(cd_clean "${c:-empty}")"
    if [ ! -s "$CD_FILE" ] || [ -z "$(tail -c 1 -- "$CD_FILE")" ]; then
        cd_mark "deny:$f:ends-newline"
    else
        cd_mark "deny:$f:no-final-newline"
    fi
}

# cd_as <user> <name> <shell command>: run the command as the user,
# its own group only, no no_new_privs, with only PATH; keeps the output.
cd_as() {
    rc=0
    setpriv --reuid="$1" --regid="$1" --clear-groups -- \
        env -i PATH="$CD_PATH" sh -c "$3" < /dev/null > "$OUT/cron-deny-$2.txt" 2>&1 || rc=$?
    echo "$rc"
}

# cd_tries <who> <user> [list|both]: crontab -l, and a crontab written.
cd_tries() {
    who=$1
    u=$2
    tries=list
    [ "${3:-list}" = both ] && tries="list write"
    for t in $tries; do
        case $t in
            list) rc=$(cd_as "$u" "$who-$t" 'timeout 10 crontab -l') ;;
            write) rc=$(cd_as "$u" "$who-$t" "echo '* * * * * true' | timeout 10 crontab -") ;;
        esac
        cd_mark "$who:$t:rc=$rc"
        l=$(head -n 1 "$OUT/cron-deny-$who-$t.txt" | cut -c1-100)
        cd_mark "$who:$t:said=$(cd_clean "${l:-nothing}")"
        if grep -qF -- "$CD_DENY_WORDS" "$OUT/cron-deny-$who-$t.txt"; then
            cd_mark "$who:$t:deny-refusal"
        else
            cd_mark "$who:$t:no-deny-refusal"
        fi
    done
    if [ -e "/var/spool/cron/crontabs/$u" ]; then
        cd_mark "cron:spool:$who=present"
        crontab -r -u "$u" > /dev/null 2>&1 || rm -f -- "/var/spool/cron/crontabs/$u"
    else
        cd_mark "cron:spool:$who=absent"
    fi
}

cd_installed() {
    if [ "$(dpkg-query -W -f='${db:Status-Abbrev}' pezate 2> /dev/null || true)" = "ii " ]; then
        cd_mark "$1:installed"
    else
        cd_mark "$1:not-installed"
    fi
}

# cd_warned <step>: the package scripts' warning lines in its output.
cd_warned() {
    if grep -qxF -- "$CD_LIST_WARN" "$OUT/cron-deny-$1.txt"; then cd_mark "$1:warned-list"; fi
    if grep -qxF -- "$CD_REMOVE_WARN" "$OUT/cron-deny-$1.txt"; then cd_mark "$1:warned-remove"; fi
}

cd_tmp() {
    l=$(cd /etc && ls -d -- *.pezate-tmp .*.pezate-tmp 2> /dev/null | tr '\n' ',' || true)
    if [ -z "$l" ]; then
        cd_mark "tmp:$1:none"
    else
        cd_mark "tmp:$1:left=$(cd_clean "$l")"
    fi
}

# Restart the executor and wait until its busy marker is written again
# (or it is not running), so the prerm lets the removal go.
cd_exec_ready() {
    systemctl restart pezated-exec.service > /dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 30 ]; do
        if ! systemctl is-active --quiet pezated-exec.service; then
            return 0
        fi
        if [ -f /var/lib/pezate-exec/busy ] && [ "$(cat /var/lib/pezate-exec/busy 2> /dev/null || true)" = idle ]; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    infra "the executor's busy marker is not idle 30 s after a restart"
}

# cd_dpkg <step> <args>: dpkg with the output kept; the rc is marked.
cd_dpkg() {
    s=$1
    shift
    rc=0
    DEBIAN_FRONTEND=noninteractive dpkg "$@" > "$OUT/cron-deny-$s.txt" 2>&1 || rc=$?
    cd_mark "$s:rc=$rc"
    cd_installed "$s"
    cd_warned "$s"
    cd_tmp "$s"
}

cd_purge() {
    cd_exec_ready
    cd_dpkg "$1" --purge pezate
}

cd_install() {
    # A purge removed the configuration; put the case's back first.
    if [ ! -e /etc/pezate/pezate.toml ]; then
        install -d -m 0755 /etc/pezate
        install -m 0644 "$CASE/pezate.toml" /etc/pezate/pezate.toml
    fi
    cd_dpkg "$1" -i "$CD_DEB"
}

cd_target_state() { { stat -c '%U:%G:%a' -- "$CD_TARGET"; sha256sum < "$CD_TARGET"; } 2> /dev/null || echo missing; }

cd_link_marks() {
    if [ "$(cd_target_state)" = "$CD_TSTATE" ]; then
        cd_mark "link:$1:target-unchanged"
    else
        cd_mark "link:$1:target-changed"
    fi
    if [ -L "$CD_FILE" ] && [ "$(readlink -- "$CD_FILE")" = "$CD_TARGET" ]; then
        cd_mark "link:$1:still-link"
    else
        cd_mark "link:$1:link-changed"
    fi
}

phase_cron_deny() {
    observe phase "$CD_PHASE" state checked
    command -v setpriv > /dev/null 2>&1 || blocked "no setpriv(1) in the image"
    command -v crontab > /dev/null 2>&1 || blocked "no crontab(1) in the image"
    set -- "$BASE"/dist/*.deb
    [ "$#" = 1 ] && [ -f "$1" ] || infra "dist/ should hold exactly one pezate .deb"
    CD_DEB=$1
    id "$CD_USER" > /dev/null 2>&1 || infra "no user $CD_USER after the install"

    # fresh: what the install in prepare left.
    cd_file fresh
    rc=0
    dpkg -S "$CD_FILE" > "$OUT/cron-deny-dpkg-S.txt" 2> "$OUT/cron-deny-dpkg-S.err" || rc=$?
    cd_mark "dpkg-S:rc=$rc"
    if [ -s "$OUT/cron-deny-dpkg-S.txt" ]; then
        cd_mark dpkg-S:stdout-names-a-package
    else
        cd_mark dpkg-S:stdout-empty
    fi
    [ -e /etc/cron.allow ] && cd_mark cron:allow-file-present || cd_mark cron:allow-file-absent
    if MANPAGER=cat man crontab > "$OUT/cron-deny-man-crontab.txt" 2>&1; then
        cd_mark cron:man-crontab=present
    else
        cd_mark cron:man-crontab=absent
    fi

    # try: the process the tries run in, then the tries.
    cd_as "$CD_USER" setup-proc 'grep -E "^(NoNewPrivs|Uid|Gid):" /proc/self/status; id -G' > /dev/null
    cd_mark "setup-proc:nonewprivs=$(awk '$1 == "NoNewPrivs:" { print $2 }' "$OUT/cron-deny-setup-proc.txt")"
    cd_mark "setup-proc:uid=$(awk '$1 == "Uid:" { print $2 }' "$OUT/cron-deny-setup-proc.txt")"
    cd_mark "setup-proc:gid=$(awk '$1 == "Gid:" { print $2 }' "$OUT/cron-deny-setup-proc.txt")"
    cd_mark "setup-proc:groups=$(tail -n 1 "$OUT/cron-deny-setup-proc.txt" | tr ' ' ',')"
    cd_mark "setup:uid=$(id -u "$CD_USER")"
    cd_tries setup "$CD_USER" both
    id "$CD_CTL" > /dev/null 2>&1 ||
        useradd -r -M -d / -s /usr/sbin/nologin "$CD_CTL" || infra "cannot add $CD_CTL"
    cd_tries control "$CD_CTL" both

    # at: recorded only.
    if command -v at > /dev/null 2>&1; then cd_mark at:present; else cd_mark at:absent; fi

    # purge1: only the package's line in the file.
    cd_purge purge1
    cd_file purge1
    id "$CD_USER" > /dev/null 2>&1 && cd_mark purge1:user-kept
    cd_tries setup-purged "$CD_USER" list

    # kept: a line of the administrator's, then a first install and a
    # configure of the same version.
    rm -f -- "$CD_FILE"
    printf 'someuser\n' > "$CD_FILE"
    chown root:adm -- "$CD_FILE"
    chmod 0644 -- "$CD_FILE"
    cd_install install1
    cd_file kept
    cd_tries setup2 "$CD_USER" list
    cd_install install2
    cd_file again

    # purge2: the administrator's line stays.
    cd_purge purge2
    cd_file purge2

    # link: never written through.
    rm -f -- "$CD_FILE" "$CD_TARGET"
    printf 'someuser\n' > "$CD_TARGET"
    chmod 0644 -- "$CD_TARGET"
    ln -s -- "$CD_TARGET" "$CD_FILE"
    CD_TSTATE=$(cd_target_state)
    cd_install link-install
    cd_link_marks link-install
    cd_purge link-purge
    cd_link_marks link-purge
    cp -- "$CD_TARGET" "$OUT/cron-deny-link-target.txt" 2> /dev/null || true

    rm -f -- "$CD_FILE" "$CD_TARGET"
    userdel "$CD_CTL" > /dev/null 2>&1 || true
    cd_mark cron-deny:done
    copy_logs
}
