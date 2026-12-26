# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs and $OUT). Inside a disposable test VM only.
#
# The two shapes pezate-config-apply accepts for the polkit rules
# directory /etc/polkit-1/rules.d (pezate-config-apply rules_dir.rs,
# man pezate-config-apply(8), "The polkit rules directory"):
#   root     owned by root, not writable by group or others (group read,
#            as in root:<polkitd group> 0750, is fine);
#   polkitd  owned by the uid of the one /etc/passwd line named polkitd,
#            a system uid (not 0, at most SYS_UID_MAX of /etc/login.defs,
#            999 when it gives none), group root, mode exactly 0700 (as
#            Debian 12's polkitd package ships it).
# The parent /etc/polkit-1 must be root:root and not writable by group
# or others. Refusals exit 6 with "pezate-config-apply: refused: <code>"
# on stderr: rules_dir_wrong_owner (another owner, or the polkitd owner
# with another group), rules_dir_wrong_mode (an accepted owner with
# another mode), polkit_dir_wrong_owner, polkit_dir_writable_by_others.
# A success prints "rules-dir-owner: root|polkitd" on stdout, right after
# the "rules sha256:..." line, and /etc/pezate/polkit-applied is format 3
# ("pezate-polkit-applied: 3" first) with the last line
# "rules-dir-owner: <shape>".
#
# Phases:
#   rules-dir-pass (after install-pezate-os): pezate-config-apply as the
#     installed package leaves the directories. Markers in
#     after_rules_dir_pass.
#   rules-dir-refusals (after rules-dir-pass, Debian 12): the rules
#     directory, then its parent, put in a form pezate-config-apply must
#     refuse, one at a time, each followed by the shipped form again;
#     then one more run in the shipped form. Markers in
#     after_rules_dir_refusals.
#
# Markers of one run of pezate-config-apply (rd_apply), with <p> the
# prefix ("rules-dir" in rules-dir-pass; "refuse:<form>" and
# "refuse:final" in rules-dir-refusals):
#   <p>:exit=<n>                 its exit status
#   <p>:refused=<code>|none      the code of its first
#     "pezate-config-apply: refused: <code>" line on stderr
#   <p>:owner-line=root|polkitd|none|other   its stdout line
#     "rules-dir-owner: <shape>" (none: no such line; other: another
#     value or more than one line)
#   <p>:owner-line-after-rules=yes|no   that line right after the
#     "rules sha256:" line (recorded only)
#   <p>:record-format=<n>|none   the number of the first line
#     "pezate-polkit-applied: <n>" of /etc/pezate/polkit-applied
#   <p>:record-owner=root|polkitd|none|other   its last line
#     "rules-dir-owner: <shape>"
#   <p>:record-matches-line=yes|no   record-owner and owner-line are
#     the same shape (root or polkitd)
#   <p>:rules-file=<uid>:<gid>:<mode>|absent   stat of
#     /etc/polkit-1/rules.d/50-pezate.rules (a regular file, not a link;
#     link and other are told as such)
#   (stdout and stderr in rules-dir-<name>.out and .err)
#
# Recorded only, both phases, from ls -ldn (rules-dir-<name>-facts.txt):
#   fact:<name>:etc-polkit-1=<mode>:<uid>:<gid>
#   fact:<name>:rules.d=<mode>:<uid>:<gid>
#   fact:<name>:rules-file=<mode>:<uid>:<gid>|absent
#   fact:<name>:polkitd-uid=<n>|none|several   /etc/passwd, by name
#   fact:<name>:polkitd-group=<n>|none|several /etc/group, by name
#   fact:<name>:sys-uid-max=<n>|none           /etc/login.defs
# Recorded only, rules-dir-pass (name pass-before):
#   fact:<name>:dracut=installed|absent, fact:<name>:initramfs-tools=
#     installed|absent   dpkg-query -W -f='${Status}' (installed when it
#     says "install ok installed")
#   fact:<name>:dracut-bin=present|absent   /usr/sbin/dracut
#
# Markers in after_rules_dir_pass: rules-dir:pezate-rules-before=present|
# absent (50-pezate.rules before this run, recorded only), the run's
# markers with prefix rules-dir, rules-dir:pass-done.
#
# Markers in after_rules_dir_refusals:
#   refuse:shipped=polkitd-root-0700|other   the rules directory as
#     found: owner the polkitd uid, group 0, mode 700
#   refuse:polkitd-gid-from=group|passwd   the polkitd group of the
#     forms below: the /etc/group line named polkitd, else the group of
#     the /etc/passwd line (recorded only)
#   refuse:unnamed-uid=<n>   the uid used in unnamed-uid-root-0700 (no
#     /etc/passwd line has it)
#   for each <form> of polkitd-root-0750, polkitd-polkitd-0700,
#   unnamed-uid-root-0700, root-polkitd-0770 (the rules directory as
#   <owner>-<group>-<mode>) and parent-writable (/etc/polkit-1 with
#   chmod go+w, the rules directory as shipped):
#     refuse:<form>:set=<mode>:<uid>:<gid>   ls -ldn of the directory
#       changed, as set (recorded only)
#     the run's markers with prefix refuse:<form>
#     refuse:<form>:unchanged=yes|no   the sha256 of 50-pezate.rules and
#       of /etc/pezate/polkit-applied and the names in
#       /etc/polkit-1/rules.d and /etc/pezate as before the run
#     refuse:<form>:restored=yes|no    the directory's owner, group and
#       mode as found afterwards
#   the final run's markers with prefix refuse:final, refuse:done

RD_PARENT=/etc/polkit-1
RD_DIR=/etc/polkit-1/rules.d
RD_FILE=/etc/polkit-1/rules.d/50-pezate.rules
RD_RECORD=/etc/pezate/polkit-applied

# rd_ls <path>: <mode>:<uid>:<gid> from ls -ldn, or absent.
rd_ls() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        ls -ldn -- "$1" 2> /dev/null | awk '{ print $1 ":" $3 ":" $4 }'
    else
        echo absent
    fi
}

# rd_passwd_uid: the uid of the /etc/passwd lines named polkitd; none or
# several.
rd_passwd_uid() {
    awk -F: '$1 == "polkitd" && NF == 7 { n++; u = $3 }
        END { if (n == 1) print u; else if (n == 0) print "none"; else print "several" }' /etc/passwd
}

rd_group_gid() {
    awk -F: '$1 == "polkitd" { n++; g = $3 }
        END { if (n == 1) print g; else if (n == 0) print "none"; else print "several" }' /etc/group
}

rd_sys_uid_max() {
    v=$(awk '$1 == "SYS_UID_MAX" && NF == 2 && $2 ~ /^[0-9]+$/ { print $2 }' /etc/login.defs 2> /dev/null |
        sort -n | head -n 1)
    echo "${v:-none}"
}

# rd_facts <phase> <name>
rd_facts() {
    {
        for d in "$RD_PARENT" "$RD_DIR" "$RD_FILE" "$RD_RECORD"; do
            ls -ldn -- "$d" 2>&1 || true
        done
        grep '^polkitd:' /etc/passwd 2>&1 || true
        grep '^polkitd:' /etc/group 2>&1 || true
        grep '^[[:space:]]*SYS_UID_MAX' /etc/login.defs 2>&1 || true
    } > "$OUT/rules-dir-$2-facts.txt"
    observe phase "$1" path-present "fact:$2:etc-polkit-1=$(rd_ls "$RD_PARENT")"
    observe phase "$1" path-present "fact:$2:rules.d=$(rd_ls "$RD_DIR")"
    observe phase "$1" path-present "fact:$2:rules-file=$(rd_ls "$RD_FILE")"
    observe phase "$1" path-present "fact:$2:polkitd-uid=$(rd_passwd_uid)"
    observe phase "$1" path-present "fact:$2:polkitd-group=$(rd_group_gid)"
    observe phase "$1" path-present "fact:$2:sys-uid-max=$(rd_sys_uid_max)"
}

# rd_pkg <package>: installed when dpkg says "install ok installed".
rd_pkg() {
    if [ "$(dpkg-query -W -f='${Status}' "$1" 2> /dev/null || true)" = "install ok installed" ]; then
        echo installed
    else
        echo absent
    fi
}

# rd_boot_facts <phase> <name>: which initramfs tools are there.
rd_boot_facts() {
    observe phase "$1" path-present "fact:$2:dracut=$(rd_pkg dracut)"
    if [ -e /usr/sbin/dracut ]; then
        observe phase "$1" path-present "fact:$2:dracut-bin=present"
    else
        observe phase "$1" path-present "fact:$2:dracut-bin=absent"
    fi
    observe phase "$1" path-present "fact:$2:initramfs-tools=$(rd_pkg initramfs-tools)"
}

# rd_apply <phase> <prefix> <name>: one run of pezate-config-apply as
# the other scenarios run it (no argument), and its markers.
rd_apply() {
    rc=0
    /usr/sbin/pezate-config-apply > "$OUT/rules-dir-$3.out" 2> "$OUT/rules-dir-$3.err" || rc=$?
    observe phase "$1" path-present "$2:exit=$rc"
    code=$(sed -n 's/^pezate-config-apply: refused: \([a-z0-9_]*\).*/\1/p' "$OUT/rules-dir-$3.err" | head -n 1)
    observe phase "$1" path-present "$2:refused=${code:-none}"
    n=$(grep -c '^rules-dir-owner: ' "$OUT/rules-dir-$3.out" || true)
    v=$(sed -n 's/^rules-dir-owner: //p' "$OUT/rules-dir-$3.out" | head -n 1)
    case "$n:$v" in
        0:*) line=none ;;
        1:root | 1:polkitd) line=$v ;;
        *) line=other ;;
    esac
    observe phase "$1" path-present "$2:owner-line=$line"
    after=no
    if awk 'prev ~ /^rules sha256:/ && /^rules-dir-owner: / { ok = 1 } { prev = $0 }
        END { exit(ok ? 0 : 1) }' "$OUT/rules-dir-$3.out"; then
        after=yes
    fi
    observe phase "$1" path-present "$2:owner-line-after-rules=$after"
    fmt=none
    rown=none
    if [ -f "$RD_RECORD" ] && [ ! -L "$RD_RECORD" ]; then
        cp "$RD_RECORD" "$OUT/rules-dir-$3-record.txt" 2> /dev/null || true
        f=$(sed -n '1s/^pezate-polkit-applied: \([0-9][0-9]*\)$/\1/p' "$RD_RECORD")
        fmt=${f:-none}
        last=$(tail -n 1 "$RD_RECORD")
        case "$last" in
            "rules-dir-owner: root") rown=root ;;
            "rules-dir-owner: polkitd") rown=polkitd ;;
            rules-dir-owner:*) rown=other ;;
            *) rown=none ;;
        esac
    fi
    observe phase "$1" path-present "$2:record-format=$fmt"
    observe phase "$1" path-present "$2:record-owner=$rown"
    case "$line:$rown" in
        root:root | polkitd:polkitd) observe phase "$1" path-present "$2:record-matches-line=yes" ;;
        *) observe phase "$1" path-present "$2:record-matches-line=no" ;;
    esac
    if [ -L "$RD_FILE" ]; then
        rf=link
    elif [ -f "$RD_FILE" ]; then
        rf=$(stat -c '%u:%g:%a' -- "$RD_FILE")
    elif [ -e "$RD_FILE" ]; then
        rf=other
    else
        rf=absent
    fi
    observe phase "$1" path-present "$2:rules-file=$rf"
}

phase_rules_dir_pass() {
    p=after_rules_dir_pass
    observe phase "$p" state checked
    [ -x /usr/sbin/pezate-config-apply ] || infra "pezate-config-apply not installed"
    rd_facts "$p" pass-before
    rd_boot_facts "$p" pass-before
    if [ -e "$RD_FILE" ] || [ -L "$RD_FILE" ]; then
        observe phase "$p" path-present "rules-dir:pezate-rules-before=present"
    else
        observe phase "$p" path-present "rules-dir:pezate-rules-before=absent"
    fi
    rd_apply "$p" rules-dir pass
    rd_facts "$p" pass-after
    observe phase "$p" path-present "rules-dir:pass-done"
    copy_logs
}

# rd_snap: what a refused run must leave as it was.
rd_snap() {
    for f in "$RD_FILE" "$RD_RECORD"; do
        if [ -f "$f" ]; then
            sha256sum -- "$f"
        else
            echo "absent $f"
        fi
    done
    ls -A1 -- "$RD_DIR"
    ls -A1 -- /etc/pezate
}

# rd_refuse <phase> <form> <dir> <owner:group> <mode>: put <dir> in the
# form, run pezate-config-apply, put <dir> back as found.
rd_refuse() {
    keep=$(stat -c '%u:%g %a' -- "$3") || infra "cannot stat $3"
    rd_snap > "$OUT/rules-dir-$2-snap-before.txt" 2>&1 || infra "cannot read the targets"
    chown -- "$4" "$3" || infra "cannot chown $3 for $2"
    chmod -- "$5" "$3" || infra "cannot chmod $3 for $2"
    observe phase "$1" path-present "refuse:$2:set=$(rd_ls "$3")"
    rd_apply "$1" "refuse:$2" "$2"
    chown -- "${keep% *}" "$3" || infra "cannot chown $3 back after $2"
    chmod -- "${keep#* }" "$3" || infra "cannot chmod $3 back after $2"
    rd_snap > "$OUT/rules-dir-$2-snap-after.txt" 2>&1 || true
    if cmp -s "$OUT/rules-dir-$2-snap-before.txt" "$OUT/rules-dir-$2-snap-after.txt"; then
        observe phase "$1" path-present "refuse:$2:unchanged=yes"
    else
        observe phase "$1" path-present "refuse:$2:unchanged=no"
    fi
    if [ "$(stat -c '%u:%g %a' -- "$3")" = "$keep" ]; then
        observe phase "$1" path-present "refuse:$2:restored=yes"
    else
        observe phase "$1" path-present "refuse:$2:restored=no"
    fi
}

phase_rules_dir_refusals() {
    p=after_rules_dir_refusals
    observe phase "$p" state checked
    [ -x /usr/sbin/pezate-config-apply ] || infra "pezate-config-apply not installed"
    [ -d "$RD_DIR" ] && [ ! -L "$RD_DIR" ] || blocked "no $RD_DIR directory"
    [ -d "$RD_PARENT" ] && [ ! -L "$RD_PARENT" ] || blocked "no $RD_PARENT directory"
    rd_facts "$p" refusals-before
    uid=$(rd_passwd_uid)
    case "$uid" in
        '' | none | several | *[!0-9]*) blocked "no single polkitd line in /etc/passwd" ;;
    esac
    [ "$uid" != 0 ] || blocked "polkitd has uid 0"
    # The polkitd group by name, else the primary group of the polkitd
    # line (refuse:polkitd-gid-from=group|passwd).
    gid=$(rd_group_gid)
    from=group
    case "$gid" in
        '' | none | several | *[!0-9]*)
            gid=$(awk -F: '$1 == "polkitd" && NF == 7 { print $4 }' /etc/passwd | head -n 1)
            from=passwd
            ;;
    esac
    case "$gid" in
        '' | *[!0-9]*) blocked "no polkitd group" ;;
    esac
    observe phase "$p" path-present "refuse:polkitd-gid-from=$from"
    [ "$gid" != 0 ] || blocked "the polkitd group has gid 0"
    if [ "$(stat -c '%u:%g:%a' -- "$RD_DIR")" = "$uid:0:700" ]; then
        observe phase "$p" path-present "refuse:shipped=polkitd-root-0700"
    else
        observe phase "$p" path-present "refuse:shipped=other"
    fi
    # A system uid with no /etc/passwd line (and not polkitd's).
    other=""
    u=990
    while [ "$u" -ge 100 ]; do
        if [ "$u" != "$uid" ] && ! awk -F: -v u="$u" '$3 == u { f = 1 } END { exit(f ? 0 : 1) }' /etc/passwd; then
            other=$u
            break
        fi
        u=$((u - 1))
    done
    [ -n "$other" ] || blocked "no free system uid between 100 and 990"
    observe phase "$p" path-present "refuse:unnamed-uid=$other"

    rd_refuse "$p" polkitd-root-0750 "$RD_DIR" "$uid:0" 0750
    rd_refuse "$p" polkitd-polkitd-0700 "$RD_DIR" "$uid:$gid" 0700
    rd_refuse "$p" unnamed-uid-root-0700 "$RD_DIR" "$other:0" 0700
    rd_refuse "$p" root-polkitd-0770 "$RD_DIR" "0:$gid" 0770
    pk=$(stat -c '%u:%g' -- "$RD_PARENT")
    pm=$(stat -c '%a' -- "$RD_PARENT")
    # chmod go+w on the parent as found (its owner unchanged).
    pw=$(printf '%o' $((0$pm | 022)))
    rd_refuse "$p" parent-writable "$RD_PARENT" "$pk" "$pw"

    rd_facts "$p" refusals-after
    rd_apply "$p" refuse:final final
    observe phase "$p" path-present "refuse:done"
    copy_logs
}
