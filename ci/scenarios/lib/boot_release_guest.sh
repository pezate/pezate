# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs and $OUT). Inside a disposable test VM only.
#
# Gate 1's release table (pezate-exec-host bootgate.rs gate1, then
# pezate-rollback-host bootcfg.rs distro_of_os_release and DISTROS), seen
# through `pezate status` after an executor restart: the executor runs
# gate 1 once at its start, before it serves (pezated-exec server.rs,
# "Whether a rollback by switching the default subvolume would take
# effect here"), and status gives the answer as boot_check and as the
# "Rollback:" line.
#
# LIMIT: os-release rewritten on an Ubuntu 24.04 btrfs image; not the
# real Ubuntu 26.04 / Debian systems. Only os-release changes between
# rounds; every boot file, the firmware variables and the mounts stay
# those of the Ubuntu 24.04 image.
#
# Rounds, in this order: shipped (os-release as the image ships it),
# ub2604, deb12, deb13 (os-release replaced by the values those releases
# ship, written from os-release(5) knowledge: NAME, PRETTY_NAME,
# VERSION, VERSION_ID, VERSION_CODENAME, ID, and on Ubuntu ID_LIKE and
# UBUNTU_CODENAME; the URL fields are left out, gate 1 reads none of
# them), then restored (the shipped os-release put back). On Ubuntu
# /etc/os-release is a symbolic link to ../usr/lib/os-release; the gate
# reads /etc/os-release when it is a regular file and the other file
# only when it is a link or missing (pezate-safe-open os_release.rs), so
# a round puts a regular root:root 0644 file at /etc/os-release and
# leaves /usr/lib/os-release untouched. The original (link or file) is
# put back at the end and compared: same type, same link target, same
# bytes read through it, and /usr/lib/os-release unchanged.
#
# What gate 1 gives for Debian on this image depends on the files it
# reads after os-release (in gate1's order): the efivar LoaderInfo (if
# present and not systemd-boot's, Debian's row has no measured GRUB
# prefix: loader_info_not_measured), then /boot/grub/grubenv (if
# present: grubenv_not_measured), then /etc/grub.d (always:
# grub_d_not_measured). The facts below record which are there.
#
# Phase boot-release (after prepare). Markers in after_boot_release:
#   limit:<the LIMIT sentence above>   also written to
#     boot-release-limit.txt
#   fact:etc-os-release=link:<target>|regular|other   as found
#   fact:usr-lib-os-release=regular|link|absent|other
#   fact:efi=dir|absent                /sys/firmware/efi
#   fact:loader-info=present|absent    /sys/firmware/efi/efivars/LoaderInfo-<guid>
#   fact:loader-info-start=grub|systemd-boot|other|unreadable|absent
#     the value's start (UTF-16LE after the 4-byte header): "GRUB " or
#     "systemd-boot"
#   fact:grubenv=regular|absent|other  /boot/grub/grubenv
#   fact:custom-cfg=absent|present     /boot/grub/custom.cfg
#   fact:grub-d=dir|absent|other       /etc/grub.d
#   fact:other-loader=none|<path>      the first of gate 1's other-loader
#     traces outside the ESP that exists
#   fact:debian-detail-from=<detail>   the Debian detail these facts lead
#     to by gate1's order (recorded; the rounds give the real one)
#   for each round <r> of shipped, ub2604, deb12, deb13, restored:
#     <r>:os-release=as-shipped|written|other   for written rounds the
#       file is a regular root:root 0644 file with the bytes written
#     <r>:restart=ok|failed
#     <r>:restarted=yes|no   the unit's InvocationID changed
#     <r>:answer=ok|timed-out   pezate status --json answered (90 s)
#     <r>:boot-check=null|eligible|refused:<code>:<detail>|bad
#       boot_check of pezate status --json (null: a pass while status
#       does not show "eligible", or no look)
#     <r>:rollback-line=not-checked|eligible|not-eligible:<code>:<detail>|other|none
#       the "Rollback: " line of pezate status
#     <r>:executor-line=running|other   the "Executor: " line is
#       "Executor: running" (status --json gives boot_check null also
#       when the executor is down, so a null counts only with this)
#     <r>:plans=<n>             plans in pezate status --json (recorded)
#     <r>:auto-approved=<n>     auto_approved events in the executor's
#       audit log so far
#     (status in boot-release-<r>.json and .txt)
#   restore:etc-os-release=identical|differs
#   restore:usr-lib-os-release=unchanged|changed
#   boot-release:done

BR_ETC=/etc/os-release
BR_USR=/usr/lib/os-release
BR_EFIVARS=/sys/firmware/efi/efivars
BR_LOADER_INFO=LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
BR_LIMIT='os-release rewritten on an Ubuntu 24.04 btrfs image; not the real Ubuntu 26.04 / Debian systems'

br_mark() { observe phase after_boot_release path-present "$1"; }

# br_sha <path>: sha256 of the bytes read through <path>, or none.
br_sha() {
    if [ -e "$1" ]; then
        sha256sum < "$1" | awk '{ print $1 }'
    else
        echo none
    fi
}

# br_kind <path>: link:<target>, regular, absent or other.
br_kind() {
    if [ -L "$1" ]; then
        echo "link:$(readlink -- "$1")"
    elif [ -f "$1" ]; then
        echo regular
    elif [ -e "$1" ]; then
        echo other
    else
        echo absent
    fi
}

# br_content <round>: the os-release of that release.
br_content() {
    case $1 in
        ub2604)
            cat <<'EOF'
PRETTY_NAME="Ubuntu 26.04 LTS"
NAME="Ubuntu"
VERSION_ID="26.04"
VERSION="26.04 LTS (Resolute Raccoon)"
VERSION_CODENAME=resolute
ID=ubuntu
ID_LIKE=debian
UBUNTU_CODENAME=resolute
EOF
            ;;
        deb12)
            cat <<'EOF'
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
EOF
            ;;
        deb13)
            cat <<'EOF'
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
ID=debian
EOF
            ;;
        *) infra "no os-release for round $1" ;;
    esac
}

# br_facts: the files gate 1 reads after os-release on this image.
br_facts() {
    br_mark "fact:etc-os-release=$(br_kind "$BR_ETC")"
    k=$(br_kind "$BR_USR")
    case $k in link:*) k=link ;; esac
    br_mark "fact:usr-lib-os-release=$k"
    if [ -d /sys/firmware/efi ]; then br_mark "fact:efi=dir"; else br_mark "fact:efi=absent"; fi
    li=absent
    lis=absent
    if [ -e "$BR_EFIVARS/$BR_LOADER_INFO" ]; then
        li=present
        lis=$(python3 -I - "$BR_EFIVARS/$BR_LOADER_INFO" <<'PY' 2> /dev/null || echo unreadable
import sys
try:
    with open(sys.argv[1], "rb") as f:
        raw = f.read(4096)
    s = raw[4:].decode("utf-16-le").rstrip("\0")
except (OSError, UnicodeDecodeError):
    print("unreadable")
    sys.exit(0)
if s.startswith("GRUB "):
    print("grub")
elif s.startswith("systemd-boot"):
    print("systemd-boot")
else:
    print("other")
PY
)
    fi
    br_mark "fact:loader-info=$li"
    br_mark "fact:loader-info-start=$lis"
    k=$(br_kind /boot/grub/grubenv)
    case $k in regular | absent) ;; *) k=other ;; esac
    br_mark "fact:grubenv=$k"
    if [ -e /boot/grub/custom.cfg ] || [ -L /boot/grub/custom.cfg ]; then
        br_mark "fact:custom-cfg=present"
    else
        br_mark "fact:custom-cfg=absent"
    fi
    if [ -L /etc/grub.d ]; then
        br_mark "fact:grub-d=other"
    elif [ -d /etc/grub.d ]; then
        br_mark "fact:grub-d=dir"
    else
        br_mark "fact:grub-d=absent"
    fi
    other=none
    for t in /boot/loader/entries /boot/refind_linux.conf /efi/loader \
        /etc/kernel/cmdline /etc/kernel/install.conf; do
        if [ -e "$t" ] || [ -L "$t" ]; then
            other=$t
            break
        fi
    done
    br_mark "fact:other-loader=$other"
    if [ "$li" = present ] && [ "$lis" != systemd-boot ]; then
        from=loader_info_not_measured
    elif [ "$k" != absent ]; then
        from=grubenv_not_measured
    else
        from=grub_d_not_measured
    fi
    br_mark "fact:debian-detail-from=$from"
    {
        ls -ld /sys/firmware/efi 2>&1 || true
        ls -l "$BR_EFIVARS/$BR_LOADER_INFO" 2>&1 || true
        ls -l /boot/grub/grubenv /boot/grub/custom.cfg 2>&1 || true
        ls -ld /etc/grub.d "$BR_ETC" "$BR_USR" 2>&1 || true
    } > "$OUT/boot-release-facts.txt"
}

# br_write <round>: a regular root:root 0644 /etc/os-release with the
# round's values (a temporary file in /etc, then mv over the link).
br_write() {
    tmp=/etc/.os-release.boot-release
    br_content "$1" > "$OUT/boot-release-$1-os-release.txt"
    install -m 0644 -o root -g root "$OUT/boot-release-$1-os-release.txt" "$tmp" ||
        infra "cannot write $tmp"
    mv -fT "$tmp" "$BR_ETC" || infra "cannot put $BR_ETC in place for $1"
    want=$(br_sha "$OUT/boot-release-$1-os-release.txt")
    if [ "$(br_kind "$BR_ETC")" = regular ] &&
        [ "$(stat -c '%u:%g:%a' -- "$BR_ETC")" = "0:0:644" ] &&
        [ "$(br_sha "$BR_ETC")" = "$want" ]; then
        br_mark "$1:os-release=written"
    else
        br_mark "$1:os-release=other"
    fi
}

# br_round <round>: restart the executor and read what status says.
br_round() {
    # The unit allows 5 starts in 10 minutes (StartLimitBurst=5); prepare
    # and the rounds start it six times, so the counter is cleared first.
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    before=$(systemctl show -p InvocationID --value pezated-exec.service 2> /dev/null || true)
    if systemctl restart pezated-exec.service > "$OUT/boot-release-$1-restart.txt" 2>&1; then
        br_mark "$1:restart=ok"
    else
        br_mark "$1:restart=failed"
        journalctl -u pezated-exec.service -b --no-pager -n 30 >> "$OUT/boot-release-$1-restart.txt" 2>&1 || true
    fi
    after=$(systemctl show -p InvocationID --value pezated-exec.service 2> /dev/null || true)
    if [ -n "$after" ] && [ "$after" != "$before" ]; then
        br_mark "$1:restarted=yes"
    else
        br_mark "$1:restarted=no"
    fi
    n=0
    ans=timed-out
    while [ "$n" -lt 90 ]; do
        if pezate status --json > "$OUT/boot-release-$1.json" 2> "$OUT/boot-release-$1.err"; then
            ans=ok
            break
        fi
        sleep 1
        n=$((n + 1))
    done
    br_mark "$1:answer=$ans"
    LANG=C.UTF-8 pezate status > "$OUT/boot-release-$1.txt" 2>&1 || true
    python3 -I - "$1" "$OUT/boot-release-$1.json" "$OUT/boot-release-$1.txt" \
        /var/log/pezate-exec/audit.jsonl <<'PY' > "$OUT/boot-release-$1-marks.txt" ||
import json, re, sys
r, js, txt, audit = sys.argv[1:5]
out = []
try:
    with open(js, encoding="utf-8") as f:
        s = json.load(f)
except (OSError, ValueError):
    s = None
if not isinstance(s, dict):
    out.append("boot-check=bad")
else:
    b = s.get("boot_check", "missing")
    if b is None:
        out.append("boot-check=null")
    elif isinstance(b, dict) and b.get("eligible") is True:
        out.append("boot-check=eligible")
    elif isinstance(b, dict) and b.get("eligible") is False:
        out.append("boot-check=refused:%s:%s" % (b.get("code"), b.get("detail")))
    else:
        out.append("boot-check=bad")
    p = s.get("plans")
    out.append("plans=%d" % len(p) if isinstance(p, list) else "plans=bad")
try:
    with open(txt, encoding="utf-8", errors="replace") as f:
        lines = [l.rstrip("\n") for l in f if l.startswith("Rollback: ")]
except OSError:
    lines = []
if len(lines) != 1:
    out.append("rollback-line=none" if not lines else "rollback-line=other")
else:
    v = lines[0][len("Rollback: "):]
    m = re.match(r"not eligible on this host \(([a-z0-9_]+): ([a-z0-9_]+)\)\. ", v)
    if v == "not checked":
        out.append("rollback-line=not-checked")
    elif v.startswith("eligible ("):
        out.append("rollback-line=eligible")
    elif m:
        out.append("rollback-line=not-eligible:%s:%s" % (m.group(1), m.group(2)))
    else:
        out.append("rollback-line=other")
try:
    with open(txt, encoding="utf-8", errors="replace") as f:
        ex = [l.rstrip("\n") for l in f if l.startswith("Executor: ")]
except OSError:
    ex = []
out.append("executor-line=running" if ex == ["Executor: running"] else "executor-line=other")
n = 0
try:
    with open(audit, "rb") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("event") == "auto_approved":
                n += 1
except OSError:
    pass
out.append("auto-approved=%d" % n)
for m in out:
    print("%s:%s" % (r, m))
PY
        infra "cannot read the status of round $1"
    while read -r m; do
        br_mark "$m"
    done < "$OUT/boot-release-$1-marks.txt"
}

phase_boot_release() {
    p=after_boot_release
    observe phase "$p" state checked
    command -v pezate > /dev/null 2>&1 || infra "pezate not installed"
    printf '%s\n' "$BR_LIMIT" > "$OUT/boot-release-limit.txt"
    br_mark "limit:$BR_LIMIT"
    [ -e "$BR_ETC" ] || blocked "no $BR_ETC"
    br_facts
    # The original, kept to put back: the link target, or a copy.
    orig_kind=$(br_kind "$BR_ETC")
    orig_sha=$(br_sha "$BR_ETC")
    usr_sha=$(br_sha "$BR_USR")
    case $orig_kind in
        link:*) ;;
        regular) cp -p -- "$BR_ETC" "$OUT/boot-release-orig-os-release" || infra "cannot copy $BR_ETC" ;;
        *) blocked "$BR_ETC is neither a link nor a regular file" ;;
    esac

    br_mark "shipped:os-release=as-shipped"
    br_round shipped
    for r in ub2604 deb12 deb13; do
        br_write "$r"
        br_round "$r"
    done

    # Put the original back.
    tmp=/etc/.os-release.boot-release
    case $orig_kind in
        link:*)
            rm -f -- "$tmp"
            ln -s -- "${orig_kind#link:}" "$tmp" || infra "cannot make the link $tmp"
            ;;
        regular)
            cp -p -- "$OUT/boot-release-orig-os-release" "$tmp" || infra "cannot copy back $BR_ETC"
            ;;
    esac
    mv -fT "$tmp" "$BR_ETC" || infra "cannot put $BR_ETC back"
    if [ "$(br_kind "$BR_ETC")" = "$orig_kind" ] && [ "$(br_sha "$BR_ETC")" = "$orig_sha" ] &&
        { [ "$orig_kind" != regular ] ||
            cmp -s -- "$BR_ETC" "$OUT/boot-release-orig-os-release"; }; then
        br_mark "restore:etc-os-release=identical"
    else
        br_mark "restore:etc-os-release=differs"
    fi
    if [ "$(br_sha "$BR_USR")" = "$usr_sha" ]; then
        br_mark "restore:usr-lib-os-release=unchanged"
    else
        br_mark "restore:usr-lib-os-release=changed"
    fi
    br_mark "restored:os-release=as-shipped"
    br_round restored
    rm -f -- "$OUT/boot-release-orig-os-release"
    br_mark "boot-release:done"
    copy_logs
}
