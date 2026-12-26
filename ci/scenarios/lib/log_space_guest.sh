# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, copy_logs, plan_state, installed_version, exec_answer_wait,
# exec_audit_lines, record_status_warnings, $OUT, $LIB, sign_tty, $KEY, $PLAN_ID).
# Inside a disposable test VM only.
#
# s96-ub24-top-audit-log-low-space: the free space of the file system
# holding the executor's audit log (pezate(1) status, "pezate keeps room
# for its audit log"):
#   - the floor is the larger of 256 MiB and 2 percent of the file
#     system's size; below it the state is low: pezate status --json has
#     audit_log_space {code log_space_low, free_bytes, floor_bytes} and
#     the text the line "Audit log space: low (log_space_low): <free> MiB
#     free, floor <floor> MiB. <fixed hint>"; null otherwise;
#   - while low, approve and resume are refused with log_space_low
#     (request_refused) and nothing starts; status, show, the planner's
#     submit and pezate audit still answer;
#   - one audit line log_space_low when the state turns low, then one
#     notification of kind log_space_low (code log_space_low, no plan);
#     log_space_recovered when the free space is at least the floor plus
#     64 MiB again, and the refusals end by themselves.
# The audit log directory is put on a small file system of its own (an
# ext4 image of 512 MiB on a loop device, so the floor is 256 MiB, listed
# in /etc/fstab by its device as the placement rule wants); the space is
# taken by one plain file of root's, not an audit file. The executor
# writes every audit line; this file never does. This case has no rotated
# audit file, so moving rotated files is not exercised; ls-end records
# their number.
#
# Phases:
#   ls-setup (after prepare): the executor stopped, the directory copied
#     (owner, mode, contents) onto the new file system, which is listed in
#     /etc/fstab and mounted at /var/log/pezate-exec, the executor started.
#   ls-low (after ls-setup): the filler leaves 192 MiB free; status, the
#     audit line and the notification.
#   plan: the usual plan phase, while low (the submit still answers).
#   ls-refused (after plan): approve and resume once each; the plan stays
#     pending and nothing is applied; status, show and the audit check
#     answer. Then the filler is cut so that 288 MiB are free (above the
#     floor, below the floor plus 64 MiB): still low.
#   ls-free (after ls-refused): the filler removed; the state ends.
#   approve, run: the usual phases; the plan applies and ends done.
#   ls-end (after run): what is left.
#
# Markers (status markers come from lib/log_space_marks.py status, audit
# markers from lib/log_space_marks.py audit, each with the tag first):
#   after_ls_setup: setup:mounted=ext4, setup:fstab-line,
#     setup:copied=same|changed, setup:dir=same-owner-mode|changed,
#     setup:exec-started=yes|no, exec-answer-wait:..., status-warning:...,
#     setup:audit-log-space=null|absent|low|other, setup:text:no-line,
#     setup:fs-mib=<n>
#   after_ls_low: low:filler=root-0600, low:wait=ok|timed-out,
#     low:audit-log-space=low, low:code=, low:keys=, low:floor=256MiB,
#     low:free=below-floor|floor-to-margin|at-least-margin,
#     low:free=near-statvfs|far-from-statvfs, low:text:line,
#     low:text:hint=fixed|other, low:text:floor-mib=<n>,
#     low:text:free-mib=json|other, low:text:no-line,
#     low:audit:<event or count>=<n>, low:audit:low:floor=,
#     low:audit:low:free=, low:audit:notify:log_space_low:codes=,
#     :severity=, :plan=none|other, :audit=low-line|other,
#     :follows=log_space_low|other, :spool=unreadable,
#     low:fs-free-mib=<n> (statvfs, after the filler)
#   after_ls_refused: approve:exit=<n>, approve:refused=<code>|none,
#     approve:text (the exact refusal line), resume:exit=<n>,
#     resume:refused=<code>|none, resume:text, refused:plan=<state>,
#     refused:installed=from|other, refused:status:rc=<n>,
#     refused:show:rc=<n>, refused:audit-verify=ok|<c>-exit-<n>,
#     refused:... (status markers), refused:audit:...,
#     mid:fs-free-mib=<n>, mid:wait=ok|timed-out, mid:... (status markers)
#   after_ls_free: free:wait=ok|timed-out, free:... (status markers),
#     free:audit:..., free:plan=<state>
#   after_ls_end: end:dpkg-audit=clean|dirty, end:audit-verify=ok|...,
#     end:rotated-files=<n>, end:audit:... (the whole log), end:done

LS_DIR=/var/log/pezate-exec
LS_WORK=/mnt_vm/pzt-logspace
LS_IMG=$LS_WORK/audit-fs.img
LS_STAGE=$LS_WORK/stage
LS_FILLER=$LS_DIR/scenario-filler.bin
LS_MIB=1048576

ls_mark() { observe phase "$LS_P" path-present "$1"; }

# Bytes free to unprivileged users on the file system of $LS_DIR, as
# statvfs(3) gives them.
ls_avail() {
    set -- $(stat -f -c '%a %S' "$LS_DIR")
    echo $(($1 * $2))
}

# ls_marks <tag>: status (JSON and text) as markers.
ls_marks() {
    pezate status --json > "$OUT/ls-status-$1.json" 2>&1 || true
    LANG=C.UTF-8 pezate status > "$OUT/ls-status-$1.txt" 2>&1 || true
    python3 -I "$LIB/log_space_marks.py" status "$OUT/ls-status-$1.json" \
        "$OUT/ls-status-$1.txt" "$1" "$(ls_avail)" > "$LS_WORK/marks.txt" ||
        infra "cannot read the status for $1"
    while read -r x; do ls_mark "$x"; done < "$LS_WORK/marks.txt"
}

# ls_audit <tag> <from line>: the executor's audit log from that line.
ls_audit() {
    python3 -I "$LIB/log_space_marks.py" audit "$LS_DIR/audit.jsonl" "$2" "$1" \
        > "$LS_WORK/marks.txt" || infra "cannot read the audit log for $1"
    while read -r x; do ls_mark "$x"; done < "$LS_WORK/marks.txt"
}

# ls_wait <tag> <low|above-floor|null>: wait (at most 90 s) until status
# shows it; <tag>:wait=ok or timed-out.
ls_wait() {
    w=0
    r=timed-out
    while [ "$w" -lt 90 ]; do
        pezate status --json > "$LS_WORK/wait.json" 2> /dev/null || true
        python3 -I "$LIB/log_space_marks.py" field "$LS_WORK/wait.json" \
            > "$LS_WORK/wait.txt" 2> /dev/null || : > "$LS_WORK/wait.txt"
        k=none f=0 fl=0
        read -r k f fl < "$LS_WORK/wait.txt" || true
        case $2:$k in
            low:low | null:null) r=ok ;;
            above-floor:low) [ "$f" -lt "$fl" ] || r=ok ;;
        esac
        [ "$r" = timed-out ] || break
        sleep 2
        w=$((w + 2))
    done
    ls_mark "$1:wait=$r"
}

# ls_filler_to <free bytes>: grow or cut the filler so that about that
# much is free.
ls_filler_to() {
    have=$(stat -c %s -- "$LS_FILLER" 2> /dev/null || echo 0)
    want=$((have + $(ls_avail) - $1))
    [ "$want" -gt 0 ] || infra "the audit log file system has less than $1 bytes in all"
    if [ "$want" -gt "$have" ]; then
        (umask 077 && fallocate -l "$want" "$LS_FILLER") || infra "cannot grow the filler"
    else
        truncate -s "$want" "$LS_FILLER" || infra "cannot cut the filler"
    fi
    sync -f "$LS_DIR" || true
}

# ls_verify <prefix>: pezate audit --json gives consistency ok.
ls_verify() {
    vrc=0
    pezate audit --json > "$OUT/ls-audit-$1.json" 2> "$OUT/ls-audit-$1.err" || vrc=$?
    c=$(python3 -I -c '
import json, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
i = t.find("{")
try:
    v = json.loads(t[i:]) if i >= 0 else {}
    c = v.get("verification", {}).get("consistency")
except (ValueError, AttributeError):
    c = None
print(c if isinstance(c, str) and c.isalpha() else "unreadable")' "$OUT/ls-audit-$1.json" 2> /dev/null) || c=unreadable
    if [ "$vrc" = 0 ] && [ "$c" = ok ]; then
        ls_mark "$1:audit-verify=ok"
    else
        ls_mark "$1:audit-verify=$c-exit-$vrc"
    fi
}

# ls_refused <tag> <exit> <file>: the refusal's code, and <tag>:text when
# the output holds the exact line of a log_space_low refusal.
ls_refused() {
    ls_mark "$1:exit=$2"
    # approve runs on a pty with its answer piped in, so its refusal on
    # stderr follows the prompt on the same line; split them.
    tr -d '\r' < "$3" \
        | sed 's/^Approve this procedure? \[y\/N\] \(pezate: \)/\1/' \
        > "$LS_WORK/refusal.txt"
    code=$(sed -n 's/^pezate: executor refused: \([a-z0-9_]*\) .*/\1/p' "$LS_WORK/refusal.txt" | head -n 1)
    ls_mark "$1:refused=${code:-none}"
    if grep -qxF "$LS_REFUSAL" "$LS_WORK/refusal.txt"; then
        ls_mark "$1:text"
    fi
}

LS_REFUSAL='pezate: executor refused: log_space_low (the file system of /var/log/pezate-exec is low on free space, so nothing new starts; free space on that file system, for example by moving rotated audit files out, oldest first (audit.jsonl, then audit.1.jsonl, ...), never the current or newest rotated one, and keeping them; see pezate(1))'

ls_stop_exec() {
    timeout -k 10 120 systemctl stop pezated-exec.service || infra "cannot stop the executor"
    ! systemctl is-active --quiet pezated-exec.service || infra "the executor is still active"
}

phase_ls_setup() {
    LS_P=after_ls_setup
    for c in losetup mkfs.ext4 fallocate truncate findmnt mountpoint; do
        command -v "$c" > /dev/null 2>&1 || blocked "$c is not on the image"
    done
    [ -d "$LS_DIR" ] && [ ! -L "$LS_DIR" ] || infra "no $LS_DIR"
    ! mountpoint -q "$LS_DIR" || infra "$LS_DIR is a mount point already"
    install -d -m 0700 "$LS_WORK" "$LS_STAGE" || infra "cannot make $LS_WORK"
    attrs=$(stat -c '%u:%g:%a' -- "$LS_DIR")
    ls_stop_exec
    (cd "$LS_DIR" && find . -type f -exec sha256sum {} + | sort -k 2) > "$LS_WORK/before.sha" ||
        infra "cannot hash $LS_DIR"
    truncate -s 512M "$LS_IMG" || infra "cannot make the image"
    mkfs.ext4 -q -F -m 0 "$LS_IMG" > "$OUT/ls-mkfs.txt" 2>&1 || infra "mkfs.ext4 failed"
    dev=$(losetup --find --show "$LS_IMG") || infra "losetup failed"
    case $dev in /dev/loop[0-9]*) ;; *) infra "unexpected loop device: $dev" ;; esac
    echo "$dev" > "$LS_WORK/dev"
    mount -t ext4 "$dev" "$LS_STAGE" || infra "cannot mount the image"
    cp -a "$LS_DIR/." "$LS_STAGE/" || infra "cannot copy $LS_DIR"
    chown "${attrs%:*}" "$LS_STAGE" && chmod "${attrs##*:}" "$LS_STAGE" ||
        infra "cannot set the owner and mode"
    umount "$LS_STAGE" || infra "cannot unmount the stage"
    # One fstab line by the device, written next to fstab and moved in.
    cp -p /etc/fstab "$LS_WORK/fstab.orig"
    { cat /etc/fstab; printf '%s %s ext4 defaults,nofail 0 0\n' "$dev" "$LS_DIR"; } \
        > /etc/fstab.pzt-ls.tmp
    chown root:root /etc/fstab.pzt-ls.tmp && chmod 0644 /etc/fstab.pzt-ls.tmp &&
        mv /etc/fstab.pzt-ls.tmp /etc/fstab || infra "cannot write /etc/fstab"
    grep -qxF "$dev $LS_DIR ext4 defaults,nofail 0 0" /etc/fstab && ls_mark setup:fstab-line
    systemctl daemon-reload || infra "daemon-reload failed"
    mount "$LS_DIR" || infra "cannot mount $LS_DIR"
    if [ "$(findmnt -rn -o FSTYPE,SOURCE --target "$LS_DIR")" = "ext4 $dev" ] &&
        mountpoint -q "$LS_DIR"; then
        ls_mark setup:mounted=ext4
    fi
    if [ "$(stat -c '%u:%g:%a' -- "$LS_DIR")" = "$attrs" ]; then
        ls_mark setup:dir=same-owner-mode
    else
        ls_mark setup:dir=changed
    fi
    (cd "$LS_DIR" && find . -type f ! -path './lost+found/*' -exec sha256sum {} + | sort -k 2) \
        > "$LS_WORK/after.sha" || infra "cannot hash $LS_DIR again"
    if cmp -s "$LS_WORK/before.sha" "$LS_WORK/after.sha"; then
        ls_mark setup:copied=same
    else
        ls_mark setup:copied=changed
    fi
    set -- $(stat -f -c '%b %S' "$LS_DIR")
    ls_mark "setup:fs-mib=$(($1 * $2 / LS_MIB))"
    systemctl reset-failed pezated-exec.service > /dev/null 2>&1 || true
    if systemctl start pezated-exec.service > "$OUT/ls-start.txt" 2>&1; then
        ls_mark setup:exec-started=yes
    else
        ls_mark setup:exec-started=no
    fi
    exec_answer_wait "$LS_P"
    record_status_warnings "$LS_P" ls-status-setup-warnings.json
    ls_marks setup
    copy_logs
}

phase_ls_low() {
    LS_P=after_ls_low
    from=$(exec_audit_lines)
    echo "$from" > "$LS_WORK/from-low"
    ls_filler_to $((192 * LS_MIB))
    chmod 0600 "$LS_FILLER"
    [ "$(stat -c '%U:%a' -- "$LS_FILLER")" = root:600 ] && ls_mark low:filler=root-0600
    ls_mark "low:fs-free-mib=$(($(ls_avail) / LS_MIB))"
    ls_wait low low
    ls_marks low
    ls_audit low "$from"
    copy_logs
}

phase_ls_refused() {
    LS_P=after_ls_refused
    from=$(exec_audit_lines)
    ls_marks refused
    rc=0
    sign_tty y pezate approve "$PLAN_ID" --key "$KEY" \
        > "$OUT/ls-approve.txt" 2>&1 || rc=$?
    ls_refused approve "$rc" "$OUT/ls-approve.txt"
    rc=0
    LANG=C.UTF-8 pezate resume > "$OUT/ls-resume.txt" 2>&1 || rc=$?
    ls_refused resume "$rc" "$OUT/ls-resume.txt"
    ls_mark "refused:plan=$(plan_state)"
    if [ "$(installed_version "$(conf TARGET_PACKAGE)")" = "$(cat "$OUT/from")" ]; then
        ls_mark refused:installed=from
    else
        ls_mark refused:installed=other
    fi
    rc=0
    LANG=C.UTF-8 pezate status > "$OUT/ls-refused-status.txt" 2>&1 || rc=$?
    ls_mark "refused:status:rc=$rc"
    rc=0
    pezate show "$PLAN_ID" --json > "$OUT/ls-refused-show.json" 2>&1 || rc=$?
    ls_mark "refused:show:rc=$rc"
    ls_verify refused
    ls_audit refused "$from"
    # Above the floor, below the floor plus 64 MiB: still low.
    ls_filler_to $((288 * LS_MIB))
    ls_mark "mid:fs-free-mib=$(($(ls_avail) / LS_MIB))"
    ls_wait mid above-floor
    ls_marks mid
    copy_logs
}

phase_ls_free() {
    LS_P=after_ls_free
    from=$(exec_audit_lines)
    rm -f -- "$LS_FILLER"
    sync -f "$LS_DIR" || true
    ls_wait free null
    ls_marks free
    ls_audit free "$from"
    ls_mark "free:plan=$(plan_state)"
    copy_logs
}

phase_ls_end() {
    LS_P=after_ls_end
    rc=0
    dpkg --audit > "$OUT/ls-dpkg-audit.txt" 2>&1 || rc=$?
    if [ "$rc" = 0 ] && [ ! -s "$OUT/ls-dpkg-audit.txt" ]; then
        ls_mark end:dpkg-audit=clean
    else
        ls_mark end:dpkg-audit=dirty
    fi
    ls_verify end
    n=$(find "$LS_DIR" -maxdepth 1 -name 'audit.[0-9]*.jsonl' | wc -l | tr -d ' ')
    ls_mark "end:rotated-files=$n"
    ls_audit end 0
    # The mount stays: the results copy the audit log from it.
    ls_mark end:done
    copy_logs
}
