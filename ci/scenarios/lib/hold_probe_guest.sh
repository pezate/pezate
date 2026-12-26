# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, copy_logs, btrfs_bin, installed_version, conf, $OUT, $BASE,
# $CASE, $KEY and $KEY_PASSPHRASE).
#
# hold-probe (h20, after prepare): the shipped unit
# pezate-hold@<plan id>.service and its helper /usr/libexec/pezate/pezate-hold,
# started as root with systemctl (as the executor would through its polkit
# rule; the executor itself refuses hold steps in this version). Nothing of
# the unit is changed: the probe looks at what the sandbox
# (UMask=0077, ProtectSystem=strict with ReadWritePaths=, ProtectProc=invisible,
# ProcSubset=pid, PrivateDevices=yes, two capabilities, @system-service) does
# to apt-mark and dpkg.
#
# The helper's input is made the way the helper reads it (crates/pezate-hold):
# /var/lib/pezate-exec/hold-input/<plan id>/procedure.json (canonical JSON:
# a snapshot step and one hold or unhold step of TARGET_PACKAGE),
# stage1.json (a pezate-approval/2 stage-1 record naming the procedure's
# hash, the host id root's package wrote, restore_backend snapper) and
# stage1.sig (ssh-keygen -Y sign, namespace pezate-approval/1, with the
# approver key prepare made in this VM and put in /etc/pezate/signers.d).
# The files are pezate-exec's, 0600. The plan's snapshot is made by
# pezate-exec with snapper (description pezate:<plan id>, userdata
# pezate_plan_id=<plan id>), as step 0 would. No check of the helper is
# changed or bypassed.
#
# The copies of the approvals used must be on a file system of their own
# (crates/pezate-hold/src/used.rs). When /var/lib/pezate-runner is not a
# mount point (the ub24-btrfs-top image has none), the probe makes the
# subvolume /@pezate-runner, copies the directory into it (owners and
# modes kept) and mounts it there, as an administrator would (no fstab
# line: the VM is not rebooted).
#
# Steps, each with its own plan id and snapshot:
#   hold       pp-hold-probe-1, hold TARGET_PACKAGE (the happy path)
#   unhold     pp-hold-probe-2, release it again
#   lockfront  pp-hold-probe-3, the same hold while another process holds
#              a POSIX write lock (fcntl(2) F_SETLK, through Python's
#              fcntl.lockf) on /var/lib/dpkg/lock-frontend for
#              HOLD_LOCK_SECS (longer than the helper's 60 s + 5 s); the
#              helper looks at dpkg's locks before its first apt-mark
#              call and ends dpkg_busy (exit 22) without leaving the copy
#              of the approval
#   lockfront-again  the lock released, the same unit started again with
#              the same input and snapshot: the plan runs (done)
#   lockmain   pp-hold-probe-4, the same with /var/lib/dpkg/lock
#   lockmain-again  the same as lockfront-again
#   stopmark   pp-hold-probe-5, the first root process named apt-mark that
#              appears is stopped (SIGSTOP) from outside the unit, so the
#              call hangs and the helper's time limit (60 s, then SIGTERM,
#              5 s, then SIGKILL) is reached
#   stopchild  pp-hold-probe-6, the same with the first process named
#              dpkg (a child of apt-mark, if apt-mark starts one)
#   flockfront pp-hold-probe-7, after stopchild: the same while another
#              process holds a BSD lock (flock(2) LOCK_EX) on
#              lock-frontend, recorded only (the helper's look uses
#              fcntl(2) locks and does not see flock(2) locks)
#   (lockfront to stopchild and flockfront hold, or release when the name
#   is on hold)
#   diag       a copy of the shipped unit under /run/systemd/system with
#              only ExecStart= replaced by a script that runs apt-mark the
#              way the helper does (empty environment but PATH and LANG)
#              and prints its exit status and output, which the helper
#              drops; and what the sandbox shows of /proc and the umask
#   diaglock   the same while lock-frontend is held as in lockfront
# Whether the name is on hold is read with dpkg-query (not apt), and the
# lists after a step are made right when the unit has ended, so that the
# probe's own commands do not show up as writes of apt-mark (apt run as
# root outside the unit rebuilds /var/cache/apt/pkgcache.bin after the
# status changed).
#
# Before and after each step the probe lists, with type, mode, owner,
# size, mtime and inode, everything under /var/lib/dpkg, /var/lib/apt,
# /var/cache/apt, /var/log/apt, /var/log/dpkg.log and the helper's own
# directories (hold-tree-<step>-before.txt, -after.txt), and the paths
# under / (one file system), /var/log, /var/lib/pezate-exec and
# /var/lib/pezate-runner newer than a stamp made just before the start
# (hold-newer-<step>.txt). inotifywait is used only if the image has it.
#
# Markers in after_hold_probe (<s> is the step):
#   tool:<name>=present|absent        inotifywait, strace
#   ver:apt=<v>, ver:dpkg=<v>
#   unit:<Property>=<value>           systemctl show of the template's
#                                     instance (UMask, ProtectSystem, ...)
#   tmpfiles:<dir>=<owner>:<group>:<mode>   the four helper directories
#   runner:own-mount | runner:mounted-by-probe, runner:fstype=<t>
#   <s>:snapshot=<n> | <s>:snapshot-failed
#   <s>:unit-rc=<n>                   systemctl start's exit status
#   <s>:exit=<n>, <s>:result=<Result> ExecMainStatus and Result
#   <s>:elapsed-secs=<n>
#   <s>:code=<code>, <s>:detail=<code>  from the helper's last journal line
#   <s>:action-dpkg-busy | <s>:action-check | <s>:action-other   that
#                                     line's action="..." (the dpkg_busy
#                                     sentence, the may-have-changed one)
#   <s>:journal-eperm | -eacces | -erofs | -sigsys   any journal line of
#                                     the unit (or kernel line since its
#                                     start) with such words
#   <s>:result-code=<code>, <s>:result-step=<name>:<outcome>
#   <s>:result-file=<owner>:<group>:<mode>
#   <s>:ledger-file=<owner>:<group>:<mode>, <s>:ledger-has=<name>
#   <s>:used-copy=<owner>:<group>:<mode>
#   <s>:showhold=yes|no               dpkg-query: the selection is hold
#   <s>:status-mode=<owner>:<group>:<mode>   /var/lib/dpkg/status after
#   <s>:status-mode-changed=<before>-><after>
#   <s>:status-inode-changed         the file was replaced (new inode)
#   <s>:nonroot-dpkg-l-rc=<n>, <s>:nonroot-policy-rc=<n>,
#   <s>:nonroot-selection=<word>     as nobody: dpkg -l, apt-cache policy,
#                                    dpkg-query's selection of the package
#   <s>:wrote=<path>, <s>:new=<path>, <s>:gone=<path>,
#   <s>:mode=<path>:<before>-><after>   from the two lists
#   <s>:newer=<path>                  from the stamp (first 60)
#   <s>:inotify=<path>:<events>       when inotifywait is there
#   lockfront:lock-taken (flockfront too), lockfront:seen-apt-mark,
#   lockfront:seen-dpkg,
#   lockfront:left-procs=none|<n>     apt-mark or dpkg processes still
#                                     there 3 s after the unit ended
#   (the same for lockmain, stopmark and stopchild)
#   <s>:stopped=<comm> | <s>:stop-missed, <s>:left-killed-by-probe
#   <s>:active=<ActiveState>
#   diag:<key>=<value>, diaglock:<key>=<value>   lines the script printed
#
# Judged in expect.json: only what the code, the tmpfiles lines and the
# man pages define (see the case's scenario.env).

HP_PHASE=after_hold_probe
HP_W=$BASE/hold-probe
HP_IN=/var/lib/pezate-exec/hold-input
HP_RES=/var/lib/pezate-exec/hold
HP_STORE=/var/lib/pezate-hold
HP_USED=/var/lib/pezate-runner/hold-used
HP_RUNNER=/var/lib/pezate-runner

hp_mark() { observe phase "$HP_PHASE" path-present "$1"; }
# Keep a marker value to plain characters.
hp_clean() { printf '%s' "$1" | tr -c 'A-Za-z0-9._:=/+@,-' '_' | cut -c1-200; }
hp_stat() { stat -c '%U:%G:%a' -- "$1" 2>/dev/null || echo absent; }

hp_tree() {
    for p in /var/lib/dpkg /var/lib/apt /var/cache/apt /var/log/apt /var/log/dpkg.log \
        "$HP_STORE" "$HP_RES" "$HP_USED"; do
        [ -e "$p" ] || continue
        find "$p" -printf '%p\t%y\t%m\t%u:%g\t%s\t%T@\t%i\n' 2>/dev/null || true
    done | LC_ALL=C sort
}

# hp_diff <step> <before> <after>: markers for what changed.
hp_diff() {
    python3 -I - "$2" "$3" > "$HP_W/diff-$1.txt" <<'PY' || infra "hold-probe: cannot compare the lists"
import sys
def load(p):
    out = {}
    with open(p, "rb") as f:
        for raw in f.read().decode("utf-8", "replace").splitlines():
            parts = raw.split("\t")
            if len(parts) == 7:
                out[parts[0]] = parts[1:]
    return out
a, b = load(sys.argv[1]), load(sys.argv[2])
for p in sorted(set(a) | set(b)):
    if p not in a:
        print("new=%s" % p)
    elif p not in b:
        print("gone=%s" % p)
    else:
        x, y = a[p], b[p]
        if x[1] != y[1] or x[2] != y[2]:
            print("mode=%s:%s%s->%s%s" % (p, x[2], x[1], y[2], y[1]))
        if x[3] != y[3] or x[4] != y[4] or x[5] != y[5]:
            print("wrote=%s" % p)
PY
    while IFS= read -r l; do
        hp_mark "$1:$(hp_clean "$l")"
    done < "$HP_W/diff-$1.txt"
}

hp_host_id() {
    h=$(tr -d '\n' < "$HP_RUNNER/host_id" 2>/dev/null) || infra "hold-probe: cannot read the runner's host id"
    case $h in *[!0-9a-f]* | '') infra "hold-probe: the runner's host id is not hex" ;; esac
    [ "${#h}" -eq 32 ] || infra "hold-probe: the runner's host id is not 32 digits"
    printf '%s\n' "$h"
}

# hp_input <plan id> <hold|unhold>: the executor's files for the helper.
hp_input() {
    id=$1
    act=$2
    pkg=$(conf TARGET_PACKAGE)
    from=$(installed_version "$pkg")
    [ -n "$from" ] || infra "hold-probe: $pkg is not installed"
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    exp=$(date -u -d '+24 hours' +%Y-%m-%dT%H:%M:%SZ)
    d=$HP_IN/$id
    host=$(hp_host_id) || exit 2
    rm -rf "$d"
    install -d -m 0700 -o pezate-exec -g pezate-exec "$d" || infra "hold-probe: cannot make $d"
    python3 -I - "$d" "$id" "$host" "$now" "$exp" "$from" "$act" "$pkg" <<'PY' || infra "hold-probe: cannot write the input"
import hashlib, json, os, sys
d, pid, host, now, exp, frm, act, pkg = sys.argv[1:9]
def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
inv = "sha256:" + hashlib.sha256(b"hold-probe inventory " + pid.encode()).hexdigest()
proc = {
    "created_at": now, "expires_at": exp, "host_id": host, "inventory_hash": inv,
    "plan_id": pid, "schema": "procedure/v1",
    "steps": [{"op": "snapshot"}, {"action": act, "from": frm, "name": pkg, "op": "package"}],
}
pb = canon(proc)
s1 = {
    "approval_id": os.urandom(16).hex(), "audit_outcome": "no_level_b_steps",
    "host_id": host, "inventory_hash": inv, "not_after": exp,
    "plan_hash": "sha256:" + hashlib.sha256(pb).hexdigest(), "plan_id": pid,
    "restore_backend": "snapper", "schema": "pezate-approval/2", "stage": 1,
}
for name, data in (("procedure.json", pb), ("stage1.json", canon(s1))):
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)
PY
    rm -f "$d/stage1.json.sig"
    ssh-keygen -q -Y sign -P "$KEY_PASSPHRASE" -f "$KEY" -n pezate-approval/1 "$d/stage1.json" > "$HP_W/sign-$id.txt" 2>&1 ||
        infra "hold-probe: cannot sign the stage-1 record"
    mv "$d/stage1.json.sig" "$d/stage1.sig"
    chown pezate-exec:pezate-exec "$d/procedure.json" "$d/stage1.json" "$d/stage1.sig"
    chmod 0600 "$d/procedure.json" "$d/stage1.json" "$d/stage1.sig"
    cp "$d/procedure.json" "$OUT/hold-procedure-$id.json"
    cp "$d/stage1.json" "$OUT/hold-stage1-$id.json"
}

# hp_snap <step> <plan id>: the plan's snapshot, made by pezate-exec.
hp_snap() {
    step=$1
    id=$2
    n=""
    if n=$(runuser -u pezate-exec -- snapper -c root create --description "pezate:$id" \
            --userdata "pezate_plan_id=$id" --print-number 2> "$HP_W/snap-$step.err" < /dev/null); then
        :
    elif n=$(setpriv --reuid=pezate-exec --regid=pezate-exec --init-groups -- snapper -c root create \
            --description "pezate:$id" --userdata "pezate_plan_id=$id" --print-number \
            2>> "$HP_W/snap-$step.err" < /dev/null); then
        :
    else
        n=""
    fi
    cp "$HP_W/snap-$step.err" "$OUT/hold-snap-$step.err" 2>/dev/null || true
    case $n in
        '' | *[!0-9]*) hp_mark "$step:snapshot-failed"; return 1 ;;
    esac
    hp_mark "$step:snapshot=$n"
}

# The package's selection (first word of dpkg-query's Status), read
# without apt so that apt's cache is not rebuilt by the probe.
hp_selection() { dpkg-query -W -f='${Status}' "$(conf TARGET_PACKAGE)" 2>/dev/null | awk '{print $1}' || true; }

hp_procs() { ps -eo pid=,ppid=,stat=,etimes=,comm=,args= 2>/dev/null | awk '$5 == "apt-mark" || $5 == "dpkg"' || true; }

# hp_step <step> <plan id> <hold|unhold> [lock:<file> | flock:<file> |
#   stop:<comm> | again]   (again: start the unit of the plan id once
#   more, with the input and the snapshot of its earlier step)
hp_step() {
    step=$1
    id=$2
    act=$3
    mode=${4:-}
    lockf=""
    lockkind=posix
    stopc=""
    case $mode in
        lock:*) lockf=${mode#lock:} ;;
        flock:*) lockf=${mode#flock:} lockkind=flock ;;
        stop:*) stopc=${mode#stop:} ;;
    esac
    pkg=$(conf TARGET_PACKAGE)
    unit=pezate-hold@$id.service
    if [ "$mode" != again ]; then
        hp_input "$id" "$act"
        hp_snap "$step" "$id" || return 0
    fi
    hp_tree > "$HP_W/tree-$step-before.txt"
    cp "$HP_W/tree-$step-before.txt" "$OUT/hold-tree-$step-before.txt"
    sb=$(stat -c '%U:%G:%a' /var/lib/dpkg/status)
    ib=$(stat -c '%i' /var/lib/dpkg/status)
    holder=""
    if [ -n "$lockf" ]; then
        rm -f "$HP_W/lock-$step.ok"
        python3 -I - "$lockf" "$HP_W/lock-$step.ok" "$(conf HOLD_LOCK_SECS)" "$lockkind" <<'PY' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
if sys.argv[4] == "flock":
    # A BSD lock (flock(2)), which fcntl(2) locks do not conflict with.
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
else:
    # A POSIX write lock on the whole file (F_SETLK, F_WRLCK).
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(sys.argv[2], "w").close()
time.sleep(int(sys.argv[3]))
PY
        holder=$!
        w=0
        while [ ! -e "$HP_W/lock-$step.ok" ]; do
            [ "$w" -lt 50 ] || break
            sleep 0.2
            w=$((w + 1))
        done
        if [ -e "$HP_W/lock-$step.ok" ]; then hp_mark "$step:lock-taken"; else hp_mark "$step:lock-not-taken"; fi
    fi
    if [ -n "$stopc" ]; then
        # Stop (SIGSTOP) the first root process named $stopc that appears,
        # so that the call hangs and the helper's time limit is reached.
        rm -f "$HP_W/stopped-$step"
        : > "$HP_W/lock-$step.ok"
        python3 -I - "$stopc" "$HP_W/stopped-$step" <<'PY' &
import os, signal, sys, time
want, out = sys.argv[1], sys.argv[2]
end = time.monotonic() + 30
while time.monotonic() < end:
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open("/proc/%s/comm" % d, "rb") as f:
                comm = f.read().decode("ascii", "replace").strip()
            if comm != want or os.stat("/proc/" + d).st_uid != 0:
                continue
            os.kill(int(d), signal.SIGSTOP)
        except OSError:
            continue
        with open(out, "w") as f:
            f.write(d + "\n")
        sys.exit(0)
sys.exit(1)
PY
        holder=$!
    fi
    if [ -n "$lockf" ] || [ -n "$stopc" ]; then
        # Sample the apt-mark and dpkg processes while the unit runs.
        : > "$HP_W/procs-$step.txt"
        ( while [ -e "$HP_W/lock-$step.ok" ]; do
              hp_procs | sed "s/^/$(date +%s) /" >> "$HP_W/procs-$step.txt"
              sleep 1
          done ) &
        sampler=$!
    fi
    ino=""
    if command -v inotifywait > /dev/null 2>&1; then
        inotifywait -m -r -q -e modify,create,delete,move,attrib --format '%w%f:%e' \
            /var/lib/dpkg /var/lib/apt /var/cache/apt /var/log > "$HP_W/inotify-$step.txt" 2>/dev/null &
        ino=$!
        sleep 1
    fi
    sleep 1
    touch "$HP_W/stamp-$step"
    t0=$(date +%s)
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    rc=0
    systemctl start "$unit" > "$HP_W/start-$step.txt" 2>&1 || rc=$?
    t1=$(date +%s)
    hp_mark "$step:unit-rc=$rc"
    hp_mark "$step:elapsed-secs=$((t1 - t0))"
    hp_mark "$step:exit=$(hp_clean "$(systemctl show -p ExecMainStatus --value "$unit" 2>/dev/null)")"
    hp_mark "$step:result=$(hp_clean "$(systemctl show -p Result --value "$unit" 2>/dev/null)")"
    hp_mark "$step:active=$(hp_clean "$(systemctl show -p ActiveState --value "$unit" 2>/dev/null)")"
    # The lists right away, before this probe runs apt or dpkg itself.
    hp_tree > "$HP_W/tree-$step-after.txt"
    {
        find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /tmp -o -path /dev \
            -o -path "$BASE" -o -path /var/log/journal -o -path /.snapshots \) -prune -o \
            -newer "$HP_W/stamp-$step" -print 2>/dev/null || true
        for p in /var/log /var/lib/pezate-exec "$HP_RUNNER"; do
            find "$p" -xdev -path /var/log/journal -prune -o -newer "$HP_W/stamp-$step" -print 2>/dev/null || true
        done
    } | LC_ALL=C sort -u > "$OUT/hold-newer-$step.txt"
    if [ -n "$lockf" ] || [ -n "$stopc" ]; then
        sleep 3
        left=$(hp_procs | wc -l)
        hp_procs > "$OUT/hold-procs-left-$step.txt"
        if [ "$left" -eq 0 ]; then hp_mark "$step:left-procs=none"; else hp_mark "$step:left-procs=$left"; fi
        if [ -n "$stopc" ]; then
            if [ -s "$HP_W/stopped-$step" ]; then hp_mark "$step:stopped=$stopc"; else hp_mark "$step:stop-missed"; fi
            # Whatever is still there is the probe's to end.
            for pid in $(hp_procs | awk '{print $1}'); do
                kill -CONT "$pid" 2>/dev/null || true
                kill -KILL "$pid" 2>/dev/null || true
                hp_mark "$step:left-killed-by-probe"
            done
        fi
        rm -f "$HP_W/lock-$step.ok"
        kill "$holder" 2>/dev/null || true
        wait "$holder" 2>/dev/null || true
        wait "$sampler" 2>/dev/null || true
        cp "$HP_W/procs-$step.txt" "$OUT/hold-procs-$step.txt"
        if awk '$6 == "apt-mark"' "$HP_W/procs-$step.txt" | grep -q .; then hp_mark "$step:seen-apt-mark"; fi
        if awk '$6 == "dpkg"' "$HP_W/procs-$step.txt" | grep -q .; then hp_mark "$step:seen-dpkg"; fi
    fi
    if [ -n "$ino" ]; then
        sleep 1
        kill "$ino" 2>/dev/null || true
        wait "$ino" 2>/dev/null || true
        cp "$HP_W/inotify-$step.txt" "$OUT/hold-inotify-$step.txt"
        sed 's/^\(.*\):\([A-Z_,]*\)$/\1:\2/' "$HP_W/inotify-$step.txt" | LC_ALL=C sort -u | head -n 80 |
            while IFS= read -r l; do hp_mark "$step:inotify=$(hp_clean "$l")"; done
    fi
    j=$OUT/hold-journal-$step.txt
    journalctl -u "$unit" --no-pager -o short-iso > "$j" 2>&1 || true
    journalctl -k --since "$ts" --no-pager -o short-iso > "$OUT/hold-kernel-$step.txt" 2>&1 || true
    code=$(sed -n 's/.*pezate-hold code=\([a-z0-9_]*\).*/\1/p' "$j" | tail -n 1)
    hp_mark "$step:code=${code:-none}"
    last=$(grep 'pezate-hold code=' "$j" | tail -n 1 || true)
    det=$(printf '%s\n' "$last" | sed -n 's/.*pezate-hold code=[a-z0-9_]* detail=\([a-z0-9_:-]*\).*/\1/p')
    [ -z "$det" ] || hp_mark "$step:detail=$det"
    case $last in
        *' action="apt or dpkg is running; run this plan again when it has finished"') hp_mark "$step:action-dpkg-busy" ;;
        *' action="compare apt-mark showhold with /var/lib/pezate-hold/held.json"') hp_mark "$step:action-check" ;;
        *' action="'*) hp_mark "$step:action-other" ;;
    esac
    cat "$j" "$OUT/hold-kernel-$step.txt" > "$HP_W/words-$step.txt"
    w=$HP_W/words-$step.txt
    if grep -qi 'operation not permitted\|EPERM' "$w"; then hp_mark "$step:journal-eperm"; fi
    if grep -qi 'permission denied\|EACCES' "$w"; then hp_mark "$step:journal-eacces"; fi
    if grep -qi 'read-only file system\|EROFS' "$w"; then hp_mark "$step:journal-erofs"; fi
    if grep -qi 'bad system call\|SIGSYS\|status=31\|type=1326\|seccomp' "$w"; then hp_mark "$step:journal-sigsys"; fi
    r=$HP_RES/$id.result
    if [ -f "$r" ]; then
        cp "$r" "$OUT/hold-result-$step.json"
        hp_mark "$step:result-file=$(hp_stat "$r")"
        python3 -I - "$r" <<'PY' > "$HP_W/result-$step.txt" || true
import json, sys
with open(sys.argv[1], "rb") as f:
    r = json.loads(f.read(8192).decode("utf-8"))
print("result-code=%s" % r.get("code"))
for s in r.get("steps") or []:
    print("result-step=%s:%s" % (s.get("name"), s.get("outcome")))
PY
        while IFS= read -r l; do hp_mark "$step:$(hp_clean "$l")"; done < "$HP_W/result-$step.txt"
    else
        hp_mark "$step:result-file=absent"
    fi
    if [ -f "$HP_STORE/held.json" ]; then
        hp_mark "$step:ledger-file=$(hp_stat "$HP_STORE/held.json")"
        cp "$HP_STORE/held.json" "$OUT/hold-ledger-$step.json"
        if grep -qF "\"$pkg\"" "$HP_STORE/held.json"; then hp_mark "$step:ledger-has=$pkg"; fi
    fi
    [ ! -f "$HP_STORE/lock" ] || hp_mark "$step:lock-file=$(hp_stat "$HP_STORE/lock")"
    if [ -e "$HP_USED/$id" ]; then hp_mark "$step:used-copy=$(hp_stat "$HP_USED/$id")"; fi
    if [ "$(hp_selection)" = hold ]; then hp_mark "$step:showhold=yes"; else hp_mark "$step:showhold=no"; fi
    sa=$(stat -c '%U:%G:%a' /var/lib/dpkg/status)
    ia=$(stat -c '%i' /var/lib/dpkg/status)
    hp_mark "$step:status-mode=$sa"
    [ "$sa" = "$sb" ] || hp_mark "$step:status-mode-changed=$sb->$sa"
    [ "$ia" = "$ib" ] || hp_mark "$step:status-inode-changed"
    rc=0
    runuser -u nobody -- dpkg -l "$pkg" > "$HP_W/nr-dpkg-$step.txt" 2>&1 || rc=$?
    hp_mark "$step:nonroot-dpkg-l-rc=$rc"
    rc=0
    runuser -u nobody -- apt-cache policy "$pkg" > "$HP_W/nr-policy-$step.txt" 2>&1 || rc=$?
    hp_mark "$step:nonroot-policy-rc=$rc"
    sel=$(runuser -u nobody -- dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | awk '{print $1}' || true)
    hp_mark "$step:nonroot-selection=${sel:-none}"
    cat "$HP_W/nr-dpkg-$step.txt" "$HP_W/nr-policy-$step.txt" > "$OUT/hold-nonroot-$step.txt"
    cp "$HP_W/tree-$step-after.txt" "$OUT/hold-tree-$step-after.txt"
    hp_diff "$step" "$HP_W/tree-$step-before.txt" "$HP_W/tree-$step-after.txt"
    head -n 60 "$OUT/hold-newer-$step.txt" | while IFS= read -r l; do hp_mark "$step:newer=$(hp_clean "$l")"; done
}

# The runner's directory on a file system of its own (see the top).
hp_runner_place() {
    if mountpoint -q "$HP_RUNNER"; then
        hp_mark runner:own-mount
    else
        b=$(btrfs_bin) || infra "hold-probe: no btrfs program"
        fu=$(findmnt -no UUID / 2>/dev/null | head -n 1)
        [ -n "$fu" ] || infra "hold-probe: no UUID for /"
        sv=/@pezate-runner
        [ ! -e "$sv" ] || infra "hold-probe: $sv exists already"
        "$b" subvolume create "$sv" > "$HP_W/runner-place.txt" 2>&1 || infra "hold-probe: cannot make $sv"
        cp -a "$HP_RUNNER/." "$sv/" || infra "hold-probe: cannot copy $HP_RUNNER"
        chown "$(stat -c '%u:%g' "$HP_RUNNER")" "$sv"
        chmod "$(stat -c '%a' "$HP_RUNNER")" "$sv"
        mount -t btrfs -o "subvol=$sv" "UUID=$fu" "$HP_RUNNER" >> "$HP_W/runner-place.txt" 2>&1 ||
            infra "hold-probe: cannot mount $sv"
        mountpoint -q "$HP_RUNNER" || infra "hold-probe: $HP_RUNNER is not a mount point"
        hp_mark runner:mounted-by-probe
    fi
    hp_mark "runner:fstype=$(hp_clean "$(findmnt -no FSTYPE --target "$HP_USED" | head -n 1)")"
    findmnt --target "$HP_USED" > "$OUT/hold-runner-mount.txt" 2>&1 || true
}

# The diag unit: the shipped unit with only ExecStart= replaced.
# hp_diag <prefix> [lock file held meanwhile]
hp_diag() {
    pfx=$1
    lk=$2
    pkg=$(conf TARGET_PACKAGE)
    printf '%s\n' "$pkg" > /run/pezate-hold-diag.pkg
    src=/usr/lib/systemd/system/pezate-hold@.service
    [ -f "$src" ] || src=/lib/systemd/system/pezate-hold@.service
    s=/run/pezate-hold-diag.sh
    cat > "$s" <<'SH'
#!/bin/sh
pfx=$1
pkg=$(cat /run/pezate-hold-diag.pkg)
e() { env -i PATH=/usr/sbin:/usr/bin LANG=C "$@"; }
echo "$pfx:umask=$(umask)"
echo "$pfx:capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)"
echo "$pfx:proc-pids=$(ls /proc | grep -c '^[0-9][0-9]*$')"
if [ -e /proc/1/status ]; then echo "$pfx:proc1=visible"; else echo "$pfx:proc1=hidden"; fi
if [ -e /proc/meminfo ]; then echo "$pfx:proc-meminfo=present"; else echo "$pfx:proc-meminfo=absent"; fi
if [ -c /dev/null ]; then echo "$pfx:dev-null=char"; else echo "$pfx:dev-null=missing"; fi
echo "$pfx:dev-entries=$(ls /dev | wc -l)"
for a in showhold "hold $pkg" "unhold $pkg"; do
    t=$(echo "$a" | cut -d' ' -f1)
    rc=0
    # shellcheck disable=SC2086
    e /usr/bin/apt-mark $a > /tmp/o 2> /tmp/e < /dev/null || rc=$?
    echo "$pfx:$t-rc=$rc"
    sed "s/^/$pfx-out:$t: /" /tmp/o
    sed "s/^/$pfx-err:$t: /" /tmp/e
    echo "$pfx:$t-stderr-lines=$(wc -l < /tmp/e)"
    echo "$pfx:$t-status=$(stat -c '%U:%G:%a' /var/lib/dpkg/status)"
done
rc=0
e /usr/bin/dpkg-query -W -f='${Status}\n' "$pkg" > /tmp/o 2>&1 || rc=$?
echo "$pfx:dpkg-query-rc=$rc"
SH
    chmod 0755 "$s"
    d=/run/systemd/system/pezate-hold-diag@.service
    sed "s|^ExecStart=.*|ExecStart=/bin/sh $s %i|" "$src" > "$d" || infra "hold-probe: cannot write the diag unit"
    cp "$d" "$OUT/hold-$pfx-unit.txt"
    systemctl daemon-reload || infra "hold-probe: daemon-reload failed"
    unit=pezate-hold-diag@$pfx.service
    holder=""
    if [ -n "$lk" ]; then
        python3 -I - "$lk" "$(conf HOLD_LOCK_SECS)" <<'PY' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
time.sleep(int(sys.argv[2]))
PY
        holder=$!
        sleep 1
    fi
    rc=0
    systemctl start "$unit" > "$HP_W/$pfx-start.txt" 2>&1 || rc=$?
    if [ -n "$holder" ]; then
        kill "$holder" 2>/dev/null || true
        wait "$holder" 2>/dev/null || true
    fi
    hp_mark "$pfx:unit-rc=$rc"
    hp_mark "$pfx:result=$(hp_clean "$(systemctl show -p Result --value "$unit" 2>/dev/null)")"
    jf=$OUT/hold-$pfx-journal.txt
    journalctl -u "$unit" --no-pager -o cat > "$jf" 2>&1 || true
    grep "^$pfx:" "$jf" | while IFS= read -r l; do hp_mark "$(hp_clean "$l")"; done
    if grep -qi 'operation not permitted\|permission denied\|read-only file system\|bad system call' \
        "$jf"; then hp_mark "$pfx:journal-denied"; fi
    rm -f "$d" "$s" /run/pezate-hold-diag.pkg
    systemctl daemon-reload || true
}

phase_hold_probe() {
    rm -rf "$HP_W"
    install -d -m 0700 "$HP_W"
    pkg=$(conf TARGET_PACKAGE)
    [ -x /usr/libexec/pezate/pezate-hold ] || blocked "pezate-hold is not shipped in this package"
    systemctl cat pezate-hold@.service > "$OUT/hold-unit.txt" 2>&1 || blocked "no pezate-hold@.service"
    for t in inotifywait strace; do
        if command -v "$t" > /dev/null 2>&1; then hp_mark "tool:$t=present"; else hp_mark "tool:$t=absent"; fi
    done
    hp_mark "ver:apt=$(hp_clean "$(installed_version apt)")"
    hp_mark "ver:dpkg=$(hp_clean "$(installed_version dpkg)")"
    for p in UMask ProtectSystem ProtectProc ProcSubset PrivateDevices CapabilityBoundingSet \
        NoNewPrivileges ReadWritePaths SystemCallErrorNumber KillMode TimeoutStartUSec; do
        hp_mark "unit:$p=$(hp_clean "$(systemctl show -p "$p" --value pezate-hold@pp-hold-probe-0.service 2>/dev/null)")"
    done
    for dd in "$HP_STORE" "$HP_IN" "$HP_RES" "$HP_USED"; do
        hp_mark "tmpfiles:$dd=$(hp_stat "$dd")"
    done
    hp_mark "before:status-mode=$(hp_stat /var/lib/dpkg/status)"
    hp_runner_place
    copy_logs

    hp_step hold pp-hold-probe-1 hold
    hp_step unhold pp-hold-probe-2 unhold
    for v in lockfront,lock:/var/lib/dpkg/lock-frontend,pp-hold-probe-3 \
        lockfront-again,again,pp-hold-probe-3 \
        lockmain,lock:/var/lib/dpkg/lock,pp-hold-probe-4 \
        lockmain-again,again,pp-hold-probe-4 \
        stopmark,stop:apt-mark,pp-hold-probe-5 \
        stopchild,stop:dpkg,pp-hold-probe-6 \
        flockfront,flock:/var/lib/dpkg/lock-frontend,pp-hold-probe-7; do
        step=${v%%,*}
        rest=${v#*,}
        m=${rest%%,*}
        id=${rest#*,}
        act=hold
        if [ "$(hp_selection)" = hold ]; then act=unhold; fi
        hp_mark "$step:action=$act"
        hp_step "$step" "$id" "$act" "$m"
    done
    hp_diag diag ""
    hp_diag diaglock /var/lib/dpkg/lock-frontend
    hp_mark "end:status-mode=$(hp_stat /var/lib/dpkg/status)"
    copy_logs
    observe phase "$HP_PHASE" state checked
}
