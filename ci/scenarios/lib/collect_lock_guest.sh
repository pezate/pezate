# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, copy_logs, $OUT and $PLAN_UNIT).
#
# collect-lock (k26, after prepare with PLAN_ON_COLLECT=yes): one
# collector run at a time (crates/pezated-collect/src/lock.rs). Before
# it opens its audit log, a run checks that its state directory (the
# audit log's, /var/lib/pezate-collect for the shipped unit) is the
# collector user's and not writable by group or others, then opens
# collect.lock there without following a link (O_NOFOLLOW) and takes a
# non-blocking exclusive flock on it. The shipped unit counts 0 and 4
# as success and then starts the planner (OnSuccess=); any other exit
# must not start it.
#
# The phase stops the fetcher's timer and unit first, so no fetch run
# starts the collector in between, and keeps the collector's AI key and
# OnSuccess= from prepare (PLAN_ON_COLLECT=yes). Five runs of the
# shipped unit, each started with systemctl start after reset-failed:
#   dir-writable   the state directory made group-writable (chmod g+w):
#                  exit 1 with "state directory <dir>: dir_writable";
#                  the mode is put back afterwards
#   busy           collect.lock held by this shell (an exclusive flock
#                  on its own open file, as another run holds it): exit
#                  3 with the fixed line
#   after-release  the lock let go: exit 0, the fixed line not said, the
#                  audit log appended, and the planner started
#   lock-link      collect.lock replaced by a link to a canary file of
#                  the collector user's in the same directory: exit 1
#                  with "lock: lock_open_failed"; the canary and the
#                  link are left as they were
#   lock-link-missing  the same with a link to a name that does not
#                  exist: exit 1, and nothing is made at that name
# collect.lock is put back as it was after the link runs.
#
# Before and after each run the phase lists the state directory (every
# path below /var/lib/pezate-collect except input/ and fetch/, which
# belong to the fetcher: kind, mode, owner, size, mtime, content hash
# or link target), so "unchanged" means nothing was written, made or
# removed there, temporary files included.
#
# Markers in after_collect_lock (<run> is one of the runs above):
#   fetch:stopped
#   lock:existed | lock:missing, lock:mode=<owner:group:mode>
#   dir-writable:mode-set=<mode>, dir-writable:mode-restored=<mode>
#   busy:lock-held
#   lock-link:link-made, lock-link:link-intact | lock-link:link-changed
#   lock-link:canary-unchanged | lock-link:canary-changed
#   lock-link-missing:target-absent | lock-link-missing:target-made
#   lock:restored | lock:not-restored
#   <run>:exit-status=<n>, <run>:result=<systemd Result>
#   <run>:said-dir-writable, <run>:said-busy-line,
#   <run>:said-lock-open-failed   (the run's journal has the line)
#   <run>:not-busy   (no busy line)
#   <run>:tree-unchanged | <run>:tree-changed
#   <run>:audit-unchanged | <run>:audit-changed   (audit.jsonl and
#                  audit.genesis)
#   <run>:status-unchanged | <run>:status-changed   (status/)
#   <run>:feeds-unchanged | <run>:feeds-changed   (feeds/)
#   <run>:audit-appended   (audit.jsonl grew)
#   <run>:plan-started | <run>:plan-not-started   (the planner unit's
#                  ConditionTimestampMonotonic or InvocationID changed)
#   <run>:plan-result=<Result>, <run>:plan-exit=<ExecMainStatus>
#                  (when it started)
# Files in out/: collect-lock-<run>.txt (the run's journal and the
# start's output), collect-lock-<run>-changes.txt (paths that changed),
# collect-lock-plan-<run>.txt (the planner's show, when it started).

# The fixed texts, from the product (crates/pezated-collect/src/lock.rs
# BUSY_LINE, check_dir and take error codes; main.rs prints errors as
# "pezated-collect: <message>").
CL_UNIT=pezated-collect.service
CL_DIR=/var/lib/pezate-collect
CL_LOCK=$CL_DIR/collect.lock
CL_BUSY_LINE='pezated-collect: another run holds collect.lock; nothing done'
CL_DIR_LINE="pezated-collect: state directory $CL_DIR: dir_writable"
CL_LINK_LINE='pezated-collect: lock: lock_open_failed'
CL_PHASE=after_collect_lock

cl_mark() { observe phase "$CL_PHASE" path-present "$1"; }

# Wait until neither the collector nor the planner runs or has a job,
# seen twice 2 s apart, at most 300 s.
cl_wait_idle() {
    w=0
    idle=0
    while :; do
        busy=no
        for u in "$CL_UNIT" "$PLAN_UNIT"; do
            a=$(systemctl show -p ActiveState --value "$u" 2>/dev/null || true)
            case $a in activating | active | deactivating | reloading) busy=yes ;; esac
            [ -z "$(systemctl list-jobs --no-legend --no-pager "$u" 2>/dev/null || true)" ] || busy=yes
        done
        if [ "$busy" = yes ]; then
            idle=0
        else
            idle=$((idle + 1))
            [ "$idle" -lt 2 ] || break
        fi
        [ "$w" -lt 300 ] || infra "collect-lock: a collector or planner run did not end"
        sleep 2
        w=$((w + 2))
    done
}

# cl_snap <file>: one line per path below the state directory (input/
# and fetch/ left out), sorted.
cl_snap() {
    python3 -I - "$CL_DIR" > "$1" <<'PY' || infra "collect-lock: cannot list the state directory"
import hashlib, os, stat, sys

base = sys.argv[1]
rows = []


def row(p):
    st = os.lstat(p)
    if stat.S_ISREG(st.st_mode):
        with open(p, "rb") as f:
            what = hashlib.sha256(f.read()).hexdigest()
    elif stat.S_ISLNK(st.st_mode):
        what = "->" + os.readlink(p)
    else:
        what = "-"
    rows.append("%s %o %d:%d %d %d %s" % (
        os.path.relpath(p, base), st.st_mode, st.st_uid, st.st_gid,
        st.st_size, st.st_mtime_ns, what))


for root, dirs, files in os.walk(base, followlinks=False):
    if root == base:
        dirs[:] = [d for d in dirs if d not in ("input", "fetch")]
    row(root)
    # Links to directories are listed in dirs and not walked into.
    for name in dirs + files:
        p = os.path.join(root, name)
        if name in files or os.path.islink(p):
            row(p)
for r in sorted(rows):
    print(r)
PY
}

# cl_compare <run> <before> <after>: tree, audit, status and feeds marks.
cl_compare() {
    ch=$OUT/collect-lock-$1-changes.txt
    diff "$2" "$3" | sed -n 's/^[<>] \([^ ]*\) .*/\1/p' | sort -u > "$ch" || true
    if [ -s "$ch" ]; then cl_mark "$1:tree-changed"; else cl_mark "$1:tree-unchanged"; fi
    if grep -qE '^audit\.(jsonl|genesis)$' "$ch"; then
        cl_mark "$1:audit-changed"
    else
        cl_mark "$1:audit-unchanged"
    fi
    if grep -qE '^status(/|$)' "$ch"; then cl_mark "$1:status-changed"; else cl_mark "$1:status-unchanged"; fi
    if grep -qE '^feeds(/|$)' "$ch"; then cl_mark "$1:feeds-changed"; else cl_mark "$1:feeds-unchanged"; fi
}

cl_plan_before() {
    CL_PLAN_COND0=$(systemctl show -p ConditionTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
    CL_PLAN_INV0=$(systemctl show -p InvocationID --value "$PLAN_UNIT" 2>/dev/null || true)
}
cl_plan_changed() {
    c=$(systemctl show -p ConditionTimestampMonotonic --value "$PLAN_UNIT" 2>/dev/null || true)
    i=$(systemctl show -p InvocationID --value "$PLAN_UNIT" 2>/dev/null || true)
    [ "$c" != "$CL_PLAN_COND0" ] || [ "$i" != "$CL_PLAN_INV0" ] ||
        [ -n "$(systemctl list-jobs --no-legend --no-pager "$PLAN_UNIT" 2>/dev/null || true)" ]
}
# cl_plan_after <run> <seconds>: watch the planner for that long (a
# start comes when the collector's unit ends, so it is seen at once
# when it comes); when it started, wait for it to end and record how.
cl_plan_after() {
    w=0
    started=no
    while :; do
        if cl_plan_changed; then started=yes; break; fi
        [ "$w" -lt "$2" ] || break
        sleep 1
        w=$((w + 1))
    done
    if [ "$started" = no ]; then
        cl_mark "$1:plan-not-started"
        return 0
    fi
    cl_mark "$1:plan-started"
    cl_wait_idle
    systemctl show "$PLAN_UNIT" -p ActiveState,Result,ExecMainStatus,ConditionResult,ConditionTimestampMonotonic,InvocationID \
        > "$OUT/collect-lock-plan-$1.txt" 2>&1 || true
    for prop in Result:plan-result ExecMainStatus:plan-exit; do
        v=$(systemctl show -p "${prop%%:*}" --value "$PLAN_UNIT" 2>/dev/null || true)
        case $v in '' | *[!a-z0-9-]*) v=unknown ;; esac
        cl_mark "$1:${prop#*:}=$v"
    done
}

# cl_run <run> <plan-watch-seconds>: one start of the collector's unit
# with the before and after lists, the exit, the journal lines and the
# planner.
cl_run() {
    r=$1
    cl_wait_idle
    cl_snap "$OUT/collect-lock-$r-before.lst"
    a0=$(stat -c %s "$CL_DIR/audit.jsonl" 2>/dev/null || echo 0)
    cl_plan_before
    systemctl reset-failed "$CL_UNIT" 2>/dev/null || true
    # Lines of an earlier run come in an earlier second.
    sleep 2
    t0=$(date +%s)
    systemctl start "$CL_UNIT" > "$OUT/collect-lock-$r.txt" 2>&1 || true
    st=$(systemctl show -p ExecMainStatus --value "$CL_UNIT" 2>/dev/null || true)
    case $st in '' | *[!0-9]*) st=unknown ;; esac
    cl_mark "$r:exit-status=$st"
    res=$(systemctl show -p Result --value "$CL_UNIT" 2>/dev/null | tr -cd 'a-z-')
    cl_mark "$r:result=${res:-unknown}"
    cl_plan_after "$r" "$2"
    cl_wait_idle
    # A run that ends at once may log its line without the invocation id
    # (journald reads it from the process, which is gone), so read the
    # unit's lines since the start.
    journalctl --no-pager -o cat -u "$CL_UNIT" --since "@$t0" >> "$OUT/collect-lock-$r.txt" 2>&1 || true
    if grep -qxF "$CL_BUSY_LINE" "$OUT/collect-lock-$r.txt"; then
        cl_mark "$r:said-busy-line"
    else
        cl_mark "$r:not-busy"
    fi
    if grep -qxF "$CL_DIR_LINE" "$OUT/collect-lock-$r.txt"; then cl_mark "$r:said-dir-writable"; fi
    if grep -qxF "$CL_LINK_LINE" "$OUT/collect-lock-$r.txt"; then cl_mark "$r:said-lock-open-failed"; fi
    cl_snap "$OUT/collect-lock-$r-after.lst"
    cl_compare "$r" "$OUT/collect-lock-$r-before.lst" "$OUT/collect-lock-$r-after.lst"
    a1=$(stat -c %s "$CL_DIR/audit.jsonl" 2>/dev/null || echo 0)
    if [ "$a1" -gt "$a0" ]; then cl_mark "$r:audit-appended"; fi
}

phase_collect_lock() {
    [ "$(conf_opt PLAN_ON_COLLECT)" = yes ] ||
        infra "collect-lock needs PLAN_ON_COLLECT=yes (the planner is started by the collector)"
    [ -d "$CL_DIR" ] || failed "the package did not make $CL_DIR"
    systemctl stop pezate-fetch.timer pezate-fetch.service 2>/dev/null || true
    cl_mark fetch:stopped
    cl_wait_idle
    [ -f "$CL_DIR/audit.jsonl" ] || failed "prepare's collector run left no audit log"
    if [ -L "$CL_LOCK" ]; then infra "collect-lock: $CL_LOCK is a link before the phase"; fi
    if [ -f "$CL_LOCK" ]; then
        cl_mark lock:existed
        cl_mark "lock:mode=$(stat -c '%U:%G:%a' "$CL_LOCK")"
    else
        # prepare ran the collector once; that run makes the file.
        cl_mark lock:missing
        install -o pezate-collect -g pezate-collect -m 0600 /dev/null "$CL_LOCK" ||
            infra "collect-lock: cannot make $CL_LOCK"
    fi
    m0=$(stat -c %a "$CL_DIR")

    # 1. A state directory the group can write.
    chmod g+w "$CL_DIR" || infra "collect-lock: cannot chmod $CL_DIR"
    cl_mark "dir-writable:mode-set=$(stat -c %a "$CL_DIR")"
    cl_run dir-writable 10
    chmod "$m0" "$CL_DIR" || infra "collect-lock: cannot put back the mode of $CL_DIR"
    cl_mark "dir-writable:mode-restored=$(stat -c %a "$CL_DIR")"

    # 2. The lock held by another process (this shell; fd 9 is not passed
    # on by systemd), then let go.
    exec 9<> "$CL_LOCK" || infra "collect-lock: cannot open $CL_LOCK"
    flock -n -x 9 || infra "collect-lock: cannot take $CL_LOCK"
    cl_mark busy:lock-held
    cl_run busy 10
    exec 9>&-
    cl_run after-release 60

    # 3. A link in the lock's place, to a canary of the collector user's
    # in the same directory, then to a name that does not exist.
    canary=$CL_DIR/collect-lock-canary
    missing=$CL_DIR/collect-lock-missing
    saved=$CL_DIR/collect.lock.scenario-saved
    [ ! -e "$canary" ] && [ ! -e "$missing" ] && [ ! -e "$saved" ] ||
        infra "collect-lock: a scenario file is already in $CL_DIR"
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$canary" || infra "collect-lock: cannot make the canary"
    chown pezate-collect:pezate-collect "$canary" && chmod 0600 "$canary" ||
        infra "collect-lock: cannot set the canary's mode"
    c0=$(stat -c '%i %s %Y %a %U' "$canary")$(sha256sum < "$canary")
    mv "$CL_LOCK" "$saved" || infra "collect-lock: cannot move $CL_LOCK aside"
    ln -s collect-lock-canary "$CL_LOCK" && chown -h pezate-collect:pezate-collect "$CL_LOCK" ||
        infra "collect-lock: cannot make the link"
    cl_mark lock-link:link-made
    cl_run lock-link 10
    if [ -L "$CL_LOCK" ] && [ "$(readlink "$CL_LOCK")" = collect-lock-canary ]; then
        cl_mark lock-link:link-intact
    else
        cl_mark lock-link:link-changed
    fi
    if [ "$(stat -c '%i %s %Y %a %U' "$canary")$(sha256sum < "$canary")" = "$c0" ]; then
        cl_mark lock-link:canary-unchanged
    else
        cl_mark lock-link:canary-changed
    fi
    rm -f "$CL_LOCK"
    ln -s collect-lock-missing "$CL_LOCK" && chown -h pezate-collect:pezate-collect "$CL_LOCK" ||
        infra "collect-lock: cannot make the second link"
    cl_run lock-link-missing 10
    if [ -e "$missing" ] || [ -L "$missing" ]; then
        cl_mark lock-link-missing:target-made
    else
        cl_mark lock-link-missing:target-absent
    fi
    rm -f "$CL_LOCK" "$canary" "$missing"
    mv "$saved" "$CL_LOCK" || infra "collect-lock: cannot put $CL_LOCK back"
    if [ -f "$CL_LOCK" ] && [ ! -L "$CL_LOCK" ]; then cl_mark lock:restored; else cl_mark lock:not-restored; fi

    copy_logs
    observe phase "$CL_PHASE" state checked
}
