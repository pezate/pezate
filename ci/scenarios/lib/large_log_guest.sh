# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# failed, conf_opt, $OUT, $LIB).
#
# AUDIT_LOG_SETUP=large (s95; prepare, after the ESP setup, before the
# plan): the preparation step builds a large audit log (target
# LOG_GROW_MIB MiB, default 60). With the executor stopped,
# lib/large_log_append.py appends well-formed lines that continue the
# chain of /var/log/pezate-exec/audit.jsonl until the file reaches the
# target; the file keeps its owner and mode, and the executor is started
# again. Right after, `pezate audit --json` checks the chain
# (out/large-log-audit.json). Markers in after_prepare:
#   log-grow:mode=synthetic
#   log-grow:target-reached=yes | log-grow:target-reached=no
#   log-grow:mib=<n>, log-grow:lines=<n>, log-grow:secs=<n>
#   log-grow:exec-started=yes | log-grow:exec-started=no
#   log-grow:verify=ok | log-grow:verify=<consistency>-exit-<n>
#   log-grow:done
# A target not reached, an executor that does not start again or a
# check other than ok stops the run as failed.
# copy_logs leaves the appended lines out of the results' audit.jsonl;
# the guest checks the full chain itself (log-chain:ok,
# record_landing_marks).

LARGE_LOG=/var/log/pezate-exec/audit.jsonl

large_log_setup() {
    k=$(conf_opt AUDIT_LOG_SETUP)
    [ -n "$k" ] || return 0
    [ "$k" = large ] || infra "unknown AUDIT_LOG_SETUP: $k"
    mib=$(conf_opt LOG_GROW_MIB)
    mib=${mib:-60}
    case $mib in '' | *[!0-9]*) infra "LOG_GROW_MIB is not a number: $mib" ;; esac
    [ "$mib" -ge 1 ] || infra "LOG_GROW_MIB must be at least 1"
    target=$((mib * 1024 * 1024))
    [ -f "$LARGE_LOG" ] && [ ! -L "$LARGE_LOG" ] || infra "large-log: no $LARGE_LOG"
    observe phase after_prepare path-present log-grow:mode=synthetic
    attrs=$(stat -c '%U:%G:%a' -- "$LARGE_LOG") || infra "large-log: cannot stat $LARGE_LOG"
    t0=$(date +%s)
    timeout -k 10 120 systemctl stop pezated-exec.service || infra "large-log: cannot stop the executor"
    ! systemctl is-active --quiet pezated-exec.service || infra "large-log: the executor is still active"
    rc=0
    python3 -I "$LIB/large_log_append.py" "$LARGE_LOG" "$target" \
        > "$OUT/large-log-append.txt" 2>&1 || rc=$?
    now=$(stat -c '%U:%G:%a' -- "$LARGE_LOG") || now=""
    started=yes
    systemctl start pezated-exec.service > "$OUT/large-log-start.txt" 2>&1 || started=no
    sz=$(stat -c %s -- "$LARGE_LOG" 2>/dev/null) || sz=0
    lines=$(sed -n 's/^lines=\([0-9][0-9]*\)$/\1/p' "$OUT/large-log-append.txt" | tail -n 1)
    reached=no
    [ "$sz" -ge "$target" ] && reached=yes
    observe phase after_prepare path-present "log-grow:target-reached=$reached"
    observe phase after_prepare path-present "log-grow:mib=$((sz / 1048576))"
    observe phase after_prepare path-present "log-grow:lines=${lines:-0}"
    observe phase after_prepare path-present "log-grow:secs=$(($(date +%s) - t0))"
    observe phase after_prepare path-present "log-grow:exec-started=$started"
    [ "$now" = "$attrs" ] || infra "large-log: $LARGE_LOG was $attrs, is now $now"
    [ "$rc" = 0 ] || [ "$reached" = no ] ||
        infra "large-log: append exit $rc: $(head -n 1 "$OUT/large-log-append.txt")"
    # The executor answers on its socket once its start is done.
    i=0
    while [ "$started" = yes ] && [ "$i" -lt 30 ] && ! pezate status --json > /dev/null 2>&1; do
        sleep 2
        i=$((i + 1))
    done
    vrc=0
    pezate audit --json > "$OUT/large-log-audit.json" 2> "$OUT/large-log-audit.err" || vrc=$?
    c=$(python3 -I -c '
import json, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
i = t.find("{")
try:
    v = json.loads(t[i:]) if i >= 0 else {}
    c = v.get("verification", {}).get("consistency")
except (ValueError, AttributeError):
    c = None
print(c if isinstance(c, str) and c.isalpha() else "unreadable")' "$OUT/large-log-audit.json" 2>/dev/null) || c=unreadable
    if [ "$vrc" = 0 ] && [ "$c" = ok ]; then
        v=ok
    else
        v="$c-exit-$vrc"
    fi
    observe phase after_prepare path-present "log-grow:verify=$v"
    observe phase after_prepare path-present log-grow:done
    [ "$reached" = yes ] || failed "the preparation step did not build the audit log to $mib MiB"
    [ "$started" = yes ] || failed "the executor did not start after the preparation step"
    [ "$v" = ok ] || failed "pezate audit after the preparation step: $v"
}
