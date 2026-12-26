# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# copy_logs; ap_* and $AP_WORK of lib/auto_policy_guest.sh). Inside a
# disposable test VM only.
#
# x05: the executor keeps the largest issued_at of the automatic-approval
# policies it has accepted and refuses one issued before it (pezated-exec
# auto_policy.rs, auto_ledger.rs, dhost.rs, event_kind.rs; pezate-exec
# auto.rs; man pezate(1) AUTOMATIC APPROVAL):
#   - auto_policy_loaded carries the policy's issued_at; the record the
#     executor rebuilds from its audit log keeps the largest one
#     (auto_state carries it as policy_issued_at after a rotation);
#   - a policy whose issued_at is earlier than that is not in force:
#     auto_policy_refused with code policy_older_than_accepted, and
#     status gives that code; the same policy read again (an equal
#     issued_at) is accepted;
#   - the record is rebuilt from the audit log at a start, so a restart
#     keeps the refusal.
#
# Phase auto-order (after auto-setup, which leaves its policy "valid" in
# force): a policy "older" (issued now) is installed and is in force; two
# seconds later a policy "newer" (issued now, so later) is installed and
# is in force; "older" is put back with the same bytes and signature
# (tag older-again); "newer" is put back unchanged (newer-again); the
# executor is restarted (order-restart, "newer" still installed);
# "older" is put back once more (older-restarted). Removes $AP_WORK at
# the end.
#
# Markers in after_auto_order, besides those of ap_status for each tag
# and of ap_audit:
#   audit:auto_policy_loaded:issued:<name>=<n>   auto_policy_loaded lines
#                         whose issued_at is that of policy <name> (valid,
#                         older, newer), other (another time) or absent
#   audit:policy-seq=<list>   the auto_policy_loaded (by name) and
#                         auto_policy_refused (refused:<code>) lines after
#                         the first line that loads "older", in order,
#                         comma separated
#   audit:auto_state=<n>  auto_state lines (only after a rotation)
#   audit:auto_state:policy-issued-at=<name>|null|absent   for each
#                         auto_state line (recorded only: a rotation is
#                         not brought about here)
# Recorded only, for each tag (older, newer, older-again, newer-again,
# older-restarted), so that the delay from a write to the executor's read
# is known in seconds and not only "within the wait":
#   <tag>:written-epoch=<n>   the time (epoch seconds) just after the
#                         policy directory was swapped in
#   <tag>:read-delay=<n>|unknown   status read_at (ap-status-<tag>.json)
#                         minus that time, in seconds; unknown when there
#                         is no read_at or it does not parse
# and the same as lines "<tag> written=<n> read-delay=<n>" in
# ao-policy-times.txt.

# ao_audit <phase>: the markers above.
ao_audit() {
    copy_logs
    python3 -I - "$OUT/audit.jsonl" "$AP_WORK" <<'PY' > "$AP_WORK/ao-marks.txt" || infra "cannot read the audit log"
import collections, json, os, re, sys
log, work = sys.argv[1:3]
code = re.compile(r"^[a-z0-9_]{1,64}$")
names = {}
for n in ("valid", "older", "newer"):
    try:
        with open(os.path.join(work, n, "policy.json"), "rb") as f:
            t = json.loads(f.read()).get("issued_at")
    except (OSError, ValueError):
        continue
    if isinstance(t, str):
        names.setdefault(t, n)
def name(d, key):
    if key not in d:
        return "absent"
    v = d.get(key)
    if v is None:
        return "null"
    return names.get(v, "other") if isinstance(v, str) else "other"
c = collections.Counter()
m = set()
seq = []
started = False
for raw in open(log, errors="replace"):
    try:
        j = json.loads(raw)
    except ValueError:
        continue
    if not isinstance(j, dict):
        continue
    e = j.get("event")
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    if e == "auto_policy_loaded":
        n = name(d, "issued_at")
        c["auto_policy_loaded:issued:" + n] += 1
        if n == "older":
            started = True
        if started:
            seq.append(n)
    elif e == "auto_policy_refused":
        v = d.get("code")
        if started:
            seq.append("refused:" + (v if isinstance(v, str) and code.match(v) else "other"))
    elif e == "auto_state":
        c["auto_state"] += 1
        m.add("auto_state:policy-issued-at=" + name(d, "policy_issued_at"))
c.setdefault("auto_state", 0)
for k in sorted(c):
    print("audit:%s=%d" % (k, c[k]))
for x in sorted(m):
    print("audit:" + x)
print("audit:policy-seq=" + (",".join(seq) if seq else "none"))
PY
    while read -r x; do
        ap_mark "$1" "$x"
    done < "$AP_WORK/ao-marks.txt"
}

# ao_put <phase> <name> <tag>: ap_install <name>, the time just after it,
# ap_wait <phase> <tag>, and the markers written-epoch and read-delay.
ao_put() {
    ap_install "$2"
    aw=$(date +%s)
    ap_wait "$1" "$3"
    ad=$(python3 -I - "$OUT/ap-status-$3.json" "$aw" <<'PY' 2> /dev/null || echo unknown
import calendar, json, sys, time
try:
    with open(sys.argv[1], "rb") as f:
        r = (json.loads(f.read()).get("auto_approval") or {}).get("read_at")
    t = calendar.timegm(time.strptime(r, "%Y-%m-%dT%H:%M:%SZ"))
except Exception:
    print("unknown")
else:
    print(t - int(sys.argv[2]))
PY
)
    case $ad in '' | *[!0-9-]*) ad=unknown ;; esac
    ap_mark "$1" "$3:written-epoch=$aw"
    ap_mark "$1" "$3:read-delay=$ad"
    printf '%s written=%s read-delay=%s\n' "$3" "$aw" "$ad" >> "$OUT/ao-policy-times.txt"
}

phase_auto_order() {
    p=after_auto_order
    rm -f "$OUT/ao-policy-times.txt"
    [ -d "$AP_WORK" ] || infra "auto-setup did not run"
    k=$AP_WORK/signer
    # Issued after the policy of auto-setup, so accepted.
    sleep 2
    ap_make older; ap_sign older "$k"; ao_put "$p" older older
    # Issued later than "older".
    sleep 2
    ap_make newer; ap_sign newer "$k"; ao_put "$p" newer newer
    # The older policy back, the same bytes and signature: issued before
    # the newest accepted.
    ao_put "$p" older older-again
    # The newer policy back unchanged: the same issued_at, accepted.
    ao_put "$p" newer newer-again
    # A restart rebuilds the record from the audit log.
    ap_restart "$p" order-restart
    ao_put "$p" older older-restarted
    ap_audit "$p"
    ao_audit "$p"
    rm -rf "$AP_WORK"
}
