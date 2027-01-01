# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# plan_state, record_phase, $OUT and $PLAN_ID).
#
# restore-status (k69, k70, k71, after plan, the plan pending): what the
# executor answers about its restore method and about the number of CVE
# ids the waiting procedure names, as the command-line tool shows them.
# The case's pezate.toml sets snapshot.backend; the restore method is
# read only from pezate's own answers here, never from that file.
# Markers in after_restore_status:
#   rs:status-rc=<n>                 exit status of `pezate status`
#   rs:status-restore=<word>         each "Restore method: <word>" line
#   rs:status-restore-lines=<n>      how many such lines
#   rs:status-restore-after-level    the first one is the line right
#                                    after "Protection level: ..."
#   rs:status-json-restore=<word>|null|absent   restore_backend of
#                                    `pezate status --json`
#   rs:status-json-cves=<n>|null|absent|none    cves_claimed of the plan
#                                    in `pezate status --json` (none: the
#                                    plan is not listed)
#   rs:list-json-plans=<n>           plans in `pezate list --json`
#   rs:list-json-cves=<n>|null|absent|none      cves_claimed of the plan
#                                    in `pezate list --json`
#   rs:plan-json-cves=<n>|null|absent           cves_claimed of
#                                    `pezate status <plan_id> --json`
#   rs:plan-text-cves=<n>            each "CVEs the plan says it fixes: <n>"
#                                    line of `pezate status <plan_id>`
#   rs:list-text-names-cves          the text of `pezate list` has the
#                                    word cves_claimed or the
#                                    "CVEs the plan says it fixes" line
# Raw outputs: rs-*.txt and rs-*.json.

rs_mark() { observe phase after_restore_status path-present "$1"; }

# rs_json_marks <file> <plan_id>: markers from the JSON answers of
# status, status <plan_id> and list (one per line, fixed forms only).
rs_json_marks() {
    python3 -I - "$1" "$2" "$OUT/rs-status.json" "$OUT/rs-list.json" "$OUT/rs-plan.json" <<'PY'
import json, re, sys
out, plan_id, status_p, list_p, plan_p = sys.argv[1:6]
WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")
def load(p):
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return None
def num(v):
    if v is None:
        return "null"
    if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9:
        return str(v)
    return "other"
def plan_of(j):
    plans = j.get("plans") if isinstance(j, dict) else None
    for x in plans if isinstance(plans, list) else []:
        if isinstance(x, dict) and x.get("plan_id") == plan_id:
            return x
    return None
m = []
s = load(status_p)
if isinstance(s, dict) and "restore_backend" in s:
    r = s["restore_backend"]
    m.append("rs:status-json-restore=" + (
        "null" if r is None else r if isinstance(r, str) and WORD.fullmatch(r) else "other"))
else:
    m.append("rs:status-json-restore=absent")
e = plan_of(s)
m.append("rs:status-json-cves=" + (
    "none" if e is None else num(e["cves_claimed"]) if "cves_claimed" in e else "absent"))
l = load(list_p)
plans = l.get("plans") if isinstance(l, dict) else None
m.append("rs:list-json-plans=%d" % (len(plans) if isinstance(plans, list) else -1))
e = plan_of(l)
m.append("rs:list-json-cves=" + (
    "none" if e is None else num(e["cves_claimed"]) if "cves_claimed" in e else "absent"))
p = load(plan_p)
if isinstance(p, dict) and "cves_claimed" in p:
    m.append("rs:plan-json-cves=" + num(p["cves_claimed"]))
else:
    m.append("rs:plan-json-cves=absent")
with open(out, "w") as f:
    f.write("".join(x + "\n" for x in m))
PY
}

phase_restore_status() {
    p=after_restore_status
    rc=0
    LANG=C.UTF-8 pezate status > "$OUT/rs-status.txt" 2>&1 || rc=$?
    rs_mark "rs:status-rc=$rc"
    n=0
    for w in $(sed -n 's/^Restore method: //p' "$OUT/rs-status.txt"); do
        n=$((n + 1))
        case $w in '' | *[!a-z-]*) w=other ;; esac
        rs_mark "rs:status-restore=$w"
    done
    rs_mark "rs:status-restore-lines=$n"
    # The line right after the protection level.
    if [ "$(sed -n '/^Protection level: /{n;p;q;}' "$OUT/rs-status.txt" |
        cut -c1-16)" = "Restore method: " ]; then
        rs_mark "rs:status-restore-after-level"
    fi
    pezate status --json > "$OUT/rs-status.json" 2> "$OUT/rs-status-json.err" || true
    pezate list --json > "$OUT/rs-list.json" 2> "$OUT/rs-list-json.err" || true
    pezate status "$PLAN_ID" --json > "$OUT/rs-plan.json" 2> "$OUT/rs-plan-json.err" || true
    rs_json_marks "$OUT/rs-json-marks.txt" "$PLAN_ID" ||
        infra "could not read the JSON answers of status and list"
    while IFS= read -r m; do [ -z "$m" ] || rs_mark "$m"; done < "$OUT/rs-json-marks.txt"
    LANG=C.UTF-8 pezate status "$PLAN_ID" > "$OUT/rs-plan.txt" 2>&1 || true
    for c in $(sed -n 's/^CVEs the plan says it fixes: //p' "$OUT/rs-plan.txt"); do
        case $c in '' | *[!0-9]*) c=other ;; esac
        rs_mark "rs:plan-text-cves=$c"
    done
    LANG=C.UTF-8 pezate list > "$OUT/rs-list.txt" 2>&1 || true
    ! grep -q 'cves_claimed\|CVEs the plan says it fixes' "$OUT/rs-list.txt" ||
        rs_mark "rs:list-text-names-cves"
    record_phase "$p" "$(plan_state)"
}
