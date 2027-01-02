# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Markers of fn-marks (lib/failed_names_guest.sh), inside the test VM.

Usage: python3 -I failed_names_marks.py <out dir> <plan id>

Reads what fn-marks saved in <out dir> (fn-status-one.txt,
fn-status-all.txt, fn-status-one.json, fn-state.json) and the executor's
audit log copy (audit.jsonl), and prints one marker per line
(after_fn_marks). The line heads of pezate status are copied from
pezate-render heading.rs (FAILED_UNITS_NEW, FAILED_UNITS_COMPARED) and
pezate-cli status.rs (unit_failed_again) on purpose: a change of wording
fails the cases that expect them. Values are cleaned to letters, digits
and a few signs (anything else becomes _), lists are joined with +.
Markers:
  fn:status-one:newly=<rest>      the "Newly failed units:" line of
                                  pezate status <plan> (fn:status-one:newly=none-line
                                  when there is no such line)
  fn:status-one:compared=<rest>   the "Failed units compared:" line
                                  (none-line when absent)
  fn:status-one:again=<rest>      the "Warning: unit_failed_again:" line
                                  (none-line when absent)
  fn:status-all:newly=<rest>, fn:status-all:compared=<rest>,
  fn:status-all:again=<rest>      the same in pezate status (all plans)
  fn:json:failed_units_new=null | fn:json:failed_units_new:units=<+>,
  fn:json:failed_units_new:total=<n>, fn:json:failed_units_new:notice=<v>
  fn:json:failed_units_notice=<v>|null
  fn:json:failed_units_again=null | fn:json:failed_units_again:units=<+>,
  fn:json:failed_units_again:total=<n>
                                  pezate status <plan> --json
  fn:audit:<event>-events=<n>     for failed_units_new,
                                  failed_units_names_notice,
                                  failed_units_excused
  fn:audit:<event>:<key>=<value>  the scalar and list fields of the last
                                  such event (plan_hash left out)
  fn:audit:snapshot:<key>=<value> baseline_failed_units,
                                  baseline_failed_names and
                                  baseline_failed_names_truncated of
                                  snapshot_recorded (absent when not in it)
  fn:state:baseline-failed-names=<+>|absent   the names kept in the
                                  executor's state for the plan's baseline
  fn:state:baseline-protection-level=<v>|absent
"""
import json
import os
import re
import sys

NEWLY = "Newly failed units: "
COMPARED = "Failed units compared: "
AGAIN = "Warning: unit_failed_again: "
BAD = re.compile(r"[^A-Za-z0-9._:=/@+,%()<>#-]")
EVENTS = ("failed_units_new", "failed_units_names_notice", "failed_units_excused")
SNAP_KEYS = ("baseline_failed_units", "baseline_failed_names", "baseline_failed_names_truncated")


def clean(v):
    if isinstance(v, list):
        v = "+".join(str(x) for x in v)
    elif isinstance(v, bool):
        v = "true" if v else "false"
    elif v is None:
        v = "null"
    return BAD.sub("_", str(v))[:200]


def read(path, limit=4 << 20):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def text_marks(out, tag, path):
    text = read(path) or ""
    for head, key in ((NEWLY, "newly"), (COMPARED, "compared"), (AGAIN, "again")):
        rest = [line.strip()[len(head):] for line in text.splitlines() if line.strip().startswith(head)]
        if rest:
            for r in rest:
                out.append("fn:%s:%s=%s" % (tag, key, clean(r)))
        else:
            out.append("fn:%s:%s=none-line" % (tag, key))


def json_marks(out, path):
    try:
        j = json.loads(read(path) or "")
    except ValueError:
        out.append("fn:json:unreadable")
        return
    if not isinstance(j, dict):
        out.append("fn:json:unreadable")
        return
    f = j.get("failed_units_new")
    if isinstance(f, dict):
        for k in ("units", "total", "notice"):
            out.append("fn:json:failed_units_new:%s=%s" % (k, clean(f.get(k))))
    else:
        out.append("fn:json:failed_units_new=%s" % clean(f))
    out.append("fn:json:failed_units_notice=%s" % clean(j.get("failed_units_notice")))
    a = j.get("failed_units_again")
    if isinstance(a, dict):
        for k in ("units", "total"):
            out.append("fn:json:failed_units_again:%s=%s" % (k, clean(a.get(k))))
    else:
        out.append("fn:json:failed_units_again=%s" % clean(a))


def audit_marks(out, path):
    last = {}
    count = dict.fromkeys(EVENTS, 0)
    snap = None
    for raw in (read(path, 64 << 20) or "").splitlines():
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        kind = ev.get("event")
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        if kind in count:
            count[kind] += 1
            last[kind] = data
        elif kind == "snapshot_recorded":
            snap = data
    for kind in EVENTS:
        out.append("fn:audit:%s-events=%d" % (kind, count[kind]))
        for k, v in sorted(last.get(kind, {}).items()):
            if k == "plan_hash" or isinstance(v, dict):
                continue
            out.append("fn:audit:%s:%s=%s" % (kind, clean(k), clean(v)))
    if snap is not None:
        for k in SNAP_KEYS:
            out.append("fn:audit:snapshot:%s=%s" % (k, clean(snap[k]) if k in snap else "absent"))


def find_baseline(node, depth=0):
    """The first dict holding both failed_units and ports (a baseline)."""
    if depth > 12:
        return None
    if isinstance(node, dict):
        if "failed_units" in node and "ports" in node:
            return node
        items = node.values()
    elif isinstance(node, list):
        items = node
    else:
        return None
    for v in items:
        b = find_baseline(v, depth + 1)
        if b is not None:
            return b
    return None


def state_marks(out, path, plan_id):
    try:
        j = json.loads(read(path, 32 << 20) or "")
    except ValueError:
        out.append("fn:state:unreadable")
        return
    # The executor's own state is carried in the file as a JSON string
    # (field exec of the outer format).
    if isinstance(j, dict) and isinstance(j.get("exec"), str):
        try:
            j = json.loads(j["exec"])
        except ValueError:
            out.append("fn:state:unreadable")
            return
    plans = j.get("plans") if isinstance(j, dict) else None
    entry = None
    for p in plans if isinstance(plans, list) else []:
        if isinstance(p, dict) and plan_id in json.dumps(p.get("proc", {}))[:100000]:
            entry = p
    b = find_baseline(entry) if entry is not None else None
    if b is None:
        out.append("fn:state:baseline=absent")
        return
    names = b.get("failed_names")
    out.append("fn:state:baseline-failed-names=%s" % ("absent" if names is None else clean(names) or "empty"))
    lvl = b.get("protection_level")
    out.append("fn:state:baseline-protection-level=%s" % ("absent" if lvl is None else clean(lvl)))


def main():
    d, plan_id = sys.argv[1], sys.argv[2]
    out = []
    text_marks(out, "status-one", os.path.join(d, "fn-status-one.txt"))
    text_marks(out, "status-all", os.path.join(d, "fn-status-all.txt"))
    json_marks(out, os.path.join(d, "fn-status-one.json"))
    audit_marks(out, os.path.join(d, "audit.jsonl"))
    state_marks(out, os.path.join(d, "fn-state.json"), plan_id)
    for m in out:
        print(m)


if __name__ == "__main__":
    main()
