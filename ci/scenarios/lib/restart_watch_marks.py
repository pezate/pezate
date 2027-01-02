# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Markers of rw-marks (lib/restart_watch_guest.sh), inside the test VM.

Usage: python3 -I restart_watch_marks.py <out dir>

Reads what rw-marks saved in <out dir> (rw-status-one.txt,
rw-status-all.txt, rw-status-one.json) and the executor's audit log copy
(audit.jsonl), and prints one marker per line (after_rw_marks). The line
heads of pezate status are the codes pezate(1) prints for the watch
after applying; a change of wording after the code is seen in the :text
markers only. Values are cleaned to letters, digits and a few signs
(anything else becomes _). Markers:
  rw:<tag>:<code>=<n>         how many lines of pezate status start with
                              "Check failed: <code>:" or "Warning:
                              <code>:" for unit_restart_loop,
                              unit_restarted_during_watch,
                              unit_restarted_outside_during_watch,
                              restart_count_not_watched and
                              restart_count_partial (tag status-one for
                              one plan, status-all for all plans)
  rw:<tag>:<code>:text=<rest> the rest of each such line
  rw:json:restart_watch=null | rw:json:restart_watch:<key>=<value>
                              fail_at, watched, more, not_watched,
                              outside_partial of pezate status <plan> --json
  rw:json:unit=<unit>:<count>:<counter_reset>:<reinvoked>
                              each listed unit
  rw:audit:unit_restarts_seen-events=<n>
  rw:audit:unit_restarts_seen:<key>=<value>   the scalar fields of the
                              last such event, and unit=<unit>:<count> for
                              each unit it lists
  rw:audit:check_code=<code>  check_code of each state_changed that has one
"""
import json
import os
import re
import sys

CODES = (
    "unit_restart_loop",
    "unit_restarted_during_watch",
    "unit_restarted_outside_during_watch",
    "restart_count_not_watched",
    "restart_count_partial",
)
BAD = re.compile(r"[^A-Za-z0-9._:=/@+,%()<>#-]")


def clean(v):
    if isinstance(v, bool):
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
    lines = [x.strip() for x in (read(path) or "").splitlines()]
    for code in CODES:
        heads = ("Check failed: %s: " % code, "Warning: %s: " % code)
        rest = [x[len(h):] for x in lines for h in heads if x.startswith(h)]
        out.append("rw:%s:%s=%d" % (tag, code, len(rest)))
        for r in rest:
            out.append("rw:%s:%s:text=%s" % (tag, code, clean(r)))


def json_marks(out, path):
    try:
        j = json.loads(read(path) or "")
    except ValueError:
        out.append("rw:json:unreadable")
        return
    w = j.get("restart_watch") if isinstance(j, dict) else None
    if not isinstance(w, dict):
        out.append("rw:json:restart_watch=%s" % clean(w))
        return
    for k in ("fail_at", "watched", "more", "not_watched", "outside_partial"):
        out.append("rw:json:restart_watch:%s=%s" % (k, clean(w.get(k, "absent"))))
    for u in w.get("units") or []:
        if isinstance(u, dict):
            out.append(
                "rw:json:unit=%s:%s:%s:%s"
                % tuple(clean(u.get(k)) for k in ("unit", "count", "counter_reset", "reinvoked"))
            )


def audit_marks(out, path):
    n = 0
    last = None
    for raw in (read(path, 64 << 20) or "").splitlines():
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        kind = ev.get("event")
        if kind == "unit_restarts_seen":
            n += 1
            last = data
        elif kind == "state_changed" and "check_code" in data:
            out.append("rw:audit:check_code=%s" % clean(data["check_code"]))
    out.append("rw:audit:unit_restarts_seen-events=%d" % n)
    for k, v in sorted((last or {}).items()):
        if k == "units" and isinstance(v, list):
            for u in v:
                if isinstance(u, dict):
                    out.append("rw:audit:unit_restarts_seen:unit=%s:%s" % (clean(u.get("unit")), clean(u.get("count"))))
        elif k != "plan_hash" and not isinstance(v, (dict, list)):
            out.append("rw:audit:unit_restarts_seen:%s=%s" % (clean(k), clean(v)))


def main():
    d = sys.argv[1]
    out = []
    text_marks(out, "status-one", os.path.join(d, "rw-status-one.txt"))
    text_marks(out, "status-all", os.path.join(d, "rw-status-all.txt"))
    json_marks(out, os.path.join(d, "rw-status-one.json"))
    audit_marks(out, os.path.join(d, "audit.jsonl"))
    for m in out:
        print(m)


if __name__ == "__main__":
    main()
