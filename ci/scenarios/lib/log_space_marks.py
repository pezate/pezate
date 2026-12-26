# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/log_space_guest.sh inside a disposable test VM, as root.
# Reads what pezate status printed and the executor's audit log; judges
# nothing, prints fixed words only.
#
#   log_space_marks.py field <status.json>
#       one word for audit_log_space: "null", "low <free> <floor>",
#       "absent" (no such key) or "other"
#   log_space_marks.py status <status.json> <status.txt> <tag> <free|->
#       one marker per line, "<tag>:<marker>" (see lib/log_space_guest.sh)
#   log_space_marks.py audit <log> <from line> <tag>
#       one marker per line, "<tag>:<marker>", for the lines from the
#       given line on (see lib/log_space_guest.sh)

import json
import os
import re
import sys

MIB = 1024 * 1024
FLOOR = 256 * MIB
GAP = 64 * MIB
WORD = re.compile(r"^[a-z0-9_]{1,64}$")
SPOOL = "/run/pezate-exec/notify"
HINT = ("Nothing new starts. Free space on that file system, for example by moving "
        "rotated audit files out of /var/log/pezate-exec, oldest first (audit.jsonl, "
        "then audit.1.jsonl, ...), never the current or newest rotated file, and "
        "keeping them for pezate audit; see pezate(1).")
LINE = re.compile(r"^Audit log space: low \(log_space_low\): ([0-9]+) MiB free, "
                  r"floor ([0-9]+) MiB\. (.*)$")


def word(v):
    return v if isinstance(v, str) and WORD.match(v) else "other"


def read(p, limit=4 * MIB):
    try:
        with open(p, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def status_json(p):
    t = read(p)
    i = t.find("{")
    try:
        s = json.loads(t[i:]) if i >= 0 else None
    except ValueError:
        s = None
    return s if isinstance(s, dict) else None


def space(s):
    """("null"|"absent"|"other", None) or ("low", (free, floor))."""
    if s is None or "audit_log_space" not in s:
        return "absent", None
    a = s["audit_log_space"]
    if a is None:
        return "null", None
    if not isinstance(a, dict):
        return "other", None
    f, fl = a.get("free_bytes"), a.get("floor_bytes")
    if isinstance(f, int) and isinstance(fl, int) and not isinstance(f, bool) \
            and not isinstance(fl, bool):
        return "low", (f, fl)
    return "other", None


def band(free, floor):
    if free < floor:
        return "below-floor"
    if free < floor + GAP:
        return "floor-to-margin"
    return "at-least-margin"


def field(a):
    k, v = space(status_json(a[0]))
    print(k if v is None else "low %d %d" % v)


def status(a):
    sj, st, tag, guest = a
    s = status_json(sj)
    m = []
    k, v = space(s)
    m.append("audit-log-space=" + k)
    if k == "low":
        o = s["audit_log_space"]
        m.append("code=" + word(o.get("code")))
        m.append("keys=" + ("code+floor_bytes+free_bytes"
                            if sorted(o) == ["code", "floor_bytes", "free_bytes"] else "other"))
        free, floor = v
        m.append("floor=" + ("256MiB" if floor == FLOOR else "other"))
        m.append("free=" + band(free, floor))
        if guest.isdigit():
            m.append("free=" + ("near-statvfs" if abs(free - int(guest)) <= 16 * MIB
                                else "far-from-statvfs"))
    lines = [l for l in read(st).splitlines() if l.startswith("Audit log space")]
    if not lines:
        m.append("text:no-line")
    for l in lines:
        r = LINE.match(l)
        if not r:
            m.append("text:line=other")
            continue
        m.append("text:line")
        m.append("text:hint=" + ("fixed" if r.group(3) == HINT else "other"))
        m.append("text:floor-mib=" + r.group(2))
        if v is not None:
            m.append("text:free-mib=" + ("json" if abs(int(r.group(1)) - v[0] // MIB) <= 1
                                         else "other"))
    if len(lines) > 1:
        m.append("text:lines=%d" % len(lines))
    for x in m:
        print(tag + ":" + x)


def spool(name):
    if not isinstance(name, str) or "/" in name or not name.endswith(".json"):
        return None
    try:
        with open(os.path.join(SPOOL, name), "rb") as f:
            p = json.loads(f.read(65536))
    except (OSError, ValueError):
        return None
    return p if isinstance(p, dict) else None


def audit(a):
    log, start, tag = a[0], int(a[1]), a[2]
    rows = []
    for i, raw in enumerate(read(log, 64 * MIB).split("\n")):
        if i < start or not raw.strip():
            continue
        try:
            j = json.loads(raw)
        except ValueError:
            continue
        if isinstance(j, dict):
            d = j.get("data") if isinstance(j.get("data"), dict) else {}
            rows.append((j.get("event"), d, j.get("seq"), j.get("hash")))
    c = {}
    m = []

    def add(k):
        c[k] = c.get(k, 0) + 1

    for k in ("log_space_low", "log_space_recovered", "log_space_unreadable",
              "plan_accepted", "step_started", "state_changed:approved",
              "refused:approve:log_space_low", "refused:resume:log_space_low",
              "notify:log_space_low"):
        c[k] = 0
    prev = None
    for e, d, seq, h in rows:
        if e in ("log_space_low", "log_space_recovered", "log_space_unreadable",
                 "plan_accepted", "step_started"):
            add(e)
        if e == "log_space_low":
            fl, f = d.get("floor_bytes"), d.get("free_bytes")
            m.append("low:floor=" + ("256MiB" if fl == FLOOR else "other"))
            if isinstance(f, int) and isinstance(fl, int):
                m.append("low:free=" + band(f, fl))
        elif e == "log_space_recovered":
            fl, f = d.get("floor_bytes"), d.get("free_bytes")
            m.append("recovered:floor=" + ("256MiB" if fl == FLOOR else "other"))
            if isinstance(f, int) and isinstance(fl, int):
                m.append("recovered:free=" + band(f, fl))
        elif e == "log_space_unreadable":
            m.append("unreadable:code=" + word(d.get("code")))
        elif e == "request_refused":
            add("refused:%s:%s" % (word(d.get("op")), word(d.get("code"))))
        elif e == "state_changed":
            add("state_changed:" + word(d.get("to")))
        elif e == "notify_queued":
            k = word(d.get("kind"))
            add("notify:" + k)
            if k == "log_space_low":
                pe = prev[0] if prev else None
                m.append("notify:log_space_low:follows=" + ("log_space_low"
                                                            if pe == "log_space_low" else "other"))
                p = spool(d.get("file"))
                if p is None:
                    m.append("notify:log_space_low:spool=unreadable")
                else:
                    cs = p.get("codes")
                    cs = [word(x) for x in cs[:8]] if isinstance(cs, list) else []
                    m.append("notify:log_space_low:codes=" + ("+".join(cs) or "none"))
                    m.append("notify:log_space_low:severity=" + word(p.get("severity")))
                    m.append("notify:log_space_low:plan=" + ("none" if p.get("plan_id") is None
                                                             else "other"))
                    ar = p.get("audit") if isinstance(p.get("audit"), dict) else {}
                    same = prev is not None and ar.get("seq") == prev[2] \
                        and ar.get("hash") == prev[3]
                    m.append("notify:log_space_low:audit=" + ("low-line" if same else "other"))
        prev = (e, d, seq, h)
    for k in sorted(c):
        print("%s:audit:%s=%d" % (tag, k, c[k]))
    for x in m:
        print(tag + ":audit:" + x)


def main():
    if len(sys.argv) < 2:
        sys.exit(2)
    cmd, a = sys.argv[1], sys.argv[2:]
    if cmd == "field" and len(a) == 1:
        field(a)
    elif cmd == "status" and len(a) == 4:
        status(a)
    elif cmd == "audit" and len(a) == 3 and a[1].isdigit():
        audit(a)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
