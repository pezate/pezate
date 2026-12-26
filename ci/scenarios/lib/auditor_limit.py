# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/auditor_limit_guest.sh inside a disposable test VM, as root.
# Reads the executor's audit log (one JSON object per line) from a given
# line on. Judges nothing; prints fixed words and numbers only.
#
#   auditor_limit.py wait <log> <from> <hash> <secs>
#       waits until an audit_marks event for <hash> is there; prints
#       seen or none
#   auditor_limit.py delays <log> <from> <plans> <fast-secs> [<timer-secs>]
#       <plans>: one line per plan, "<n> <hash> <submit-epoch>". Prints,
#       for each plan, one marker per line:
#         p<n>:accepted=seen|none        a plan_accepted for its hash
#         p<n>:pending-from=log|wall     the plan_accepted ts, else the
#                                        wall time the submit started
#         p<n>:audit-delay-s=<n>         audit_marks ts minus that time
#         p<n>:audit=fast|late|none      fast: at most <fast-secs>; with
#                                        <timer-secs>, fast|timer|late|none
#                                        (timer: more than <fast-secs>, at
#                                        most <timer-secs>)
#         p<n>:within-timer=yes|no       with <timer-secs>: the delay is at
#                                        most <timer-secs>
#         p<n>:outcome=<word>            the audit_marks outcome
#       and, for every plan seen, its two times as
#         p<n>:accepted-ts=<ts>, p<n>:audited-ts=<ts>
#   auditor_limit.py status <text> <json> <tag>
#       reads the output of `pezate status` (<text>) and of
#       `pezate status --json` (<json>). Prints:
#         <tag>:warning=exact|other|none   a "Warning: audit_path_failed: "
#                                          line, exactly WARNING or not
#         <tag>:warning-lines=<n>          such lines
#         <tag>:json=read|unread
#         <tag>:json:audit_path=object|null|absent|other
#         <tag>:json:name=pezated-audit.path|other
#         <tag>:json:load_state=<word>|null|other
#         <tag>:json:active_state=<word>|null|other
#         <tag>:json:failed=true|false|null|other

import calendar
import json
import re
import sys
import time

WORD = re.compile(r"^[a-z0-9_]{1,64}$")
HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def word(v):
    return v if isinstance(v, str) and WORD.match(v) else "other"


def events(log, start):
    """(event, data, ts) of every line from line <start> on."""
    out = []
    try:
        with open(log, "rb") as f:
            raw = f.read().split(b"\n")
    except OSError:
        return out
    for i, b in enumerate(raw):
        if i < start or not b.strip():
            continue
        try:
            j = json.loads(b)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        d = j.get("data") if isinstance(j.get("data"), dict) else {}
        out.append((j.get("event"), d, j.get("ts")))
    return out


def epoch(ts):
    if not isinstance(ts, str) or not TS.match(ts):
        return None
    try:
        return calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return None


def first(evs, name, h):
    for e, d, ts in evs:
        if e == name and d.get("plan_hash") == h:
            return d, ts
    return None, None


def wait(log, start, h, secs):
    end = time.monotonic() + secs
    while True:
        d, _ = first(events(log, start), "audit_marks", h)
        if d is not None:
            print("seen")
            return
        if time.monotonic() >= end:
            print("none")
            return
        time.sleep(2)


def delays(log, start, plans, fast, timer=None):
    evs = events(log, start)
    with open(plans) as f:
        rows = [l.split() for l in f if l.strip()]
    for row in rows:
        if len(row) != 3 or not row[0].isdigit() or not row[2].isdigit():
            continue
        n, h, wall = row[0], row[1], int(row[2])
        if not HASH.match(h):
            print("p%s:accepted=none" % n)
            print("p%s:audit=none" % n)
            continue
        _, ats = first(evs, "plan_accepted", h)
        t0 = epoch(ats)
        print("p%s:accepted=%s" % (n, "seen" if t0 is not None else "none"))
        print("p%s:pending-from=%s" % (n, "log" if t0 is not None else "wall"))
        if t0 is None:
            t0 = wall
        else:
            print("p%s:accepted-ts=%s" % (n, ats))
        d, mts = first(evs, "audit_marks", h)
        t1 = epoch(mts)
        if d is None or t1 is None:
            print("p%s:audit=none" % n)
            continue
        print("p%s:audited-ts=%s" % (n, mts))
        print("p%s:outcome=%s" % (n, word(d.get("outcome"))))
        s = max(0, t1 - t0)
        print("p%s:audit-delay-s=%d" % (n, s))
        if timer is None:
            print("p%s:audit=%s" % (n, "fast" if s <= fast else "late"))
        else:
            c = "fast" if s <= fast else "timer" if s <= timer else "late"
            print("p%s:audit=%s" % (n, c))
            print("p%s:within-timer=%s" % (n, "yes" if s <= timer else "no"))


# pezate(1), DIAGNOSTICS (warnings of status), audit_path_failed: one
# line, the code and the fixed sentence.
WARNING_PREFIX = "Warning: audit_path_failed: "
WARNING = (
    WARNING_PREFIX
    + "pezated-audit.path has failed (for example after pezated-audit.service "
    "hit its start limit) and no longer starts the auditor when a plan is "
    "written; plans are audited only by pezated-audit.timer. After reading "
    "the journal (journalctl -u pezated-audit.service), run: sudo systemctl "
    "reset-failed pezated-audit.service pezated-audit.path, then, if "
    "pezated-audit.path is not active, sudo systemctl start "
    "pezated-audit.path (pezate does not reset it for you)"
)
STATE = re.compile(r"^[a-z][a-z-]{0,31}$")


def status(text, js, tag):
    try:
        with open(text, "rb") as f:
            lines = f.read(1024 * 1024).decode("ascii", "replace").split("\n")
    except OSError:
        lines = []
    found = [l for l in lines if l.startswith(WARNING_PREFIX)]
    if not found:
        print("%s:warning=none" % tag)
    else:
        print("%s:warning=%s" % (tag, "exact" if found == [WARNING] else "other"))
    print("%s:warning-lines=%d" % (tag, len(found)))
    try:
        with open(js, "rb") as f:
            j = json.loads(f.read(1024 * 1024))
    except (OSError, ValueError):
        j = None
    if not isinstance(j, dict):
        print("%s:json=unread" % tag)
        return
    print("%s:json=read" % tag)
    if "audit_path" not in j:
        print("%s:json:audit_path=absent" % tag)
        return
    a = j["audit_path"]
    if a is None:
        print("%s:json:audit_path=null" % tag)
        return
    if not isinstance(a, dict):
        print("%s:json:audit_path=other" % tag)
        return
    print("%s:json:audit_path=object" % tag)
    print("%s:json:name=%s" % (tag, "pezated-audit.path" if a.get("name") == "pezated-audit.path" else "other"))
    for k in ("load_state", "active_state"):
        v = a.get(k)
        if v is None:
            w = "null"
        elif isinstance(v, str) and STATE.match(v):
            w = v
        else:
            w = "other"
        print("%s:json:%s=%s" % (tag, k, w))
    v = a.get("failed")
    w = "true" if v is True else "false" if v is False else "null" if v is None else "other"
    print("%s:json:failed=%s" % (tag, w))


def main(argv):
    if len(argv) == 6 and argv[1] == "wait":
        wait(argv[2], int(argv[3]), argv[4], int(argv[5]))
        return 0
    if len(argv) == 6 and argv[1] == "delays":
        delays(argv[2], int(argv[3]), argv[4], int(argv[5]))
        return 0
    if len(argv) == 7 and argv[1] == "delays":
        delays(argv[2], int(argv[3]), argv[4], int(argv[5]), int(argv[6]))
        return 0
    if len(argv) == 5 and argv[1] == "status":
        status(argv[2], argv[3], argv[4])
        return 0
    print("usage: auditor_limit.py wait|delays|status ...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
