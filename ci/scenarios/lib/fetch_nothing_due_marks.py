# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/fetch_nothing_due_guest.sh inside a disposable test VM.
# Reads what pezate status printed, systemctl show of the fetcher's
# unit, the fetcher's state file, the collector's status file and new
# lines of the fetcher's audit log; judges nothing, prints fixed words
# and counts only, one "<tag>:<marker>" per line (the markers are listed
# at the top of lib/fetch_nothing_due_guest.sh).
#
#   fetch_nothing_due_marks.py status <tag> <status.txt> <status.json> <show.txt>
#   fetch_nothing_due_marks.py state <tag> <fetch-state.json>
#   fetch_nothing_due_marks.py collect <tag> <collect-status.json> <show.txt>
#   fetch_nothing_due_marks.py audit <tag> <new audit lines>
#
# <show.txt> is `systemctl show --timestamp=unix -p ActiveState -p Result
# -p ExecMainStartTimestamp -p ExecMainExitTimestamp pezate-fetch.service`.

import datetime
import json
import re
import sys

T = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
WORD = re.compile(r"[a-z0-9_-]{1,64}")
FAILED_LOG = "Its log tells why: journalctl -u pezate-fetch.service"


def clean(v):
    v = "null" if v is None else str(v)
    return v if re.fullmatch(r"[A-Za-z0-9_.+-]{1,64}", v) else "other-value"


def utc(secs):
    return datetime.datetime.fromtimestamp(secs, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def show(path):
    kv = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.read().split("\n"):
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k] = v
    except OSError:
        pass
    return kv


def secs(raw):
    return int(raw[1:]) if re.fullmatch(r"@\d{1,19}", raw or "") else None


def status(tag, text_f, json_f, show_f):
    out = []
    sd = show(show_f)
    try:
        with open(text_f, encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
    except OSError:
        lines = []
    if any("\x1b" in l for l in lines):
        out.append("text-escape")
    hits = [l for l in lines if l.startswith("Last fetch: ")]
    out.append("fetch-lines=%d" % len(hits))
    if any(l.startswith("Collector warning: feed_never") for l in lines):
        out.append("feed-never")
    when = None
    if hits:
        v = hits[0][len("Last fetch: "):]
        m_word = re.fullmatch(r"(%s) ([a-z0-9_-]+)" % T, v)
        m_back = re.fullmatch(r"(%s) backing_off \(([a-z0-9_]+)\)" % T, v)
        m_fail = re.fullmatch(r"(%s) failed \(([a-z0-9-]+)\)\. %s" % (T, re.escape(FAILED_LOG)), v)
        if m_back:
            out.append("fetch-form=time-word-code")
            when = m_back.group(1)
            out.append("fetch-word=backing_off")
            out.append("fetch-code=" + clean(m_back.group(2)))
        elif m_word:
            out.append("fetch-form=time-word")
            when = m_word.group(1)
            out.append("fetch-word=" + m_word.group(2))
        elif m_fail:
            out.append("fetch-form=time-failed")
            when = m_fail.group(1)
            out.append("fetch-word=" + m_fail.group(2))
        else:
            out.append("fetch-form=other")
        if when is not None:
            e = secs(sd.get("ExecMainExitTimestamp", ""))
            out.append("fetch-time=" + ("unknown" if e is None else
                                        ("systemd" if utc(e) == when else "differs")))
    try:
        with open(json_f, encoding="utf-8") as f:
            j = json.load(f)
        fu = [x for x in j.get("units") if x.get("name") == "pezate-fetch.service"]
        out.append("json-fetch-units=%d" % len(fu))
        if fu:
            x = fu[0]
            out.append("json-fetch-result=" + clean(x.get("result")))
            out.append("json-fetch-active=" + clean(x.get("active_state")))
            e = x.get("exit_time")
            out.append("json-fetch-exit=" + ("null" if e is None else
                                             ("matches-text" if e == when else "differs")))
    except Exception:
        out.append("json=unreadable")
    return out


def last_run_marks(prefix, r):
    if not isinstance(r, dict):
        return [prefix + "=absent"]
    out = [prefix + "=present"]
    for k in ("due", "failing"):
        out.append("%s:%s=%s" % (prefix, k, clean(r.get(k))))
    out.append("%s:code=%s" % (prefix, "none" if r.get("failing_code") is None
                               else clean(r.get("failing_code"))))
    return out


def state(tag, path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return ["state=unreadable"]
    out = ["state=read"]
    out += last_run_marks("state-last-run", d.get("last_run"))
    for name, row in sorted((d.get("sources") or {}).items()):
        n = clean(name)
        out.append("state:%s:failures=%s" % (n, clean(row.get("failures"))))
        out.append("state:%s:last_failure=%s" % (n, clean(row.get("last_failure"))))
    return out


def collect(tag, path, show_f):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return ["collect=unreadable"]
    r = d.get("fetch_last_run")
    out = last_run_marks("collect-last-run", r)
    if isinstance(r, dict):
        sd = show(show_f)
        s, e = secs(sd.get("ExecMainStartTimestamp", "")), secs(sd.get("ExecMainExitTimestamp", ""))
        st = r.get("started")
        if s is None or e is None or not isinstance(st, str) or not re.fullmatch(T, st):
            out.append("collect-last-run:in-unit=unknown")
        else:
            inside = utc(s) <= st <= utc(e)
            out.append("collect-last-run:in-unit=" + ("yes" if inside else "no"))
    return out


def audit(tag, path):
    events, skips, fails = {}, {}, {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().split("\n")
    except OSError:
        lines = []
    for line in lines:
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        ev = clean(j.get("event"))
        events[ev] = events.get(ev, 0) + 1
        d = j.get("data") if isinstance(j.get("data"), dict) else {}
        if ev == "fetch_skipped_interval":
            k = clean(d.get("reason"))
            skips[k] = skips.get(k, 0) + 1
        if ev == "fetch_failed":
            k = clean(d.get("code"))
            fails[k] = fails.get(k, 0) + 1
    out = ["audit:%s=%d" % kv for kv in sorted(events.items())]
    out += ["audit-skip:%s=%d" % kv for kv in sorted(skips.items())]
    out += ["audit-fail:%s=%d" % kv for kv in sorted(fails.items())]
    return out or ["audit=none"]


def main(argv):
    if len(argv) < 3:
        return 2
    cmd, tag = argv[1], argv[2]
    if cmd == "status" and len(argv) == 6:
        out = status(tag, argv[3], argv[4], argv[5])
    elif cmd == "state" and len(argv) == 4:
        out = state(tag, argv[3])
    elif cmd == "collect" and len(argv) == 5:
        out = collect(tag, argv[3], argv[4])
    elif cmd == "audit" and len(argv) == 4:
        out = audit(tag, argv[3])
    else:
        return 2
    for m in out:
        print("%s:%s" % (tag, m))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
