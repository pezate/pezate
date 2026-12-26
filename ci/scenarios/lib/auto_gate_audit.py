# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/auto_gate_guest.sh inside a disposable test VM, as root.
# Reads the executor's audit log (one JSON object per line) from a given
# line on, for one plan (its plan_hash, or "-" for any plan). Judges
# nothing; prints fixed words only.
#
#   auto_gate_audit.py wait <log> <from> <hash|-> <event,...> <secs>
#       waits until one of the events is there; prints its name, or none
#   auto_gate_audit.py marks <log> <from> <hash|-> <round> [options]
#       prints one marker per line, "<round>:<marker>":
#   decision=<auto_approved|auto_not_eligible>, decision:code=<c>,
#   decision:detail=<d>, withdrawn=<code>, apply-started=<n>,
#   post-check=<ok|code>, post-check:detail=<d>, stopped=<code>,
#   notify:<kind>=<n>, notify:<kind>:first-code=<c>,
#   notify:<kind>:codes=<c>+<c>... (every code, in order; from the spool
#   file the notify_queued event names), state-changed:<to>=<n>
#   and for auto_approved, compared with the options:
#   approved:packages=<n>, approved:name=<n>, approved:source=<s>,
#   approved:version=<v>, approved:arch=<a>,
#   approved:sha=signed|other|absent (--sha), approved:size=deb|other|absent
#   (--size), approved:inrelease-date=release|other|absent (--date),
#   approved:native-arch=dpkg|other|absent (--arch),
#   approved:policy=installed|other (--policy-sha, a file of hex lines),
#   approved:facts-sha256=present|absent, approved:count_24h=<n>,
#   approved:homedir_leftovers=<n>
#   seconds:accepted-to-decision=<n>   the decision's ts minus the ts of
#     the plan's first line from <from> on (1 s resolution)

import argparse
import json
import os
import re
import sys
import time

WORD = re.compile(r"^[a-z0-9_]{1,64}$")
TOKEN = re.compile(r"^[A-Za-z0-9.+:~_@-]{1,128}$")
SPOOL = "/run/pezate-exec/notify"


def word(v, pat=WORD):
    return v if isinstance(v, str) and pat.match(v) else "other"


def lines(log, start):
    """Every event from line <start> on: (event, data, ts, plan_hash)."""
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
        ph = d.get("plan_hash")
        out.append((j.get("event"), d, j.get("ts"), ph))
    return out


def ts(s):
    try:
        return int(time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")))
    except (TypeError, ValueError):
        return None


def wait(a):
    want = set(a.events.split(","))
    end = time.monotonic() + a.secs
    while True:
        for e, d, _, ph in lines(a.log, a.start):
            if e in want and (a.hash == "-" or ph == a.hash):
                print(e)
                return
        if time.monotonic() >= end:
            print("none")
            return
        time.sleep(1)


def spool_codes(name):
    """The codes of the spool file, as words; None when it cannot be read."""
    if not isinstance(name, str) or "/" in name or not name.endswith(".json"):
        return None
    try:
        with open(os.path.join(SPOOL, name), "rb") as f:
            p = json.loads(f.read(65536))
    except (OSError, ValueError):
        return None
    codes = p.get("codes") if isinstance(p, dict) else None
    if isinstance(codes, list):
        return [word(c) for c in codes[:8]]
    return []


def marks(a):
    m = []
    rows = lines(a.log, a.start)
    mine = [r for r in rows if a.hash == "-" or r[3] == a.hash]
    first = next((r[2] for r in mine), None)
    counts = {}
    notify_pending = []
    last_mine = False
    for e, d, t, ph in rows:
        own = a.hash == "-" or ph == a.hash
        if e == "notify_queued":
            # A notification follows the event that records the change.
            if last_mine:
                k = word(d.get("kind"))
                counts["notify:" + k] = counts.get("notify:" + k, 0) + 1
                cs = spool_codes(d.get("file"))
                if cs is not None:
                    m.append("notify:%s:first-code=%s" % (k, cs[0] if cs else "none"))
                    m.append("notify:%s:codes=%s" % (k, "+".join(cs) if cs else "none"))
            continue
        last_mine = own and ph is not None
        if not own:
            continue
        if e in ("auto_approved", "auto_not_eligible"):
            m.append("decision=" + e)
            if e == "auto_not_eligible":
                m.append("decision:code=" + word(d.get("code")))
                if "detail" in d:
                    m.append("decision:detail=" + word(d.get("detail"), TOKEN))
            s0, s1 = ts(first), ts(t)
            if s0 is not None and s1 is not None:
                m.append("seconds:accepted-to-decision=%d" % (s1 - s0))
            if e == "auto_approved":
                m.extend(approved(d, a))
        elif e == "auto_withdrawn":
            m.append("withdrawn=" + word(d.get("code")))
        elif e == "auto_apply_started":
            counts["apply-started"] = counts.get("apply-started", 0) + 1
        elif e == "auto_post_check":
            m.append("post-check=" + word(d.get("result")))
            if "detail" in d:
                m.append("post-check:detail=" + word(d.get("detail")))
        elif e == "auto_stopped":
            m.append("stopped=" + word(d.get("code")))
        elif e == "state_changed":
            to = word(d.get("to"))
            counts["state-changed:" + to] = counts.get("state-changed:" + to, 0) + 1
    counts.setdefault("apply-started", 0)
    for k in sorted(counts):
        m.append("%s=%d" % (k, counts[k]))
    for x in m:
        print("%s:%s" % (a.round, x))


def approved(d, a):
    m = []
    pk = d.get("packages")
    pk = pk if isinstance(pk, list) else []
    m.append("approved:packages=%d" % len(pk))
    for p in pk[:4]:
        if not isinstance(p, dict):
            continue
        for k in ("name", "source", "version", "arch"):
            m.append("approved:%s=%s" % (k, word(p.get(k), TOKEN)))
        def cmp(key, want, label, ok):
            v = p.get(key)
            if v is None:
                return "approved:%s=absent" % label
            return "approved:%s=%s" % (label, ok if want is not None and str(v) == want else "other")
        m.append(cmp("sha256", a.sha, "sha", "signed"))
        m.append(cmp("size", a.size, "size", "deb"))
        m.append(cmp("inrelease_date", a.date, "inrelease-date", "release"))
    na = d.get("native_arch")
    m.append("approved:native-arch=" + ("absent" if na is None else ("dpkg" if na == a.arch else "other")))
    known = set()
    if a.policy_sha:
        try:
            known = {"sha256:" + l.strip() for l in open(a.policy_sha) if l.strip()}
        except OSError:
            pass
    m.append("approved:policy=" + ("installed" if d.get("policy_sha256") in known else "other"))
    f = d.get("facts_sha256")
    m.append("approved:facts-sha256=" + ("present" if isinstance(f, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", f) else "absent"))
    for k in ("count_24h", "homedir_leftovers"):
        v = d.get(k)
        m.append("approved:%s=%s" % (k, v if isinstance(v, int) else "other"))
    return m


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("wait")
    w.add_argument("log")
    w.add_argument("start", type=int)
    w.add_argument("hash")
    w.add_argument("events")
    w.add_argument("secs", type=int)
    k = sub.add_parser("marks")
    k.add_argument("log")
    k.add_argument("start", type=int)
    k.add_argument("hash")
    k.add_argument("round")
    k.add_argument("--sha")
    k.add_argument("--size")
    k.add_argument("--date")
    k.add_argument("--arch")
    k.add_argument("--policy-sha")
    a = ap.parse_args()
    if a.cmd == "wait":
        wait(a)
    else:
        marks(a)


if __name__ == "__main__":
    sys.exit(main())
