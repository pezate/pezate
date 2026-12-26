# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Markers of lbx-after (lib/left_behind_guest.sh), inside the test VM.

Usage: python3 -I left_behind_marks.py <out dir>

Reads the files lbx-arm and lbx-after left in <out dir> and prints one
marker per line (after_lbx_after). The texts of pezate status are copied
from pezate-render heading.rs on purpose (LEFT_BEHIND, LEFT_BEHIND_HINT,
LEFT_BEHIND_UNKNOWN, LEFT_BEHIND_UNREAD_HINT): a change of wording fails
the cases that expect them. Markers:
  lbx:result=present|absent       the helper's result file for the plan
  lbx:result:v=<n>                its format version
  lbx:result:code=<code>
  lbx:result:exit_status=<n>|none
  lbx:result:left_behind=absent   no left_behind key
  lbx:result:left_behind-count=<n>   how many numbers it holds
  lbx:result:left_behind-ascending=yes|no
  lbx:result:left_behind_unread=<word>|absent
  lbx:journal:left_behind=<value>|absent, lbx:journal:left_behind_unread=
                      <value>|absent   on the helper's last journal line
  lbx:journal:numbers-named=yes|no   that line names a listed number as a
                      value of a key other than snapshot (not expected)
  lbx:new:<kind>=<n>  rows in snapper's list after that were not there at
                      lbx-arm, by kind: pezate (description "pezate:"),
                      rollback-backup, writable-copy, pre-post (type pre
                      or post), other
  lbx:backup:ro=<v>, lbx:backup:cleanup=<c>, lbx:backup:userdata=<u>
  lbx:copy:ro=<v>, lbx:copy:cleanup=<c>, lbx:copy:of-target=yes|no
                      the new "rollback backup" and "writable copy of #<N>"
                      rows (N: the result's snapshot)
  lbx:left_behind:equals-standin-pair=yes|no   the result's numbers are
                      exactly those two rows' numbers
  lbx:left_behind:lists-pre-post=yes|no, lbx:left_behind:lists-pezate=
                      yes|no   a number of a new pre/post or pezate row is
                      in it
  lbx:default-same-as-before=yes|no   btrfs subvolume get-default /
  lbx:snapper-log:delete-lines=<n>, lbx:snapper-log:modify-lines=<n>
  lbx:plan-json:reason=<code>|none
  lbx:plan-json:left_behind=match|null|other   against the result
  lbx:plan-json:left_behind_unread=<word>|null
  lbx:all-json:left_behind=match|null|other|missing   the plan's object
                      in pezate status --json
  lbx:plan-text:line=match|unknown-<word>|absent|other
                      "Snapshots newer than before the rollback: <numbers>"
                      in pezate status <plan> (unknown-<word>: the line of
                      a list not read, "unknown (<word>)")
  lbx:plan-text:hint=yes|no, lbx:plan-text:unread-hint=yes|no
  lbx:all-text:line=..., lbx:all-text:hint=yes|no,
  lbx:all-text:unread-hint=yes|no   the same in pezate status, indented
                      by four spaces
  lbx:text:delete-line-with-number=yes|no   a line of either text with
                      "delete" names a number of left_behind
  lbx:audit:left_behind=match|absent|other,
  lbx:audit:left_behind_unread=<word>|absent   the last rollback_result
                      event of the executor's audit log
  lbx:list-same-after-status=yes|no, lbx:list-same-after-exec-restart=
                      yes|no   snapper's list against the list after run
  lbx:pair-kept=yes|no   both new rows are still listed at the end
  lbx:watch:stopped=yes|no   the watcher stopped snapperd (stall)
"""
import csv
import json
import os
import re
import sys

LEFT_BEHIND = "Snapshots newer than before the rollback"
HINT = ("The failed rollback may have left these snapper snapshots (for"
        " example, a read-only backup and a writable copy); some may also"
        " have been taken by someone else meanwhile. pezate deletes none of"
        " them. Never delete the snapshot that is the default subvolume:"
        " before you delete any, compare it with btrfs subvolume"
        " get-default / and snapper list, and follow Recovery in the"
        " README.")
UNREAD_HINT = ("pezate could not list the snapshots after the failed"
               " rollback, so whether it left any is not known. Look with"
               " snapper list; never delete the snapshot that is the default"
               " subvolume (btrfs subvolume get-default /).")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"


def clean(v):
    return re.sub(r"[^A-Za-z0-9._=-]", "_", str(v))[:60] or "none"


def path(name):
    return os.path.join(OUT, name)


def text(name):
    try:
        with open(path(name), "rb") as f:
            return f.read(4 * 1024 * 1024).decode("ascii", "replace")
    except OSError:
        return ""


def rows(name):
    out = {}
    try:
        with open(path(name), newline="") as f:
            for r in csv.DictReader(f):
                n = r.get("number", "")
                if n.isdigit():
                    out[int(n)] = r
    except (OSError, csv.Error):
        pass
    return out


def load(name):
    try:
        with open(path(name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def nums(v):
    if isinstance(v, list) and all(isinstance(x, int) and not isinstance(x, bool) for x in v):
        return v
    return None


OUT = sys.argv[1]
out = []

# The result file.
res = load("lbx-result.json")
lb = None
if isinstance(res, dict):
    out.append("lbx:result=present")
    out.append("lbx:result:v=%s" % clean(res.get("v")))
    out.append("lbx:result:code=" + code(res.get("code")))
    es = res.get("exit_status")
    out.append("lbx:result:exit_status=" + ("none" if es is None else clean(es)))
    if "left_behind" in res:
        lb = nums(res.get("left_behind"))
        if lb is None:
            out.append("lbx:result:left_behind=bad")
        else:
            out.append("lbx:result:left_behind-count=%d" % len(lb))
            out.append("lbx:result:left_behind-ascending="
                       + ("yes" if all(a < b for a, b in zip(lb, lb[1:])) else "no"))
    else:
        out.append("lbx:result:left_behind=absent")
    u = res.get("left_behind_unread")
    out.append("lbx:result:left_behind_unread=" + ("absent" if u is None else code(u)))
    target = res.get("snapshot")
else:
    out.append("lbx:result=absent")
    target = None
lbs = lb or []

# The helper's last journal line.
last = None
for line in text("lbx-helper-journal.txt").split("\n"):
    if "pezate-rollback code=" in line:
        last = line
kv = dict(re.findall(r"([a-z_]+)=(\"[^\"]*\"|\S+)", last or ""))
for k in ("left_behind", "left_behind_unread"):
    out.append("lbx:journal:%s=%s" % (k, clean(kv[k]) if k in kv else "absent"))
named = any(k != "snapshot" and v in {str(n) for n in lbs} for k, v in kv.items())
out.append("lbx:journal:numbers-named=" + ("yes" if named else "no"))

# New rows in snapper's list.
before = rows("lbx-before-list.csv")
after = rows("lbx-after-list.csv")
ro = {}
for line in text("lbx-ro.txt").split("\n"):
    f = line.split()
    if len(f) == 2 and f[0].isdigit():
        ro[int(f[0])] = f[1]
kinds = {"pezate": [], "rollback-backup": [], "writable-copy": [], "pre-post": [], "other": []}
for n in sorted(after):
    if n in before or n == 0:
        continue
    r = after[n]
    d = r.get("description") or ""
    if d.startswith("pezate:"):
        kinds["pezate"].append(n)
    elif d == "rollback backup":
        kinds["rollback-backup"].append(n)
    elif d.startswith("writable copy of #"):
        kinds["writable-copy"].append(n)
    elif r.get("type") in ("pre", "post"):
        kinds["pre-post"].append(n)
    else:
        kinds["other"].append(n)
for k, v in kinds.items():
    out.append("lbx:new:%s=%d" % (k, len(v)))
pair = []
for k, tag in (("rollback-backup", "backup"), ("writable-copy", "copy")):
    if len(kinds[k]) == 1:
        n = kinds[k][0]
        pair.append(n)
        r = after[n]
        out.append("lbx:%s:ro=%s" % (tag, clean(ro.get(n, "unread"))))
        out.append("lbx:%s:cleanup=%s" % (tag, clean(r.get("cleanup") or "none")))
        out.append("lbx:%s:userdata=%s" % (tag, clean(r.get("userdata") or "none")))
        if tag == "copy":
            ok = isinstance(target, int) and r.get("description") == "writable copy of #%d" % target
            out.append("lbx:copy:of-target=" + ("yes" if ok else "no"))
out.append("lbx:left_behind:equals-standin-pair="
           + ("yes" if lb is not None and len(pair) == 2 and lbs == sorted(pair) else "no"))
out.append("lbx:left_behind:lists-pre-post="
           + ("yes" if set(lbs) & set(kinds["pre-post"]) else "no"))
out.append("lbx:left_behind:lists-pezate="
           + ("yes" if set(lbs) & set(kinds["pezate"]) else "no"))

# The default subvolume and snapper's log.
b = text("lbx-before-default.txt").strip()
a = text("lbx-after-default.txt").strip()
out.append("lbx:default-same-as-before=" + ("yes" if a and a == b else "no"))
log = text("lbx-snapper-log-new.txt").split("\n")
out.append("lbx:snapper-log:delete-lines=%d" % sum(1 for l in log if "delete" in l.lower()))
out.append("lbx:snapper-log:modify-lines=%d"
           % sum(1 for l in log if "modify" in l.lower() or "setsnapshot" in l.lower()))


def json_lb(obj):
    if not isinstance(obj, dict):
        return "missing"
    v = obj.get("left_behind", "missing")
    if v is None:
        return "null"
    if v == "missing":
        return "missing"
    return "match" if lb is not None and v == lb else "other"


pj = load("lbx-plan-status.json")
pj = pj if isinstance(pj, dict) else {}
r = pj.get("reason")
out.append("lbx:plan-json:reason=" + ("none" if r is None else code(r)))
out.append("lbx:plan-json:left_behind=" + json_lb(pj))
u = pj.get("left_behind_unread")
out.append("lbx:plan-json:left_behind_unread=" + ("null" if u is None else code(u)))
aj = load("lbx-status.json")
obj = None
if isinstance(aj, dict):
    for o in aj.get("plans") or []:
        if isinstance(o, dict) and o.get("plan_id") == pj.get("plan_id"):
            obj = o
out.append("lbx:all-json:left_behind=" + json_lb(obj))


def text_marks(tag, lines, indent):
    want = "%s%s: %s" % (indent, LEFT_BEHIND, " ".join(str(n) for n in lbs))
    got = "absent"
    for l in lines:
        if l.startswith(indent + LEFT_BEHIND + ":"):
            m = re.fullmatch(re.escape(indent + LEFT_BEHIND) + r": unknown \(([a-z_]+)\)", l)
            if lb is not None and l == want:
                got = "match"
            elif m:
                got = "unknown-" + code(m.group(1))
            else:
                got = "other"
    out.append("lbx:%s:line=%s" % (tag, got))
    out.append("lbx:%s:hint=%s" % (tag, "yes" if indent + HINT in lines else "no"))
    out.append("lbx:%s:unread-hint=%s" % (tag, "yes" if indent + UNREAD_HINT in lines else "no"))


plan_lines = text("lbx-plan-status.txt").split("\n")
all_lines = text("lbx-status.txt").split("\n")
text_marks("plan-text", plan_lines, "")
text_marks("all-text", all_lines, "    ")
bad = False
for l in plan_lines + all_lines:
    if "delete" in l.lower():
        words = set(re.findall(r"[0-9]+", l))
        if words & {str(n) for n in lbs}:
            bad = True
out.append("lbx:text:delete-line-with-number=" + ("yes" if bad else "no"))

# The executor's audit event.
ev = None
for line in text("lbx-exec-audit.jsonl").split("\n"):
    if not line.strip():
        continue
    try:
        j = json.loads(line)
    except ValueError:
        continue
    if isinstance(j, dict) and j.get("event") == "rollback_result":
        ev = j.get("data") if isinstance(j.get("data"), dict) else {}
if ev is None or "left_behind" not in ev:
    out.append("lbx:audit:left_behind=absent")
else:
    out.append("lbx:audit:left_behind="
               + ("match" if lb is not None and ev.get("left_behind") == lb else "other"))
u = (ev or {}).get("left_behind_unread")
out.append("lbx:audit:left_behind_unread=" + ("absent" if u is None else code(u)))

# Nothing deleted.
base = text("lbx-after-list.csv")
out.append("lbx:list-same-after-status="
           + ("yes" if base and text("lbx-after-status-list.csv") == base else "no"))
out.append("lbx:list-same-after-exec-restart="
           + ("yes" if base and text("lbx-after-restart-list.csv") == base else "no"))
end = rows("lbx-after-restart-list.csv")
if pair:
    out.append("lbx:pair-kept=" + ("yes" if all(n in end for n in pair) else "no"))
w = text("lbx-watch.log")
if w:
    out.append("lbx:watch:stopped=" + ("yes" if "\nstopped " in "\n" + w else "no"))
seen = set()
print("\n".join(x for x in out if not (x in seen or seen.add(x))))
