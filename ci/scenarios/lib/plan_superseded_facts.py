# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Facts of a newer procedure for the same package (k62, k63), as markers.

Runs inside the test VM (python3 -I) for lib/plan_superseded_guest.sh,
reads only, prints one marker a line, each starting with <prefix>:

    plan_superseded_facts.py submit <prefix> <planner audit> <lines before>
                             <executor audit> <lines before>
    plan_superseded_facts.py status <prefix> <pezate status --json>
    plan_superseded_facts.py status-text <prefix> <pezate status text>
    plan_superseded_facts.py list <prefix> <pezate list text> <its --json>
    plan_superseded_facts.py whole <prefix> <executor audit>

submit: the events one planner run added. In the planner's log
plan_submitted and submit_failed (with its executor_code); in the
executor's log plan_accepted, plan_refused (code) and each state change
to superseded (overlap, was_shown).

status: from `pezate status --json`, each plan's state, superseded_by
and supersedes (ids joined with "+"; "none" when empty, "null" for a
null, "missing" for a missing key).

status-text: each row of the procedures in the text of `pezate status`
("  <id>  <state>" and an optional "  superseded_by=<id>"; pezate-cli
status.rs plan_rows), and the "superseded_by: <id>" and "supersedes:
<ids>" lines of `pezate status <id>` (status.rs human_one_at).

list: each row of `pezate list` (the STATE column may be "superseded
(by <id>)"; pezate-cli list.rs state_text), and superseded_by and
supersedes of each plan of its --json.

whole: the executor's audit log has no plan ids, only plan hashes. Each
hash is named planN by the order in which a submit first named it
(plan_accepted or plan_refused), then the events of the apply and the
refusals are given with that name:
    <prefix>:<event>:planN   for step_started, snapshot_recorded,
                             package_apply_result, and
                             state_changed:<from>-><to>
    <prefix>:superseded:planN:by=planM:overlap=<n>:was_shown=<b>
    <prefix>:request_refused:planN:<code>
    <prefix>:plan_refused:planN:<code>
    <prefix>:count:<event>=<n>
"""

import json
import re
import sys

MAX_INPUT = 64 << 20
WORD = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
PLAN_ID = re.compile(r"pp-[a-z0-9-]{1,64}")


def word(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if v is None:
        return "none"
    if isinstance(v, str) and WORD.fullmatch(v):
        return v
    return "other"


def plan_id(v):
    if v is None:
        return "null"
    if isinstance(v, str) and PLAN_ID.fullmatch(v):
        return v
    return "other"


def read_text(path):
    try:
        with open(path, "rb") as f:
            return f.read(MAX_INPUT).decode("utf-8", "replace")
    except OSError:
        return None


def read_json(path):
    t = read_text(path)
    if t is None:
        return None
    try:
        return json.loads(t)
    except ValueError:
        return None


def events(path, skip=0):
    t = read_text(path)
    out = []
    if t is None:
        return out
    for line in t.splitlines()[skip:]:
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if isinstance(j, dict):
            d = j.get("data")
            out.append((j.get("event"), d if isinstance(d, dict) else {}))
    return out


def ids_of(v):
    if not isinstance(v, list):
        return "missing" if v is None else "other"
    if not v:
        return "none"
    return "+".join(plan_id(x) for x in v)


def submit(prefix, plan_log, plan_skip, exec_log, exec_skip):
    out = []
    for e, d in events(plan_log, plan_skip):
        if e == "plan_submitted":
            out.append("%s:plan-audit:plan_submitted" % prefix)
        elif e == "submit_failed":
            out.append("%s:plan-audit:submit_failed:%s" % (prefix, word(d.get("executor_code"))))
    for e, d in events(exec_log, exec_skip):
        if e == "plan_accepted":
            out.append("%s:exec:plan_accepted" % prefix)
        elif e == "plan_refused":
            out.append("%s:exec:plan_refused:%s" % (prefix, word(d.get("code"))))
        elif e == "state_changed" and d.get("to") == "superseded":
            out.append("%s:exec:superseded:from=%s:overlap=%s:was_shown=%s" % (
                prefix, word(d.get("from")), word(d.get("overlap")), word(d.get("was_shown"))))
    return out


def status(prefix, path):
    j = read_json(path)
    plans = j.get("plans") if isinstance(j, dict) else None
    if not isinstance(plans, list):
        return ["%s:status-json:none" % prefix]
    out = []
    for p in plans:
        if not isinstance(p, dict):
            continue
        i = plan_id(p.get("plan_id"))
        out.append("%s:%s=%s" % (prefix, i, word(p.get("state"))))
        out.append("%s:%s:superseded_by=%s" % (
            prefix, i, plan_id(p.get("superseded_by")) if "superseded_by" in p else "missing"))
        out.append("%s:%s:supersedes=%s" % (prefix, i, ids_of(p.get("supersedes"))))
    return out


ROW = re.compile(r"  (pp-[a-z0-9-]+)  ([a-z_]+)(?:  .*)?")
ROW_BY = re.compile(r"  superseded_by=(pp-[a-z0-9-]+)(?:  |$)")


def status_text(prefix, path):
    t = read_text(path)
    if t is None:
        return ["%s:status-text:none" % prefix]
    out = []
    for line in t.splitlines():
        m = ROW.fullmatch(line)
        if m:
            by = ROW_BY.search(line[2 + len(m.group(1)):])
            out.append("%s:row:%s=%s:by=%s" % (prefix, m.group(1), m.group(2),
                                                by.group(1) if by else "none"))
            continue
        if line.startswith("superseded_by: "):
            out.append("%s:line:superseded_by=%s" % (prefix, plan_id(line[len("superseded_by: "):])))
        elif line.startswith("supersedes: "):
            ids = line[len("supersedes: "):].split(" ")
            out.append("%s:line:supersedes=%s" % (prefix, "+".join(plan_id(x) for x in ids)))
        elif line.startswith("State: "):
            out.append("%s:line:state=%s" % (prefix, word(line[len("State: "):])))
    return out


LIST_ROW = re.compile(r"(pp-[a-z0-9-]+) +([a-z_]+)( \(by (pp-[a-z0-9-]+)\))? .*")


def list_facts(prefix, text_path, json_path):
    out = []
    t = read_text(text_path)
    if t is None:
        out.append("%s:list-text:none" % prefix)
    else:
        for line in t.splitlines():
            m = LIST_ROW.fullmatch(line)
            if m:
                out.append("%s:list-row:%s=%s:by=%s" % (prefix, m.group(1), m.group(2),
                                                        m.group(4) or "none"))
    j = read_json(json_path)
    plans = j.get("plans") if isinstance(j, dict) else None
    if not isinstance(plans, list):
        out.append("%s:list-json:none" % prefix)
    else:
        for p in plans:
            if not isinstance(p, dict):
                continue
            i = plan_id(p.get("plan_id"))
            out.append("%s:list-json:%s=%s:superseded_by=%s:supersedes=%s" % (
                prefix, i, word(p.get("state")),
                plan_id(p.get("superseded_by")) if "superseded_by" in p else "missing",
                ids_of(p.get("supersedes"))))
    return out


def whole(prefix, path):
    names = {}

    def name(h):
        if not isinstance(h, str) or not h:
            return "nohash"
        return names.get(h, "unnamed")

    evs = events(path)
    # Named first, in one pass: the executor writes the state changes to
    # superseded before the newer plan's plan_accepted (one save).
    for e, d in evs:
        h = d.get("plan_hash")
        if e in ("plan_accepted", "plan_refused") and isinstance(h, str) and h and h not in names:
            names[h] = "plan%d" % (len(names) + 1)
    out = []
    counts = {}
    for e, d in evs:
        h = d.get("plan_hash")
        if e in ("step_started", "snapshot_recorded", "package_apply_result"):
            out.append("%s:%s:%s" % (prefix, e, name(h)))
            counts[e] = counts.get(e, 0) + 1
        elif e == "state_changed":
            to = d.get("to")
            if to == "superseded":
                out.append("%s:superseded:%s:by=%s:overlap=%s:was_shown=%s" % (
                    prefix, name(h), name(d.get("superseded_by_plan_hash")),
                    word(d.get("overlap")), word(d.get("was_shown"))))
                counts["superseded"] = counts.get("superseded", 0) + 1
            out.append("%s:state_changed:%s->%s:%s" % (prefix, word(d.get("from")), word(to), name(h)))
        elif e == "request_refused":
            out.append("%s:request_refused:%s:%s" % (prefix, name(h), word(d.get("code"))))
        elif e == "plan_refused":
            out.append("%s:plan_refused:%s:%s" % (prefix, name(h), word(d.get("code"))))
        elif e == "plan_accepted":
            out.append("%s:plan_accepted:%s" % (prefix, name(h)))
    for k in ("step_started", "snapshot_recorded", "package_apply_result", "superseded"):
        out.append("%s:count:%s=%d" % (prefix, k, counts.get(k, 0)))
    return out


def main(argv):
    if len(argv) == 7 and argv[1] == "submit":
        out = submit(argv[2], argv[3], int(argv[4]), argv[5], int(argv[6]))
    elif len(argv) == 4 and argv[1] == "status":
        out = status(argv[2], argv[3])
    elif len(argv) == 4 and argv[1] == "status-text":
        out = status_text(argv[2], argv[3])
    elif len(argv) == 5 and argv[1] == "list":
        out = list_facts(argv[2], argv[3], argv[4])
    elif len(argv) == 4 and argv[1] == "whole":
        out = whole(argv[2], argv[3])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    seen = set()
    print("\n".join(x for x in out if not (x in seen or seen.add(x))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
