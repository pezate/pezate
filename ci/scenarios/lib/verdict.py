# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Judge one scenario run: compare what the guest observed with expect.json.

Usage: python3 -I verdict.py <case-dir> <result-dir>

<case-dir> holds expect.json. <result-dir> is the guest's out/ directory
copied back to the host: observed.json, audit.jsonl and approve.txt (the
approval screen). These were written inside the VM, so they are read as
untrusted data with size limits.

Exit status (the result of the scenario):
  0  pass
  1  fail      the product did not do what the scenario expects
  2  infra     the run broke before the product could be judged
  3  blocked   a prerequisite is missing (reported, not a failure)

The guest only observes; every decision is made here, so a pass means the
same thing on every image. Standard library only.
"""

import fnmatch
import hashlib
import json
import os
import sys

# The fixed texts an expect.json may name (lib/fixed_texts.py), from
# this file's directory (python3 -I does not add it to sys.path).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixed_texts  # noqa: E402

PASS, FAIL, INFRA, BLOCKED = 0, 1, 2, 3
MAX_JSON = 4 * 1024 * 1024
MAX_AUDIT = 32 * 1024 * 1024


def _read(path, limit):
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(path + ": too large")
    return data


def load_json(path):
    return json.loads(_read(path, MAX_JSON).decode("utf-8"))


def audit_events(path):
    """(event, data) of each audit line, in order."""
    if not os.path.isfile(path):
        return []
    out = []
    for raw in _read(path, MAX_AUDIT).decode("utf-8").splitlines():
        if raw.strip():
            line = json.loads(raw)
            data = line.get("data")
            out.append((line.get("event"), data if isinstance(data, dict) else {}))
    return out


AUDIT_LOGS = ("audit.jsonl", "collect-audit.jsonl", "plan-audit.jsonl", "auditor-audit.jsonl",
              "scan-audit.jsonl")


def chain_problem(path):
    """Check one audit log's hash chain, independently of pezate's code.

    Each line is {data,event,hash,prev,seq,ts}; hash is "sha256:" and the
    hex sha256 of the line without hash, as canonical JSON (keys sorted,
    no spaces, UTF-8 as is). prev is the previous line's hash (the first
    line's prev is the genesis, not checked here) and seq counts from 0.
    Returns None when the chain holds, else what is wrong.
    """
    prev = None
    lines = _read(path, MAX_AUDIT).decode("utf-8").splitlines()
    for i, raw in enumerate(x for x in lines if x.strip()):
        try:
            line = json.loads(raw)
            have = line.pop("hash")
        except (ValueError, KeyError, AttributeError):
            return "line %d: not an audit line" % i
        canon = json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        want = "sha256:" + hashlib.sha256(canon.encode("utf-8")).hexdigest()
        if have != want:
            return "line %d: hash does not match the line" % i
        if line.get("seq") != i:
            return "line %d: seq is %r" % (i, line.get("seq"))
        if prev is not None and line.get("prev") != prev:
            return "line %d: prev is not the previous hash" % i
        prev = have
    if prev is None:
        return "empty"
    return None


def chain_problems(result):
    """(log name, problem) for each captured audit log whose chain breaks."""
    out = []
    for name in AUDIT_LOGS:
        path = os.path.join(result, name)
        if os.path.isfile(path):
            p = chain_problem(path)
            if p:
                out.append((name, p))
    return out


def parse_pattern(text):
    """`kind` or `kind[key=value,...]`, matched against an event's data.

    For example `state_changed[to=approved]` or
    `state_changed[to=needs_attention,reason=rollback_failed]`.
    """
    if not text.endswith("]"):
        return text, {}
    kind, _, rest = text[:-1].partition("[")
    want = {}
    for part in rest.split(","):
        key, sep, value = part.partition("=")
        if not sep or not key:
            raise ValueError("bad audit pattern: %r" % (text,))
        want[key] = value
    return kind, want


def matches(pattern, event):
    kind, want = parse_pattern(pattern)
    ev_kind, data = event
    return ev_kind == kind and all(str(data.get(k)) == v for k, v in want.items())


def is_subsequence(want, have):
    it = iter(have)
    return all(any(matches(w, h) for h in it) for w in want)


def resolve(value, versions, pkg):
    """Replace @FROM / @TO with the versions the guest recorded."""
    if value == "@FROM":
        return versions.get("from", {}).get(pkg)
    if value == "@TO":
        return versions.get("to", {}).get(pkg)
    return value


def read_screen(path):
    """The approval screen as captured by script(1), or None."""
    if not os.path.isfile(path):
        return None
    return _read(path, MAX_JSON).decode("utf-8", "replace")


def read_status(path):
    """`pezate status --json` as saved by the guest, or None."""
    if not os.path.isfile(path):
        return None
    return load_json(path)


def judge(expect, observed, events, screen=None, status=None, collect_events=(), plan_events=(), chains=None):
    """Return (status, list of problems).

    With `outcomes`, each entry is a complete expectation with a `label`;
    the run passes when any one matches, and the first match is reported.
    """
    if observed.get("schema") != "pezate-scenario-observed/1":
        return INFRA, ["observed.json: unknown schema"]
    if observed.get("blocked"):
        return BLOCKED, ["blocked: " + str(observed["blocked"])]
    if observed.get("infra_error"):
        return INFRA, ["infra: " + str(observed["infra_error"])]
    if expect.get("schema") != "pezate-scenario-expect/1":
        return INFRA, ["expect.json: unknown schema"]
    if observed.get("product_error"):
        return FAIL, ["pezate: " + str(observed["product_error"])]
    # audit_chains: every captured audit log's hash chain must hold
    # (v0.1 acceptance 5). Checked once, for all outcomes.
    if expect.get("audit_chains"):
        broken = ["audit chain: %s: %s" % c for c in (chains or [])]
        if chains is None:
            broken = ["audit chain: not checked"]
        if broken:
            return FAIL, broken
    outcomes = expect.get("outcomes")
    if outcomes is None:
        return judge_one(expect, observed, events, screen, status, collect_events, plan_events)
    all_problems = []
    for o in outcomes:
        result, problems = judge_one(o, observed, events, screen, status, collect_events, plan_events)
        if result == PASS:
            return PASS, ["outcome: " + str(o.get("label"))]
        all_problems += ["%s: %s" % (o.get("label"), p) for p in problems]
    return FAIL, all_problems


def judge_one(expect, observed, events, screen, status=None, collect_events=(), plan_events=()):
    problems = []
    # An expectation on an audit log needs the log: without it, "must not
    # appear" would pass on nothing.
    for keys, have, name in (
        (("audit_in_order", "audit_absent"), events, "audit"),
        (("collect_audit_in_order", "collect_audit_absent"), collect_events, "collector audit"),
        (("plan_audit_in_order", "plan_audit_absent", "plan_audit_first"), plan_events, "planner audit"),
    ):
        if any(expect.get(k) for k in keys) and not have:
            problems.append("%s: log not captured or empty" % name)
    versions = observed.get("versions", {})
    seen = observed.get("phases", {})
    for name, want in expect.get("phases", {}).items():
        got = seen.get(name)
        if got is None:
            problems.append(name + ": not observed")
            continue
        if "state" in want and got.get("state") != want["state"]:
            problems.append(
                "%s: state %r, expected %r" % (name, got.get("state"), want["state"])
            )
        if "state_in" in want and got.get("state") not in want["state_in"]:
            problems.append(
                "%s: state %r, expected one of %r" % (name, got.get("state"), want["state_in"])
            )
        if "reason" in want and got.get("reason") != want["reason"]:
            problems.append(
                "%s: reason %r, expected %r" % (name, got.get("reason"), want["reason"])
            )
        if "reason_in" in want and got.get("reason") not in want["reason_in"]:
            problems.append(
                "%s: reason %r, expected one of %r" % (name, got.get("reason"), want["reason_in"])
            )
        for pkg, v in want.get("packages", {}).items():
            exp = resolve(v, versions, pkg)
            if exp is None:
                problems.append("%s: no recorded version for %s %s" % (name, pkg, v))
                continue
            act = got.get("packages", {}).get(pkg)
            if act != exp:
                problems.append("%s: %s is %r, expected %r" % (name, pkg, act, exp))
        present = got.get("paths_present", [])
        for x in want.get("paths_present", []):
            # A pattern with *, ? or [ matches any present path (fnmatch,
            # as paths_absent); a plain entry must be present as written.
            if any(c in x for c in "*?["):
                found = any(fnmatch.fnmatchcase(y, x) for y in present)
            else:
                found = x in present
            if not found:
                problems.append("%s: %s is missing" % (name, x))
        for pattern in want.get("paths_absent", []):
            left = [x for x in present if fnmatch.fnmatchcase(x, pattern)]
            if left:
                problems.append("%s: left behind %r" % (name, left))
        readable = got.get("readable_by", {})
        for user, paths in want.get("readable_by", {}).items():
            for x in paths:
                if x not in readable.get(user, []):
                    problems.append("%s: %s cannot read %s" % (name, user, x))
        for user, paths in want.get("unreadable_by", {}).items():
            for x in paths:
                if x in readable.get(user, []):
                    problems.append("%s: %s can read %s" % (name, user, x))
        modes = got.get("modes", {})
        for x, m in want.get("modes", {}).items():
            if modes.get(x) != m:
                problems.append("%s: %s is %r, expected %r" % (name, x, modes.get(x), m))
        active = set(got.get("units_active", []))
        for unit in want.get("units_active", []):
            if unit not in active:
                problems.append("%s: %s is not active" % (name, unit))

    want_order = expect.get("audit_in_order", [])
    if not is_subsequence(want_order, events):
        problems.append("audit: %r not found in order" % (want_order,))
    for ev in expect.get("audit_absent", []):
        if any(matches(ev, h) for h in events):
            problems.append("audit: %r must not appear" % (ev,))

    # The collector keeps its own audit log, judged the same way.
    want_order = expect.get("collect_audit_in_order", [])
    if not is_subsequence(want_order, collect_events):
        problems.append("collector audit: %r not found in order" % (want_order,))
    for ev in expect.get("collect_audit_absent", []):
        if any(matches(ev, h) for h in collect_events):
            problems.append("collector audit: %r must not appear" % (ev,))

    # The planner keeps its own audit log too; plan_audit_first names the
    # event that must open it (the start of its chain).
    want_order = expect.get("plan_audit_in_order", [])
    if not is_subsequence(want_order, plan_events):
        problems.append("planner audit: %r not found in order" % (want_order,))
    for ev in expect.get("plan_audit_absent", []):
        if any(matches(ev, h) for h in plan_events):
            problems.append("planner audit: %r must not appear" % (ev,))
    first = expect.get("plan_audit_first")
    if first is not None and not (plan_events and matches(first, plan_events[0])):
        problems.append("planner audit: does not start with %r" % (first,))

    want_warn = expect.get("status_warnings_contain", [])
    if want_warn:
        warnings = status.get("warnings") if isinstance(status, dict) else None
        if not isinstance(warnings, list):
            problems.append("status: warnings not captured")
        else:
            for w in want_warn:
                if w not in warnings:
                    problems.append("status: warning %r missing" % (w,))

    want_shown = expect.get("approve_screen_contains", [])
    want_hidden = expect.get("approve_screen_absent", [])
    if (want_shown or want_hidden) and screen is None:
        problems.append("approve: screen not captured")
    elif screen is not None:
        # "@fixed_texts.<NAME>" is pezate's fixed text NAME.
        for entries, want in ((want_shown, True), (want_hidden, False)):
            for entry in entries:
                try:
                    text = fixed_texts.resolve(entry)
                except KeyError:
                    problems.append("expect: unknown fixed text %r" % (entry,))
                    continue
                if (text in screen) != want:
                    problems.append("approve: screen %s %r"
                                    % ("lacks" if want else "shows", entry))

    return (FAIL if problems else PASS), problems


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: verdict.py <case-dir> <result-dir>\n")
        return INFRA
    case, result = argv[1], argv[2]
    try:
        expect = load_json(os.path.join(case, "expect.json"))
        observed = load_json(os.path.join(result, "observed.json"))
        events = audit_events(os.path.join(result, "audit.jsonl"))
        screen = read_screen(os.path.join(result, "approve.txt"))
        status_json = read_status(os.path.join(result, "status.json"))
        collect_events = audit_events(os.path.join(result, "collect-audit.jsonl"))
        plan_events = audit_events(os.path.join(result, "plan-audit.jsonl"))
    except (OSError, ValueError) as e:
        print("infra: cannot read results: %s" % e)
        return INFRA
    try:
        chains = chain_problems(result)
    except (OSError, ValueError) as e:
        chains = [("?", "cannot read: %s" % e)]
    status, problems = judge(expect, observed, events, screen, status_json, collect_events, plan_events, chains)
    label = {PASS: "pass", FAIL: "fail", INFRA: "infra", BLOCKED: "blocked"}[status]
    print("%s: %s" % (os.path.basename(os.path.normpath(case)), label))
    for p in problems:
        print("  " + p)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
