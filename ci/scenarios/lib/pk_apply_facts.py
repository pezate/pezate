# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Facts of the PackageKit apply, as markers (lib/pk_apply_guest.sh).

Runs inside the test VM (python3 -I), reads only, prints one marker a
line:

    pk_apply_facts.py bus <busctl monitor --json=short output> <kept> <errors>
    pk_apply_facts.py audit <executor audit log> <lines before>
    pk_apply_facts.py status <pezate status <plan> text> <its --json>

bus: keeps PackageKit's messages (calls to its interfaces, the replies
to them, its transactions' signals and their PropertiesChanged) in
<kept>, groups them by transaction (the path CreateTransaction gave)
and names each transaction by its method: apply (UpdatePackages
without the simulate bit, 1 << 2), simulate, resolve, download, or the
method's name in lower case. ErrorCode details go to <errors> only.
The markers are listed in lib/pk_apply_guest.sh.

audit: the executor's events after its first <lines before> lines: the
last package_apply_result, the state changes and the refusals.

status: the unexpected changes of one plan as pezate status shows them,
in its text (the " (left <state>)" part) and in --json (after and
after_state, null told apart from a missing key).
"""

import datetime
import json
import re
import sys

PK = "org.freedesktop.PackageKit"
TX = PK + ".Transaction"
SAFE = re.compile(r"[^A-Za-z0-9._+~:@/=-]")
WORD = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,80}")
MAX_INPUT = 256 << 20


def safe(v, limit=160):
    return SAFE.sub("_", str(v))[:limit]


def plain(v):
    """A variant as busctl writes it ({"type": .., "data": ..}) or a value."""
    if isinstance(v, dict) and "data" in v and "type" in v:
        return v["data"]
    return v


def label_of(t):
    m = t.get("method")
    if m == "UpdatePackages":
        f = t.get("flags")
        if isinstance(f, int) and f & 4:
            return "simulate"
        return "apply"
    if m == "Resolve":
        return "resolve"
    if m == "DownloadPackages":
        return "download"
    if isinstance(m, str) and WORD.fullmatch(m):
        return m.lower()
    return "none"


def bus(src, kept_path, errors_path):
    try:
        with open(src, "rb") as f:
            raw = f.read(MAX_INPUT)
    except OSError:
        print("pkx:bus:format=none")
        return 0
    calls = {}
    txs = {}
    order = []
    kept = []
    n_json = 0
    owners = []
    seq = 0
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        n_json += 1
        seq += 1
        ts = j.get("timestamp-realtime")
        ts = ts if isinstance(ts, int) else None
        typ = j.get("type")
        iface = j.get("interface") or ""
        member = j.get("member") or ""
        path = j.get("path") or ""
        payload = j.get("payload") if isinstance(j.get("payload"), dict) else {}
        data = payload.get("data") if isinstance(payload.get("data"), list) else []
        keep = False
        if typ == "method_call" and iface.startswith(PK):
            keep = True
            calls[(j.get("sender"), j.get("cookie"))] = (path, member)
            if iface == TX:
                t = txs.setdefault(path, {"signals": []})
                if path not in order:
                    order.append(path)
                if member == "SetHints" and data and isinstance(data[0], list):
                    t.setdefault("hints", []).extend(data[0])
                elif member in ("UpdatePackages", "Resolve", "DownloadPackages", "InstallPackages",
                                "RemovePackages", "RefreshCache", "GetUpdates", "InstallFiles",
                                "UpdateSystem", "GetDetails", "SearchNames", "GetPackages"):
                    t["method"] = member
                    if data and isinstance(data[0], int) and member != "DownloadPackages":
                        t["flags"] = data[0]
                elif member == "Cancel":
                    t["cancel"] = True
                    t.setdefault("cancel_at", (seq, ts, t.get("last_status"),
                                               t.get("last_allow"), t.get("last_info")))
                if member in ("UpdatePackages", "Resolve", "DownloadPackages"):
                    t.setdefault("first", seq)
        elif typ in ("method_return", "method_error", "error"):
            key = (j.get("destination"), j.get("reply_cookie"))
            if key in calls:
                keep = True
                cpath, cmember = calls[key]
                if cmember == "CreateTransaction" and typ == "method_return" and data:
                    p = data[0]
                    if isinstance(p, str):
                        txs.setdefault(p, {"signals": []})
                        if p not in order:
                            order.append(p)
                if typ != "method_return":
                    name = (j.get("error_name") or j.get("error-name") or j.get("errorName")
                            or "unknown")
                    t = txs.setdefault(cpath, {"signals": []})
                    t.setdefault("call_errors", []).append((cmember, name))
                elif cmember == "Cancel":
                    txs.setdefault(cpath, {"signals": []})["cancel_reply"] = "ok"
        elif typ == "signal" and iface == TX:
            keep = True
            t = txs.setdefault(path, {"signals": []})
            if path not in order:
                order.append(path)
            t["signals"].append((member, data))
            if isinstance(j.get("sender"), str):
                t.setdefault("owner", j["sender"])
            if member == "Package" and data and isinstance(data[0], int):
                t["last_info"] = data[0]
            elif member == "Finished":
                t.setdefault("finished_at", (seq, ts))
        elif (typ == "signal" and member == "NameOwnerChanged"
              and iface == "org.freedesktop.DBus" and len(data) >= 3 and data[0] == PK):
            keep = True
            owners.append((seq, "gained" if data[2] else "lost"))
        elif (typ == "signal" and member == "PropertiesChanged" and data
              and isinstance(data[0], str) and data[0].startswith(PK)):
            keep = True
            props = data[1] if len(data) > 1 and isinstance(data[1], dict) else {}
            if "Status" in props:
                t = txs.setdefault(path, {"signals": []})
                t.setdefault("status", []).append(plain(props["Status"]))
                t["last_status"] = plain(props["Status"])
            if "AllowCancel" in props:
                t = txs.setdefault(path, {"signals": []})
                v = plain(props["AllowCancel"])
                if isinstance(v, bool):
                    t.setdefault("allow", []).append(v)
                    t["last_allow"] = v
        if keep:
            kept.append(line)
    with open(kept_path, "w") as f:
        f.write("\n".join(kept) + ("\n" if kept else ""))
    out = ["pkx:bus:format=%s" % ("json" if n_json else "none"),
           "pkx:bus:messages=%d" % len(kept)]
    counts = {}
    errs = []
    for p in order:
        t = txs[p]
        # Transactions made before the monitor started show only their
        # end (Destroy); they are not counted.
        if "method" not in t:
            continue
        lab = label_of(t)
        counts[lab] = counts.get(lab, 0) + 1
        b = "pkx:bus:%s:" % lab
        if isinstance(t.get("flags"), int):
            out.append(b + "flags=%d" % t["flags"])
        for h in t.get("hints", []):
            out.append(b + "hint=" + safe(h))
        if t.get("cancel"):
            out.append(b + "cancel-called")
            cseq, cts, cst, cal, cinfo = t.get("cancel_at", (0, None, None, None, None))
            out.append(b + "status-at-cancel=%s" % (cst if isinstance(cst, int) else "none"))
            out.append(b + "allow-cancel-at-cancel=%s"
                       % ({True: "true", False: "false"}.get(cal, "none")))
            out.append(b + "info-at-cancel=%s" % (cinfo if isinstance(cinfo, int) else "none"))
            out.append(b + "cancel-reply=%s" % t.get("cancel_reply", "none"))
            fin = t.get("finished_at")
            if fin and fin[0] > cseq:
                if isinstance(fin[1], int) and isinstance(cts, int):
                    secs = (fin[1] - cts) / 1e6
                    for limit in (10, 60, 300):
                        if secs <= limit:
                            out.append(b + "cancel-to-finished<=%d" % limit)
                    if secs > 300:
                        out.append(b + "cancel-to-finished>300")
            else:
                out.append(b + "finished-after-cancel=no")
        for v in t.get("allow", []):
            out.append(b + "allow-cancel=%s" % ("true" if v else "false"))
        for m, name in t.get("call_errors", []):
            out.append(b + "call-error=%s=%s" % (safe(m), safe(name)))
        for s in t.get("status", []):
            if isinstance(s, int):
                out.append(b + "status=%d" % s)
        for member, data in t["signals"]:
            if WORD.fullmatch(member or ""):
                out.append(b + "signal=" + member)
            if member == "Package" and len(data) >= 2 and isinstance(data[0], int):
                parts = str(data[1]).split(";")
                if len(parts) >= 2:
                    out.append(b + "package=%s:%s:info=%d" % (safe(parts[0], 80),
                                                             safe(parts[1], 80), data[0]))
            elif member == "ErrorCode" and data and isinstance(data[0], int):
                out.append(b + "error-code=%d" % data[0])
                detail = data[1] if len(data) > 1 else ""
                errs.append("%s ErrorCode %d %s" % (lab, data[0],
                                                    "".join(c if c.isprintable() else "?"
                                                            for c in str(detail))[:400]))
            elif member == "Finished" and data and isinstance(data[0], int):
                out.append(b + "exit=%d" % data[0])
    for lab, n in sorted(counts.items()):
        out.append("pkx:bus:%s:count=%d" % (lab, n))
    # PackageKit's name on the bus: lost (the daemon exited) and gained.
    out.append("pkx:bus:owner:lost=%d" % sum(1 for _, k in owners if k == "lost"))
    out.append("pkx:bus:owner:gained=%d" % sum(1 for _, k in owners if k == "gained"))
    by_label = {}
    for p in order:
        t = txs[p]
        if "method" in t:
            by_label.setdefault(label_of(t), []).append(t)
    sims = [t for t in by_label.get("simulate", []) if t.get("finished_at")]
    applies = [t for t in by_label.get("apply", []) if t.get("first")]
    if sims and applies:
        s_end = sims[-1]["finished_at"][0]
        a_start = applies[0]["first"]
        lost = any(k == "lost" and s_end < q < a_start for q, k in owners)
        gained = any(k == "gained" and s_end < q < a_start for q, k in owners)
        out.append("pkx:bus:owner:lost-between-simulate-and-apply=%s" % ("yes" if lost else "no"))
        out.append("pkx:bus:owner:gained-between-simulate-and-apply=%s"
                   % ("yes" if gained else "no"))
        so, ao = sims[-1].get("owner"), applies[0].get("owner")
        if so and ao:
            out.append("pkx:bus:owner:apply-same-daemon-as-simulate=%s"
                       % ("yes" if so == ao else "no"))
    if applies:
        a = applies[0]
        a_end = (a.get("finished_at") or (None,))[0]
        lost = any(k == "lost" and q > a["first"] and (a_end is None or q < a_end)
                   for q, k in owners)
        out.append("pkx:bus:owner:lost-during-apply=%s" % ("yes" if lost else "no"))
    if "apply" not in counts:
        out.append("pkx:bus:apply:count=0")
    with open(errors_path, "w") as f:
        f.write("\n".join(errs) + ("\n" if errs else ""))
    seen = set()
    print("\n".join(x for x in out if not (x in seen or seen.add(x))))
    return 0


def ts_of(v):
    if not isinstance(v, str):
        return None
    try:
        return datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def word(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if v is None:
        return "none"
    if isinstance(v, str) and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", v):
        return v
    return "other"


def audit(path, skip):
    events = []
    try:
        with open(path, "rb") as f:
            lines = f.read(MAX_INPUT).decode("utf-8", "replace").splitlines()
    except OSError:
        lines = []
    for i, raw in enumerate(lines, 1):
        if i <= skip or not raw.strip():
            continue
        try:
            j = json.loads(raw)
        except ValueError:
            continue
        if isinstance(j, dict):
            d = j.get("data")
            events.append((j.get("event"), d if isinstance(d, dict) else {}, j.get("ts")))
    out = []
    results = [(i, d, ts) for i, (e, d, ts) in enumerate(events) if e == "package_apply_result"]
    out.append("pkx:apply-result:count=%d" % len(results))
    if results:
        i, d, ts = results[-1]
        for key, name in (("code", "code"), ("started", "started"), ("settled", "settled"),
                          ("cancel_asked", "cancel-asked"), ("packages_seen", "packages-seen"),
                          ("restart", "restart"), ("unit_scan", "unit-scan"),
                          ("unit_changes_total", "unit-changes-total")):
            out.append("pkx:apply:%s=%s" % (name, word(d.get(key))))
        for c in d.get("unit_changes") or []:
            if isinstance(c, dict):
                out.append("pkx:unit-change:%s:%s:%s" % (word(c.get("what")), word(c.get("change")),
                                                         safe(c.get("path"))))
        start = None
        for e, _, t in events[:i]:
            if e == "step_started":
                start = t
        a, b = ts_of(start), ts_of(ts)
        if a is None or b is None:
            out.append("pkx:apply:seconds=unknown")
        else:
            s = (b - a).total_seconds()
            # Every bound it is within, so a case can name the one it needs.
            for limit in (60, 300, 1800):
                if s <= limit:
                    out.append("pkx:apply:seconds<=%d" % limit)
            if s > 1800:
                out.append("pkx:apply:seconds>1800")
    unexpected = None
    for e, d, _ in events:
        if e == "state_changed":
            why = d.get("reason") or d.get("failure")
            m = "pkx:state-to:%s" % word(d.get("to"))
            out.append(m + (":" + word(why) if why else ""))
            if isinstance(d.get("unexpected_changes"), dict):
                unexpected = d["unexpected_changes"]
        elif e == "plan_refused":
            out.append("pkx:plan-refused:%s" % word(d.get("code")))
    if unexpected is not None:
        out.append("pkx:unexpected:total=%s" % word(unexpected.get("total")))
        for c in unexpected.get("changes") or []:
            if isinstance(c, dict):
                out.append("pkx:unexpected:%s" % ":".join(
                    word(c.get(k)) for k in ("name", "kind", "before", "after", "expected")))
                # The state the package manager left the package in when
                # it is not installed after the apply (after_state, one
                # of five closed words), or none when the entry has none.
                out.append("pkx:unexpected-state:%s=%s" % (word(c.get("name")),
                                                           word(c.get("after_state"))))
    else:
        out.append("pkx:unexpected:none")
    seen = set()
    print("\n".join(x for x in out if not (x in seen or seen.add(x))))
    return 0


# A line of the text of `pezate status <plan>` under "Unexpected package
# changes": two spaces, name, kind, before, "->", after, then optional
# " (left <state>)" and " (expected <version>)" (pezate-cli status.rs
# human_one_at).
STATUS_LINE = re.compile(r"  ([a-z0-9][a-z0-9+.-]*) ([a-z_]+) (\S+) -> (\S+)( \(left [^)]*\))?( \(expected [^)]*\))?")


def status(text_path, json_path):
    """The unexpected changes as `pezate status <plan>` shows them."""
    out = []
    try:
        with open(text_path, "rb") as f:
            text = f.read(MAX_INPUT).decode("utf-8", "replace")
    except OSError:
        text = None
    if text is None:
        out.append("pkx:status-text:none")
    else:
        for line in text.splitlines():
            m = STATUS_LINE.fullmatch(line)
            if not m:
                continue
            left = m.group(5)
            state = left[len(" (left "):-1] if left else None
            out.append("pkx:status-text:unexpected:%s:after=%s:left=%s" % (
                word(m.group(1)), "none" if m.group(4) == "-" else word(m.group(4)), word(state)))
    try:
        with open(json_path, "rb") as f:
            j = json.loads(f.read(MAX_INPUT).decode("utf-8", "replace"))
    except (OSError, ValueError):
        j = None
    u = j.get("unexpected_changes") if isinstance(j, dict) else None
    if not isinstance(j, dict):
        out.append("pkx:status-json:none")
    elif not isinstance(u, dict):
        out.append("pkx:status-json:unexpected=none")
    else:
        for c in u.get("changes") or []:
            if not isinstance(c, dict):
                continue
            # null and a missing key are told apart: the field is always
            # written, null when there is no state.
            def field(k):
                if k not in c:
                    return "missing"
                return "null" if c[k] is None else word(c[k])
            out.append("pkx:status-json:unexpected:%s:after=%s:after_state=%s" % (
                word(c.get("name")), field("after"), field("after_state")))
    print("\n".join(out))
    return 0


def main(argv):
    if len(argv) == 5 and argv[1] == "bus":
        return bus(argv[2], argv[3], argv[4])
    if len(argv) == 4 and argv[1] == "audit":
        return audit(argv[2], int(argv[3]))
    if len(argv) == 4 and argv[1] == "status":
        return status(argv[2], argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
