# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Helpers of lib/deb_tracker_real_guest.sh: one real fetch of the Debian
Security Tracker by pezate's fetcher on Debian 12 and 13, measured.

Runs inside the disposable test VM only, as root. Standard library only.
Everything read here (the fetched file, the fetcher's and the
collector's audit logs and journals, the status file, pezate status) is
untrusted data: only fixed markers, counts, sizes, hashes and refusal
codes are printed, never free text, and never any part of the tracker's
data. The tracker's file is read only to count its bytes and, in
`keys`, to count its keys by level (names only outside the
collector's allow lists, never a value), in `badver` to count the
fixed versions the collector cannot read, by shape (never a value), and
in `unfixscan` to look for those records' values, ids and package names
where they must not be (kept in memory, never printed).

Commands (markers on stdout, one per line):
  requests <fetch-audit> <from-line>
      "<tracker> <other>": the requests the fetch audit log shows from
      <from-line> on, for debian-tracker and for every other source (one per
      fetch_written, fetch_not_modified, fetch_older_copy, fetch_failed
      and fetch_files_written event).
  seed <state-or-dash> <out> <now> crates|first|rewind
      The fetch state with crates-io-osv held back (last attempt <now>,
      not before <now> + 20 h), so the run requests no other source; the
      other rows are kept. first: also the debian-tracker row cleared to
      a row with not_before one second ago (no first-spread delay, no
      validators). rewind: the debian-tracker row's last attempt moved
      7 hours back (past its 6-hour interval), not_before cleared.
  fetch <label> <fetch-audit> <from-line>
      The fetcher's run from its audit lines from <from-line> on.
  state <label> <state>
      The debian-tracker row of the fetch state.
  lm <state>
      The debian-tracker row's Last-Modified, or "-" (for cmpstate).
  cmpstate <label> <lm-before> <state-after>
      The row's Last-Modified after the run against <lm-before>.
  gz <label> <file> <sha256-or-dash>
      The fetched file: its size, the gzip magic, its uncompressed size
      (streamed, at most 512 MiB), whether the JSON starts with an object,
      and its SHA-256 against the fetcher's.
  record <label> <record> <host> <sha256-or-dash>
      The fetcher's record beside the file.
  said <label> <fetch-journal> <collect-journal>
      The fetcher's and the collector's stdout lines for the source.
  status <label> <collect-status.json>
  statustext <label> <pezate-status.txt> <collect-status.json>
  caudit <label> <collect-audit> <from-line>
  feed <label> <feed.json> <sha256-or-dash>
  net <label> <nft.json> <addr>
  outscan <out-dir> <sha256-or-dash>
  keys <file>
      The keys of the fetched file outside the collector's allow lists
      (keys:issue:*, keys:release:*: the name when it is [a-z_]{1,32},
      at most 16 per level, the objects that carry it and the types
      seen; other names counted only), and at the levels where the keys
      are data (keys:top:* package names, keys:package:* issue names,
      keys:releases:* release names) only counts of the keys with and
      without the shape the collector wants. Never a value or a
      package, issue or release name. keys:skippable is the number the
      collector should count as skipped (package members that are no
      issue name, issue and release keys outside its lists).
  skipcheck <keys-marks> <caudit-marks> <status-marks> <said-marks> <feed>
      The collector's skipped_keys (audit line, status file, stdout)
      against keys:skippable, and no skipped name in the feed.
  badver <file>
      The release records of the fetched file and, among the resolved
      ones, the fixed_version values (other than "0") the collector
      cannot read (it reads those records as not fixed and counts them
      in unreadable_fixed), per category of BADVER_ORDER
      (badver:<category>=<n>), with how many of them Debian Policy
      5.6.12 allows (badver:<category>:policy-valid=<n>). Counts only.
  unfixcheck <caudit-marks> <status-marks> <said-marks> <badver-marks>
      The collector's unreadable_fixed in its audit line (above 0), the
      same number in the status file and its stdout, and badver's count
      beside it (unfix:file-vs-audit, recorded).
  unfixscan <file> <feed> <collect-status.json> <collect-audit> <out-dir>
      Those records' (release, package, id) in no feed record, and their
      values, ids and package names in neither the status file, the
      collector's audit log nor the results (end:unfix:*, counts).
"""

import calendar
import gzip
import hashlib
import json
import os
import re
import sys
import time

SOURCE = "debian-tracker"
CRATES = "crates-io-osv"
TRACKER_PATH = "/tracker/data/json"
CODE = re.compile(r"[a-z0-9_]{1,64}")
HEX64 = re.compile(r"[0-9a-f]{64}")
TS = "%Y-%m-%dT%H:%M:%SZ"
MAX_SMALL = 8 * 1024 * 1024
MAX_FEED = 256 * 1024 * 1024
MAX_UNZIP = 512 * 1024 * 1024
REQUEST_EVENTS = ("fetch_written", "fetch_not_modified", "fetch_older_copy",
                  "fetch_failed", "fetch_files_written")
REWIND = 7 * 3600
HOLD = 20 * 3600

NOT_FIXED = ("issues the Debian tracker lists with no fixed version for this release; "
             "they are not in any plan")
OFF_LINE = ("the Debian Security Tracker source is turned off (pezate-fetch --debian-tracker off): "
            "pezate has no vulnerability data from it, which does not mean that nothing is vulnerable")
NO_FIXED = ("the Debian tracker lists no fixed version for this release: no plan can be made "
            "from it, which does not mean that nothing is vulnerable")
CREDIT = "data: Debian Security Tracker (https://security-tracker.debian.org/tracker/)"
COUNT_KEYS = ("not_fixed", "no_dsa", "postponed", "ignored", "undetermined", "not_affected", "temp")


RECORD_SCHEMA = "pezate-fetch-record/1"


def safe(v):
    s = str(v)
    return s if re.fullmatch(r"[A-Za-z0-9._:+~=-]{1,128}", s) else "bad"


def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"


def hexsha(v):
    if not isinstance(v, str):
        return None
    v = v[7:] if v.startswith("sha256:") else v
    return v if HEX64.fullmatch(v) else None


def read(path, cap=MAX_SMALL):
    with open(path, "rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise ValueError("too large")
    return data


def lines(path):
    try:
        return read(path).decode("utf-8", "replace").splitlines()
    except (OSError, ValueError):
        return []


def events(path, start=1):
    out = []
    n = 0
    for raw in lines(path):
        n += 1
        if n < int(start) or not raw.strip():
            continue
        try:
            j = json.loads(raw)
        except ValueError:
            out.append({"event": "unreadable", "data": {}})
            continue
        if isinstance(j, dict):
            d = j.get("data")
            j["data"] = d if isinstance(d, dict) else {}
            out.append(j)
    return out


def epoch(ts):
    try:
        return calendar.timegm(time.strptime(ts, TS))
    except (TypeError, ValueError):
        return None


def cmd_requests(audit, start):
    trk = other = 0
    for j in events(audit, start):
        if j.get("event") in REQUEST_EVENTS:
            if j["data"].get("source") == SOURCE:
                trk += 1
            else:
                other += 1
    print("%d %d" % (trk, other))


def cmd_seed(src, out, now, mode):
    now = int(now)
    state = {"schema": "pezate-fetch-state/1", "sources": {}}
    if src != "-" and os.path.isfile(src):
        old = json.loads(read(src).decode("utf-8"))
        if isinstance(old, dict) and old.get("schema") == state["schema"] \
                and isinstance(old.get("sources"), dict):
            state = old
    rows = state["sources"]
    rows[CRATES] = {
        "last_attempt": now, "last_success": None, "etag": None, "last_modified": None,
        "failures": 0, "last_failure": None, "not_before": now + HOLD,
    }
    if mode == "first":
        rows[SOURCE] = {
            "last_attempt": None, "last_success": None, "etag": None, "last_modified": None,
            "failures": 0, "last_failure": None, "not_before": now - 1,
        }
    elif mode == "rewind":
        row = rows.get(SOURCE)
        la = row.get("last_attempt") if isinstance(row, dict) else None
        if not isinstance(la, int):
            print("seed:no-last-attempt")
            return 1
        row["last_attempt"] = la - REWIND
        row["not_before"] = None
    elif mode != "crates":
        return 2
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(json.dumps(state, separators=(",", ":")).encode("ascii") + b"\n")
    os.replace(tmp, out)
    print("seed:%s" % mode)
    print("seed:sources=%d" % len(rows))
    return 0


def cmd_fetch(label, audit, start):
    p = label + ":"
    ev = events(audit, start)
    out = []
    if not ev:
        out.append(p + "audit=none")
    started = [j for j in ev if j.get("event") == "fetch_started"]
    out.append(p + "runs=%d" % len(started))
    if started:
        srcs = started[0]["data"].get("sources")
        srcs = srcs if isinstance(srcs, list) else []
        out.append(p + "started:tracker=" + ("listed" if SOURCE in srcs else "not-listed"))
        d = started[0]["data"].get("delay_secs")
        if isinstance(d, int):
            out.append(p + "started:delay-secs=%d" % d)
    req = 0
    other_req = 0
    result = []
    for j in ev:
        e = j.get("event")
        d = j["data"]
        src = d.get("source")
        if e in REQUEST_EVENTS:
            if src == SOURCE:
                req += 1
            else:
                other_req += 1
        if src != SOURCE:
            if e == "fetch_skipped_interval":
                out.append(p + "other-skipped=" + code(str(src).replace("-", "_")) + ":" + code(d.get("reason")))
            continue
        if e == "fetch_skipped_interval":
            r = code(d.get("reason"))
            result.append("skipped:" + r)
            nx = epoch(d.get("next"))
            at = epoch(j.get("ts"))
            if nx is not None and at is not None:
                out.append(p + "skipped:wait-secs=%d" % (nx - at))
        elif e == "fetch_written":
            result.append("written")
            out.append(p + "http=200")
            b = d.get("bytes")
            if isinstance(b, int):
                out.append(p + "bytes=%d" % b)
            s = hexsha(d.get("sha256"))
            out.append(p + "sha256=" + (s if s else "bad"))
            out.append(p + "file=" + safe(d.get("file")))
        elif e == "fetch_not_modified":
            result.append("not-modified")
            out.append(p + "http=304")
        elif e == "fetch_older_copy":
            result.append("older-copy")
            out.append(p + "http=200")
        elif e == "fetch_failed":
            c = code(d.get("code"))
            result.append("failed:" + c)
            m = re.fullmatch(r"fetch_http_([0-9]{3})", c)
            if m:
                out.append(p + "http=" + m.group(1))
        elif e == "fetch_source_off":
            out.append(p + "source-off-logged")
        elif e == "fetch_upstream_old":
            h = d.get("age_hours")
            out.append(p + "upstream-old" + ("=%d" % h if isinstance(h, int) else ""))
        elif e == "fetch_interval_raised":
            out.append(p + "interval-raised")
    if not result:
        result.append("none")
    for r in result:
        out.append(p + "tracker=" + r)
    out.append(p + "tracker-requests=%d" % req)
    out.append(p + "other-requests=%d" % other_req)
    print("\n".join(dict.fromkeys(out)))


def row_of(path):
    try:
        doc = json.loads(read(path).decode("utf-8"))
        r = doc["sources"].get(SOURCE)
        return r if isinstance(r, dict) else None
    except Exception:
        return None


def cmd_state(label, path):
    p = label + ":state:"
    r = row_of(path)
    if r is None:
        print(p + "row=absent")
        return
    out = [p + "row=present"]
    for k in ("last_attempt", "last_success", "not_before"):
        out.append(p + k + "=" + ("set" if isinstance(r.get(k), int) else "null"))
    for k in ("etag", "last_modified"):
        out.append(p + k + "=" + ("present" if isinstance(r.get(k), str) else "absent"))
    f = r.get("failures")
    out.append(p + "failures=" + (str(f) if isinstance(f, int) else "bad"))
    lf = r.get("last_failure")
    out.append(p + "last_failure=" + (code(lf) if lf is not None else "null"))
    out.append(p + "off=" + ("true" if r.get("off") is True else "false"))
    print("\n".join(out))


def cmd_lm(path):
    r = row_of(path)
    v = r.get("last_modified") if r else None
    print(v if isinstance(v, str) and re.fullmatch(r"[ -~]{1,64}", v) else "-")


def http_date(v):
    try:
        return calendar.timegm(time.strptime(v, "%a, %d %b %Y %H:%M:%S GMT"))
    except (TypeError, ValueError):
        return None


def cmd_cmpstate(label, before, after):
    p = label + ":last-modified="
    r = row_of(after)
    a = http_date(r.get("last_modified")) if r else None
    b = http_date(before)
    if a is None or b is None:
        print(p + "missing")
    elif a == b:
        print(p + "same")
    elif a > b:
        print(p + "newer")
    else:
        print(p + "older")


def cmd_gz(label, path, want):
    p = label + ":gz:"
    try:
        st = os.stat(path)
    except OSError:
        print(p + "file=absent")
        return
    out = [p + "file=present", p + "bytes=%d" % st.st_size]
    h = hashlib.sha256()
    with open(path, "rb") as f:
        head = f.read(2)
        h.update(head)
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    out.append(p + "magic=" + ("ok" if head == b"\x1f\x8b" else "bad"))
    w = hexsha(want) if want != "-" else None
    if w:
        out.append(p + "sha256=" + ("matches" if h.hexdigest() == w else "differs"))
    n = 0
    first = b""
    try:
        with gzip.open(path, "rb") as g:
            while True:
                b = g.read(1 << 20)
                if not b:
                    break
                if not first:
                    first = b.lstrip()[:1]
                n += len(b)
                if n > MAX_UNZIP:
                    out.append(p + "uncompressed=over-512MiB")
                    break
        if n <= MAX_UNZIP:
            out.append(p + "uncompressed=%d" % n)
            out.append(p + "read=ok")
            if st.st_size:
                out.append(p + "ratio-x10=%d" % (n * 10 // st.st_size))
    except (OSError, EOFError, gzip.BadGzipFile):
        out.append(p + "read=error")
    out.append(p + "json-start=" + ("object" if first == b"{" else "other"))
    print("\n".join(out))


def cmd_record(label, path, host, want):
    p = label + ":record:"
    try:
        doc = json.loads(read(path).decode("utf-8"))
    except Exception:
        print(p + "unreadable")
        return
    # safe() refuses "/", which the record's schema name has.
    schema = doc.get("schema")
    out = [p + "present", p + "schema=" + (RECORD_SCHEMA if schema == RECORD_SCHEMA else safe(schema))]
    out.append(p + "source=" + safe(doc.get("source")))
    out.append(p + "url=" + ("product" if doc.get("url") == "https://" + host + TRACKER_PATH else "other"))
    b = doc.get("bytes")
    out.append(p + "bytes=" + (str(b) if isinstance(b, int) else "bad"))
    w = hexsha(want) if want != "-" else None
    if w:
        out.append(p + "sha256=" + ("matches" if hexsha(doc.get("sha256")) == w else "differs"))
    print("\n".join(out))


def count_of(m, i):
    return int(m.group(i))


COUNTS_RE = re.compile(
    r"(\d+) " + re.escape(NOT_FIXED) + r" \(not_fixed=(\d+) no_dsa=(\d+) postponed=(\d+) "
    r"ignored=(\d+) undetermined=(\d+); not_affected=(\d+) temp=(\d+)\)")


def cmd_said(label, fetch_j, collect_j):
    p = label + ":said:"
    out = []
    for ln in lines(fetch_j):
        m = re.fullmatch(r"debian-tracker: (\d+) bytes written \(sha256:[0-9a-f]{64}\)", ln)
        if m:
            out.append(p + "fetch-written=" + m.group(1))
        if ln == "debian-tracker: not modified":
            out.append(p + "fetch-not-modified")
        if ln == "debian-tracker: not due":
            out.append(p + "fetch-not-due")
        m = re.fullmatch(r"pezate-fetch: debian-tracker: ([a-z0-9_]+)", ln)
        if m:
            out.append(p + "fetch-failed=" + code(m.group(1)))
    for ln in lines(collect_j):
        m = re.fullmatch(r"debian-tracker: (\d+) records written \(sha256:[0-9a-f]{64}\)", ln)
        if m:
            out.append(p + "collect-written=" + m.group(1))
        m = re.fullmatch(r"debian-tracker: refused: ([a-z0-9_]+)", ln)
        if m:
            out.append(p + "collect-refused=" + code(m.group(1)))
        m = re.fullmatch(r"debian-tracker: (\d+) keys not known were skipped", ln)
        if m:
            out.append(p + "collect-skipped=" + m.group(1))
        m = re.fullmatch(r"debian-tracker: (\d+) fixed versions not readable were read as not fixed", ln)
        if m:
            out.append(p + "collect-unreadable-fixed=" + m.group(1))
        m = COUNTS_RE.fullmatch(ln[len("debian-tracker: "):]) if ln.startswith("debian-tracker: ") else None
        if m:
            out.append(p + "collect-counts")
            out.append(p + "collect-counts:open=%d" % count_of(m, 1))
    print("\n".join(dict.fromkeys(out)))


def status_entry(path):
    try:
        doc = json.loads(read(path).decode("utf-8"))
        srcs = [s for s in doc.get("sources") or [] if isinstance(s, dict)]
    except Exception:
        return None, False
    ent = [s for s in srcs if s.get("source") == SOURCE]
    return (ent[0] if ent else None), True


def cmd_status(label, path):
    p = label + ":status:"
    e, ok = status_entry(path)
    if not ok:
        print(p + "unreadable")
        return
    if e is None:
        print(p + "entry=absent")
        return
    out = [p + "entry=present", p + "last_result=" + code(e.get("last_result"))]
    r = e.get("records")
    out.append(p + "records=" + (str(r) if isinstance(r, int) else "null"))
    if isinstance(r, int) and r > 0:
        out.append(p + "records-positive")
    out.append(p + "last_success=" + ("set" if isinstance(e.get("last_success"), str) else "null"))
    np = e.get("newest_published")
    out.append(p + "newest_published=" + ("set" if isinstance(np, str) else "null"))
    c = e.get("debian_counts")
    if isinstance(c, dict):
        out.append(p + "counts=present")
        sk = c.get("skipped_keys")
        out.append(p + "skipped_keys-field=" + ("absent" if sk is None else "present"))
        out.append(p + "skipped_keys=" + (str(sk) if isinstance(sk, int) else "0" if sk is None else "bad"))
        uf = c.get("unreadable_fixed")
        out.append(p + "unreadable_fixed-field=" + ("absent" if uf is None else "present"))
        out.append(p + "unreadable_fixed=" + (str(uf) if isinstance(uf, int) else "0" if uf is None else "bad"))
        for k in sorted(c):
            if CODE.fullmatch(k) and isinstance(c[k], int):
                out.append(p + "counts:%s=%d" % (k, c[k]))
    else:
        out.append(p + "counts=absent")
    print("\n".join(out))


def cmd_statustext(label, path, status_json):
    p = label + ":status-text:"
    ls = lines(path)
    out = []
    e, _ = status_entry(status_json)
    c = e.get("debian_counts") if isinstance(e, dict) else None
    for i, ln in enumerate(ls):
        m = re.match(r"  debian-tracker  last_success=.*  result=([a-z0-9_]+)  records=([0-9-]+)", ln)
        if not m:
            continue
        out.append(p + "line=present")
        out.append(p + "result=" + code(m.group(1)))
        out.append(p + "records=" + safe(m.group(2)))
        under = []
        for nx in ls[i + 1:]:
            if not nx.startswith("    "):
                break
            under.append(nx[4:])
        out.append(p + ("credit-line" if CREDIT in under else "credit-line=absent"))
        out.append(p + ("off-line" if OFF_LINE in under else "off-line=absent"))
        out.append(p + ("no-fixed-line" if NO_FIXED in under else "no-fixed-line=absent"))
        cl = [COUNTS_RE.fullmatch(u) for u in under]
        cl = [x for x in cl if x]
        if not cl:
            out.append(p + "counts-line=absent")
        elif isinstance(c, dict) and all(
                isinstance(c.get(k), int) and c[k] == count_of(cl[0], n + 2)
                for n, k in enumerate(COUNT_KEYS)):
            out.append(p + "counts-line=matches-status-file")
            out.append(p + "counts-line:open=%d" % count_of(cl[0], 1))
        else:
            out.append(p + "counts-line=differs")
        break
    else:
        out.append(p + "line=absent")
    # Anywhere in the text: a line that says "no vulnerabilities" or
    # "nothing is vulnerable" in a way other than the two fixed notices.
    odd = 0
    for ln in ls:
        s = ln.strip()
        if s in (OFF_LINE, NO_FIXED):
            continue
        low = s.lower()
        if "no vulnerabilit" in low or "nothing is vulnerable" in low or "not vulnerable" in low:
            odd += 1
    out.append(p + "other-no-vuln-lines=%d" % odd)
    print("\n".join(out))


def cmd_caudit(label, path, start):
    p = label + ":caudit:"
    out = []
    for j in events(path, start):
        ev = j.get("event")
        d = j["data"]
        if ev == "unreadable":
            out.append(p + "unreadable-line")
            continue
        if d.get("source") != SOURCE:
            continue
        if ev == "source_read":
            out.append(p + "source_read")
            for k in ("records", "packages") + COUNT_KEYS:
                if isinstance(d.get(k), int):
                    out.append(p + "source_read:%s=%d" % (k, d[k]))
            out.append(p + "source_read:published=" + ("set" if isinstance(d.get("published"), str) else "null"))
            sk = d.get("skipped_keys")
            out.append(p + "source_read:skipped_keys=" + (str(sk) if isinstance(sk, int) else "absent" if sk is None else "bad"))
            uf = d.get("unreadable_fixed")
            out.append(p + "source_read:unreadable_fixed="
                       + (str(uf) if isinstance(uf, int) else "absent" if uf is None else "bad"))
            nm = d.get("skipped_key_names")
            if not isinstance(nm, list):
                out.append(p + "source_read:skipped_key_names=" + ("absent" if nm is None else "bad"))
            else:
                ok = (len(nm) <= MAX_NAMES and all(isinstance(n, str) and KEY_NAME.fullmatch(n) for n in nm)
                      and nm == sorted(set(nm)))
                out.append(p + "source_read:skipped_key_names=" + ("shape-ok" if ok else "bad"))
                out.append(p + "source_read:skipped_key_names:count=%d" % len(nm))
                if ok:
                    for n in nm:
                        out.append(p + "source_read:skipped_key_name=" + n)
        elif ev == "source_refused":
            out.append(p + "source_refused=" + code(d.get("code")))
        elif ev == "feed_written":
            r = d.get("records")
            out.append(p + "feed_written=" + (str(r) if isinstance(r, int) else "bad"))
        elif ev in ("source_stale", "release_refused"):
            out.append(p + ev + "=" + code(d.get("code")))
    if not out:
        out.append(p + "none")
    print("\n".join(dict.fromkeys(out)))


# The collector's allow lists and name shapes (crates/pezated-collect
# src/debian.rs ISSUE_KEYS and RELEASE_KEYS; pezate-pkgver deb.rs
# check_name; pezate-plan-model is_cve and fields.rs is_release).
ISSUE_KEYS = ("debianbug", "description", "releases", "scope")
RELEASE_KEYS = ("fixed_version", "next_point_update", "nodsa", "nodsa_reason", "repositories",
                "status", "urgency")
PKG_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
TEMP_ID = re.compile(r"TEMP-[A-Za-z0-9-]+")
RELEASE_NAME = re.compile(r"[a-z][a-z0-9]{0,31}")
# An unknown key's name is printed only in this shape, and at most
# MAX_NAMES names per level; the rest are counted only.
KEY_NAME = re.compile(r"[a-z_]{1,32}")
MAX_NAMES = 16
WS = re.compile(r"[ \t\n\r]*")


def jtype(v):
    if isinstance(v, dict):
        return "object"
    if isinstance(v, list):
        return "array"
    if isinstance(v, str):
        return "string"
    if isinstance(v, bool):
        return "bool"
    if v is None:
        return "null"
    return "number"


class Level:
    """The keys outside one level's allow list: per name, the objects
    that carry it and the types seen. Names are never printed here."""

    def __init__(self, allowed):
        self.allowed = allowed
        self.objects = 0
        self.with_unknown = 0
        self.names = {}

    def see(self, m):
        self.objects += 1
        extra = [k for k in m if k not in self.allowed]
        if extra:
            self.with_unknown += 1
        for k in extra:
            t = self.names.setdefault(k, {})
            ty = jtype(m[k])
            t[ty] = t.get(ty, 0) + 1

    def uses(self):
        return sum(sum(t.values()) for t in self.names.values())

    def marks(self, p):
        out = [p + "objects=%d" % self.objects, p + "objects-with-unknown=%d" % self.with_unknown,
               p + "unknown-names=%d" % len(self.names)]
        good = [(k, t) for k, t in self.names.items() if KEY_NAME.fullmatch(k)]
        odd = [t for k, t in self.names.items() if not KEY_NAME.fullmatch(k)]
        good.sort(key=lambda kt: (-sum(kt[1].values()), kt[0]))
        for k, t in good[:MAX_NAMES]:
            out.append(p + "%s=%d" % (k, sum(t.values())))
            for ty in sorted(t):
                out.append(p + "%s:type-%s=%d" % (k, ty, t[ty]))
        rest = good[MAX_NAMES:]
        if rest:
            out.append(p + "over-cap-names=%d" % len(rest))
            out.append(p + "over-cap-uses=%d" % sum(sum(t.values()) for _, t in rest))
        if odd:
            out.append(p + "odd-names=%d" % len(odd))
            out.append(p + "odd-uses=%d" % sum(sum(t.values()) for t in odd))
        return out


def cmd_keys(path):
    """keys <file>: the tracker file's keys outside the collector's
    allow lists, by level (issue, release), and at the levels where the
    keys are data (top: package names; package: issue names; releases:
    release names) only whether each has the shape the collector wants.
    Only counts, types and allow-list-outside names of the KEY_NAME
    shape are printed; never a value, a package, an issue or a release
    name."""
    p = "keys:"
    if not os.path.isfile(path):
        print(p + "file=absent")
        return
    print(p + "file=present")
    try:
        with gzip.open(path, "rb") as g:
            raw = g.read(MAX_UNZIP + 1)
        if len(raw) > MAX_UNZIP:
            print(p + "read=over-512MiB")
            return
        text = raw.decode("utf-8")
        del raw
    except (OSError, EOFError, gzip.BadGzipFile, UnicodeDecodeError):
        print(p + "read=error")
        return
    dec = json.JSONDecoder()
    top = {"members": 0, "shape-ok": 0, "shape-bad": 0, "value-not-object": 0, "duplicate": 0}
    pkg = {"objects": 0, "members": 0, "shape-cve": 0, "shape-temp": 0, "shape-bad": 0,
           "other-member": 0, "value-not-object": 0}
    rels = {"missing": 0, "not-object": 0, "objects": 0, "members": 0, "shape-ok": 0,
            "shape-bad": 0, "value-not-object": 0}
    issue_l = Level(ISSUE_KEYS)
    release_l = Level(RELEASE_KEYS)
    seen = set()
    try:
        i = WS.match(text, 0).end()
        if text[i:i + 1] != "{":
            print(p + "read=not-object")
            return
        i = WS.match(text, i + 1).end()
        if text[i:i + 1] == "}":
            i += 1
        else:
            while True:
                if text[i:i + 1] != '"':
                    raise ValueError("key")
                name, i = dec.raw_decode(text, i)
                i = WS.match(text, i).end()
                if text[i:i + 1] != ":":
                    raise ValueError("colon")
                i = WS.match(text, i + 1).end()
                v, i = dec.raw_decode(text, i)
                top["members"] += 1
                if name in seen:
                    top["duplicate"] += 1
                seen.add(name)
                top["shape-ok" if PKG_NAME.fullmatch(name) else "shape-bad"] += 1
                if not isinstance(v, dict):
                    top["value-not-object"] += 1
                else:
                    pkg["objects"] += 1
                    for iname, iv in v.items():
                        pkg["members"] += 1
                        if len(iname) <= 32 and CVE_ID.fullmatch(iname):
                            pkg["shape-cve"] += 1
                        elif len(iname) <= 64 and TEMP_ID.fullmatch(iname):
                            pkg["shape-temp"] += 1
                        else:
                            pkg["shape-bad"] += 1
                            if not iname.startswith(("CVE-", "TEMP-")):
                                # The collector skips such a member with
                                # its value: nothing below it is counted.
                                pkg["other-member"] += 1
                                continue
                        if not isinstance(iv, dict):
                            pkg["value-not-object"] += 1
                            continue
                        issue_l.see(iv)
                        r = iv.get("releases")
                        if r is None:
                            rels["missing"] += 1
                            continue
                        if not isinstance(r, dict):
                            rels["not-object"] += 1
                            continue
                        rels["objects"] += 1
                        for rname, rv in r.items():
                            rels["members"] += 1
                            rels["shape-ok" if RELEASE_NAME.fullmatch(rname) else "shape-bad"] += 1
                            if not isinstance(rv, dict):
                                rels["value-not-object"] += 1
                                continue
                            release_l.see(rv)
                i = WS.match(text, i).end()
                c = text[i:i + 1]
                i = WS.match(text, i + 1).end()
                if c == "}":
                    break
                if c != ",":
                    raise ValueError("separator")
        if WS.match(text, i).end() != len(text):
            raise ValueError("trailing")
    except (ValueError, RecursionError):
        print(p + "read=bad-json")
        return
    out = [p + "read=ok"]
    out += [p + "top:" + k + "=%d" % n for k, n in top.items()]
    out += [p + "package:" + k + "=%d" % n for k, n in pkg.items()]
    out += issue_l.marks(p + "issue:")
    out += [p + "releases:" + k + "=%d" % n for k, n in rels.items()]
    out += release_l.marks(p + "release:")
    # What the collector should count as skipped (its skipped_keys):
    # package members that are no issue name, and the issue and release
    # keys outside its allow lists.
    out.append(p + "skippable=%d" % (pkg["other-member"] + issue_l.uses() + release_l.uses()))
    print("\n".join(out))


# badver: which fixed_version values the collector refuses with
# bad_version. The collector's rule (crates/pezated-collect src/debian.rs
# fn entry): a release record whose status is "resolved" and whose
# fixed_version is a string other than "0" must pass
# pezate_pkgver::compare(Format::Deb, f, f), that is pezate-pkgver
# src/deb.rs fn parse (with lib.rs check_len, MAX_VERSION_LEN 256).
# pezate_accepts mirrors that code step by step, on the UTF-8 bytes.
MAX_VERSION_LEN = 256
U32_MAX = 4294967295
# Each refused value goes in the first category of this order that fits
# it ("other" when none does).
BADVER_ORDER = ("empty", "too_long", "whitespace", "special_marker", "has_colon_epoch_bad",
                "upstream_empty", "starts_non_digit", "revision_empty", "has_disallowed_char",
                "other")
UP_OK = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.+~")


def pezate_accepts(s):
    """Whether pezate-pkgver's deb::parse accepts s (bytes of UTF-8)."""
    b = s.encode("utf-8")
    # check_len: empty, then over MAX_VERSION_LEN bytes.
    if not b or len(b) > MAX_VERSION_LEN:
        return False
    # The epoch ends at the first colon: non-empty ASCII digits that fit
    # in a u32.
    i = b.find(b":")
    if i >= 0:
        e = b[:i]
        if not e or not all(0x30 <= c <= 0x39 for c in e) or int(e) > U32_MAX:
            return False
        rest, has_epoch = b[i + 1:], True
    else:
        rest, has_epoch = b, False
    # The revision starts after the last hyphen.
    j = rest.rfind(b"-")
    if j >= 0:
        up, rev, has_rev = rest[:j], rest[j + 1:], True
    else:
        up, rev, has_rev = rest, b"", False
    if not up:
        return False
    if not 0x30 <= up[0] <= 0x39:
        return False
    if has_rev and not rev:
        return False
    for c in up:
        if not (c in UP_OK or (c == 0x2D and has_rev) or (c == 0x3A and has_epoch)):
            return False
    return all(c in UP_OK for c in rev)


def badver_category(s):
    """The category of a value pezate refuses, in BADVER_ORDER."""
    b = s.encode("utf-8")
    if not b:
        return "empty"
    if len(b) > MAX_VERSION_LEN:
        return "too_long"
    if any(ch.isspace() for ch in s):
        return "whitespace"
    if s.startswith("<") or (s.isascii() and s.isalpha()):
        return "special_marker"
    i = b.find(b":")
    if i >= 0:
        e = b[:i]
        if not e or not all(0x30 <= c <= 0x39 for c in e) or int(e) > U32_MAX:
            return "has_colon_epoch_bad"
        rest = b[i + 1:]
    else:
        rest = b
    j = rest.rfind(b"-")
    up = rest[:j] if j >= 0 else rest
    if not up:
        return "upstream_empty"
    if not 0x30 <= up[0] <= 0x39:
        return "starts_non_digit"
    if j >= 0 and j == len(rest) - 1:
        return "revision_empty"
    return "has_disallowed_char"


# Implements Debian Policy 5.6.12 (the version field) from its wording,
# not from any tool's source: [epoch:]upstream_version[-debian_revision];
# the epoch is a single unsigned integer (digits) and, when absent, no
# colon is allowed; upstream_version starts with a digit and holds only
# alphanumerics and . + ~, plus - when there is a debian_revision and :
# when there is an epoch; debian_revision (after the last hyphen) holds
# only alphanumerics and + . ~. No length limit.
POLICY_EPOCH = re.compile(r"[0-9]+", re.ASCII)
POLICY_REV = re.compile(r"[A-Za-z0-9+.~]+", re.ASCII)


def policy_valid(s):
    if ":" in s:
        epoch, rest = s.split(":", 1)
        if not POLICY_EPOCH.fullmatch(epoch):
            return False
        extra = ":"
    else:
        rest, extra = s, ""
    if "-" in rest:
        up, rev = rest.rsplit("-", 1)
        if not POLICY_REV.fullmatch(rev):
            return False
        extra += "-"
    else:
        up = rest
    return re.fullmatch(r"[0-9][A-Za-z0-9.+~" + re.escape(extra) + r"]*", up, re.ASCII) is not None


class NotObject(ValueError):
    pass


def gz_text(path, p):
    """The tracker file's JSON text, or None after a <p>read= marker."""
    try:
        with gzip.open(path, "rb") as g:
            raw = g.read(MAX_UNZIP + 1)
        if len(raw) > MAX_UNZIP:
            print(p + "read=over-512MiB")
            return None
        return raw.decode("utf-8")
    except (OSError, EOFError, gzip.BadGzipFile, UnicodeDecodeError):
        print(p + "read=error")
        return None


def walk_releases(text):
    """(package, issue, release, value) of every release member under an
    issue member (CVE- or TEMP-, an object) of every package object, one
    package decoded at a time. Members that are no issue name are
    skipped with their value, as the collector skips them. Raises
    NotObject or ValueError on a text that is not one JSON object."""
    dec = json.JSONDecoder()
    i = WS.match(text, 0).end()
    if text[i:i + 1] != "{":
        raise NotObject("not-object")
    i = WS.match(text, i + 1).end()
    if text[i:i + 1] == "}":
        i += 1
    else:
        while True:
            if text[i:i + 1] != '"':
                raise ValueError("key")
            pkg, i = dec.raw_decode(text, i)
            i = WS.match(text, i).end()
            if text[i:i + 1] != ":":
                raise ValueError("colon")
            i = WS.match(text, i + 1).end()
            v, i = dec.raw_decode(text, i)
            if isinstance(v, dict):
                for iname, iv in v.items():
                    if not iname.startswith(("CVE-", "TEMP-")) or not isinstance(iv, dict):
                        continue
                    r = iv.get("releases")
                    if not isinstance(r, dict):
                        continue
                    for rname, rv in r.items():
                        yield pkg, iname, rname, rv
            i = WS.match(text, i).end()
            c = text[i:i + 1]
            i = WS.match(text, i + 1).end()
            if c == "}":
                break
            if c != ",":
                raise ValueError("separator")
    if WS.match(text, i).end() != len(text):
        raise ValueError("trailing")


def is_unreadable_fixed(rv):
    """A resolved release record whose fixed version (a string other
    than "0") pezate-pkgver's deb::parse refuses: the collector reads it
    as not fixed and counts it in unreadable_fixed."""
    f = rv.get("fixed_version")
    return (rv.get("status") == "resolved" and isinstance(f, str) and f != "0"
            and not pezate_accepts(f))


def cmd_badver(path):
    """badver <file>: the release records the collector reads, and per
    category of BADVER_ORDER the fixed_version values it cannot read
    and reads as not fixed (and how many of them Debian Policy 5.6.12
    allows).
    Counts only; never a value, a package, an issue or a release name."""
    p = "badver:"
    if not os.path.isfile(path):
        print(p + "file=absent")
        return
    print(p + "file=present")
    text = gz_text(path, p)
    if text is None:
        return
    n = {"release-records": 0, "release-not-object": 0, "resolved": 0, "fixed-missing": 0,
         "fixed-not-string": 0, "fixed-zero": 0, "checked": 0, "accepted": 0, "rejected": 0,
         "accepted:policy-invalid": 0, "rejected:policy-valid": 0,
         "unchecked-fixed": 0, "unchecked-fixed:rejected": 0}
    cat = dict((c, 0) for c in BADVER_ORDER)
    cat_pv = dict((c, 0) for c in BADVER_ORDER)

    def release(rv):
        n["release-records"] += 1
        f = rv.get("fixed_version")
        if rv.get("status") != "resolved":
            if isinstance(f, str):
                n["unchecked-fixed"] += 1
                if f != "0" and not pezate_accepts(f):
                    n["unchecked-fixed:rejected"] += 1
            return
        n["resolved"] += 1
        if f is None:
            n["fixed-missing"] += 1
            return
        if not isinstance(f, str):
            n["fixed-not-string"] += 1
            return
        if f == "0":
            n["fixed-zero"] += 1
            return
        n["checked"] += 1
        pv = policy_valid(f)
        if pezate_accepts(f):
            n["accepted"] += 1
            if not pv:
                n["accepted:policy-invalid"] += 1
            return
        n["rejected"] += 1
        c = badver_category(f)
        cat[c] += 1
        if pv:
            cat_pv[c] += 1
            n["rejected:policy-valid"] += 1

    try:
        for _, _, _, rv in walk_releases(text):
            if isinstance(rv, dict):
                release(rv)
            else:
                n["release-not-object"] += 1
    except NotObject:
        print(p + "read=not-object")
        return
    except (ValueError, RecursionError):
        print(p + "read=bad-json")
        return
    out = [p + "read=ok", p + "order=" + ",".join(BADVER_ORDER)]
    out += [p + k + "=%d" % v for k, v in n.items()]
    for c in BADVER_ORDER:
        out.append(p + "%s=%d" % (c, cat[c]))
        out.append(p + "%s:policy-valid=%d" % (c, cat_pv[c]))
    print("\n".join(out))


def marks_of(path):
    try:
        return [ln for ln in read(path).decode("utf-8", "replace").splitlines()]
    except Exception:
        return []


def mark_value(ms, prefix):
    v = [m[len(prefix):] for m in ms if m.startswith(prefix)]
    return v[0] if v else None


def cmd_skipcheck(keys_m, caudit_m, status_m, said_m, feed):
    """skipcheck: the collector's count of skipped keys against the
    file's (keys), and the same count in its audit line, the status
    file and its stdout; the skipped names (and the known but unused
    next_point_update) nowhere in the feed."""
    p = "keys:skip:"
    km, cm, sm, dm = marks_of(keys_m), marks_of(caudit_m), marks_of(status_m), marks_of(said_m)
    want = mark_value(km, "keys:skippable=")
    audit = mark_value(cm, "first:caudit:source_read:skipped_keys=")
    status = mark_value(sm, "first:status:skipped_keys=")
    field = mark_value(sm, "first:status:skipped_keys-field=")
    said = mark_value(dm, "first:said:collect-skipped=")
    out = [p + "file=" + safe(want or "absent"), p + "audit=" + safe(audit or "absent"),
           p + "status=" + safe(status or "absent"), p + "said=" + safe(said or "none")]
    num = audit is not None and audit.isdigit()
    if want is None or not num:
        out.append(p + "audit-unknown")
    else:
        out.append(p + ("audit-matches-file" if want == audit else "audit-differs"))
    if num:
        out.append(p + ("status-matches-audit" if status == audit else "status-differs"))
        # The status file leaves the count out when 0.
        out.append(p + ("status-field-ok" if (field == "absent") == (audit == "0") else "status-field-differs"))
        # The collector says the count only when it is not 0.
        out.append(p + ("said-matches-audit" if (said or "0") == audit else "said-differs"))
    names = [m[len("first:caudit:source_read:skipped_key_name="):] for m in cm
             if m.startswith("first:caudit:source_read:skipped_key_name=")]
    try:
        text = read(feed, MAX_FEED).decode("utf-8")
    except Exception:
        out.append(p + "feed-unreadable")
    else:
        hit = [n for n in names + ["next_point_update"] if '"%s"' % n in text]
        out.append(p + ("feed-names-absent" if not hit else "feed-names-present=%d" % len(hit)))
    print("\n".join(out))


def cmd_unfixcheck(caudit_m, status_m, said_m, badver_m):
    """unfixcheck: the collector's count of fixed versions not readable
    (read as not fixed) in its audit line, the same number in the status
    file and its stdout, and the file's count (badver:rejected, the
    values deb::parse refuses) beside it. Counts only."""
    p = "unfix:"
    cm, sm, dm, bm = marks_of(caudit_m), marks_of(status_m), marks_of(said_m), marks_of(badver_m)
    audit = mark_value(cm, "first:caudit:source_read:unreadable_fixed=")
    status = mark_value(sm, "first:status:unreadable_fixed=")
    field = mark_value(sm, "first:status:unreadable_fixed-field=")
    said = mark_value(dm, "first:said:collect-unreadable-fixed=")
    infile = mark_value(bm, "badver:rejected=")
    out = [p + "audit=" + safe(audit or "absent"), p + "status=" + safe(status or "absent"),
           p + "said=" + safe(said or "none"), p + "file=" + safe(infile or "absent")]
    if audit is None or not audit.isdigit():
        out.append(p + "audit-unknown")
    else:
        if int(audit) > 0:
            out.append(p + "audit-positive")
        out.append(p + ("status-matches-audit" if status == audit else "status-differs"))
        # The status file leaves the count out when 0.
        out.append(p + ("status-field-ok" if (field == "absent") == (audit == "0") else "status-field-differs"))
        # The collector says the count only when it is not 0.
        out.append(p + ("said-matches-audit" if (said or "0") == audit else "said-differs"))
        # Recorded, not judged: the file's count by this helper's mirror
        # of deb::parse against the collector's.
        if infile is not None:
            out.append(p + "file-vs-audit=" + ("same" if infile == audit else "other"))
    print("\n".join(out))


def token_re(tokens, chars):
    """One regex for any of tokens, not inside a longer run of chars."""
    alt = "|".join(re.escape(t) for t in sorted(tokens, key=len, reverse=True))
    return re.compile("(?<![" + chars + "])(?:" + alt + ")(?![" + chars + "])")


VER_CHARS = r"A-Za-z0-9.+~:\-"
ID_CHARS = r"A-Za-z0-9\-"
PKG_CHARS = r"a-z0-9+.\-"
MAX_SCAN = 64 * 1024 * 1024


def scan_text(path, cap):
    try:
        if os.path.getsize(path) > cap:
            return None
        with open(path, "rb") as f:
            return f.read(cap + 1).decode("utf-8", "replace")
    except OSError:
        return None


def cmd_unfixscan(path, feed, status, caudit, out_dir):
    """unfixscan: the release records of the tracker file whose fixed
    version the collector cannot read, kept in memory only, and where
    their values, issue ids and package names appear: no feed record
    for one of them (release, package, id), and none of the values, ids
    or names in the status file, the collector's audit log or the
    results. Counts only; never a value, an id or a name."""
    p = "end:unfix:"
    if not os.path.isfile(path):
        print(p + "file=absent")
        return
    text = gz_text(path, p)
    if text is None:
        return
    ent = []
    try:
        for pkg, iname, rname, rv in walk_releases(text):
            if isinstance(rv, dict) and is_unreadable_fixed(rv):
                ent.append((rname, pkg, iname, rv["fixed_version"]))
    except NotObject:
        print(p + "read=not-object")
        return
    except (ValueError, RecursionError):
        print(p + "read=bad-json")
        return
    del text
    out = [p + "read=ok", p + "entries=%d" % len(ent)]
    vals = {e[3] for e in ent if e[3]}
    ids = {e[2] for e in ent}
    pkgs = {e[1] for e in ent}
    out.append(p + "values-unscannable=%d" % sum(1 for e in ent if not e[3]))
    res = {"values": token_re(vals, VER_CHARS) if vals else None,
           "ids": token_re(ids, ID_CHARS) if ids else None,
           "packages": token_re(pkgs, PKG_CHARS) if pkgs else None}

    def hits(t, kinds):
        return dict((k, 0 if res[k] is None or t is None else len(res[k].findall(t))) for k in kinds)

    # The feed: no record for one of these (release, package, id), and
    # none of the values (its ids and names are other records' too).
    try:
        doc = json.loads(read(feed, MAX_FEED).decode("utf-8"))
        recs = [r for r in doc.get("records") or [] if isinstance(r, dict)]
    except Exception:
        out.append(p + "feed=unreadable")
    else:
        bad = {(e[0], e[1], e[2]) for e in ent}
        out.append(p + "feed-records=%d" % sum(
            1 for r in recs if (r.get("release"), r.get("package"), r.get("id")) in bad))
        del doc, recs
        h = hits(scan_text(feed, MAX_FEED), ("values",))
        out.append(p + "feed-values=%d" % h["values"])
    for where, fp in (("status", status), ("caudit", caudit)):
        t = scan_text(fp, MAX_SCAN)
        if t is None:
            out.append(p + where + "=unreadable")
            continue
        for k, v in hits(t, ("values", "ids", "packages")).items():
            out.append(p + "%s-%s=%d" % (where, k, v))
    # The results: no value or id in any file; no name in the files the
    # fetcher, the collector and its status file left (trk-real-*
    # journals, audit and status copies). Names in other files (install
    # logs, pezate status) are recorded only: a host's own packages may
    # be named there.
    n = {"files": 0, "skipped": 0, "value-files": 0, "id-files": 0,
         "tool-package-files": 0, "other-package-files": 0}
    named = []
    for root, dirs, files in os.walk(out_dir):
        for name in files:
            fp = os.path.join(root, name)
            if os.path.islink(fp):
                continue
            t = scan_text(fp, MAX_SCAN)
            if t is None:
                n["skipped"] += 1
                continue
            n["files"] += 1
            h = hits(t, ("values", "ids", "packages"))
            n["value-files"] += h["values"] > 0
            n["id-files"] += h["ids"] > 0
            tool = name.startswith("trk-real-") and (
                name.endswith(("-fetch.txt", "-collect.txt", "-collect-status.json", "-fetch-state.json"))
                or name == "trk-real-fetch-audit.jsonl") or name == "collect-audit.jsonl"
            if h["packages"]:
                n["tool-package-files" if tool else "other-package-files"] += 1
            # Which of the case's own files hit (its name only, and only
            # when the name itself holds none of the tokens).
            rel = os.path.relpath(fp, out_dir)
            if any(h.values()) and len(named) < 16 and not any(
                    r is not None and r.search(rel) for r in res.values()):
                kinds = "+".join(k for k in ("values", "ids", "packages") if h[k])
                named.append(p + "out-hit:%s=%s" % (kinds, safe(rel.replace("/", ":"))))
    for k, v in n.items():
        out.append(p + "out-%s=%d" % (k, v))
    out += named
    print("\n".join(out))


def cmd_feed(label, path, want):
    p = label + ":feed:"
    try:
        doc = json.loads(read(path, MAX_FEED).decode("utf-8"))
        recs = [r for r in doc.get("records") or [] if isinstance(r, dict)]
    except Exception:
        print(p + "unreadable")
        return
    out = [p + "source=" + safe(doc.get("source")), p + "records=%d" % len(recs)]
    rel = sorted({r.get("release") for r in recs if isinstance(r.get("release"), str)})
    out.append(p + "releases=%d" % len(rel))
    for r in rel[:4]:
        out.append(p + "release=" + safe(r))
    out.append(p + "packages=%d" % len({r.get("package") for r in recs if isinstance(r.get("package"), str)}))
    w = hexsha(want) if want != "-" else None
    if w:
        out.append(p + "input-sha256=" + ("matches" if hexsha(doc.get("input_sha256")) == w else "differs"))
    print("\n".join(out))


def cmd_net(label, path, addr):
    import ipaddress
    p = label + ":net:"
    try:
        doc = json.load(open(path))["nftables"]
    except Exception:
        print(p + "listing-unread")
        return
    counters = []
    dests = set()
    for item in doc:
        if "rule" in item:
            for e in item["rule"].get("expr", []):
                if isinstance(e, dict) and "counter" in e:
                    counters.append(int(e["counter"].get("packets", 0)))
        elif "set" in item:
            for el in item["set"].get("elem", []) or []:
                v = el
                if isinstance(v, dict) and "elem" in v:
                    v = v["elem"]
                if isinstance(v, dict) and "val" in v:
                    v = v["val"]
                if isinstance(v, dict) and "concat" in v:
                    v = v["concat"]
                if isinstance(v, list) and len(v) == 3:
                    try:
                        a = str(ipaddress.ip_address(str(v[0])))
                    except ValueError:
                        continue
                    proto = {6: "tcp", 17: "udp"}.get(v[1], str(v[1]))
                    port = {"https": 443, "domain": 53, "bootps": 67}.get(v[2], v[2])
                    dests.add((a, safe(proto), safe(port)))
    out = []
    names = ("syn-out", "syn-tracker", "syn-tracker-fetcher", "udp-out", "ipv6-out")
    if len(counters) != len(names):
        out.append(p + "counters-unread")
    else:
        for n, v in zip(names, counters):
            out.append(p + "%s=%d" % (n, v))
    other = 0
    for a, proto, port in sorted(dests):
        out.append(p + "dest=%s/%s/%s" % (a, proto, port))
        if not (a == addr and proto == "tcp" and port == "443"):
            other += 1
    out.append(p + "dest-other=%d" % other)
    print("\n".join(out))


def cmd_outscan(out_dir, want):
    w = hexsha(want) if want != "-" else None
    biggest = 0
    copies = 0
    gz_big = 0
    for root, dirs, files in os.walk(out_dir):
        for n in files:
            fp = os.path.join(root, n)
            try:
                if os.path.islink(fp):
                    continue
                size = os.path.getsize(fp)
            except OSError:
                continue
            biggest = max(biggest, size)
            if size >= 1024 * 1024:
                with open(fp, "rb") as f:
                    head = f.read(2)
                    h = hashlib.sha256(head)
                    while True:
                        b = f.read(1 << 20)
                        if not b:
                            break
                        h.update(b)
                if head == b"\x1f\x8b":
                    gz_big += 1
                if w and h.hexdigest() == w:
                    copies += 1
    print("end:out-largest-bytes=%d" % biggest)
    print("end:out-gzip-over-1MiB=%d" % gz_big)
    print("end:out-tracker-copies=%d" % copies)
    if copies == 0 and gz_big == 0:
        print("end:out-no-copy")


def main(argv):
    table = {
        "requests": (cmd_requests, 2),
        "seed": (cmd_seed, 4),
        "fetch": (cmd_fetch, 3),
        "state": (cmd_state, 2),
        "lm": (cmd_lm, 1),
        "cmpstate": (cmd_cmpstate, 3),
        "gz": (cmd_gz, 3),
        "record": (cmd_record, 4),
        "said": (cmd_said, 3),
        "status": (cmd_status, 2),
        "statustext": (cmd_statustext, 3),
        "caudit": (cmd_caudit, 3),
        "feed": (cmd_feed, 3),
        "net": (cmd_net, 3),
        "outscan": (cmd_outscan, 2),
        "keys": (cmd_keys, 1),
        "skipcheck": (cmd_skipcheck, 5),
        "badver": (cmd_badver, 1),
        "unfixcheck": (cmd_unfixcheck, 4),
        "unfixscan": (cmd_unfixscan, 5),
    }
    if len(argv) < 2 or argv[1] not in table or len(argv) - 2 != table[argv[1]][1]:
        return 2
    r = table[argv[1]][0](*argv[2:])
    return r if isinstance(r, int) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
