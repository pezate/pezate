# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Helpers of lib/deb_tracker_guest.sh: the collector's reading of the
Debian security tracker file (debian-tracker.json.gz) on Debian 12 and 13.

Runs inside the disposable test VM only. Standard library only. The
tracker file is synthetic: fictional CVE ids (CVE-2099-*), an invented
package name (pezate-demo-*), and an installed source picked in the VM;
it is built in the shape pezated-collect reads (one object keyed by
source package, each issue with "releases" keyed by codename). What it
reads back (the feed, the status file, the collector's journal and audit
log, pezate status) is untrusted data: only fixed markers and counts are
printed, never free text.

Commands (markers on stdout, one per line):
  build <out.gz> <out.json> <kind> <release> <other> <src> <fixed>
        <open-cve> <fixed-cve> <demo> <demo-fixed> <demo-cve>
      kind open: the source's issue <open-cve> open (no fixed version)
      for <release>, and <demo> (not installed) fixed in <demo-fixed>.
      kind full: the same and <fixed-cve> of <src> resolved for
      <release> at <fixed>. Each issue also has an entry for <other>.
      One gzip member (RFC 1952), header time 0.
  record <gz> <out> <fetched>        the fetcher's record of the file
  state <in-or-dash> <out> <epoch> <last-modified>
      the fetch state with the source debian-tracker set: a success at
      <epoch> and the file's Last-Modified (other sources kept)
  corrupt <in.gz> <out.gz> crc|truncated|trailing
  journal <label> <file> <open-line>  the collector's lines for the source
  status <label> <collect-status.json>
  statustext <label> <file> <counts-line> <no-fixed-line>
  feed <label> <feed.json> <release> <src> <fixed> <fixed-cve> <open-cve>
       <demo> <demo-fixed> <demo-cve> <published> <gz-sha256-or-dash>
  audit <label> <audit.jsonl> <from-line>
"""

import gzip
import hashlib
import json
import os
import re
import sys

CODE = re.compile(r"[a-z0-9_]{1,64}")
SOURCE = "debian-tracker"
MAX_READ = 8 * 1024 * 1024


def safe(v):
    s = str(v)
    return s if re.fullmatch(r"[A-Za-z0-9._:+~=-]{1,128}", s) else "bad"


def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"


def read(path):
    with open(path, "rb") as f:
        data = f.read(MAX_READ + 1)
    if len(data) > MAX_READ:
        raise ValueError("too large")
    return data


def write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cmd_build(out_gz, out_json, kind, release, other, src, fixed,
              open_cve, fixed_cve, demo, demo_fixed, demo_cve):
    if kind not in ("open", "full"):
        raise SystemExit(2)
    src_issues = {
        open_cve: {
            "description": "Synthetic issue for a scenario test, not fixed in this release.",
            "scope": "local",
            "releases": {
                release: {"status": "open", "repositories": {release: "0"},
                          "urgency": "not yet assigned"},
                other: {"status": "resolved", "repositories": {other: "0"},
                        "fixed_version": "1.0-1+pzt9", "urgency": "low"},
            },
        },
    }
    if kind == "full":
        src_issues[fixed_cve] = {
            "description": "Synthetic issue for a scenario test, fixed in this release.",
            "scope": "local",
            "debianbug": 1,
            "releases": {
                release: {"status": "resolved", "repositories": {release: "0"},
                          "fixed_version": fixed, "urgency": "medium"},
                other: {"status": "open", "repositories": {other: "0"},
                        "urgency": "not yet assigned", "nodsa": "Minor issue",
                        "nodsa_reason": ""},
            },
        }
    doc = {
        src: src_issues,
        demo: {
            demo_cve: {
                "description": "Synthetic issue of a package that is not installed.",
                "scope": "remote",
                "releases": {
                    release: {"status": "resolved", "repositories": {release: "0"},
                              "fixed_version": demo_fixed, "urgency": "high"},
                    other: {"status": "resolved", "repositories": {other: "0"},
                            "fixed_version": demo_fixed, "urgency": "high"},
                },
            },
        },
    }
    raw = json.dumps(doc, sort_keys=True, indent=1, ensure_ascii=True).encode("ascii") + b"\n"
    gz = gzip.compress(raw, compresslevel=9, mtime=0)
    if gzip.decompress(gz) != raw:
        raise SystemExit(1)
    write(out_json, raw)
    write(out_gz, gz)
    print("gz:built=" + kind)
    print("gz:bytes=%d" % len(gz))
    print("gz:json-bytes=%d" % len(raw))
    print("gz:python-reads")


def cmd_record(gz_path, out, fetched):
    data = read(gz_path)
    rec = {
        "schema": "pezate-fetch-record/1",
        "source": SOURCE,
        "url": "https://security-tracker.invalid/tracker/data/json",
        "file": "debian-tracker.json.gz",
        "fetched": fetched,
        "bytes": len(data),
        "sha256": sha(data),
    }
    write(out, json.dumps(rec, separators=(",", ":")).encode("ascii") + b"\n")
    print(sha(data))


def cmd_state(src, out, epoch, last_modified):
    state = {"schema": "pezate-fetch-state/1", "sources": {}}
    if src != "-" and os.path.isfile(src):
        old = json.loads(read(src).decode("utf-8"))
        if isinstance(old, dict) and old.get("schema") == state["schema"] \
                and isinstance(old.get("sources"), dict):
            state = old
    t = int(epoch)
    state["sources"][SOURCE] = {
        "last_attempt": t,
        "last_success": t,
        "etag": None,
        "last_modified": last_modified,
        "failures": 0,
        "last_failure": None,
        "not_before": None,
    }
    write(out, json.dumps(state, separators=(",", ":")).encode("ascii") + b"\n")
    print("state:sources=%d" % len(state["sources"]))


def cmd_corrupt(src, out, how):
    data = bytearray(read(src))
    if how == "crc":
        # RFC 1952 2.3.1: the trailer is CRC32 then ISIZE (4 bytes each).
        data[-8] ^= 0xFF
    elif how == "truncated":
        del data[-4:]
    elif how == "trailing":
        data += b"\x00" * 8
    else:
        raise SystemExit(2)
    write(out, bytes(data))
    print(sha(bytes(data)))


def lines(path):
    return read(path).decode("utf-8", "replace").splitlines()


def cmd_journal(label, path, open_line):
    p = label + ":"
    out = []
    for ln in lines(path):
        m = re.fullmatch(r"debian-tracker: (\d+) records written \(sha256:[0-9a-f]{64}\)", ln)
        if m:
            out.append(p + "said-written=" + m.group(1))
        m = re.fullmatch(r"debian-tracker: refused: ([a-z0-9_]+)", ln)
        if m:
            out.append(p + "said-refused=" + code(m.group(1)))
        if ln == open_line:
            out.append(p + "said-counts")
        elif ln.startswith("debian-tracker: ") and "issues the Debian tracker lists" in ln:
            out.append(p + "said-counts-differ")
        if ln.startswith("pezated-collect: debian-tracker: the Debian tracker lists no fixed version"):
            out.append(p + "said-no-fixed-version")
    print("\n".join(dict.fromkeys(out)))


def cmd_status(label, path):
    p = label + ":status:"
    try:
        doc = json.loads(read(path).decode("utf-8"))
        srcs = [s for s in doc.get("sources") or [] if isinstance(s, dict)]
    except Exception:
        print(p + "unreadable")
        return
    ent = [s for s in srcs if s.get("source") == SOURCE]
    if not ent:
        print(p + "entry=absent")
        return
    e = ent[0]
    out = [p + "entry=present", p + "last_result=" + code(e.get("last_result"))]
    r = e.get("records")
    out.append(p + "records=" + (str(r) if isinstance(r, int) else "null"))
    out.append(p + "last_success=" + ("set" if isinstance(e.get("last_success"), str) else "null"))
    np = e.get("newest_published")
    out.append(p + "newest_published=" + (safe(np) if isinstance(np, str) else "null"))
    c = e.get("debian_counts")
    if isinstance(c, dict):
        for k in sorted(c):
            if CODE.fullmatch(k) and isinstance(c[k], int):
                out.append(p + "counts:%s=%d" % (k, c[k]))
    else:
        out.append(p + "counts=absent")
    others = sorted(code(s.get("source", "").replace("-", "_")) for s in srcs if s is not e)
    for o in others:
        out.append(p + "other-source=" + o)
    print("\n".join(out))


def cmd_statustext(label, path, counts_line, no_fixed_line):
    p = label + ":status-text:"
    ls = lines(path)
    out = []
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
            under.append(nx)
        out.append(p + ("counts-line" if counts_line in under else "counts-line=absent"))
        out.append(p + ("no-fixed-line" if no_fixed_line in under else "no-fixed-line=absent"))
        break
    else:
        out.append(p + "line=absent")
    print("\n".join(out))


def cmd_feed(label, path, release, src, fixed, fixed_cve, open_cve,
             demo, demo_fixed, demo_cve, published, gz_sha):
    p = label + ":feed:"
    try:
        doc = json.loads(read(path).decode("utf-8"))
        recs = [r for r in doc.get("records") or [] if isinstance(r, dict)]
    except Exception:
        print(p + "unreadable")
        return
    out = [p + "source=" + safe(doc.get("source")), p + "records=%d" % len(recs)]

    def want(cve, pkg, fx):
        return {"id": cve, "published": published, "cves": [cve], "release": release,
                "package": pkg, "fixed": fx}

    if want(fixed_cve, src, fixed) in recs:
        out.append(p + "src-record=ok")
    elif any(r.get("package") == src for r in recs):
        out.append(p + "src-record=differs")
    else:
        out.append(p + "src-record=absent")
    if want(demo_cve, demo, demo_fixed) in recs:
        out.append(p + "demo-record=ok")
    elif any(r.get("package") == demo for r in recs):
        out.append(p + "demo-record=differs")
    else:
        out.append(p + "demo-record=absent")
    if any(open_cve in (r.get("cves") or []) or r.get("id") == open_cve for r in recs):
        out.append(p + "open-cve=present")
    if any(r.get("release") != release for r in recs):
        out.append(p + "other-release=present")
    if gz_sha != "-":
        out.append(p + "input-sha256=" + ("matches" if doc.get("input_sha256") == gz_sha else "differs"))
    print("\n".join(out))


def cmd_audit(label, path, start):
    p = label + ":audit:"
    out = []
    n = 0
    for raw in lines(path):
        n += 1
        if n < int(start) or not raw.strip():
            continue
        try:
            line = json.loads(raw)
        except ValueError:
            out.append(p + "unreadable-line")
            continue
        ev = line.get("event")
        d = line.get("data") if isinstance(line.get("data"), dict) else {}
        if d.get("source") != SOURCE:
            continue
        if ev == "source_read":
            out.append(p + "source_read")
            for k in ("records", "packages", "not_fixed", "not_affected", "no_dsa",
                      "postponed", "ignored", "undetermined", "temp"):
                if isinstance(d.get(k), int):
                    out.append(p + "source_read:%s=%d" % (k, d[k]))
            out.append(p + "source_read:published=" + safe(d.get("published")))
        elif ev == "source_refused":
            out.append(p + "source_refused=" + code(d.get("code")))
            out.append(p + "source_refused:sha256=" + ("present" if "sha256" in d else "absent"))
        elif ev == "feed_written":
            r = d.get("records")
            out.append(p + "feed_written=" + (str(r) if isinstance(r, int) else "bad"))
        elif ev == "source_stale":
            out.append(p + "source_stale=" + code(d.get("code")))
        elif ev == "release_refused":
            out.append(p + "release_refused=" + code(d.get("code")))
    print("\n".join(dict.fromkeys(out)))


def main(argv):
    table = {
        "build": (cmd_build, 12),
        "record": (cmd_record, 3),
        "state": (cmd_state, 4),
        "corrupt": (cmd_corrupt, 3),
        "journal": (cmd_journal, 3),
        "status": (cmd_status, 2),
        "statustext": (cmd_statustext, 4),
        "feed": (cmd_feed, 12),
        "audit": (cmd_audit, 3),
    }
    if len(argv) < 2 or argv[1] not in table or len(argv) - 2 != table[argv[1]][1]:
        return 2
    table[argv[1]][0](*argv[2:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
