# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Add synthetic notices to a USN database so its feed is close to, but
under, the feed size limit.

Usage: python3 -I make-big-usn.py <input-usn.json> <output-file>

Run inside the test VM by the plan-big-feed phase of lib/guest.sh, so
the file (under 1 MiB) is never committed. The case's own notice (the
one the recorded answer plans for) is kept as it is; the added notices
name only packages that are not installed, so the planner reads them
with the feed but plans nothing for them. The feed record repeats its
notice's whole CVE list for every binary package, so:

  NOTICES x BINARIES records, each about 19 KB of CVE ids
  28 x 61 = 1708 records, about 32.7 MB (about 31.2 MiB) < 32 MiB

The encoded size is computed the way the collector encodes a feed
(canonical JSON: sorted keys, no spaces) and must lie between MIN_FEED
and MAX_FEED_BYTES - MARGIN, and every per-notice limit must hold;
otherwise the script fails (exit 1), so the case never runs on an input
the collector would refuse, nor on one too small to be near the limit.

All ids are synthetic placeholders: USN-9999-2811 to USN-9999-2838,
CVE-2026-1900000 to CVE-2026-1927999, packages scenario-synth-d01 to
scenario-synth-d61. Not real issues.
"""

import datetime
import hashlib
import json
import sys

# The collector's and the feed's limits (pezate-plan-model feed.rs,
# pezated-collect usn.rs).
MAX_FEED_BYTES = 32 * 1024 * 1024
MAX_FEED_RECORDS = 200000
MAX_RECORD_CVES = 1024
USN_MAX_MEMBER_BYTES = 16 * 1024 * 1024
# Close to the limit, but not so close that a small change in encoding
# turns the case into a "feed too large" case.
MIN_FEED = 30 * 1024 * 1024 + 512 * 1024
MARGIN = 256 * 1024

NOTICES = 28
CVES_PER_NOTICE = 1000
BINARIES = 61
FIRST_NOTICE = 2811
FIRST_CVE = 1900000
TIMESTAMP = 1793577600
VERSION = "1.0-1ubuntu0.1"
RELEASE = "noble"


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def added():
    db = {}
    packages = ["scenario-synth-d%02d" % (i + 1) for i in range(BINARIES)]
    for n in range(NOTICES):
        nid = "USN-9999-%d" % (FIRST_NOTICE + n)
        base = FIRST_CVE + n * CVES_PER_NOTICE
        db[nid] = {
            "id": nid,
            "cves": ["CVE-2026-%07d" % (base + i) for i in range(CVES_PER_NOTICE)],
            "timestamp": TIMESTAMP,
            "title": "Synthetic notice for scenario tests. Not a real issue.",
            "releases": {
                RELEASE: {
                    "binaries": {p: {"pocket": "security", "version": VERSION} for p in packages}
                }
            },
        }
    return db


def feed_size(db):
    """Bytes of the feed records the collector would encode, and their count."""
    n = 0
    body = 0
    for nid, notice in db.items():
        published = datetime.datetime.fromtimestamp(
            notice.get("timestamp", TIMESTAMP), tz=datetime.timezone.utc).strftime("%Y-%m-%d")
        for rel, r in notice["releases"].items():
            for pkg, b in r["binaries"].items():
                rec = {"cves": sorted(notice["cves"]), "fixed": b.get("version", ""),
                       "id": nid, "package": pkg, "published": published, "release": rel}
                body += len(canonical(rec)) + 1
                n += 1
    shell = canonical({"input_sha256": "sha256:" + "0" * 64, "records": [],
                       "schema": "pezate-feed/1", "source": "ubuntu-usn"})
    return len(shell) + body, n


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: make-big-usn.py <input-usn.json> <output-file>\n")
        return 2
    with open(argv[1], "rb") as f:
        db = json.loads(f.read().decode("utf-8"))
    more = added()
    clash = sorted(set(db) & set(more))
    if clash:
        sys.stderr.write("make-big-usn.py: ids already in the input: %s\n" % ", ".join(clash))
        return 1
    db.update(more)
    problems = []
    for nid, notice in more.items():
        if len(canonical(nid)) + 1 + len(canonical(notice)) >= USN_MAX_MEMBER_BYTES:
            problems.append(nid + ": notice over the member limit")
        if len(notice["cves"]) > MAX_RECORD_CVES:
            problems.append(nid + ": too many CVEs for one record")
    feed_bytes, records = feed_size(db)
    if records > MAX_FEED_RECORDS:
        problems.append("too many feed records")
    if feed_bytes > MAX_FEED_BYTES - MARGIN:
        problems.append("feed not clearly under the feed size limit")
    if feed_bytes < MIN_FEED:
        problems.append("feed not close enough to the feed size limit")
    data = canonical(db).encode("ascii")
    print("notices=%d records=%d input_bytes=%d feed_bytes=%d max_feed_bytes=%d input_sha256=sha256:%s"
          % (len(db), records, len(data), feed_bytes, MAX_FEED_BYTES,
             hashlib.sha256(data).hexdigest()))
    if problems:
        for p in problems:
            sys.stderr.write("make-big-usn.py: " + p + "\n")
        return 1
    with open(argv[2], "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
