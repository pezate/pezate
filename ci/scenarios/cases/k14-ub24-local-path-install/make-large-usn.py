# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Write a synthetic USN database whose feed is over the feed size limit.

Usage: python3 -I make-large-usn.py <output-file>

Run inside the test VM by the feed-too-large phase of lib/guest.sh, so
the file (about 1 MiB) is never committed. Every notice stays within the
collector's per-notice limits and the whole file within its reading
limits; only the feed the collector would make from it is too large,
because a feed record repeats its notice's whole CVE list for every
binary package:

  40 notices x 60 binaries = 2400 records
  each record holds 1000 CVEs of 16 bytes as JSON ("CVE-2099-NNNNN")
  plus 999 commas: 17001 bytes, and about 127 bytes of other fields
  2400 x about 17128 = about 41.1 MB (39.2 MiB) > 32 MiB

The exact encoded size is computed below the same way the collector
encodes a feed (canonical JSON: sorted keys, no spaces) and checked
against every limit; a limit missed is an error (exit 1), so the case
never passes on an input the collector would refuse for another reason.

All ids are synthetic placeholders: USN-9999-201 to USN-9999-240,
CVE-2099-10000 to CVE-2099-49999, packages scenario-synth-b01 to
scenario-synth-b60. Not real issues.
"""

import datetime
import hashlib
import json
import sys

# The collector's limits (crates/pezated-collect/src/usn.rs, strict.rs,
# crates/pezate-plan-model/src/feed.rs).
MAX_FEED_BYTES = 32 * 1024 * 1024
MAX_FEED_RECORDS = 200000
MAX_RECORD_CVES = 1024
MAX_CVE_ENTRIES = 4096
MAX_BINARIES = 4096
USN_MAX_BYTES = 256 * 1024 * 1024
USN_MAX_MEMBER_BYTES = 16 * 1024 * 1024
USN_MAX_MEMBERS = 50000
USN_MAX_ITEMS = 50000
USN_MAX_STRING = 64 * 1024

NOTICES = 40
CVES_PER_NOTICE = 1000
BINARIES = 60
FIRST_NOTICE = 201
FIRST_CVE = 10000
TIMESTAMP = 1793577600
VERSION = "1.0-1ubuntu0.1"
RELEASE = "noble"
# Clearly over the limit, not by a rounding error.
MARGIN = 1.15


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def build():
    db = {}
    packages = ["scenario-synth-b%02d" % (i + 1) for i in range(BINARIES)]
    for n in range(NOTICES):
        nid = "USN-9999-%d" % (FIRST_NOTICE + n)
        base = FIRST_CVE + n * CVES_PER_NOTICE
        cves = ["CVE-2099-%05d" % (base + i) for i in range(CVES_PER_NOTICE)]
        db[nid] = {
            "id": nid,
            "cves": cves,
            "timestamp": TIMESTAMP,
            "title": "Synthetic notice for scenario tests. Not a real issue.",
            "releases": {
                RELEASE: {
                    "binaries": {
                        p: {"pocket": "security", "version": VERSION} for p in packages
                    }
                }
            },
        }
    return db


def feed_size(db, input_sha256):
    """Bytes of the feed the collector would encode, and its records."""
    published = datetime.datetime.fromtimestamp(
        TIMESTAMP, tz=datetime.timezone.utc).strftime("%Y-%m-%d")
    keys = []
    for nid, n in db.items():
        for rel, r in n["releases"].items():
            for pkg in r["binaries"]:
                keys.append((rel, pkg, nid))
    keys.sort()
    body = 0
    for rel, pkg, nid in keys:
        rec = {
            "cves": sorted(db[nid]["cves"]),
            "fixed": VERSION,
            "id": nid,
            "package": pkg,
            "published": published,
            "release": rel,
        }
        body += len(canonical(rec))
    body += max(len(keys) - 1, 0)
    shell = canonical({"input_sha256": input_sha256, "records": [],
                       "schema": "pezate-feed/1", "source": "ubuntu-usn"})
    return len(shell) + body, len(keys)


def check(db, data, feed_bytes, records):
    problems = []
    if len(data) >= USN_MAX_BYTES:
        problems.append("input over the USN reading limit")
    if len(db) > USN_MAX_MEMBERS:
        problems.append("too many notices")
    for nid, n in db.items():
        member = len(canonical(nid)) + 1 + len(canonical(n))
        if member >= USN_MAX_MEMBER_BYTES:
            problems.append(nid + ": notice over the member limit")
        if len(n["cves"]) > MAX_RECORD_CVES or len(n["cves"]) > MAX_CVE_ENTRIES:
            problems.append(nid + ": too many CVEs for one record")
        if len(n["cves"]) > USN_MAX_ITEMS:
            problems.append(nid + ": cves over the item limit")
        for r in n["releases"].values():
            if len(r["binaries"]) > MAX_BINARIES or len(r["binaries"]) > USN_MAX_ITEMS:
                problems.append(nid + ": too many binaries")
        if len(n["title"]) > USN_MAX_STRING:
            problems.append(nid + ": title too long")
    if records > MAX_FEED_RECORDS:
        problems.append("too many feed records")
    if feed_bytes <= MAX_FEED_BYTES * MARGIN:
        problems.append("feed not clearly over MAX_FEED_BYTES")
    return problems


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: make-large-usn.py <output-file>\n")
        return 2
    db = build()
    data = canonical(db).encode("ascii")
    sha = "sha256:" + hashlib.sha256(data).hexdigest()
    feed_bytes, records = feed_size(db, sha)
    problems = check(db, data, feed_bytes, records)
    print("notices=%d cves_per_notice=%d binaries=%d records=%d input_bytes=%d "
          "feed_bytes=%d max_feed_bytes=%d input_sha256=%s"
          % (len(db), CVES_PER_NOTICE, BINARIES, records, len(data),
             feed_bytes, MAX_FEED_BYTES, sha))
    if problems:
        for p in problems:
            sys.stderr.write("make-large-usn.py: " + p + "\n")
        return 1
    with open(argv[1], "wb") as f:
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
