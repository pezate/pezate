# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Helpers of lib/crates_osv_guest.sh, inside a test VM, as root.

Each subcommand prints markers, one per line, which the guest records
in its phase. Nothing here prints text from a record: only fixed words,
counts, the synthetic IDs this test made, and refusal codes (checked to
be [a-z0-9_]).

  stage <tree> <good|escape-dot|escape-slash|escape-mal>
      Writes the synthetic crates.io tree the stand-in serves:
      <tree>/modified_id.csv and <tree>/records/<id>.json.
  fetch <tag> <want> <audit> <served> <input-dir>
      Judges one fetcher run from its slice of the fetcher's audit log
      and of the stand-in's request log, and the input directory after
      it. <want> is "none" (an index refused: no record asked for),
      "good" (the IDs stage writes for good), or "real" (a saved copy:
      the expectations are the recount's, in the file named by the
      environment variable CO_RECOUNT).
  index <tag> <index> <state> <collect-audit-slice> <run-start-epoch>
      The scanner index and the collector's lang_osv lines of one run.
  mutate <what> <input-dir> <state>
      Changes the fetcher's crates.io files as a test of one refusal,
      keeping each file's owner and mode.
  recount <copy> <out>
      Counts a saved copy of the real crates.io tree (records/,
      modified_id.csv) by the fetcher's ID rules, and writes the kept
      IDs and the count of the others to <out> (JSON), which fetch reads
      for "real".
  backdate <state> <secs>
      Moves the crates.io source's last attempt in the fetcher's state
      file <secs> earlier (keeping the file's owner and mode), so that
      the next fill run need not wait the 5 minutes between two fill
      runs. Nothing else in the file changes.
  status <tag> <text> <json> <index>
      Judges the crates.io index line of `pezate status` (<text>) and
      `lang_osv_index` of `pezate status --json` (<json>) against each
      other and against the index file.
"""

import hashlib
import json
import os
import re
import stat
import sys
import time

PREFIX = "/osv-vulnerabilities/crates.io/"
SOURCE = "crates-io-osv"
MAX_RECORD = 4 * 1024 * 1024
MAX_INDEX = 16 * 1024 * 1024
RUSTSEC = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4}")
GHSA = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}")
# The OpenSSF Malicious Packages form, as pezate.1 states it: MAL-, a
# year of 4 digits, -, then 1 to 7 digits without a leading zero (at most
# 16 bytes in all).
MAL = re.compile(r"MAL-[0-9]{4}-[1-9][0-9]{0,6}")
INDEX_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
CODE = re.compile(r"[a-z0-9_]{1,64}")
SOURCE_NAME = re.compile(r"[a-z0-9-]{1,32}")

# The synthetic records of "good": three kept and one over the cap of
# one record (4 MiB), served as 4 MiB and one byte.
GOOD_KEPT = ["RUSTSEC-2099-0001", "RUSTSEC-2099-0002", "GHSA-2345-6789-cfgh"]
# Synthetic records of the malicious packages form, inert JSON: two in
# force (the second of the longest allowed ID, 16 bytes), fetched and
# indexed by their versions; one withdrawn (OSV "withdrawn" set), fetched
# but kept out of the index.
GOOD_MAL = ["MAL-2099-1", "MAL-2099-1234567"]
GOOD_WITHDRAWN = ["MAL-2099-2"]
GOOD_OVERSIZED = ["RUSTSEC-2099-0010"]
# IDs of other forms that the index grammar accepts: counted, never
# asked for. The stand-in has a record for each, so a request would be
# answered and seen.
GOOD_OTHER = [
    "rustsec-2099-0003", "RUSTSEC-2099-00004", "RUSTSEC-99-0005",
    "RUSTSEC-2099-0006x", "GHSA-aaaa-bbbb-cccc", "GHSA-2345-6789-cfg",
    "GHSA-2345-6789-cfgh-2345", "CVE-2099-0007", "PYSEC-2099-8", "..", ".",
    "RUSTSEC-2099-0009..",
]
# Near misses of the malicious packages form: a leading zero after the
# year's dash, a zero, over 16 bytes, letters, a short year, lower case,
# no number, a dot. Counted as other forms, never asked for.
GOOD_OTHER_MAL = [
    "MAL-2099-01", "MAL-2099-0", "MAL-2099-12345678", "MAL-2099-1a",
    "MAL-20x9-3", "MAL-99-4", "mal-2099-5", "MAL-2099-", "MAL-2099-6.json",
]
GOOD_OTHER = GOOD_OTHER + GOOD_OTHER_MAL
# Index lines outside its grammar: the whole index is refused.
ESCAPES = {"escape-dot": "../x", "escape-slash": "RUSTSEC-2024-0001/../../y",
           "escape-mal": "MAL-2024-1/../x"}


def mark(m):
    print(m)


def utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def parse_utc(s):
    try:
        return int(time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone)
    except (ValueError, OverflowError, TypeError):
        return None


def record(rid, crate, events, versions=()):
    r = {
        "schema_version": "1.6.0",
        "id": rid,
        "modified": "2099-01-01T00:00:00Z",
        "published": "2099-01-01T00:00:00Z",
        "summary": "Synthetic record for scenario tests. Not a real issue.",
        "details": "Synthetic record for scenario tests. Not a real issue.",
        "affected": [{
            "package": {"ecosystem": "crates.io", "name": crate},
            "ranges": [{"type": "SEMVER", "events": events}],
            "versions": list(versions),
        }],
        "references": [{"type": "WEB", "url": "https://example.invalid/" + rid}],
    }
    return (json.dumps(r, indent=1, sort_keys=True) + "\n").encode("ascii")


def mal_record(rid, crate, versions, withdrawn=None):
    # Only the members the OSV schema gives such a record; the versions
    # are listed, no range. Inert: no code, no real package.
    r = {
        "schema_version": "1.6.0",
        "id": rid,
        "modified": "2099-01-01T00:00:00Z",
        "published": "2099-01-01T00:00:00Z",
        "summary": "Synthetic listing for scenario tests. Not a real package.",
        "details": "Synthetic listing for scenario tests. Not a real package.",
        "affected": [{
            "package": {"ecosystem": "crates.io", "name": crate},
            "versions": list(versions),
        }],
    }
    if withdrawn:
        r["withdrawn"] = withdrawn
    return (json.dumps(r, indent=1, sort_keys=True) + "\n").encode("ascii")


# The index lines the collector writes for GOOD_MAL, one per version.
MAL_LINES = {
    "v\tcrates.io\tscenario-synth-crate-m\tMAL-2099-1\t0.0.1",
    "v\tcrates.io\tscenario-synth-crate-m\tMAL-2099-1\t0.0.2",
    "v\tcrates.io\tscenario-synth-crate-n\tMAL-2099-1234567\t1.0.0",
}


def good_records():
    return {
        "MAL-2099-1": mal_record("MAL-2099-1", "scenario-synth-crate-m", ["0.0.1", "0.0.2"]),
        "MAL-2099-1234567": mal_record("MAL-2099-1234567", "scenario-synth-crate-n", ["1.0.0"]),
        "MAL-2099-2": mal_record("MAL-2099-2", "scenario-synth-crate-w", ["3.0.0"],
                                 withdrawn="2099-01-02T00:00:00Z"),
        "RUSTSEC-2099-0001": record("RUSTSEC-2099-0001", "scenario-synth-crate-a",
                                    [{"introduced": "0"}, {"fixed": "1.2.3"}]),
        "RUSTSEC-2099-0002": record("RUSTSEC-2099-0002", "scenario_synth_crate_b",
                                    [{"introduced": "0.1.0"}, {"fixed": "0.4.0"}], ["0.1.0"]),
        "GHSA-2345-6789-cfgh": record("GHSA-2345-6789-cfgh", "scenario-synth-crate-c",
                                      [{"introduced": "0"}, {"last_affected": "2.0.0"}]),
    }


def put_tree_file(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def cmd_stage(tree, kind):
    rdir = os.path.join(tree, "records")
    os.makedirs(rdir, exist_ok=True)
    os.chmod(tree, 0o755)
    os.chmod(rdir, 0o755)
    for name in os.listdir(rdir):
        os.unlink(os.path.join(rdir, name))
    recs = good_records()
    for rid in GOOD_OTHER:
        if not rid.startswith("."):
            recs[rid] = record("RUSTSEC-2099-0099", "scenario-synth-crate-z",
                               [{"introduced": "0"}, {"fixed": "9.9.9"}])
    # Over the cap of one record by one byte; JSON padded with spaces.
    big = record(GOOD_OVERSIZED[0], "scenario-synth-crate-d", [{"introduced": "0"}, {"fixed": "1.0.0"}])
    recs[GOOD_OVERSIZED[0]] = big[:-2] + b" " * (MAX_RECORD + 1 - len(big)) + b"}\n"
    for rid, data in recs.items():
        put_tree_file(os.path.join(rdir, rid + ".json"), data)
    ids = GOOD_KEPT + GOOD_MAL + GOOD_WITHDRAWN + GOOD_OVERSIZED + GOOD_OTHER
    if kind in ESCAPES:
        ids = ids[:2] + [ESCAPES[kind]] + ids[2:]
    elif kind != "good":
        sys.exit("stage: unknown kind")
    now = int(time.time()) - 3600
    lines = ["%s,%s" % (utc(now - 60 * i), rid) for i, rid in enumerate(ids)]
    put_tree_file(os.path.join(tree, "modified_id.csv"), ("\n".join(lines) + "\n").encode("ascii"))
    mark("staged:%s" % kind)
    mark("staged:%s:index-lines=%d" % (kind, len(lines)))
    big_len = len(recs[GOOD_OVERSIZED[0]])
    mark("staged:oversized-bytes=%d" % big_len)


def read_lines(path):
    out = []
    try:
        with open(path, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                if isinstance(j, dict):
                    out.append(j)
    except OSError:
        pass
    return out


def data_of(j):
    d = j.get("data")
    return d if isinstance(d, dict) else {}


def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "other"


def owner(st):
    import grp
    import pwd
    try:
        u = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        u = str(st.st_uid)
    try:
        g = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        g = str(st.st_gid)
    return u, g


def served(path):
    out = []
    try:
        with open(path) as f:
            for line in f:
                p = line.rstrip("\n").split(" ", 2)
                if len(p) == 3 and p[0].isdigit() and p[1].isdigit():
                    out.append((int(p[0]), int(p[1]), p[2]))
    except OSError:
        pass
    return out


def allowed(rid):
    return bool(RUSTSEC.fullmatch(rid) or GHSA.fullmatch(rid) or MAL.fullmatch(rid))


def escape_check(tag):
    # Nothing named by the escape lines may appear near the input
    # directory, whatever kind of file.
    made = 0
    for p in ("/var/lib/pezate-collect/input/x", "/var/lib/pezate-collect/input/x.json",
              "/var/lib/pezate-collect/x", "/var/lib/pezate-collect/x.json",
              "/var/lib/pezate-collect/y", "/var/lib/pezate-collect/y.json",
              "/var/lib/pezate-collect/input/y", "/var/lib/pezate-collect/input/y.json",
              "/var/lib/x", "/var/lib/y", "/var/lib/y.json", "/var/lib/x.json"):
        if os.path.lexists(p):
            made += 1
    for root, dirs, files in os.walk("/var/lib/pezate-collect"):
        for n in dirs + files:
            if n in ("x", "y", "x.json", "y.json") or "/" in n or n.startswith(".."):
                made += 1
    mark("%s:escape:%s" % (tag, "none-made" if made == 0 else "made=%d" % made))


def cmd_fetch(tag, want, audit, srv, input_dir):
    ev = read_lines(audit)
    crates = [j for j in ev if data_of(j).get("source") == SOURCE]
    failed = [data_of(j) for j in crates if j.get("event") == "fetch_failed"]
    if failed:
        for d in failed:
            mark("%s:crates-failed:%s" % (tag, code(d.get("code"))))
    else:
        mark("%s:crates-failed:none" % tag)
    for j in ev:
        d = data_of(j)
        if j.get("event") == "fetch_failed" and d.get("source") != SOURCE:
            src = d.get("source")
            src = src if isinstance(src, str) and SOURCE_NAME.fullmatch(src) else "other"
            mark("%s:other-source-failed:%s:%s" % (tag, src, code(d.get("code"))))
    if not any(j.get("event") == "fetch_started" for j in ev):
        mark("%s:fetch-not-started" % tag)
    over_ev = [data_of(j) for j in crates if j.get("event") == "fetch_record_oversized"]
    mark("%s:oversized-events=%d" % (tag, len(over_ev)))
    for d in over_ev:
        rid = d.get("id")
        if isinstance(rid, str) and allowed(rid):
            mark("%s:oversized-event:%s" % (tag, rid))
        if d.get("max_bytes") == MAX_RECORD:
            mark("%s:oversized-event:max-bytes=4MiB" % tag)
    fw = [data_of(j) for j in crates if j.get("event") == "fetch_files_written"]
    mark("%s:files-written-events=%d" % (tag, len(fw)))
    if fw:
        d = fw[-1]
        for k in ("files", "index_ids", "other_ids", "remaining", "oversized", "not_found", "deleted"):
            v = d.get(k)
            if isinstance(v, int):
                mark("%s:%s=%d" % (tag, k.replace("_", "-"), v))
        mark("%s:complete=%s" % (tag, "yes" if d.get("complete") is True else "no"))

    # What the stand-in was asked.
    reqs = served(srv)
    crates_req = [r for r in reqs if r[2].startswith(PREFIX)]
    ids_req = []
    index_req = 0
    odd = 0
    for st, n, p in crates_req:
        rest = p[len(PREFIX):]
        if rest == "modified_id.csv":
            index_req += 1
        elif rest.endswith(".json") and "/" not in rest and "%" not in rest:
            ids_req.append(rest[:-5])
        else:
            odd += 1
    mark("%s:requested-index=%d" % (tag, index_req))
    mark("%s:requested-records=%d" % (tag, len(ids_req)))
    mark("%s:requested-odd=%d" % (tag, odd))
    mark("%s:requested-ubuntu=%d" % (tag, sum(1 for r in reqs if r[2].startswith("/osv-vulnerabilities/Ubuntu/"))))
    mark("%s:requested-elsewhere=%d" % (tag, sum(
        1 for r in reqs if not r[2].startswith(PREFIX) and not r[2].startswith("/osv-vulnerabilities/Ubuntu/"))))
    if all(allowed(i) for i in ids_req):
        mark("%s:requested:ids-allowed" % tag)
    else:
        mark("%s:requested:ids-not-allowed=%d" % (tag, sum(1 for i in ids_req if not allowed(i))))
    if len(set(ids_req)) != len(ids_req):
        mark("%s:requested:repeated" % tag)
    served_bytes = sum(n for st, n, p in crates_req if st == 200 and not p.endswith("modified_id.csv"))
    mark("%s:served-record-bytes=%d" % (tag, served_bytes))

    # The input directory after the run.
    d = os.path.join(input_dir, "crates-io-osv")
    try:
        st = os.lstat(d)
        u, g = owner(st)
        mark("%s:dir-mode=%o:%s:%s" % (tag, stat.S_IMODE(st.st_mode), u, g))
        names = sorted(os.listdir(d))
    except OSError:
        mark("%s:dir:missing" % tag)
        names = []
    files = [n for n in names if n.endswith(".json") and not n.startswith(".")]
    mark("%s:dir-files=%d" % (tag, len(files)))
    if any(n.startswith(".") for n in names):
        mark("%s:dir:dot-files-left" % tag)
    if all(allowed(n[:-5]) for n in files):
        mark("%s:dir:names-allowed" % tag)
    bad_mode = 0
    total = 0
    for n in files:
        st = os.lstat(os.path.join(d, n))
        total += st.st_size
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or owner(st) != ("pezate-collect", "pezate-collect"):
            bad_mode += 1
    mark("%s:dir:files-%s" % (tag, "0600-collect" if bad_mode == 0 else "other-mode=%d" % bad_mode))
    mark("%s:dir-bytes=%d" % (tag, total))
    if any(os.lstat(os.path.join(d, n)).st_size > MAX_RECORD for n in files):
        mark("%s:dir:file-over-4MiB" % tag)

    mpath = os.path.join(input_dir, "crates-io-osv.manifest.json")
    try:
        with open(mpath, "rb") as f:
            m = json.loads(f.read())
        mark("%s:manifest:present" % tag)
    except (OSError, ValueError):
        m = None
        mark("%s:manifest:absent" % tag)
    mfiles = sorted(m.get("files", {})) if isinstance(m, dict) and isinstance(m.get("files"), dict) else []
    mover = sorted(m.get("oversized", {})) if isinstance(m, dict) and isinstance(m.get("oversized"), dict) else []
    if m is not None:
        mark("%s:manifest:files=%d" % (tag, len(mfiles)))
        mark("%s:manifest:oversized=%d" % (tag, len(mover)))
        if sorted(n[:-5] for n in files) == mfiles:
            mark("%s:manifest:matches-dir" % tag)
        if m.get("source") == SOURCE:
            mark("%s:manifest:source-ok" % tag)
        if m.get("index_url") == "https://storage.googleapis.com" + PREFIX + "modified_id.csv":
            mark("%s:manifest:index-url-ok" % tag)

    if want == "none":
        if not ids_req:
            mark("%s:requested:no-records" % tag)
    elif want == "good":
        want_req = sorted(GOOD_KEPT + GOOD_MAL + GOOD_WITHDRAWN + GOOD_OVERSIZED)
        if sorted(ids_req) == want_req:
            mark("%s:requested:exactly-kept" % tag)
        if not any(i in ids_req for i in GOOD_OTHER):
            mark("%s:requested:no-other-form" % tag)
        if not any(i in ids_req for i in GOOD_OTHER_MAL):
            mark("%s:requested:no-near-mal" % tag)
        if set(GOOD_MAL + GOOD_WITHDRAWN) <= set(ids_req):
            mark("%s:requested:mal-all" % tag)
        if mfiles == sorted(GOOD_KEPT + GOOD_MAL + GOOD_WITHDRAWN):
            mark("%s:manifest:files-are-kept" % tag)
        if mover == GOOD_OVERSIZED:
            mark("%s:manifest:oversized-is-big" % tag)
        if not os.path.lexists(os.path.join(d, GOOD_OVERSIZED[0] + ".json")):
            mark("%s:dir:no-oversized-file" % tag)
    elif want == "real":
        rc = os.environ.get("CO_RECOUNT", "")
        try:
            with open(rc) as f:
                r = json.load(f)
        except (OSError, ValueError):
            r = None
        if isinstance(r, dict):
            kept = set(r.get("kept", []))
            if set(ids_req) <= kept:
                mark("%s:requested:subset-of-kept" % tag)
            if set(mfiles) <= kept:
                mark("%s:manifest:files-subset-of-kept" % tag)
            idx = fw[-1] if fw else {}
            if idx.get("index_ids") == len(kept):
                mark("%s:index-ids-match-recount" % tag)
            if idx.get("other_ids") == r.get("other"):
                mark("%s:other-ids-match-recount" % tag)
        if len(ids_req) <= 500:
            mark("%s:requested:le-500" % tag)
    escape_check(tag)


def cmd_index(tag, idx, state, slice_path, t0):
    t0 = int(t0)
    ev = read_lines(slice_path)
    written = [data_of(j) for j in ev if j.get("event") == "lang_osv_index_written"]
    refused = [data_of(j) for j in ev if j.get("event") == "lang_osv_index_refused"]
    mark("%s:written-events=%d" % (tag, len(written)))
    mark("%s:refused-events=%d" % (tag, len(refused)))
    for d in refused:
        mark("%s:refused-code=%s" % (tag, code(d.get("code"))))
        det = d.get("detail")
        mark("%s:refused-detail=%s" % (tag, "null" if det is None else code(det)))
        if d.get("input") == SOURCE:
            mark("%s:refused-input=%s" % (tag, SOURCE))
    for d in written:
        for k in ("records", "refused", "lines", "withdrawn", "other_ecosystem", "other_range_type", "left_out"):
            v = d.get(k)
            if isinstance(v, int):
                mark("%s:written:%s=%d" % (tag, k.replace("_", "-"), v))
    try:
        st = os.lstat(idx)
    except OSError:
        mark("%s:index:absent" % tag)
        return
    u, g = owner(st)
    mark("%s:index:mode=%o:%s:%s" % (tag, stat.S_IMODE(st.st_mode), u, g))
    with open(idx, "rb") as f:
        data = f.read()
    mark("%s:index:sha256=%s" % (tag, hashlib.sha256(data).hexdigest()))
    head = data.split(b"\n", 1)[0].decode("ascii", "replace").split("\t")
    if len(head) == 3 and head[0] == "pezate-lang-osv-index/1":
        mark("%s:index:header-ok" % tag)
        mark("%s:index:lines=%s" % (tag, head[2] if head[2].isdigit() else "bad"))
        gen = parse_utc(head[1])
        try:
            with open(state) as f:
                s = json.load(f)
            ok = s["sources"][SOURCE]["last_success"]
        except (OSError, ValueError, KeyError, TypeError):
            ok = None
        if not isinstance(ok, int):
            mark("%s:index:no-last-success" % tag)
        elif gen == ok:
            mark("%s:index:generated-at-is-last-success" % tag)
        else:
            mark("%s:index:generated-at-differs" % tag)
        if gen is not None and gen < t0:
            mark("%s:index:generated-at-before-run" % tag)
        elif gen is not None:
            mark("%s:index:generated-at-not-before-run" % tag)
        ids = set()
        mal = set()
        for line in data.split(b"\n")[1:]:
            text = line.decode("ascii", "replace")
            f = text.split("\t")
            if len(f) >= 4:
                ids.add(f[3])
                if f[3].startswith("MAL-"):
                    mal.add(text)
        if ids == set(GOOD_KEPT + GOOD_MAL):
            mark("%s:index:ids-are-kept" % tag)
        mark("%s:index:mal-lines=%d" % (tag, len(mal)))
        if mal == MAL_LINES:
            mark("%s:index:mal-lines-are-versions" % tag)
        if any(i in ids for i in GOOD_WITHDRAWN):
            mark("%s:index:withdrawn-present" % tag)
        else:
            mark("%s:index:withdrawn-absent" % tag)
        if b"Synthetic" in data:
            mark("%s:index:has-record-text" % tag)
    else:
        mark("%s:index:header-bad" % tag)


def rewrite(path, data):
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        sys.exit("not a regular file: " + path)
    tmp = path + ".scenario-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fchown(fd, st.st_uid, st.st_gid)
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def cmd_mutate(what, input_dir, state):
    mpath = os.path.join(input_dir, "crates-io-osv.manifest.json")
    d = os.path.join(input_dir, "crates-io-osv")
    if what in ("incomplete", "unvouched"):
        with open(mpath, "rb") as f:
            m = json.loads(f.read())
        if what == "incomplete":
            m["complete"] = False
            rewrite(mpath, (json.dumps(m, separators=(",", ":")) + "\n").encode("ascii"))
        else:
            # The same content written another way: its SHA-256 is no
            # longer the one the fetcher's record names.
            rewrite(mpath, (json.dumps(m, indent=2) + "\n").encode("ascii"))
    elif what == "unlisted":
        src = os.path.join(d, GOOD_KEPT[0] + ".json")
        st = os.lstat(src)
        p = os.path.join(d, "RUSTSEC-2099-0098.json")
        with open(src, "rb") as f:
            data = f.read()
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data)
            os.fchown(fd, st.st_uid, st.st_gid)
        finally:
            os.close(fd)
    elif what == "changed":
        p = os.path.join(d, GOOD_KEPT[1] + ".json")
        with open(p, "rb") as f:
            data = f.read()
        rewrite(p, data + b" ")
    elif what == "no-success":
        with open(state, "rb") as f:
            s = json.loads(f.read())
        s["sources"][SOURCE]["last_success"] = None
        rewrite(state, (json.dumps(s, separators=(",", ":")) + "\n").encode("ascii"))
    else:
        sys.exit("mutate: unknown")
    mark("mutated:%s" % what)


def cmd_backdate(state, secs):
    secs = int(secs)
    with open(state, "rb") as f:
        s = json.loads(f.read())
    row = s.get("sources", {}).get(SOURCE)
    la = row.get("last_attempt") if isinstance(row, dict) else None
    if not isinstance(la, int):
        mark("backdate:no-last-attempt")
        return
    row["last_attempt"] = la - secs
    rewrite(state, (json.dumps(s, separators=(",", ":")) + "\n").encode("ascii"))
    mark("backdate:done")


LANG_LINE = "Language index (crates.io)"
T = r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"
AGE = r"([0-9]+[mhd] ago|in the future)"
# The label of the count of index lines on the written line of pezate
# status (the JSON member stays "records"). Change it here only.
LINE_COUNT_LABEL = "lines"
IN_PLACE = (T + r" \(" + AGE + r"\), data from " + T + r" \(" + AGE + r"\), "
            + re.escape(LINE_COUNT_LABEL) + r"=([0-9]+)")
LINE_WRITTEN = re.compile(re.escape(LANG_LINE) + r": written " + IN_PLACE)
LINE_REFUSED = re.compile(re.escape(LANG_LINE) + r": not written \(([a-z0-9_]{1,64})\)")
LINE_REFUSED_OLD = re.compile(re.escape(LANG_LINE) + r": not written \(([a-z0-9_]{1,64})\); last written " + IN_PLACE)


def index_head(path):
    """(generated_at, header count, newline count, bytes) or None."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    head = data.split(b"\n", 1)[0].decode("ascii", "replace").split("\t")
    if len(head) != 3 or head[0] != "pezate-lang-osv-index/1" or not head[2].isdigit():
        return ("bad", -1, data.count(b"\n"), len(data))
    return (head[1], int(head[2]), data.count(b"\n"), len(data))


def cmd_status(tag, text, js, idx):
    try:
        with open(text, errors="replace") as f:
            lines = [x.rstrip("\n") for x in f if x.startswith(LANG_LINE)]
    except OSError:
        lines = []
        mark("%s:text-unread" % tag)
    mark("%s:line-count=%d" % (tag, len(lines)))
    try:
        with open(js) as f:
            j = json.load(f)
        col = j.get("collector") if isinstance(j, dict) else None
        warns = j.get("collector_warnings") if isinstance(j, dict) else None
    except (OSError, ValueError):
        col, warns = None, None
        mark("%s:json-unread" % tag)
    if not isinstance(col, dict):
        mark("%s:json:no-collector" % tag)
        col = {}
    e = col.get("lang_osv_index")
    if e is None:
        mark("%s:json:absent" % tag)
        if not lines:
            mark("%s:no-line" % tag)
    elif isinstance(e, dict):
        mark("%s:json:last-result=%s" % (tag, code(e.get("last_result"))))
        if e.get("last_attempt") == col.get("written"):
            mark("%s:json:attempt-is-last-run" % tag)
        if all(e.get(k) is None for k in ("last_written", "records", "generated_at")):
            mark("%s:json:never-written" % tag)
        elif isinstance(e.get("records"), int):
            mark("%s:json:records=%d" % (tag, e["records"]))
            if e.get("last_written") == e.get("last_attempt"):
                mark("%s:json:written-at-attempt" % tag)
    else:
        mark("%s:json:bad-entry" % tag)
        e = {}
    if isinstance(warns, list):
        stale = [w for w in warns if isinstance(w, dict) and w.get("code") == "lang_osv_index_stale"]
        mark("%s:%s" % (tag, "warning:lang_osv_index_stale" if stale else "no-stale-hint"))
    ih = index_head(idx)
    if ih is None:
        mark("%s:index:absent" % tag)
    for line in lines:
        m = LINE_WRITTEN.fullmatch(line)
        if m:
            w, wage, g, gage, n = m.groups()
            mark("%s:line:written" % tag)
            mark("%s:line:records=%s" % (tag, n))
            mark("%s:line:written-age=%s" % (tag, wage.replace(" ", "-")))
            mark("%s:line:data-age=%s" % (tag, gage.replace(" ", "-")))
            if isinstance(e, dict) and (w, g, int(n)) == (e.get("last_written"), e.get("generated_at"), e.get("records")):
                if e.get("last_result") == "written":
                    mark("%s:line-matches-json" % tag)
            if ih is not None and ih[0] == g and ih[1] == int(n):
                mark("%s:line-matches-index" % tag)
            if ih is not None and ih[1] >= 0 and ih[2] == ih[1] + 1:
                mark("%s:index:newlines-are-header-and-lines" % tag)
            continue
        m = LINE_REFUSED_OLD.fullmatch(line)
        if m:
            mark("%s:line:not-written-with-last=%s" % (tag, m.group(1)))
            continue
        m = LINE_REFUSED.fullmatch(line)
        if m:
            c = m.group(1)
            mark("%s:line:not-written=%s" % (tag, c))
            if isinstance(e, dict) and e.get("last_result") == c and e.get("last_written") is None:
                mark("%s:line-matches-json" % tag)
            continue
        mark("%s:line:other" % tag)


def cmd_recount(copy, out):
    idx = os.path.join(copy, "modified_id.csv")
    rdir = os.path.join(copy, "records")
    try:
        size = os.path.getsize(idx)
    except OSError:
        mark("real-crates:index-absent")
        return
    mark("real-crates:index-present")
    mark("real-crates:index-bytes=%d" % size)
    mark("real-crates:index-%s-cap" % ("under" if size <= MAX_INDEX else "over"))
    kept, other, bad = [], 0, 0
    prefixes = {}
    with open(idx, "rb") as f:
        for raw in f:
            line = raw.rstrip(b"\n").decode("ascii", "replace")
            if "," not in line:
                bad += 1
                continue
            rid = line.split(",", 1)[1]
            if not INDEX_ID.fullmatch(rid):
                bad += 1
            elif allowed(rid):
                kept.append(rid)
            else:
                other += 1
                p = re.match(r"[A-Z]{1,12}", rid)
                k = p.group(0) if p else "nonupper"
                prefixes[k] = prefixes.get(k, 0) + 1
    mark("real-crates:index-lines=%d" % (len(kept) + other + bad))
    mark("real-crates:kept=%d" % len(kept))
    mark("real-crates:kept-rustsec=%d" % sum(1 for i in kept if i.startswith("RUSTSEC-")))
    mark("real-crates:kept-ghsa=%d" % sum(1 for i in kept if i.startswith("GHSA-")))
    mark("real-crates:kept-mal=%d" % sum(1 for i in kept if i.startswith("MAL-")))
    mark("real-crates:other=%d" % other)
    mark("real-crates:outside-grammar=%d" % bad)
    for k, n in sorted(prefixes.items()):
        mark("real-crates:other-prefix:%s=%d" % (k, n))
    if len(set(kept)) != len(kept):
        mark("real-crates:kept-repeated")
    have, missing, over, total, largest = 0, 0, 0, 0, 0
    for rid in kept:
        try:
            n = os.path.getsize(os.path.join(rdir, rid + ".json"))
        except OSError:
            missing += 1
            continue
        have += 1
        total += n
        largest = max(largest, n)
        if n > MAX_RECORD:
            over += 1
    mark("real-crates:records-for-kept=%d" % have)
    mark("real-crates:records-missing=%d" % missing)
    mark("real-crates:records-over-4MiB=%d" % over)
    mark("real-crates:records-bytes=%d" % total)
    mark("real-crates:largest-record-bytes=%d" % largest)
    with open(out, "w") as f:
        json.dump({"kept": kept, "other": other}, f)


def main():
    a = sys.argv[1:]
    if a[:1] == ["stage"] and len(a) == 3:
        cmd_stage(a[1], a[2])
    elif a[:1] == ["fetch"] and len(a) == 6:
        cmd_fetch(*a[1:])
    elif a[:1] == ["index"] and len(a) == 6:
        cmd_index(*a[1:])
    elif a[:1] == ["mutate"] and len(a) == 4:
        cmd_mutate(*a[1:])
    elif a[:1] == ["recount"] and len(a) == 3:
        cmd_recount(a[1], a[2])
    elif a[:1] == ["backdate"] and len(a) == 3:
        cmd_backdate(a[1], a[2])
    elif a[:1] == ["status"] and len(a) == 5:
        cmd_status(*a[1:])
    else:
        sys.exit("usage: see the top of this file")


if __name__ == "__main__":
    main()
