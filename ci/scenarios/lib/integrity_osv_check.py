# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Helpers of lib/integrity_osv_guest.sh, inside a test VM, as root.

Each subcommand prints markers, one per line, which the guest records
in its phase. Nothing here prints text from a file it judges: only
fixed words, counts, the synthetic names and IDs this test made, and
codes checked to be [a-z0-9_].

  stage <tree>
      Writes the synthetic crates.io tree the stand-in of the OSV bucket
      serves (lib/osv_fake_serve.py): <tree>/modified_id.csv and
      <tree>/records/<id>.json, one record of the OpenSSF Malicious
      Packages ID form (MAL_ID, every version of MAL_CRATE) and one
      advisory (ADV_ID, ADV_CRATE below ADV_FIXED). Also writes
      <tree>/../recount.json (the kept IDs), as lib/crates_osv_check.py
      fetch reads for "real".
  payload <kind> <out>
      Writes the bytes of a .dep-v0 section: zlib-compressed JSON of the
      shape cargo-auditable documents (an object with "packages", each
      with "name", "version" and "source"). <kind> is one of PAYLOADS.
  addsection <src> <payload> <dst>
      Copies the ELF64 file <src> to <dst> with one more section named
      .dep-v0 holding <payload>: used when the image has no objcopy.
      Written from the ELF specification (System V gABI, "ELF Header"
      and "Sections"): the payload and a new section name string table
      (the old one plus ".dep-v0") are appended, then a new section
      header table (the old headers, the string table's header pointing
      at the new table, and one SHT_PROGBITS header for the payload),
      and e_shoff and e_shnum are set to it. The program headers and
      every loaded byte stay as they were, so the program still runs.
  section <file> <payload> <tag>
      Reads <file> as an ELF64 file and says whether its section named
      .dep-v0 holds exactly <payload>.
  index <idx> <tag>
      Says whether the scanner's index holds the lines of the two
      synthetic records.
  screen <tag> <text> <json> <idx> <want>
      Judges `pezate integrity` (<text>) and `pezate integrity --json`
      (<json>) after a scan, against the index's generated_at. <want> is
      "both" (the program has a listed crate and an advisory) or "mal"
      (only the listed crate).
  summary <tag> <summary>
      Says whether the planner's scan summary names any synthetic crate
      or ID (it must not: listings and matches are never acted on).
  status <tag> <before> <after>
      Compares two `pezate status --json` outputs: the plans, the
      hand-offs and the executor log's sequence.
"""

import json
import os
import re
import struct
import sys
import time
import zlib

# Made-up crate names and IDs only; no real crate, record or text.
MAL_ID = "MAL-2099-1"
MAL_CRATE = "scenario-synth-crate-m"
MAL_VERSION = "0.3.1"
ADV_ID = "RUSTSEC-2099-0101"
ADV_CRATE = "scenario-synth-crate-v"
ADV_VERSION = "1.2.0"
ADV_FIXED = "1.4.0"
OK_CRATE = "scenario-synth-crate-ok"
OK_VERSION = "2.0.0"
ROOT_CRATE = "scenario-synth-prog"
KEPT = [MAL_ID, ADV_ID]

DIR = "/usr/local/bin"
PROG = DIR + "/scenario-synth-prog"
PART = DIR + "/scenario-synth-prog-part"
CLEAN = DIR + "/scenario-synth-prog-clean"

SECTION = b".dep-v0"
SHT_PROGBITS = 1


def mark(m):
    print(m)


def put(path, data, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def record(rid, crate, events):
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
        }],
        "references": [{"type": "WEB", "url": "https://example.invalid/" + rid}],
    }
    return (json.dumps(r, indent=1, sort_keys=True) + "\n").encode("ascii")


def cmd_stage(tree):
    rdir = os.path.join(tree, "records")
    os.makedirs(rdir, exist_ok=True)
    for name in os.listdir(rdir):
        os.unlink(os.path.join(rdir, name))
    os.chmod(tree, 0o755)
    os.chmod(rdir, 0o755)
    recs = {
        MAL_ID: record(MAL_ID, MAL_CRATE, [{"introduced": "0"}]),
        ADV_ID: record(ADV_ID, ADV_CRATE, [{"introduced": "0"}, {"fixed": ADV_FIXED}]),
    }
    for rid, data in recs.items():
        put(os.path.join(rdir, rid + ".json"), data)
    now = int(time.time()) - 3600
    lines = ["%s,%s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 60 * i)), rid)
             for i, rid in enumerate(KEPT)]
    put(os.path.join(tree, "modified_id.csv"), ("\n".join(lines) + "\n").encode("ascii"))
    with open(os.path.join(os.path.dirname(os.path.abspath(tree)), "recount.json"), "w") as f:
        json.dump({"kept": KEPT, "other": 0}, f)
    mark("staged:records=%d" % len(recs))


def pkg(name, version, source="crates.io"):
    return {"name": name, "version": version, "source": source}


def doc(deps):
    root = dict(pkg(ROOT_CRATE, "0.1.0", "local"), root=True,
                dependencies=list(range(1, len(deps) + 1)))
    return json.dumps({"packages": [root] + deps}, sort_keys=True).encode("ascii")


# Each a .dep-v0 payload: zlib-compressed JSON (see the module text).
PAYLOADS = {
    # The listed crate and a version with an advisory, and one clean.
    "both": lambda: zlib.compress(doc([pkg(MAL_CRATE, MAL_VERSION), pkg(ADV_CRATE, ADV_VERSION),
                                       pkg(OK_CRATE, OK_VERSION)]), 9),
    # The listed crate and a clean one only.
    "mal": lambda: zlib.compress(doc([pkg(MAL_CRATE, MAL_VERSION), pkg(OK_CRATE, OK_VERSION)]), 9),
    # The fixed version of the advisory's crate and a clean crate.
    "clean": lambda: zlib.compress(doc([pkg(ADV_CRATE, ADV_FIXED), pkg(OK_CRATE, OK_VERSION)]), 9),
    # The "both" stream cut in the middle: it cannot be inflated, so the
    # list is not read in full. It names the advisory's crate, which
    # must not show up as a match.
    "cut": lambda: (lambda z: z[:len(z) // 2])(
        zlib.compress(doc([pkg(ADV_CRATE, ADV_VERSION), pkg(OK_CRATE, OK_VERSION)]), 9)),
}


def cmd_payload(kind, out):
    if kind not in PAYLOADS:
        sys.exit("payload: unknown kind")
    put(out, PAYLOADS[kind](), 0o600)
    mark("payload:%s:bytes=%d" % (kind, os.path.getsize(out)))


class Elf:
    """The ELF64 little-endian header fields this file uses (gABI)."""

    def __init__(self, data):
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise ValueError("not ELF64 little-endian")
        self.data = data
        self.shoff = struct.unpack_from("<Q", data, 0x28)[0]
        self.shentsize, self.shnum, self.shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        if self.shentsize != 64 or self.shnum == 0 or self.shstrndx >= self.shnum:
            raise ValueError("section headers not of the plain form")

    def shdr(self, i):
        return list(struct.unpack_from("<IIQQQQIIQQ", self.data, self.shoff + 64 * i))

    def strtab(self):
        h = self.shdr(self.shstrndx)
        return self.data[h[4]:h[4] + h[5]]

    def find(self, name):
        tab = self.strtab()
        for i in range(self.shnum):
            h = self.shdr(i)
            end = tab.find(b"\0", h[0])
            if end >= 0 and tab[h[0]:end] == name:
                return self.data[h[4]:h[4] + h[5]]
        return None


def cmd_addsection(src, payload_path, dst):
    with open(src, "rb") as f:
        data = f.read()
    with open(payload_path, "rb") as f:
        payload = f.read()
    e = Elf(data)
    if e.find(SECTION) is not None:
        sys.exit("addsection: the file has a .dep-v0 section already")
    out = bytearray(data)

    def align(n):
        while len(out) % n:
            out.append(0)

    align(8)
    p_off = len(out)
    out += payload
    tab = e.strtab()
    name_off = len(tab)
    newtab = tab + SECTION + b"\0"
    s_off = len(out)
    out += newtab
    align(8)
    sh_off = len(out)
    for i in range(e.shnum):
        h = e.shdr(i)
        if i == e.shstrndx:
            h[4], h[5] = s_off, len(newtab)
        out += struct.pack("<IIQQQQIIQQ", *h)
    # sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link,
    # sh_info, sh_addralign, sh_entsize: not loaded (no SHF_ALLOC).
    out += struct.pack("<IIQQQQIIQQ", name_off, SHT_PROGBITS, 0, 0, p_off, len(payload), 0, 0, 1, 0)
    struct.pack_into("<Q", out, 0x28, sh_off)
    struct.pack_into("<H", out, 0x3C, e.shnum + 1)
    put(dst, bytes(out), 0o755)
    mark("addsection:done")


def cmd_section(path, payload_path, tag):
    with open(payload_path, "rb") as f:
        payload = f.read()
    try:
        with open(path, "rb") as f:
            got = Elf(f.read()).find(SECTION)
    except (OSError, ValueError):
        mark("%s:elf:unreadable" % tag)
        return
    if got is None:
        mark("%s:elf:no-section" % tag)
    elif got == payload:
        mark("%s:elf:section-ok" % tag)
    else:
        mark("%s:elf:section-differs" % tag)


def index_head(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, []
    lines = data.decode("ascii", "replace").split("\n")
    head = lines[0].split("\t")
    gen = head[1] if len(head) == 3 and head[0] == "pezate-lang-osv-index/1" else None
    return gen, [ln.split("\t") for ln in lines[1:] if ln]


def cmd_index(idx, tag):
    gen, rows = index_head(idx)
    if gen is None:
        mark("%s:index:absent-or-bad" % tag)
        return
    mark("%s:index:header-ok" % tag)
    mark("%s:index:lines=%d" % (tag, len(rows)))
    want = {
        ("r", "crates.io", MAL_CRATE, MAL_ID, "i:0"): "mal-line",
        ("r", "crates.io", ADV_CRATE, ADV_ID, "i:0,f:" + ADV_FIXED): "adv-line",
    }
    for r in rows:
        k = want.get(tuple(r))
        if k:
            mark("%s:index:%s" % (tag, k))
    if sorted({r[3] for r in rows if len(r) == 5}) == sorted(KEPT):
        mark("%s:index:ids-are-synthetic" % tag)


def load_json(path):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read())
    except (OSError, ValueError):
        return None


def item(rid, crate, version):
    return {"id": rid, "ecosystem": "crates.io", "name": crate, "version": version}


def cmd_screen(tag, text_path, json_path, idx, want):
    gen, _ = index_head(idx)
    if gen is None:
        mark("%s:no-index-date" % tag)
        return
    try:
        with open(text_path, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except OSError:
        text = ""
    lines = text.split("\n")
    lw = "with an embedded dependency list"
    mal_head = ("Listed as malicious: 1 of 3 programs %s have a crate version on the OpenSSF "
                "Malicious Packages list in the index of %s" % (lw, gen))
    incomplete = ", 1 not checked, as a list was not read in full (deps_list_incomplete)"
    mal_line = ("  %s: %s %s is listed as malicious by OpenSSF Malicious Packages (%s); "
                "check it yourself before trusting this program" % (PROG, MAL_CRATE, MAL_VERSION, MAL_ID))
    adv_head = "OSV matches: 1 of 3 programs %s matched an advisory in the index of %s" % (lw, gen)
    adv_line = "  %s: %s %s (%s)" % (PROG, ADV_CRATE, ADV_VERSION, ADV_ID)

    def at(s):
        return lines.index(s) if s in lines else -1

    heads = {"mal-head": mal_head, "mal-head-with-incomplete": mal_head + incomplete,
             "adv-head": adv_head, "adv-head-with-incomplete": adv_head + incomplete}
    pos = {}
    for k, s in heads.items():
        i = at(s)
        if i >= 0:
            mark("%s:text:%s" % (tag, k))
            pos[k] = i
    i_mal = at(mal_line)
    i_adv = at(adv_line)
    if i_mal >= 0:
        mark("%s:text:mal-line" % tag)
    if i_adv >= 0:
        mark("%s:text:adv-line" % tag)
    mh = pos.get("mal-head", pos.get("mal-head-with-incomplete", -1))
    ah = pos.get("adv-head", pos.get("adv-head-with-incomplete", -1))
    if mh >= 0 and i_mal == mh + 1:
        mark("%s:text:mal-line-under-its-head" % tag)
    if ah >= 0 and i_adv == ah + 1:
        mark("%s:text:adv-line-under-its-head" % tag)
    if mh >= 0 and ah >= 0:
        mark("%s:text:%s" % (tag, "mal-before-adv" if mh < ah else "adv-before-mal"))
    found = at_prefix(lines, "Found: ")
    if mh >= 0 and found >= 0 and found < mh:
        mark("%s:text:mal-after-found" % tag)
    n_incomplete = sum(1 for ln in lines if ln.endswith(incomplete))
    mark("%s:text:incomplete-lines=%d" % (tag, n_incomplete))
    mark("%s:text:mal-heads=%d" % (tag, sum(1 for ln in lines if ln.startswith("Listed as malicious: "))))
    mark("%s:text:osv-index-lines=%d" % (tag, sum(1 for ln in lines if ln.startswith("OSV index: "))))
    # The listed crate is never shown as an advisory, nor the advisory as
    # a listing; the cut list's crate shows nowhere as a match.
    if not any(MAL_ID in ln for ln in lines if ln.startswith("  ") and "is listed as malicious" not in ln):
        mark("%s:text:mal-id-only-on-listing" % tag)
    if not any(ADV_ID in ln for ln in lines if "is listed as malicious" in ln):
        mark("%s:text:adv-id-not-on-listing" % tag)
    if not any(ln.startswith("  %s:" % PART) or ln.startswith("  %s:" % CLEAN) for ln in lines):
        mark("%s:text:part-and-clean-not-listed" % tag)
    if not any(re.search(r"\bsafe\b", ln) and "not safe" not in ln for ln in lines):
        mark("%s:text:never-called-safe" % tag)

    j = load_json(json_path)
    if not isinstance(j, dict):
        mark("%s:json:unreadable" % tag)
        return
    top = j.get("osv") if isinstance(j.get("osv"), dict) else {}
    for k in ("files_checked", "files_stale", "files_incomplete", "files_matched", "matches",
              "files_malicious", "malicious"):
        v = top.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            mark("%s:json:%s=%d" % (tag, k.replace("_", "-"), v))
    if top.get("index") == "read":
        mark("%s:json:index-read" % tag)
    if top.get("generated_at") == gen:
        mark("%s:json:generated-at-is-index" % tag)
    if top.get("stale") is False:
        mark("%s:json:not-stale" % tag)
    facts = {f.get("path"): f for f in j.get("facts", []) if isinstance(f, dict)}
    for name, path in (("prog", PROG), ("part", PART), ("clean", CLEAN)):
        f = facts.get(path)
        if f is None:
            mark("%s:json:%s:absent" % (tag, name))
            continue
        if f.get("registered") is False:
            mark("%s:json:%s:unmanaged" % (tag, name))
        o = f.get("osv")
        if not isinstance(o, dict):
            mark("%s:json:%s:no-osv" % (tag, name))
            continue
        mark("%s:json:%s:checked=%s" % (tag, name, "true" if o.get("checked") is True else "false"))
        r = o.get("reason")
        mark("%s:json:%s:reason=%s" % (tag, name, r if isinstance(r, str) and re.fullmatch(r"[a-z0-9_]{1,64}", r) else
                                         ("null" if r is None else "bad")))
        m, mal = o.get("matches"), o.get("malicious")
        mark("%s:json:%s:matches=%d" % (tag, name, len(m) if isinstance(m, list) else -1))
        mark("%s:json:%s:malicious=%d" % (tag, name, len(mal) if isinstance(mal, list) else -1))
        if name == "prog":
            if mal == [item(MAL_ID, MAL_CRATE, MAL_VERSION)]:
                mark("%s:json:prog:malicious-is-the-listing" % tag)
            if want == "both" and m == [item(ADV_ID, ADV_CRATE, ADV_VERSION)]:
                mark("%s:json:prog:matches-is-the-advisory" % tag)
            if isinstance(m, list) and not any(isinstance(x, dict) and x.get("id") == MAL_ID for x in m):
                mark("%s:json:prog:listing-not-in-matches" % tag)
            if isinstance(mal, list) and not any(isinstance(x, dict) and x.get("id") == ADV_ID for x in mal):
                mark("%s:json:prog:advisory-not-in-malicious" % tag)
        if name == "part":
            emb = (f.get("elf") or {}).get("embedded") or []
            probs = sorted({p for e in emb if isinstance(e, dict) for p in e.get("problems", [])
                            if isinstance(p, str) and re.fullmatch(r"[a-z0-9_]{1,64}", p)})
            for p in probs:
                mark("%s:json:part:list-problem=%s" % (tag, p))


def at_prefix(lines, p):
    for i, ln in enumerate(lines):
        if ln.startswith(p):
            return i
    return -1


def cmd_summary(tag, path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        mark("%s:summary:absent" % tag)
        return
    mark("%s:summary:present" % tag)
    words = [w.encode() for w in (MAL_ID, ADV_ID, MAL_CRATE, ADV_CRATE, "MAL-")]
    if any(w in data for w in words):
        mark("%s:summary:names-synthetic" % tag)
    else:
        mark("%s:summary:no-synthetic-name" % tag)


def cmd_status(tag, before, after):
    a, b = load_json(before), load_json(after)
    if not isinstance(a, dict) or not isinstance(b, dict):
        mark("%s:status:unreadable" % tag)
        return

    def ids(v, key):
        return sorted(str(p.get("plan_id")) for p in v.get(key) or [] if isinstance(p, dict))

    mark("%s:status:plans-before=%d" % (tag, len(ids(a, "plans"))))
    mark("%s:status:plans-after=%d" % (tag, len(ids(b, "plans"))))
    if ids(a, "plans") == ids(b, "plans"):
        mark("%s:status:no-new-plan" % tag)
    if ids(a, "hand_offs") == ids(b, "hand_offs"):
        mark("%s:status:no-new-hand-off" % tag)
    la, lb = (a.get("log") or {}).get("seq"), (b.get("log") or {}).get("seq")
    if la == lb:
        mark("%s:status:exec-log-unchanged" % tag)
    else:
        mark("%s:status:exec-log-moved" % tag)
    if b.get("running") in (None, False, [], {}):
        mark("%s:status:nothing-running" % tag)


def main():
    a = sys.argv[1:]
    cmds = {"stage": (1, cmd_stage), "payload": (2, cmd_payload), "addsection": (3, cmd_addsection),
            "section": (3, cmd_section), "index": (2, cmd_index), "screen": (5, cmd_screen),
            "summary": (2, cmd_summary), "status": (3, cmd_status)}
    if not a or a[0] not in cmds or len(a) - 1 != cmds[a[0]][0]:
        sys.exit("usage: see the top of this file")
    cmds[a[0]][1](*a[1:])


if __name__ == "__main__":
    main()
