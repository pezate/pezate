# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Helpers of lib/deb_widen_guest.sh: the planner's widening of a
source-keyed feed (the Debian tracker) and its kernel meta package
hand-off, on a Debian test VM. Records and prints markers; judges
nothing (lib/verdict.py does, on the host).

Run in a disposable test VM only, as root:
python3 -I deb_widen.py <command> <args...>

  facts <inventory> <uname-r> <out-tsv>
  choose <inventory>
  images <inventory>
  metas <inventory>
  feed <release> <package> <fixed> <cve> <published>
  request widen <request.json> <keep-facts> <steps-file> <steps-out>
  request kernel <request.json> <keep-facts> <metas-file> <running-image>
          <fixed> <cve>
  answer <recording> <now> <expires> <host-id> <inventory-hash>
         <plan-id> <explain> <cve> <steps-file>
  audit <prefix> <plan-audit> <plan-from> <exec-audit> <exec-from> <plan-id>
  plan <prefix> <plan.json> <steps-file> <own-file>

<inventory> is the output of
  dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Architecture}|${Version}|${source:Package}|${source:Version}|${Source}\\n'
(dpkg-query(1): the source:Package and source:Version virtual fields,
and the Source field as written, empty when absent). Only entries
whose status is "ii" (installed) are read.

The two tables below are copied by hand from pezate's code, not read
from it, so the guest needs nothing of pezate's source:
  DEBIAN_META_IMAGES  crates/pezate-pkgver/src/kernel.rs
  KERNEL_SOURCES      crates/pezated-plan/src/widen.rs
When either changes there, change it here too.

The rules applied here to pick what the planner should match are the
widening rules as the coordinating change states them (Debian Policy
5.6.1): a binary is matched to its dpkg Source field; when that field
names a version in parentheses, `name (version)`, the binary is matched
at that source version whatever its own version (an epoch, say); without
parentheses, at its own version or that version and a binary-only
rebuild suffix +b<digits>; a field with a malformed parenthesis is
unknown and never matched. A source is picked only when each binary's
own version is its source version, that and +b<digits>, or ends with
its source version after a prefix (an epoch "1:", or Debian 13's login
"1:4.16.0-2+really"); the answer's new version for such a binary keeps
the prefix before the fixed source version (binary_to). Kernel images are matched with or without an
ABI part in their release; kfacts:uname-shape and images-abi/no-abi only
record which shape the image has. Standard library only.
"""

import hashlib
import json
import re
import sys

DEBIAN_META_IMAGES = (
    "linux-image-amd64",
    "linux-image-arm64",
    "linux-image-cloud-amd64",
    "linux-image-cloud-arm64",
    "linux-image-rt-amd64",
    "linux-image-rt-arm64",
)
KERNEL_SOURCES = (
    "linux",
    "linux-signed-amd64",
    "linux-signed-arm64",
    "linux-signed-i386",
)
# Sources tried first for the non-kernel advisory, in this order: small
# sources on any Debian base image. A qualifying source with a binary
# whose version carries an epoch its source version lacks (util-linux's
# bsdutils) comes before any without; within each group these first,
# then the others in name order.
PREFERRED = ("util-linux", "e2fsprogs", "openssl", "procps", "shadow")
MIN_BINARIES = 2
MAX_BINARIES = 16
# Appended to a source version to make the fed fixed version (the same
# as DW_SUFFIX in lib/deb_widen_guest.sh).
FIXED_SUFFIX = "+pzt1"
FEED_INPUT = b"pezate scenario synthetic debian-tracker input; not real data\n"

SAFE = re.compile(r"[A-Za-z0-9.+~:_-]{1,128}")
NAME = re.compile(r"[a-z0-9][a-z0-9.+-]{0,127}")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


def safe(v):
    s = ("true" if v else "false") if isinstance(v, bool) else str(v)
    return s if SAFE.fullmatch(s) else "bad"


def inventory(path):
    """name -> list of (arch, version, source, source_version, raw Source
    field), installed only."""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("|")
            if len(parts) != 7 or parts[0].strip() != "ii":
                continue
            _, name, arch, ver, src, srcver, raw = parts
            if not NAME.fullmatch(name):
                continue
            out.setdefault(name, []).append((arch, ver, src or name, srcver or ver, raw.strip()))
    return out


SOURCE_FIELD = re.compile(r"([a-z0-9][a-z0-9.+-]*)(?: \(([^() ]+)\))?")


def source_rule(name, ver, raw):
    """(source, source_version, how) of one installed binary, how being
    "paren" (the Source field names its version), "plain" (no version:
    the binary's own, or that and +b<n>) or None (unknown: never
    matched)."""
    if not raw:
        return name, ver, "plain"
    m = SOURCE_FIELD.fullmatch(raw)
    if not m:
        return None, None, None
    if m.group(2) is not None:
        return m.group(1), m.group(2), "paren"
    return m.group(1), ver, "plain"


def has_epoch(v):
    return re.match(r"[0-9]+:", v) is not None


def binary_prefix(ver, srcver):
    """What a binary's own version holds before its source version: ""
    when it is the source version or that and +b<n> (a binary-only
    rebuild, which a new source upload replaces), the rest when the
    version ends with the source version (an epoch, "1:"; or more, as
    Debian 13's login "1:4.16.0-2+really" from util-linux), None when
    the version does not end with the source version: no rule says what
    its new version would be."""
    if ver == srcver or same_build(ver, srcver):
        return ""
    if ver.endswith(srcver) and len(ver) > len(srcver):
        return ver[: len(ver) - len(srcver)]
    return None


def binary_to(ver, fixed):
    """The binary's own new version built from the source's fixed
    version: the same prefix before it (binary_prefix), so an epoch
    binary keeps its epoch. fixed is the source version and FIXED_SUFFIX."""
    src = fixed[: -len(FIXED_SUFFIX)] if fixed.endswith(FIXED_SUFFIX) else fixed
    pre = binary_prefix(ver, src)
    return (pre or "") + fixed


def same_build(binary, source):
    if binary == source:
        return True
    rest = binary[len(source):] if binary.startswith(source) else None
    return rest is not None and rest.startswith("+b") and rest[2:].isdigit()


def epoch_shape(binary, source):
    """True when binary is <epoch>:<source> or that and +b<digits>, the
    epoch one or more digits (Debian Policy 5.6.12: the epoch is the part
    before the first colon)."""
    epoch, sep, rest = binary.partition(":")
    return bool(sep) and epoch.isdigit() and same_build(rest, source)


def fixed_is_source(ver, srcver):
    """What the facts should say of a widened binary (the coordinating
    change): "none" (left out) when its version is its source version or
    that and +b<digits>, "epoch" when it is that with an epoch added
    (epoch_shape), "own" for any other version of its own."""
    if same_build(ver, srcver):
        return "none"
    return "epoch" if epoch_shape(ver, srcver) else "own"


def release_shape(release):
    """True when release is <upstream>-<abi>-<flavour>."""
    parts = release.split("-", 2)
    if len(parts) != 3:
        return False
    up, abi, flavour = parts
    return (bool(up) and up[0].isdigit() and all(c.isdigit() or c == "." for c in up)
            and abi.isdigit() and bool(flavour))


def is_release_image(name):
    if name.startswith("linux-image-unsigned-"):
        return True
    rest = name[len("linux-image-"):] if name.startswith("linux-image-") else ""
    return rest[:1].isdigit()


def image_matched(name):
    if name.startswith("linux-image-unsigned-") or name.endswith("-unsigned") or name.endswith("-dbg"):
        return False
    return release_shape(name[len("linux-image-"):])


def one(entries):
    """(version, source, source_version, raw) when every architecture agrees."""
    if len({(e[1], e[2], e[3], e[4]) for e in entries}) != 1:
        return None
    return entries[0][1:]


def cmd_facts(inv_path, uname, out_tsv):
    inv = inventory(inv_path)
    out = []
    out.append("kfacts:uname=" + safe(uname))
    out.append("kfacts:uname-shape=" + ("abi" if release_shape(uname) else "no-abi"))
    running = "linux-image-" + uname
    out.append("kfacts:running-image=" + (safe(running) if running in inv else "none"))
    rows = []
    metas = 0
    metas_kernel = 0
    abi = 0
    no_abi = 0
    for name in sorted(inv):
        if not (name.startswith("linux-image-") or name.startswith("linux-signed-")):
            continue
        for arch, ver, src, srcver, _ in inv[name]:
            in_table = name in DEBIAN_META_IMAGES
            ksrc = src in KERNEL_SOURCES
            rows.append("\t".join((name, arch, ver, src, srcver,
                                   "meta-table=" + ("yes" if in_table else "no"),
                                   "kernel-source=" + ("yes" if ksrc else "no"))))
            out.append("kfacts:pkg:%s:src=%s:ver=%s:meta-table=%s:kernel-source=%s" % (
                safe(name), safe(src), safe(ver), "yes" if in_table else "no",
                "yes" if ksrc else "no"))
            if in_table:
                metas += 1
                out.append("kfacts:meta-installed=" + safe(name))
                if ksrc:
                    metas_kernel += 1
            if ksrc and is_release_image(name):
                if image_matched(name):
                    abi += 1
                else:
                    no_abi += 1
    out.append("kfacts:meta-count=%d" % metas)
    out.append("kfacts:meta-from-kernel-source=%d" % metas_kernel)
    out.append("kfacts:images-abi=%d" % abi)
    out.append("kfacts:images-no-abi=%d" % no_abi)
    with open(out_tsv, "w", encoding="ascii", errors="replace") as f:
        f.write("# name\tarch\tversion\tsource\tsource_version\tin DEBIAN_META_IMAGES\tsource in KERNEL_SOURCES\n")
        f.write("# uname -r\t%s\n" % uname)
        for r in rows:
            f.write(r + "\n")
    out.append("kfacts:written")
    print("\n".join(out))


def candidates(inv):
    """source -> (source_version, [(binary, version, epoch)]) for sources
    whose every installed binary is matched by the widening rules (see
    the head of this file), all from one source version."""
    by_src = {}
    bad = set()
    for name, entries in inv.items():
        o = one(entries)
        if o is None:
            bad.add(entries[0][2])
            continue
        ver, _, _, raw = o
        src, srcver, how = source_rule(name, ver, raw)
        if how is None:
            bad.add(o[1])
            continue
        if how == "plain" and not same_build(ver, srcver):
            bad.add(src)
            continue
        # A version that does not end with its source version has no
        # rule for its new version (binary_prefix): its source is not
        # picked.
        if binary_prefix(ver, srcver) is None:
            bad.add(src)
            continue
        epoch = ver != srcver and has_epoch(ver) and not has_epoch(srcver)
        by_src.setdefault(src, []).append((name, ver, srcver, epoch))
    out = {}
    for src, bins in by_src.items():
        if src in bad or src in KERNEL_SOURCES or src.startswith("linux") or src.startswith("pezate"):
            continue
        # One source version for all, so one fixed version is above each.
        srcvers = {b[2] for b in bins}
        if len(srcvers) != 1:
            continue
        if not MIN_BINARIES <= len(bins) <= MAX_BINARIES:
            continue
        if not NAME.fullmatch(src):
            continue
        out[src] = (srcvers.pop(), sorted((b[0], b[1], b[3]) for b in bins))
    return out


def cmd_choose(inv_path):
    inv = inventory(inv_path)
    c = candidates(inv)

    def order(names):
        return [s for s in PREFERRED if s in names] + sorted(s for s in names if s not in PREFERRED)

    with_epoch = [s for s in c if any(b[2] for b in c[s][1])]
    ranked = order(with_epoch) + order([s for s in c if s not in with_epoch])
    if not ranked:
        return
    src = ranked[0]
    srcver, bins = c[src]
    pick = ("epoch-" if src in with_epoch else "") + ("preferred" if src in PREFERRED else "first-in-name-order")
    print("source\t%s\t%s\t%s" % (src, srcver, pick))
    for name, ver, epoch in bins:
        print("binary\t%s\t%s\t%s" % (name, ver, "epoch" if epoch else "plain"))


def cmd_images(inv_path):
    """The kernel images widening matches or counts: name, version, source, shape."""
    inv = inventory(inv_path)
    for name in sorted(inv):
        o = one(inv[name])
        if o is None or o[1] not in KERNEL_SOURCES or not is_release_image(name):
            continue
        print("%s\t%s\t%s\t%s" % (name, o[0], o[1], "abi" if image_matched(name) else "no-abi"))


def cmd_metas(inv_path):
    """The installed meta packages of the table built from a kernel source."""
    inv = inventory(inv_path)
    for name in DEBIAN_META_IMAGES:
        if name not in inv:
            continue
        o = one(inv[name])
        if o is None or o[1] not in KERNEL_SOURCES:
            continue
        print("%s\t%s\t%s" % (name, o[0], o[1]))


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def cmd_feed(release, package, fixed, cve, published):
    feed = {
        "schema": "pezate-feed/1",
        "source": "debian-tracker",
        "input_sha256": "sha256:" + hashlib.sha256(FEED_INPUT).hexdigest(),
        # The tracker's advisory id is the CVE id (pezate-plan-model feed.rs).
        "records": [{
            "id": cve,
            "published": published,
            "cves": [cve],
            "release": release,
            "package": package,
            "fixed": fixed,
        }],
    }
    sys.stdout.write(canon(feed))


def read_facts(req_path, keep):
    with open(req_path, encoding="utf-8") as fh:
        user = json.load(fh)["request"]["user"]
    a = user.index("BEGIN FACTS\n") + len("BEGIN FACTS\n")
    b = user.rindex("\nEND FACTS\n")
    f = json.loads(user[a:b])
    if not isinstance(f, dict):
        raise ValueError("facts")
    with open(keep, "w", encoding="ascii") as fh:
        json.dump(f, fh, indent=1, sort_keys=True, ensure_ascii=True)
    return f


def read_steps(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) == 3:
                out.append(tuple(p))
    return out


def cmd_request(mode, req_path, keep, *args):
    p = mode + ":"
    try:
        f = read_facts(req_path, keep)
    except Exception:
        print(p + "facts-unreadable")
        return
    out = [p + "facts-read"]
    advs = [x for x in f.get("advisories") or [] if isinstance(x, dict)]
    out.append(p + "facts-advisories=%d" % len(advs))
    for c in f.get("codes") or []:
        out.append(p + "code=" + safe(c))
    rk = f.get("running_kernel")
    if mode == "widen":
        steps_in, steps_out = args
        steps = read_steps(steps_in)
        want = {b: (v, fx) for b, v, fx in steps}
        got = {x.get("package"): x for x in advs}
        for b in sorted(want):
            if b not in got:
                out.append(p + "facts-missing=" + safe(b))
        for b in sorted(str(k) for k in got):
            if b not in want:
                out.append(p + "facts-extra=" + safe(b))
        if set(want) == set(got):
            out.append(p + "facts-cover-binaries")
        if all(b in got and got[b].get("installed") == v for b, (v, _) in want.items()):
            out.append(p + "facts-installed-ok")
        # The facts carry the source's fixed version for every binary, an
        # epoch binary's too (no epoch: the planner compares source
        # version with source version).
        for b, (v, fx) in sorted(want.items()):
            if has_epoch(v) and not has_epoch(fx):
                out.append(p + "epoch-binary=" + safe(b))
                if b in got:
                    out.append(p + "epoch-binary-fixed=%s=%s" % (safe(b), safe(got[b].get("fixed"))))
        if all(b in got and got[b].get("fixed") == fx for b, (_, fx) in want.items()):
            out.append(p + "facts-fixed-ok")
        if "kernel_meta" in f:
            out.append(p + "facts-kernel-meta=present")
        # Each binary's fixed_is_source against the rule (fixed_is_source
        # above); the "own" binaries go to <steps-out>.own, whose upgrade
        # steps the plan must list in fixed_unverified (cmd_plan).
        own = []
        differ = False
        for b, (v, fx) in sorted(want.items()):
            src = fx[: -len(FIXED_SUFFIX)] if fx.endswith(FIXED_SUFFIX) else fx
            exp = fixed_is_source(v, src)
            if exp == "own":
                own.append(b)
            if b not in got:
                differ = True
                continue
            g = got[b].get("fixed_is_source", "none")
            out.append(p + "fixed-is-source=%s=%s" % (safe(b), safe(g)))
            if g != exp:
                differ = True
                out.append(p + "fixed-is-source-differ=" + safe(b))
        if not differ:
            out.append(p + "fixed-is-source-ok")
        with open(steps_out + ".own", "w", encoding="utf-8") as fh:
            for b in own:
                fh.write(b + "\n")
        # The answer's steps: each binary from its installed version to its
        # own new version (binary_to), never the source's bare version.
        with open(steps_out, "w", encoding="utf-8") as fh:
            for b, (v, fx) in sorted(want.items()):
                to = binary_to(v, fx)
                if to != fx:
                    out.append(p + "binary-to=%s=%s" % (safe(b), safe(to)))
                fh.write("%s\t%s\t%s\n" % (b, v, to))
    else:
        metas_file, running_image, fixed, cve = args
        metas = {}
        with open(metas_file, encoding="utf-8") as fh:
            for line in fh:
                q = line.rstrip("\n").split("\t")
                if len(q) == 3:
                    metas[q[0]] = q[1]
        if isinstance(rk, dict):
            out.append(p + "running-summary=present")
            for key in ("open", "reboot_fixes"):
                if key in rk:
                    out.append(p + "running-summary:%s=%s" % (key, safe(rk[key])))
            if rk.get("package") == running_image:
                out.append(p + "running-summary:package-is-running-image")
            if rk.get("highest_fixed") == fixed:
                out.append(p + "running-summary:highest-fixed-is-fed")
        else:
            out.append(p + "running-summary=absent")
        km = [x for x in f.get("kernel_meta") or [] if isinstance(x, dict)]
        got = {}
        for x in km:
            got[x.get("package")] = x
            out.append(p + "meta-fact=" + safe(x.get("package")))
        if km:
            out.append(p + ("meta-facts-match-installed" if set(got) == set(metas) else "meta-facts-differ"))
            if all(x.get("kernel_fixed") == fixed for x in km):
                out.append(p + "meta-fact:kernel_fixed-is-fed")
            if all(metas.get(x.get("package")) == x.get("installed") for x in km):
                out.append(p + "meta-fact:installed-is-dpkg")
            if all(x.get("cves") == [cve] for x in km):
                out.append(p + "meta-fact:cves-are-fed")
        else:
            out.append(p + "meta-fact:absent")
        if any(x.get("package") in got for x in advs):
            out.append(p + "meta-is-affected-package")
    print("\n".join(out))


def cmd_answer(rec, now, expires, host_id, inv_hash, plan_id, explain, cve, steps_file):
    steps = [{"op": "snapshot"}]
    for name, frm, to in read_steps(steps_file):
        steps.append({"op": "package", "action": "upgrade", "name": name,
                      "from": frm, "to": to, "cves": [cve]})
    proc = {
        "schema": "procedure/v1",
        "plan_id": plan_id,
        "host_id": host_id,
        "created_at": now,
        "expires_at": expires,
        "inventory_hash": inv_hash,
        "explain": explain,
        "steps": steps,
    }
    with open(rec, "w", encoding="ascii") as f:
        json.dump({"text": canon(proc), "input_tokens": 0, "output_tokens": 0}, f, sort_keys=True)


def events(path, start):
    out = []
    try:
        with open(path, errors="replace") as f:
            for i, line in enumerate(f, 1):
                if i < start or not line.strip():
                    continue
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                if isinstance(j, dict):
                    d = j.get("data")
                    out.append((j.get("event"), d if isinstance(d, dict) else {}))
    except OSError:
        pass
    return out


def code(v):
    return v if isinstance(v, str) and CODE.fullmatch(v) else "bad"


def cmd_audit(prefix, plan_log, plan_from, exec_log, exec_from, plan_id):
    p = prefix + ":"
    out = []
    seen_w = set()
    planner = None
    made = False
    not_planned = 0
    for ev, d in events(plan_log, int(plan_from)):
        if ev == "feed_read" and d.get("source") == "debian-tracker":
            out.append(p + "feed-read=debian-tracker")
            w = d.get("widening")
            if isinstance(w, dict):
                for k in sorted(w):
                    v = w[k]
                    if isinstance(v, int) and CODE.fullmatch(k) and (k, v) not in seen_w:
                        seen_w.add((k, v))
                        out.append(p + "widening:%s=%d" % (k, v))
                        if v > 0:
                            out.append(p + "widening:%s-nonzero" % k)
        if d.get("plan_id") != plan_id:
            continue
        if ev == "plan_made":
            made = True
        elif ev == "plan_refused":
            out.append(p + "plan-refused=" + code(d.get("code")))
        elif ev == "affected_not_planned":
            not_planned += 1
        elif ev == "plan_submitted":
            planner = "submitted"
        elif ev == "plan_stored_for_hand_off":
            planner = "hand-off"
            for r in d.get("reasons") or []:
                out.append(p + "hand-off-reason=" + code(r))
        elif ev == "submit_failed":
            planner = "submit-failed=" + code(d.get("executor_code") or d.get("code"))
    if made:
        out.append(p + "plan-made")
    out.append(p + "affected-not-planned=%d" % not_planned)
    out.append(p + "planner=" + (planner or "none"))
    counts = {k: 0 for k in ("plan_accepted", "plan_refused", "hand_off_stored",
                             "auto_approved", "approval_issued")}
    for ev, d in events(exec_log, int(exec_from)):
        if ev in counts:
            counts[ev] += 1
    for k in sorted(counts):
        out.append(p + "exec:%s=%d" % (k, counts[k]))
    print("\n".join(dict.fromkeys(out)))


def cmd_plan(prefix, plan_path, steps_file, own_file):
    p = prefix + ":"
    try:
        with open(plan_path, encoding="utf-8") as f:
            proc = json.load(f)
        steps = proc["steps"]
        assert isinstance(steps, list)
    except Exception:
        print(p + "plan-file=absent")
        return
    out = [p + "plan-file=present"]
    want = {(n, frm, to) for n, frm, to in read_steps(steps_file)}
    got = set()
    for s in steps:
        if not isinstance(s, dict):
            continue
        if s.get("op") == "package":
            got.add((s.get("name"), s.get("from"), s.get("to")))
            out.append(p + "plan-step=%s:%s" % (safe(s.get("action")), safe(s.get("name"))))
    if got == want:
        out.append(p + "plan-steps-match")
    # fixed_unverified: the indexes of the upgrade steps of the "own"
    # binaries (own_file), increasing; left out when empty.
    with open(own_file, encoding="utf-8") as f:
        own = {line.strip() for line in f if line.strip()}
    exp = [i for i, s in enumerate(steps) if isinstance(s, dict) and s.get("op") == "package"
           and s.get("action") == "upgrade" and s.get("name") in own]
    fu = proc.get("fixed_unverified", [])
    if not isinstance(fu, list) or not fu:
        out.append(p + ("fixed-unverified=none" if "fixed_unverified" not in proc
                        else "fixed-unverified=bad"))
    for i in fu if isinstance(fu, list) else []:
        out.append(p + "fixed-unverified=" + safe(i))
        s = steps[i] if isinstance(i, int) and 0 <= i < len(steps) else None
        out.append(p + "fixed-unverified-step=" + (safe(s.get("name")) if isinstance(s, dict) else "bad"))
    out.append(p + ("fixed-unverified-ok" if fu == exp else "fixed-unverified-differ"))
    for n, _, _ in sorted(want - got):
        out.append(p + "plan-step-missing=" + safe(n))
    for n, _, _ in sorted(x for x in got - want if isinstance(x[0], str)):
        out.append(p + "plan-step-extra=" + safe(n))
    print("\n".join(out))


def main(argv):
    if len(argv) < 2:
        return 2
    cmd, args = argv[1], argv[2:]
    table = {
        "facts": (cmd_facts, 3),
        "choose": (cmd_choose, 1),
        "images": (cmd_images, 1),
        "metas": (cmd_metas, 1),
        "feed": (cmd_feed, 5),
        "answer": (cmd_answer, 9),
        "audit": (cmd_audit, 6),
        "plan": (cmd_plan, 4),
    }
    if cmd == "request" and len(args) >= 3:
        cmd_request(*args)
        return 0
    if cmd not in table or len(args) != table[cmd][1]:
        return 2
    table[cmd][0](*args)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
