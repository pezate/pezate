# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/setup_inspect_guest.sh inside a disposable test VM, as root
# (k44). Starts the setup inspector the way pezate-setup-root starts it,
# reads its facts, and holds the small helpers the phase needs. Standard
# library only; every output is a marker per line on stdout.
#
#   setup_inspect_drive.py run <out-dir> <run> lower|direct
#       [--arg <a>] [--stdout pipe|pty|file] [--timeout <s>]
#   setup_inspect_drive.py facts <run> <facts-file> [--root <dir>]
#       [--os-release <file>] [--dpkg-list <file>] [--root-fs-type <t>]
#       [--port tcp:<n>|udp:<n>]... [--unit <name>]... [--hostname <h>]
#       [--addresses <file>]
#   setup_inspect_drive.py caps <base-facts> <caps-facts> <added>
#       <refused-name> <bad-name>
#   setup_inspect_drive.py listen <ready-file> <tcp-port> <udp-port> <s>
#   setup_inspect_drive.py hold-dpkg-lock <ready-file> <s>
#
# `run`: the child is spawned as the launcher spawns pezate-setup-lower
# (crate pezate-setup-root, real.rs): uid and gid of pezate-setup, an
# empty supplementary group list, the environment PATH only, working
# directory /, stdin /dev/null, stderr /dev/null, no descriptor above 2.
# `lower` runs /usr/libexec/pezate/pezate-setup-lower inspect (which
# checks the ids, calls setsid and PR_SET_NO_NEW_PRIVS and executes the
# inspector), `direct` the inspector itself with --arg as its argument.
# stdout is a pipe (read up to FACTS_MAX + 1 bytes), the follower end of
# a pseudo-terminal (pty(7)), or a regular file. The bytes are written
# to <out-dir>/setup-inspect-<run>.out. Markers: <run>:rc=<n> |
# <run>:rc=signal-<n> | <run>:rc=timeout, <run>:finished |
# <run>:timed-out, <run>:out-bytes=<n>, <run>:spawn-failed.
#
# `facts`: checks one output against pezate-setup-facts/1 (crate
# pezate-setup-inspect, lib.rs) and prints what it holds (markers listed
# at the top of lib/setup_inspect_guest.sh). The comparisons with the
# host (os-release, the installed packages, the .wants directories, the
# snapper configurations, the type of /, the addresses) use the files
# given, so the unit tests run on a fake tree.

import argparse
import ipaddress
import json
import os
import pty
import pwd
import re
import select
import signal
import socket
import subprocess
import sys
import time

INSPECT = "/usr/libexec/pezate/pezate-setup-inspect"
LOWER = "/usr/libexec/pezate/pezate-setup-lower"
USER = "pezate-setup"
CHILD_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
FACTS_MAX = 256 * 1024
SCHEMA = "pezate-setup-facts/1"
KEYS = ["schema", "os", "package_manager", "packages", "units", "listening",
        "snapper_configs", "root_fs", "fstab", "swap", "tools", "dropped",
        "refused", "over_limit", "unread_entries", "unread"]
SUB_KEYS = {
    "os": ["id", "version_id", "version_codename"],
    "package_manager": ["apt", "dnf"],
    "root_fs": ["type", "subvolume"],
    "fstab": ["root_entry", "root_type"],
    "tools": ["btrfs", "needrestart", "packagekitd", "polkitd", "snapper", "ssh_keygen"],
    "dropped": ["os", "packages", "units", "listening", "snapper_configs"],
    "refused": ["units"],
    "over_limit": ["packages", "units", "listening", "snapper_configs"],
    "unread_entries": ["units", "snapper_configs"],
}
SOURCES = ["os_release", "dpkg_status", "systemd_lib", "systemd_etc",
           "proc_net_tcp", "proc_net_tcp6", "proc_net_udp", "proc_net_udp6",
           "snapper_configs", "mountinfo", "fstab", "swaps"]
DPKG_WORDS = ["dpkg_status:too_large", "dpkg_status:bad_field",
              "dpkg_status:io", "dpkg_status:other"]
SUBVOLUME = ["top_level", "subvolume", "not_btrfs"]
SWAP = ["none", "partition", "file", "mixed", "other"]
WANTS_BASES = ["usr/lib/systemd/system", "etc/systemd/system"]
PLAIN = re.compile(r"^[\x21-\x7e]*$")


def clean(s):
    return re.sub(r"[^A-Za-z0-9._,:/=+@-]", "_", str(s))[:120]


# ---------------------------------------------------------------- run

def _read_until(fd, proc, deadline, cap):
    """Read fd until EOF and the child's exit, or the deadline."""
    buf = b""
    os.set_blocking(fd, False)
    eof = False
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return buf, False
        if eof:
            if proc.poll() is not None:
                return buf, True
            time.sleep(0.05)
            continue
        r, _, _ = select.select([fd], [], [], min(left, 0.2))
        if r:
            try:
                b = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                # EIO on a pseudo-terminal whose follower side closed.
                b = b""
            if not b:
                eof = True
                continue
            if len(buf) <= cap:
                buf += b[: cap + 1 - len(buf)]


def do_run(a):
    pw = pwd.getpwnam(USER)
    if a.via == "lower":
        argv = [LOWER, "inspect"]
    else:
        argv = [INSPECT] + ([a.arg] if a.arg is not None else [])
    out_path = os.path.join(a.out_dir, "setup-inspect-%s.out" % a.run)
    marks = []
    reader = None
    child_out = None
    close_after = []
    if a.stdout == "pipe":
        reader, child_out = os.pipe()
        close_after.append(child_out)
    elif a.stdout == "pty":
        reader, child_out = pty.openpty()
        close_after.append(child_out)
    else:
        child_out = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o644)
        os.fchown(child_out, pw.pw_uid, pw.pw_gid)
        close_after.append(child_out)
    try:
        proc = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=child_out, stderr=subprocess.DEVNULL,
            env={"PATH": CHILD_PATH}, cwd="/", close_fds=True,
            user=pw.pw_uid, group=pw.pw_gid, extra_groups=[])
    except (OSError, TypeError, ValueError) as e:
        print("%s:spawn-failed" % a.run)
        print("%s:spawn-error=%s" % (a.run, clean(type(e).__name__)))
        return 0
    finally:
        for fd in close_after:
            os.close(fd)
    deadline = time.monotonic() + a.timeout
    data = b""
    if reader is not None:
        data, done = _read_until(reader, proc, deadline, FACTS_MAX)
        os.close(reader)
    else:
        done = True
    rc = None
    try:
        rc = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        done = False
    if not done or rc is None:
        proc.kill()
        proc.wait()
        marks += ["%s:timed-out" % a.run, "%s:rc=timeout" % a.run]
    else:
        marks.append("%s:finished" % a.run)
        marks.append("%s:rc=%s" % (a.run, rc if rc >= 0 else "signal-%d" % -rc))
    if a.stdout == "file":
        with open(out_path, "rb") as f:
            data = f.read()
    else:
        with open(out_path, "wb") as f:
            f.write(data)
    marks.append("%s:out-bytes=%d" % (a.run, len(data)))
    print("\n".join(marks))
    return 0


# -------------------------------------------------------------- facts

def _no_dups(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError("duplicate key")
        seen.add(k)
    return dict(pairs)


def parse_doc(raw):
    """(doc or None, marks about the bytes)."""
    marks = []
    if not raw:
        return None, ["json=empty"]
    if raw.endswith(b"\n") and raw.count(b"\n") == 1:
        marks.append("one-line")
    else:
        marks.append("not-one-line")
    if len(raw) <= FACTS_MAX:
        marks.append("size-ok")
    else:
        marks.append("size-over")
    try:
        text = raw.decode("ascii")
        doc = json.loads(text, object_pairs_hook=_no_dups)
    except (UnicodeDecodeError, ValueError):
        return None, marks + ["json=bad"]
    if not isinstance(doc, dict):
        return None, marks + ["json=not-object"]
    if b"\\" in raw:
        marks.append("has-escape")
    return doc, marks + ["json=one-document"]


def _is_bool(v):
    return isinstance(v, bool)


def _is_count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _plain(v):
    return isinstance(v, str) and v != "" and PLAIN.match(v) and '"' not in v and "\\" not in v


def shape_errors(d):
    """The ways d does not fit pezate-setup-facts/1; empty when it fits."""
    e = []
    if list(d.keys()) != KEYS:
        e.append("keys")
        return e
    if d["schema"] != SCHEMA:
        e.append("schema")
    for k, sub in SUB_KEYS.items():
        if not isinstance(d[k], dict) or list(d[k].keys()) != sub:
            e.append(k)
    if e:
        return e
    for k in SUB_KEYS["os"]:
        if not (d["os"][k] is None or _plain(d["os"][k])):
            e.append("os." + k)
    for k in ("package_manager", "tools"):
        if not all(_is_bool(v) for v in d[k].values()):
            e.append(k)
    for k in ("dropped", "refused", "over_limit", "unread_entries"):
        if not all(_is_count(v) for v in d[k].values()):
            e.append(k)
    p = d["packages"]
    if not (isinstance(p, list) and all(isinstance(x, list) and len(x) == 2 and _plain(x[0]) and _plain(x[1]) for x in p)):
        e.append("packages")
    elif [x[0] for x in p] != sorted(set(x[0] for x in p)):
        e.append("packages-order")
    for k in ("units", "snapper_configs"):
        v = d[k]
        if not (isinstance(v, list) and all(_plain(x) for x in v)):
            e.append(k)
        elif v != sorted(set(v)):
            e.append(k + "-order")
    li = d["listening"]
    ok = isinstance(li, list) and all(
        isinstance(x, list) and len(x) == 2 and x[0] in ("tcp", "udp") and _is_count(x[1]) and 1 <= x[1] <= 65535
        for x in li)
    if not ok:
        e.append("listening")
    elif [tuple(x) for x in li] != sorted({(x[0], x[1]) for x in li}):
        e.append("listening-order")
    rf = d["root_fs"]
    if not (rf["type"] is None or _plain(rf["type"])) or rf["subvolume"] not in SUBVOLUME + [None]:
        e.append("root_fs")
    fs = d["fstab"]
    if not _is_bool(fs["root_entry"]) or not (fs["root_type"] is None or _plain(fs["root_type"])) \
            or fs["root_entry"] != (fs["root_type"] is not None):
        e.append("fstab")
    if d["swap"] not in SWAP + [None]:
        e.append("swap")
    un = d["unread"]
    if not (isinstance(un, list) and all(x in SOURCES or x in DPKG_WORDS for x in un)):
        e.append("unread")
    return e


def read_os_release(path):
    vals = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                    v = v[1:-1]
                vals[k] = v
    except OSError:
        return None
    return vals


def wants_entries(root):
    """Every name in a *.wants directory of the two systemd bases."""
    names = set()
    for base in WANTS_BASES:
        top = os.path.join(root, base)
        try:
            dirs = os.listdir(top)
        except OSError:
            continue
        for dn in dirs:
            p = os.path.join(top, dn)
            if not dn.endswith(".wants") or not os.path.isdir(p):
                continue
            try:
                names.update(os.listdir(p))
            except OSError:
                pass
    return names


def host_addresses(path):
    """The non-zero local addresses of /proc/net/{tcp,udp}[6] copies,
    in the forms an output could show: the hex of the file and the text
    form."""
    forms = set()
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return forms
    for line in lines:
        fields = line.split()
        if len(fields) < 3 or ":" not in fields[1]:
            continue
        for pair in (fields[1], fields[2]):
            hexaddr = pair.rsplit(":", 1)[0]
            if not re.fullmatch(r"[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}", hexaddr) or set(hexaddr) == {"0"}:
                continue
            forms.add(hexaddr.upper())
            raw = bytes.fromhex(hexaddr)
            if len(raw) == 4:
                forms.add(str(ipaddress.IPv4Address(raw[::-1])))
            else:
                words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                a6 = ipaddress.IPv6Address(words)
                forms.add(str(a6))
                if a6.ipv4_mapped:
                    forms.add(str(a6.ipv4_mapped))
    return forms


def facts_marks(run, raw, a):
    m = []
    doc, bm = parse_doc(raw)
    m += bm
    if doc is None:
        return [run + ":" + x for x in m]
    errs = shape_errors(doc)
    m += ["shape-ok"] if not errs else ["shape-bad=" + ",".join(errs)]
    if errs and "keys" in errs:
        return [run + ":" + x for x in m]
    m.append("schema=" + clean(doc.get("schema")))
    if errs:
        return [run + ":" + x for x in m]
    os_ = doc["os"]
    for k in SUB_KEYS["os"]:
        m.append("os:%s=%s" % (k, clean(os_[k]) if os_[k] is not None else "null"))
    if a.os_release:
        rel = read_os_release(a.os_release)
        if rel is None:
            m.append("os:release-unreadable")
        elif all(os_[k] == rel.get(k.upper()) for k in SUB_KEYS["os"]):
            m.append("os:matches-os-release")
        else:
            m.append("os:differs-from-os-release")
    m.append("apt=%s" % str(doc["package_manager"]["apt"]).lower())
    m.append("dnf=%s" % str(doc["package_manager"]["dnf"]).lower())
    pk = doc["packages"]
    m.append("packages=%d" % len(pk))
    m.append("packages=some" if pk else "packages=none")
    if a.dpkg_list:
        have = set()
        with open(a.dpkg_list, encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2:
                    have.add((p[0], p[1]))
        extra = [x for x in pk if (x[0], x[1]) not in have]
        m.append("packages:subset-of-dpkg" if not extra else "packages:not-in-dpkg=%d" % len(extra))
        m.append("packages:dpkg-installed=%d" % len({n for n, _ in have}))
    un = doc["units"]
    m.append("units=%d" % len(un))
    m.append("units=some" if un else "units=none")
    for u in a.unit:
        m.append(("unit-listed:" if u in un else "unit-missing:") + clean(u))
    if a.root is not None:
        ent = wants_entries(a.root)
        missing = [u for u in un if u not in ent]
        m.append("units:all-in-wants-dirs" if not missing else "units:not-in-wants-dirs=%d" % len(missing))
        sn = doc["snapper_configs"]
        try:
            names = sorted(os.listdir(os.path.join(a.root, "etc/snapper/configs")))
        except OSError:
            names = None
        if names is None:
            m.append("snapper:no-dir")
        elif sn == names:
            m.append("snapper:matches-dir")
        else:
            m.append("snapper:differs-from-dir")
    m.append("snapper_configs=%d" % len(doc["snapper_configs"]))
    li = [tuple(x) for x in doc["listening"]]
    m.append("listening=%d" % len(li))
    for p in a.port:
        proto, n = p.split(":", 1)
        m.append(("listen:" if (proto, int(n)) in li else "listen-missing:") + "%s:%s" % (proto, n))
    rf = doc["root_fs"]
    m.append("root-fs=%s/%s" % (rf["type"] or "null", rf["subvolume"] or "null"))
    if a.root_fs_type:
        m.append("root-fs:type-matches" if rf["type"] == a.root_fs_type else "root-fs:type-differs")
    fs = doc["fstab"]
    m.append("fstab=%s/%s" % (str(fs["root_entry"]).lower(), fs["root_type"] or "null"))
    m.append("swap=%s" % (doc["swap"] or "null"))
    for k, v in doc["tools"].items():
        m.append("tool:%s=%s" % (k, str(v).lower()))
    for g in ("dropped", "refused", "over_limit", "unread_entries"):
        for k, v in doc[g].items():
            m.append("count:%s.%s=%d" % (g, k, v))
    unr = doc["unread"]
    if unr:
        m += ["unread=" + w for w in unr]
    else:
        m.append("unread=none")
    text = raw.decode("ascii")
    found = []
    if a.addresses:
        # A whole JSON string: a version such as 110.0.2.24 holds the
        # text of 10.0.2.2 without being an address.
        for form in sorted(host_addresses(a.addresses)):
            if ('"%s"' % form) in text:
                found.append(form)
    m.append("no-address" if not found else "address-found=%d" % len(found))
    if a.hostname:
        h = a.hostname
        legit = {v for v in os_.values() if v} | {x[0] for x in pk} | set(un) | set(doc["snapper_configs"])
        if h in legit:
            m.append("hostname-not-checked")
        elif ('"%s"' % h) in text:
            m.append("hostname-found")
        else:
            m.append("no-hostname")
    return [run + ":" + x for x in m]


def do_facts(a):
    try:
        with open(a.facts_file, "rb") as f:
            raw = f.read()
    except OSError:
        raw = b""
    print("\n".join(facts_marks(a.run, raw, a)))
    return 0


def load_doc(path):
    with open(path, "rb") as f:
        doc, _ = parse_doc(f.read())
    if doc is None or shape_errors(doc):
        return None
    return doc


def caps_marks(base, new, added, refused_name, bad_name):
    """What the caps round must show against the normal run (base)."""
    if base is None or new is None:
        return ["caps:facts-unusable"]
    m = []
    u0, u1 = base["units"], new["units"]
    m.append("caps:units-kept=%d" % len(u1))
    total = len(u0) + base["over_limit"]["units"] + added
    want = total - len(u1)
    got = new["over_limit"]["units"]
    m.append("caps:over-limit-units=%d" % got)
    m.append("caps:over-limit-units=expected" if got == want else "caps:over-limit-units-want=%d" % want)
    for g, k in (("refused", "units"), ("dropped", "units"), ("unread_entries", "units")):
        m.append("caps:%s-delta=%d" % (g.replace("_", "-"), new[g][k] - base[g][k]))
    m.append("caps:refused-name-" + ("listed" if refused_name in u1 else "not-listed"))
    m.append("caps:bad-name-" + ("listed" if bad_name in u1 else "not-listed"))
    m.append("caps:units-sorted-unique" if u1 == sorted(set(u1)) else "caps:units-not-sorted")
    return m


def do_caps(a):
    print("\n".join(caps_marks(load_doc(a.base), load_doc(a.new), a.added, a.refused_name, a.bad_name)))
    return 0


# ----------------------------------------------------------- helpers

def _wait_for_end(seconds):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(0.5)


def do_listen(a):
    try:
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.bind(("127.0.0.1", a.tcp))
        t.listen(4)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("127.0.0.1", a.udp))
    except OSError:
        with open(a.ready, "w") as f:
            f.write("bind-failed\n")
        return 1
    with open(a.ready, "w") as f:
        f.write("ready\n")
    _wait_for_end(a.seconds)
    return 0


def do_hold_dpkg_lock(a):
    # apt and dpkg lock these with fcntl(2) record locks, which lockf
    # takes too (flock(1) would not conflict with them).
    import fcntl
    fds = []
    deadline = time.monotonic() + 120
    for p in ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"):
        fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o640)
        while True:
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    with open(a.ready, "w") as f:
                        f.write("busy\n")
                    return 1
                time.sleep(1)
        fds.append(fd)
    with open(a.ready, "w") as f:
        f.write("ready\n")
    _wait_for_end(a.seconds)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run")
    r.add_argument("out_dir")
    r.add_argument("run")
    r.add_argument("via", choices=["lower", "direct"])
    r.add_argument("--arg")
    r.add_argument("--stdout", choices=["pipe", "pty", "file"], default="pipe")
    r.add_argument("--timeout", type=float, default=60)
    f = sp.add_parser("facts")
    f.add_argument("run")
    f.add_argument("facts_file")
    f.add_argument("--root")
    f.add_argument("--os-release")
    f.add_argument("--dpkg-list")
    f.add_argument("--root-fs-type")
    f.add_argument("--port", action="append", default=[])
    f.add_argument("--unit", action="append", default=[])
    f.add_argument("--hostname")
    f.add_argument("--addresses")
    c = sp.add_parser("caps")
    c.add_argument("base")
    c.add_argument("new")
    c.add_argument("added", type=int)
    c.add_argument("refused_name")
    c.add_argument("bad_name")
    li = sp.add_parser("listen")
    li.add_argument("ready")
    li.add_argument("tcp", type=int)
    li.add_argument("udp", type=int)
    li.add_argument("seconds", type=float)
    h = sp.add_parser("hold-dpkg-lock")
    h.add_argument("ready")
    h.add_argument("seconds", type=float)
    a = ap.parse_args(argv)
    return {"run": do_run, "facts": do_facts, "caps": do_caps, "listen": do_listen,
            "hold-dpkg-lock": do_hold_dpkg_lock}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
