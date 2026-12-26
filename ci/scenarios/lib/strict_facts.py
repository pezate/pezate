# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record facts about the rollback helper's ProtectSystem=strict sandbox.

Run by lib/strict_facts_guest.sh in a disposable test VM only, as root:
  python3 -I strict_facts.py <out-dir> <dist-dir> <n> [same-boot|after-reboot]

A record, not a judgement. Every command, its exit code and its output
go to <out-dir>/strict-facts-<n>.txt; short facts are printed on stdout,
one per line, and become path-present markers (strict:*).

The [Service] lines of pezate-rollback@.service (from "systemctl cat"
when pezate is installed, else from the .deb in <dist-dir>), except
Type=, User=, ExecStart= and TimeoutStartSec=, are passed unchanged to
  systemd-run --wait --pipe --collect -p <line>... python3 -I - inner ...
with this file on standard input, so the inner part runs in the same
sandbox as the helper. It reports, one JSON object per line:
  - /proc/self/mountinfo as seen in the sandbox;
  - statvfs ST_RDONLY of / and /.snapshots;
  - the mount ID of /.snapshots opened as an O_PATH file descriptor:
    statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID) and the mnt_id line of
    /proc/self/fdinfo/<fd>, to compare with field 1 of mountinfo;
  - access(path, W_OK) and its errno on a read-only snapshot made under
    /.snapshots for this record, a writable subvolume next to it, the
    read-only snapper snapshots already there, /.snapshots and /;
  - whether /sys/fs/btrfs/<fsid>/ and its files can be read.
Outside the sandbox it records the same access results, the /.snapshots
and / lines of /proc/1/mountinfo, the subvolume / is mounted from, the
default subvolume, and the rollback helper's journal lines of this and
the previous boot. The subvolumes it made are deleted at the end.
With after-reboot (a boot other than the first run's: s95 after the
rollback reboot) it also records snapper -c root list, ls -la
/.snapshots and the lines of btrfs subvolume list / that mention
.snapshots, with their exit codes (facts only).

Written from the manuals only: proc(5) (mountinfo, fdinfo), statx(2),
access(2), statvfs(3), systemd.exec(5), systemd-run(1), btrfs-subvolume(8),
btrfs-property(8), findmnt(8), journalctl(1), dpkg-deb(1), snapper(8),
ls(1).
"""

import errno
import json
import os
import struct
import sys

# statx(2): mask bit and the offset of stx_mnt_id in struct statx.
STATX_MNT_ID = 0x00001000
STX_MNT_ID_OFFSET = 144
STATX_SIZE = 256
AT_FDCWD = -100
AT_EMPTY_PATH = 0x1000
W_OK = 2


def errname(n):
    return errno.errorcode.get(n, "E%d" % n)


# ---------------------------------------------------------------- inner

def emit(key, value):
    sys.stdout.write(json.dumps({"k": key, "v": value}) + "\n")
    sys.stdout.flush()


def inner(argv):
    fsid = argv[0] if argv else ""
    paths = argv[1:]
    emit("uid", os.getuid())
    try:
        with open("/proc/self/mountinfo", encoding="utf-8",
                  errors="backslashreplace") as f:
            emit("mountinfo", f.read())
    except OSError as e:
        emit("mountinfo-error", errname(e.errno))
    for p in ("/", "/.snapshots"):
        try:
            emit("rdonly:" + p, int(bool(os.statvfs(p).f_flag & os.ST_RDONLY)))
        except OSError as e:
            emit("rdonly:" + p, errname(e.errno))
    # O_PATH descriptor of /.snapshots and its mount ID from fdinfo.
    fd = -1
    try:
        fd = os.open("/.snapshots", os.O_PATH | os.O_DIRECTORY)
        with open("/proc/self/fdinfo/%d" % fd, encoding="ascii",
                  errors="backslashreplace") as f:
            text = f.read()
        emit("fdinfo", text)
        for ln in text.splitlines():
            if ln.startswith("mnt_id:"):
                emit("fdinfo-mnt-id", ln.split(":", 1)[1].strip())
    except OSError as e:
        emit("fd-error", errname(e.errno))
    # /sys/fs/btrfs/<fsid>/
    try:
        emit("sys-fs-btrfs", sorted(os.listdir("/sys/fs/btrfs")))
    except OSError as e:
        emit("sys-fs-btrfs", "error:" + errname(e.errno))
    if fsid:
        base = os.path.join("/sys/fs/btrfs", fsid)
        try:
            emit("sysfs-fsid-entries", sorted(os.listdir(base)))
        except OSError as e:
            emit("sysfs-fsid-entries", "error:" + errname(e.errno))
        for name in ("label", "nodesize", "metadata_uuid", "generation"):
            try:
                with open(os.path.join(base, name), encoding="ascii",
                          errors="backslashreplace") as f:
                    emit("sysfs-file:" + name, f.read().strip())
            except OSError as e:
                emit("sysfs-file:" + name, "error:" + errname(e.errno))
    # os.access gives only yes or no; the errno comes from libc below.
    for p in paths:
        emit("os-access:" + p, bool(os.access(p, os.W_OK)))
    # Last, as ctypes may be refused in this sandbox.
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
    except BaseException as e:  # record, do not stop
        emit("ctypes-error", repr(e)[:200])
        return 0
    for p in paths:
        r = libc.access(p.encode(), W_OK)
        emit("access:" + p, "ok" if r == 0 else errname(ctypes.get_errno()))
    if not hasattr(libc, "statx"):
        emit("statx-error", "no statx in libc")
        return 0
    targets = [("fd:/.snapshots", fd, b"", AT_EMPTY_PATH)] if fd >= 0 else []
    targets += [("path:/.snapshots", AT_FDCWD, b"/.snapshots", 0),
                ("path:/", AT_FDCWD, b"/", 0)]
    for label, dirfd, path, flags in targets:
        buf = ctypes.create_string_buffer(STATX_SIZE)
        r = libc.statx(dirfd, path, flags, STATX_MNT_ID, buf)
        if r != 0:
            emit("statx:" + label, "error:" + errname(ctypes.get_errno()))
            continue
        mask = struct.unpack_from("<I", buf.raw, 0)[0]
        if not mask & STATX_MNT_ID:
            emit("statx:" + label, "no-mnt-id")
            continue
        emit("statx:" + label, struct.unpack_from("<Q", buf.raw,
                                                  STX_MNT_ID_OFFSET)[0])
    return 0


if len(sys.argv) > 1 and sys.argv[1] == "inner":
    sys.exit(inner(sys.argv[2:]))


# ---------------------------------------------------------------- outer

import ctypes  # noqa: E402
import glob  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

OUT = sys.argv[1]
DIST = sys.argv[2]
N = sys.argv[3]
WHEN = sys.argv[4] if len(sys.argv) > 4 else "same-boot"
REPORT = os.path.join(OUT, "strict-facts-%s.txt" % N)
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
BTRFS = shutil.which("btrfs", path=PATH_ENV["PATH"]) or "/usr/bin/btrfs"
UNIT = "pezate-rollback@.service"
NOT_SANDBOX = {"Type", "User", "ExecStart", "TimeoutStartSec"}
SELF = os.path.abspath(__file__)


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def save(name, text):
    with open(os.path.join(OUT, name), "w", encoding="ascii",
              errors="backslashreplace") as f:
        f.write(text)


def mark(text):
    clean = "".join(c for c in text.replace(" ", "_")
                    if c.isalnum() or c in "@._:=-+,/~#")
    print(clean[:200], flush=True)


def section(title):
    log("\n==== %s ====" % title)


def run(argv, stdin=None, quiet=False):
    p = subprocess.run(argv, input=stdin,
                       stdin=None if stdin is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=PATH_ENV)
    out = p.stdout.decode("utf-8", errors="backslashreplace")
    err = p.stderr.decode("utf-8", errors="backslashreplace")
    if not quiet:
        log("$ %s\n[rc=%d]\n%s%s" % (
            " ".join(repr(a) if (" " in a or not a) else a for a in argv),
            p.returncode,
            ("[stdout]\n" + out) if out else "",
            ("[stderr]\n" + err) if err else ""))
    return p.returncode, out, err


def parse_mountinfo(text):
    """proc(5): ID parent maj:min root mountpoint options [opt...] - fs source super."""
    rows = []
    for ln in text.splitlines():
        parts = ln.split(" ")
        if "-" not in parts[6:]:
            continue
        sep = parts.index("-", 6)
        if len(parts) < sep + 4:
            continue
        rows.append({
            "line": ln, "id": parts[0], "parent": parts[1],
            "majmin": parts[2], "root": parts[3], "mp": parts[4],
            "opts": parts[5], "fstype": parts[sep + 1],
            "source": parts[sep + 2], "super": parts[sep + 3],
        })
    return rows


def subvolid(row):
    m = re.search(r"(?:^|,)subvolid=(\d+)", row["super"])
    return m.group(1) if m else "none"


def row_mark(prefix, row):
    rw = row["opts"].split(",")[0]
    mark("%s=%s,%s,%s,%s,%s,%s,%s,subvolid=%s" % (
        prefix, row["id"], row["parent"], row["majmin"], row["root"],
        row["mp"], rw, row["fstype"], subvolid(row)))


def lines_for(rows, mp):
    return [r for r in rows if r["mp"] == mp]


def unit_text():
    rc, out, _ = run(["systemctl", "cat", UNIT])
    if rc == 0 and "[Service]" in out:
        mark("strict:unit:source=installed")
        return out
    debs = sorted(glob.glob(os.path.join(DIST, "*.deb")))
    if not debs:
        mark("strict:unit:no-deb")
        return None
    tmp = tempfile.mkdtemp(prefix="strict-deb-")
    try:
        run(["dpkg-deb", "-x", debs[0], tmp], quiet=True)
        for rel in ("usr/lib/systemd/system", "lib/systemd/system"):
            path = os.path.join(tmp, rel, UNIT)
            if os.path.isfile(path):
                with open(path, encoding="ascii",
                          errors="backslashreplace") as f:
                    text = f.read()
                log("(from %s)\n%s" % (os.path.basename(debs[0]), text))
                mark("strict:unit:source=deb")
                return text
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    mark("strict:unit:not-in-deb")
    return None


def unit_props(text):
    props, sect = [], ""
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("["):
            sect = s
            continue
        if sect != "[Service]" or "=" not in s:
            continue
        if s.split("=", 1)[0] in NOT_SANDBOX:
            continue
        props.append(s)
    return props


def libc_access(libc, path):
    r = libc.access(path.encode(), W_OK)
    return "ok" if r == 0 else errname(ctypes.get_errno())


def after_reboot_facts():
    """Facts only, on a boot other than run 1's (s95: after the rollback
    reboot), before the access test makes its subvolumes: what snapper,
    ls and btrfs see of /.snapshots. Outputs, with their exit codes, go
    to the report and to strict-facts-<n>-after-reboot.txt."""
    section("after reboot: snapper list, /.snapshots, subvolume list")
    snapper = shutil.which("snapper", path=PATH_ENV["PATH"]) or "/usr/bin/snapper"
    keep = []
    for tag, argv in (("snapper-list", [snapper, "-c", "root", "list"]),
                      ("ls-snapshots", ["ls", "-la", "/.snapshots"])):
        try:
            rc, out, err = run(argv)
        except OSError as e:
            rc, out, err = -1, "", "cannot run: %s\n" % errname(e.errno)
            log("$ %s\n%s" % (" ".join(argv), err))
        mark("strict:after-reboot:%s-rc=%d" % (tag, rc))
        keep.append("$ %s\n[rc=%d]\n[stdout]\n%s[stderr]\n%s" % (
            " ".join(argv), rc, out, err))
    rc, out, err = run([BTRFS, "subvolume", "list", "/"], quiet=True)
    lines = [ln for ln in out.splitlines() if ".snapshots" in ln]
    log("$ %s subvolume list / (lines with .snapshots)\n[rc=%d]\n%s%s" % (
        BTRFS, rc, "".join(ln + "\n" for ln in lines),
        ("[stderr]\n" + err) if err else ""))
    mark("strict:after-reboot:subvolume-list-rc=%d" % rc)
    mark("strict:after-reboot:subvolume-list-snapshots-lines=%d" % len(lines))
    keep.append("$ %s subvolume list / (lines with .snapshots)\n[rc=%d]\n"
                "[stdout]\n%s[stderr]\n%s" % (
                    BTRFS, rc, "".join(ln + "\n" for ln in lines), err))
    save("strict-facts-%s-after-reboot.txt" % N, "\n".join(keep))


def main():
    os.makedirs(OUT, exist_ok=True)
    section("versions")
    run(["uname", "-r"])
    run(["systemctl", "--version"])
    run([BTRFS, "--version"])

    section("unit")
    text = unit_text()
    if text is None:
        return 1
    props = unit_props(text)
    log("(passed to systemd-run, in order)\n" + "\n".join(props))
    for p in props:
        if p.startswith(("ProtectSystem=", "ReadWritePaths=",
                         "SystemCallFilter=", "RestrictNamespaces=")):
            mark("strict:unit:prop=%s" % p)

    made_dirs = []
    for p in props:
        if not p.startswith("ReadWritePaths="):
            continue
        for d in p.split("=", 1)[1].split():
            d = d.lstrip("-+")
            if d and not os.path.exists(d):
                top = d
                while not os.path.exists(os.path.dirname(top)):
                    top = os.path.dirname(top)
                run(["install", "-d", "-m", "0700", d])
                made_dirs.append(top)
    mark("strict:made-dirs=%s" % (",".join(made_dirs) or "none"))

    section("host: mounts, default, booted subvolume")
    with open("/proc/1/mountinfo", encoding="utf-8",
              errors="backslashreplace") as f:
        host_mi = f.read()
    save("strict-facts-%s-host-mountinfo.txt" % N, host_mi)
    host_rows = parse_mountinfo(host_mi)
    for mp, tag in (("/", "root"), ("/.snapshots", "snapshots")):
        rows = lines_for(host_rows, mp)
        mark("strict:host:%s-lines=%d" % (tag, len(rows)))
        for r in rows:
            log("host %s: %s" % (mp, r["line"]))
            row_mark("strict:host:%s-line" % tag, r)
    run(["findmnt", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS", "-T", "/.snapshots"])
    rc, out, _ = run([BTRFS, "subvolume", "get-default", "/"])
    m = re.search(r"\bID (\d+)", out)
    default = m.group(1) if rc == 0 and m else "unknown"
    roots = lines_for(host_rows, "/")
    booted = subvolid(roots[-1]) if roots else "unknown"
    booted_path = roots[-1]["root"] if roots else "unknown"
    mark("strict:boot:root-subvolid=%s" % booted)
    mark("strict:boot:root-subvol=%s" % booted_path)
    mark("strict:boot:default-id=%s" % default)
    mark("strict:boot:root-is-default=%s" % (
        "yes" if booted == default and default != "unknown" else "no"))
    if re.fullmatch(r"/\.snapshots/\d+/snapshot", booted_path):
        mark("strict:boot:root-kind=snapper-snapshot")
    elif booted == "5":
        mark("strict:boot:root-kind=top-level")
    else:
        mark("strict:boot:root-kind=other")
    for b in ("0", "-1"):
        rc, out, _ = run(["journalctl", "--no-pager", "-o", "short-iso",
                          "-b", b, "-u", "pezate-rollback@*"])
        n = len([ln for ln in out.splitlines()
                 if ln and not ln.startswith("--")])
        mark("strict:journal:boot%s:helper-lines=%d" % (b, n if rc == 0 else -1))

    rc, out, _ = run(["findmnt", "-n", "-o", "UUID", "-T", "/"])
    fsid = out.strip() if rc == 0 else ""
    if not re.fullmatch(r"[0-9a-f-]{36}", fsid):
        rc, out, _ = run([BTRFS, "filesystem", "show", "/"])
        m = re.search(r"uuid: ([0-9a-f-]{36})", out)
        fsid = m.group(1) if m else ""
    mark("strict:fsid=%s" % (fsid or "unknown"))

    if WHEN == "after-reboot":
        after_reboot_facts()

    section("subvolumes for the access test")
    made_subvols = []
    paths = []
    if os.path.isdir("/.snapshots"):
        rw = "/.snapshots/pezate-facts-rw-%s" % N
        ro = "/.snapshots/pezate-facts-ro-%s" % N
        rc, _, err = run([BTRFS, "subvolume", "create", rw])
        if rc != 0:
            # After a rollback on form A, /.snapshots of the booted
            # snapshot is the empty stand-in of the nested subvolume.
            mark("strict:test-subvolumes=not-made:%s" % (
                err.strip().splitlines()[-1] if err.strip() else "rc=%d" % rc))
        else:
            mark("strict:test-subvolumes=made")
            made_subvols.append(rw)
            if run([BTRFS, "subvolume", "snapshot", "-r", rw, ro])[0] == 0:
                made_subvols.append(ro)
                rc, out, _ = run([BTRFS, "property", "get", ro, "ro"])
                mark("strict:test-snapshot-ro=%s" % out.strip().replace("ro=", ""))
                paths.append(ro)
            paths.append(rw)
        found = 0
        for snap in sorted(glob.glob("/.snapshots/*/snapshot")):
            if found >= 3:
                break
            rc, out, _ = run([BTRFS, "property", "get", snap, "ro"])
            if rc == 0 and out.strip() == "ro=true":
                paths.append(snap)
                found += 1
        mark("strict:existing-ro-snapshots=%d" % found)
    else:
        mark("strict:no-snapshots-dir")
    paths += ["/.snapshots", "/"]
    labels = {}
    for p in paths:
        if p.startswith("/.snapshots/pezate-facts-ro-"):
            labels[p] = "test-ro-snapshot"
        elif p.startswith("/.snapshots/pezate-facts-rw-"):
            labels[p] = "test-rw-subvol"
        elif p.endswith("/snapshot"):
            labels[p] = "snapper-ro-" + p.split("/")[2]
        else:
            labels[p] = p

    section("host access(W_OK)")
    libc = ctypes.CDLL(None, use_errno=True)
    for p in paths:
        r = libc_access(libc, p)
        log("host access(%s, W_OK) = %s" % (p, r))
        mark("strict:host:access:%s=%s" % (labels[p], r))

    section("sandbox")
    with open(SELF, "rb") as f:
        me = f.read()
    argv = ["systemd-run", "--wait", "--pipe", "--collect",
            "--unit=pezate-strict-facts-%s-%d" % (N, os.getpid())]
    for p in props:
        argv += ["-p", p]
    argv += ["/usr/bin/python3", "-I", "-", "inner", fsid] + paths
    rc, out, err = run(argv, stdin=me)
    mark("strict:sandbox:systemd-run-rc=%d" % rc)
    facts = {}
    for ln in out.splitlines():
        try:
            d = json.loads(ln)
            facts[d["k"]] = d["v"]
        except (ValueError, KeyError, TypeError):
            continue
    if "mountinfo" in facts:
        save("strict-facts-%s-sandbox-mountinfo.txt" % N, facts["mountinfo"])
        mark("strict:sandbox:mountinfo-read=yes")
    else:
        mark("strict:sandbox:mountinfo-read=no")
    rows = parse_mountinfo(facts.get("mountinfo", ""))
    for mp, tag in (("/", "root"), ("/.snapshots", "snapshots")):
        rs = lines_for(rows, mp)
        mark("strict:sandbox:%s-lines=%d" % (tag, len(rs)))
        for r in rs:
            log("sandbox %s: %s" % (mp, r["line"]))
            row_mark("strict:sandbox:%s-line" % tag, r)
    for p in ("/", "/.snapshots"):
        mark("strict:sandbox:rdonly:%s=%s" % (p, facts.get("rdonly:" + p, "none")))
    for k in ("fd-error", "ctypes-error", "statx-error", "mountinfo-error"):
        if k in facts:
            mark("strict:sandbox:%s=%s" % (k, facts[k]))
    fd_id = facts.get("statx:fd:/.snapshots")
    fdinfo_id = facts.get("fdinfo-mnt-id")
    mark("strict:sandbox:statx-mnt-id-fd=%s" % fd_id)
    mark("strict:sandbox:statx-mnt-id-path-snapshots=%s"
         % facts.get("statx:path:/.snapshots"))
    mark("strict:sandbox:statx-mnt-id-path-root=%s" % facts.get("statx:path:/"))
    mark("strict:sandbox:fdinfo-mnt-id=%s" % fdinfo_id)
    if fd_id is not None and fdinfo_id is not None:
        mark("strict:sandbox:fdinfo-matches-statx=%s"
             % ("yes" if str(fd_id) == str(fdinfo_id) else "no"))
    snap_rows = lines_for(rows, "/.snapshots")
    root_rows = lines_for(rows, "/")
    ids = {r["id"]: r for r in rows}
    if fd_id is not None and str(fd_id) in ids:
        hit = ids[str(fd_id)]
        mark("strict:sandbox:fd-mnt-id-line-mountpoint=%s" % hit["mp"])
        row_mark("strict:sandbox:fd-mnt-id-line", hit)
    elif fd_id is not None:
        mark("strict:sandbox:fd-mnt-id-line=none")
    if snap_rows:
        mark("strict:sandbox:snapshots-mnt-id-match=%s" % (
            "yes" if str(fd_id) == snap_rows[-1]["id"] else "no"))
    elif root_rows:
        mark("strict:sandbox:snapshots-mnt-id-match-root=%s" % (
            "yes" if str(fd_id) == root_rows[-1]["id"] else "no"))
    sysfs = facts.get("sysfs-fsid-entries")
    mark("strict:sandbox:sysfs-btrfs-fsid-readable=%s" % (
        "yes" if isinstance(sysfs, list) else "no:%s" % sysfs))
    for name in ("label", "nodesize", "generation"):
        v = facts.get("sysfs-file:" + name)
        if v is not None:
            mark("strict:sandbox:sysfs-file:%s=%s" % (
                name, "readable" if not str(v).startswith("error:") else v))
    mark("strict:sandbox:proc-self-mountinfo-readable=%s" % (
        "yes" if "mountinfo" in facts else "no"))
    for p in paths:
        mark("strict:sandbox:access:%s=%s" % (labels[p], facts.get("access:" + p, "none")))
        mark("strict:sandbox:os-access:%s=%s" % (labels[p], facts.get("os-access:" + p, "none")))
    log("(inner facts)\n" + json.dumps(facts, indent=1, sort_keys=True))

    section("cleanup")
    ok = True
    for sv in reversed(made_subvols):
        ok = run([BTRFS, "subvolume", "delete", sv])[0] == 0 and ok
    for d in reversed(made_dirs):
        # Only the empty directories made above, deepest first.
        for root, dirs, files in os.walk(d, topdown=False):
            try:
                os.rmdir(root)
            except OSError:
                ok = False
    mark("strict:cleanup=%s" % ("ok" if ok else "incomplete"))
    return 0 if rc == 0 and "mountinfo" in facts else 1


sys.exit(main())
