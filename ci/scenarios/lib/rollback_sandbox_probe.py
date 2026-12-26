# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record whether btrfs default-subvolume changes work in a systemd sandbox.

Run by lib/rollback_sandbox_probe_guest.sh in a disposable test VM only,
as root: python3 -I rollback_sandbox_probe.py <out-dir>

A record, not a judgement. Every command, its exit code and its output
verbatim go to <out-dir>/rollback-sandbox-probe.txt; short facts are
printed on stdout, one per line, and become path-present markers.

Each sandbox is a transient unit:
  systemd-run --wait --pipe --collect -p ProtectSystem=<v>
      [-p ReadWritePaths=<p>]... [-p CapabilityBoundingSet=<caps>] <cmd>
and inside it are run, one unit each: os.statvfs on / and /.snapshots
(the ST_RDONLY bit), "btrfs subvolume set-default <probe id> /" (and
the same on /.snapshots), and "btrfs subvolume snapshot -r /
/.snapshots/probe-ro-<variant>". After every set-default try the default
is read outside the sandbox and put back to the original id; snapshots
made here are deleted at the end. The machine is not rebooted.

Written from the manuals only: btrfs-subvolume(8), systemd.exec(5),
systemd-run(1), snapper(8), findmnt(8).
"""

import os
import re
import shutil
import subprocess
import sys

OUT = sys.argv[1]
REPORT = os.path.join(OUT, "rollback-sandbox-probe.txt")
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
BTRFS = shutil.which("btrfs", path=PATH_ENV["PATH"]) or "/usr/bin/btrfs"
PY = shutil.which("python3", path=PATH_ENV["PATH"]) or "/usr/bin/python3"
CAPS = "CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_FOWNER"
STATVFS = ("import os\n"
           "for p in ('/', '/.snapshots'):\n"
           "    try:\n"
           "        f = os.statvfs(p).f_flag\n"
           "        print('%s f_flag=%#x ST_RDONLY=%d' % (p, f, 1 if f & os.ST_RDONLY else 0))\n"
           "    except OSError as e:\n"
           "        print('%s error=%s' % (p, e))\n")


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text.replace(" ", "_")
                    if c.isalnum() or c in "@._:=-+,/")
    print(clean[:150], flush=True)


def section(title):
    log("\n==== %s ====" % title)


def run(argv):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=PATH_ENV)
    out = p.stdout.decode("ascii", errors="backslashreplace")
    log("$ %s\n[rc=%d]\n%s" % (" ".join(repr(a) if " " in a else a
                                         for a in argv), p.returncode, out))
    return p.returncode, out


def default_id():
    rc, out = run([BTRFS, "subvolume", "get-default", "/"])
    m = re.search(r"\bID (\d+)", out)
    return int(m.group(1)) if rc == 0 and m else None


def restore(orig, tag):
    now = default_id()
    mark("rbsandbox:%s:default-after=%s" % (tag, now))
    if now != orig:
        run([BTRFS, "subvolume", "set-default", str(orig), "/"])
    back = default_id()
    mark("rbsandbox:%s:restored=%s" % (tag, "yes" if back == orig else "no"))
    return back == orig


def sandboxed(props, cmd):
    argv = ["systemd-run", "--wait", "--pipe", "--collect"]
    for p in props:
        argv += ["-p", p]
    return run(argv + cmd)


def first_error(out):
    for ln in out.splitlines():
        if "ERROR" in ln or "rror" in ln or "denied" in ln or "Read-only" in ln:
            return ln.strip()
    return ""


def top_mount():
    """A distinct mount of the top-level subvolume (subvolid=5), if any."""
    rc, out = run(["findmnt", "-rn", "-t", "btrfs", "-o", "TARGET,OPTIONS"])
    for ln in out.splitlines():
        parts = ln.split(" ", 1)
        if len(parts) == 2 and re.search(r"(^|,)subvolid=5(,|$)", parts[1]):
            if parts[0] not in ("/", "/.snapshots"):
                return parts[0].replace("\\x20", " ")
    return None


def main():
    os.makedirs(OUT, exist_ok=True)
    section("versions")
    run(["uname", "-r"])
    run([BTRFS, "--version"])
    run(["systemctl", "--version"])
    run(["snapper", "--version"])

    if not os.path.isfile("/etc/snapper/configs/root"):
        # As the prepare phase does for SNAPPER_SETUP=create.
        section("snapper config (made by the probe)")
        rc, _ = run(["snapper", "-c", "root", "create-config", "/"])
        mark("rbsandbox:snapper-create-config:rc=%d" % rc)
        run(["snapper", "-c", "root", "set-config", "TIMELINE_CREATE=no"])
    else:
        mark("rbsandbox:snapper-config-from-image")

    section("baseline (root, no sandbox)")
    run([BTRFS, "subvolume", "get-default", "/"])
    run([BTRFS, "subvolume", "list", "/"])
    run(["findmnt", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS", "/", "/.snapshots"])
    run(["findmnt", "-t", "btrfs", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"])
    rc, out = run(["snapper", "list"])
    log("(first lines)\n" + "\n".join(out.splitlines()[:8]))
    run(["python3", "-I", "-c", STATVFS])
    orig = default_id()
    mark("rbsandbox:orig-default=%s" % orig)
    if orig is None:
        return 1

    rc, out = run(["snapper", "create", "-d", "probe", "--print-number"])
    num = out.strip().splitlines()[-1].strip() if rc == 0 and out.strip() else ""
    if not num.isdigit():
        mark("rbsandbox:snapper-create:rc=%d" % rc)
        return 1
    snap_path = "/.snapshots/%s/snapshot" % num
    rc, out = run([BTRFS, "subvolume", "show", snap_path])
    m = re.search(r"Subvolume ID:\s+(\d+)", out)
    if not m:
        run(["snapper", "delete", num])
        return 1
    probe = int(m.group(1))
    mark("rbsandbox:probe-snapshot=%s:id=%d" % (num, probe))
    run([BTRFS, "subvolume", "list", "/"])

    top = top_mount()
    mark("rbsandbox:top-mount=%s" % (top or "none"))

    variants = [
        ("none", []),
        ("strict-rw-snapshots", ["ProtectSystem=strict",
                                 "ReadWritePaths=/.snapshots"]),
        ("strict-rw-snapshots-root", ["ProtectSystem=strict",
                                      "ReadWritePaths=/.snapshots",
                                      "ReadWritePaths=/"]),
    ]
    if top:
        variants.append(("strict-rw-snapshots-top",
                         ["ProtectSystem=strict", "ReadWritePaths=/.snapshots",
                          "ReadWritePaths=" + top]))
    variants += [
        ("full", ["ProtectSystem=full"]),
        ("yes", ["ProtectSystem=yes"]),
    ]

    made = []
    worked = []

    def try_variant(tag, props):
        section("sandbox %s: %s" % (tag, " ".join(props) or "(no properties)"))
        rc, out = sandboxed(props, [PY, "-I", "-c", STATVFS])
        for ln in out.splitlines():
            mm = re.match(r"(\S+) .*ST_RDONLY=(\d)", ln)
            if mm:
                mark("rbsandbox:%s:statvfs:%s:rdonly=%s" % (tag, mm.group(1),
                                                             mm.group(2)))
        ok_any = False
        for target in ("/", "/.snapshots"):
            t = "root" if target == "/" else "snapshots"
            rc, out = sandboxed(props, [BTRFS, "subvolume", "set-default",
                                        str(probe), target])
            err = first_error(out)
            mark("rbsandbox:%s:set-default-%s:rc=%d" % (tag, t, rc))
            if err:
                mark("rbsandbox:%s:set-default-%s:err=%s" % (tag, t, err))
            log("(outside the sandbox)")
            now = default_id()
            changed = now == probe
            mark("rbsandbox:%s:set-default-%s:changed=%s" % (tag, t,
                                                             "yes" if changed else "no"))
            if not restore(orig, "%s:%s" % (tag, t)):
                return None
            if rc == 0 and changed and target == "/":
                ok_any = True
        dest = "/.snapshots/probe-ro-%s" % tag
        rc, out = sandboxed(props, [BTRFS, "subvolume", "snapshot", "-r",
                                    "/", dest])
        mark("rbsandbox:%s:snapshot-ro:rc=%d" % (tag, rc))
        err = first_error(out)
        if err:
            mark("rbsandbox:%s:snapshot-ro:err=%s" % (tag, err))
        if os.path.isdir(dest):
            made.append(dest)
        return ok_any

    try:
        for tag, props in variants:
            r = try_variant(tag, props)
            if r is None:
                mark("rbsandbox:restore-failed")
                return 1
            if r and tag != "none":
                worked.append((tag, props))
        caps = [(tag, props) for tag, props in variants if tag != "none"]
        # The narrowed bounding set on the variants that worked, and on the
        # plain strict one in any case (for the snapshot under /.snapshots).
        seen = set()
        for tag, props in worked + [caps[0]]:
            if tag in seen:
                continue
            seen.add(tag)
            r = try_variant(tag + "-caps", props + ["CapabilityBoundingSet=" + CAPS])
            if r is None:
                mark("rbsandbox:restore-failed")
                return 1
    finally:
        section("cleanup")
        if default_id() != orig:
            run([BTRFS, "subvolume", "set-default", str(orig), "/"])
        for d in made:
            run([BTRFS, "subvolume", "delete", d])
        run(["snapper", "delete", num])
        run([BTRFS, "subvolume", "get-default", "/"])
        run([BTRFS, "subvolume", "list", "/"])
        run(["snapper", "list"])
    mark("rbsandbox:final-default=%s" % default_id())
    return 0


if __name__ == "__main__":
    sys.exit(main())
