# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record what "snapper rollback" does, and needs, in a systemd sandbox.

Run by lib/snapper_rollback_sandbox_probe_guest.sh in a disposable test
VM only, as root:
  python3 -I snapper_rollback_sandbox_probe.py <out-dir> <dist-dir>

A record, not a judgement. Every command, its exit code and its output
verbatim go to <out-dir>/snapper-rollback-sandbox-probe.txt; short facts
are printed on stdout, one per line, and become path-present markers.

One snapshot N ("probe-base") is made, then
  /usr/bin/snapper --ambit classic -c root rollback N
is run without a sandbox and in transient units
  systemd-run --wait --pipe --collect --unit=<name> -p <prop>... <cmd>
with the properties of each variant. After every try the snapshots the
rollback made are listed (rows, read-only flag, which one is the
default), the default subvolume is put back to the original id outside
the sandbox and those snapshots are deleted. A variant that fails is
tried again to find out why: with SystemCallErrorNumber=EPERM and
SystemCallLog= (the journal and the kernel audit lines of that unit are
recorded), with @mount allowed, and with one more ReadWritePaths= entry
at a time. The machine is not rebooted.

Written from the manuals only: snapper(8), snapper-configs(5),
btrfs-subvolume(8), btrfs-property(8), systemd.exec(5), systemd-run(1),
journalctl(1), dpkg-deb(1).
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

OUT = sys.argv[1]
DIST = sys.argv[2] if len(sys.argv) > 2 else ""
REPORT = os.path.join(OUT, "snapper-rollback-sandbox-probe.txt")
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
BTRFS = shutil.which("btrfs", path=PATH_ENV["PATH"]) or "/usr/bin/btrfs"
SNAPPER = "/usr/bin/snapper"
SNAPPER_LOG = "/var/log/snapper.log"
CAPS3 = "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_FOWNER"
PEZATE_RW = ["/var/lib/pezate-exec/rollback", "/var/lib/pezate-runner/rolled_back"]
STRICT_SNAP = ["ProtectSystem=strict", "ReadWritePaths=/.snapshots"]
# Places a rollback could plausibly write to, tried one at a time.
RW_CANDIDATES = ["/var/lib/snapper", "/etc/snapper", "/var/log", "/run",
                 "/tmp", "/var/tmp", "/boot", "/etc", "/var/lib", "/var",
                 "/"]
# [Service] keys of the shipped unit that are not sandbox or hardening.
NOT_SANDBOX = {"Type", "User", "ExecStart", "TimeoutStartSec"}
COUNTER = [0]


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text.replace(" ", "_")
                    if c.isalnum() or c in "@._:=-+,/~#")
    print(clean[:180], flush=True)


def section(title):
    log("\n==== %s ====" % title)


def run(argv, quiet=False):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=PATH_ENV)
    out = p.stdout.decode("ascii", errors="backslashreplace")
    err = p.stderr.decode("ascii", errors="backslashreplace")
    if not quiet:
        log("$ %s\n[rc=%d]\n%s%s" % (
            " ".join(repr(a) if (" " in a or not a) else a for a in argv),
            p.returncode,
            ("[stdout]\n" + out) if out else "",
            ("[stderr]\n" + err) if err else ""))
    return p.returncode, out, err


def default_id():
    rc, out, _ = run([BTRFS, "subvolume", "get-default", "/"])
    m = re.search(r"\bID (\d+)", out)
    return int(m.group(1)) if rc == 0 and m else None


def subvol_id(path):
    rc, out, _ = run([BTRFS, "subvolume", "show", path], quiet=True)
    m = re.search(r"Subvolume ID:\s+(\d+)", out)
    return int(m.group(1)) if rc == 0 and m else None


def snap_numbers():
    rc, out, _ = run([SNAPPER, "--jsonout", "-c", "root", "list"], quiet=True)
    if rc == 0:
        try:
            data = json.loads(out)
            return sorted(int(r["number"]) for r in data.get("root", []))
        except (ValueError, KeyError, TypeError):
            pass
    rc, out, _ = run([SNAPPER, "-c", "root", "list"], quiet=True)
    nums = []
    for ln in out.splitlines():
        m = re.match(r"\s*(\d+)\s*[*+-]?\s*\|", ln)
        if m:
            nums.append(int(m.group(1)))
    return sorted(nums)


def listings(tag):
    """The full snapper list and the machine-readable forms."""
    run([SNAPPER, "-c", "root", "list"])
    cols = "number,type,pre-number,description,cleanup,userdata,default,active"
    rc, _, err = run([SNAPPER, "--csvout", "-c", "root", "list",
                      "--columns", cols])
    mark("srb:%s:csvout:rc=%d" % (tag, rc))
    if rc != 0 and err.strip():
        mark("srb:%s:csvout:err=%s" % (tag, err.strip().splitlines()[0]))
    rc, out, err = run([SNAPPER, "--jsonout", "-c", "root", "list"])
    mark("srb:%s:jsonout:rc=%d" % (tag, rc))
    rows = {}
    if rc == 0:
        try:
            for r in json.loads(out).get("root", []):
                rows[int(r["number"])] = r
        except (ValueError, KeyError, TypeError) as e:
            mark("srb:%s:jsonout:parse=%s" % (tag, e))
    elif err.strip():
        mark("srb:%s:jsonout:err=%s" % (tag, err.strip().splitlines()[0]))
    return rows


def describe_new(tag, new, rows, orig):
    """Facts on the snapshots a rollback made; returns the writable copy's id."""
    now = default_id()
    mark("srb:%s:default-now=%s:orig=%s" % (tag, now, orig))
    writable = None
    for n in new:
        path = "/.snapshots/%d/snapshot" % n
        sid = subvol_id(path)
        rc, out, _ = run([BTRFS, "property", "get", path, "ro"])
        ro = out.strip().replace("ro=", "") if rc == 0 else "rc%d" % rc
        r = rows.get(n, {})
        mark("srb:%s:new=%d:id=%s:ro=%s:default=%s" % (
            tag, n, sid, ro, "yes" if sid is not None and sid == now else "no"))
        mark("srb:%s:new=%d:type=%s:pre=%s:cleanup=%s" % (
            tag, n, r.get("type"), r.get("pre-number"), r.get("cleanup") or ""))
        mark("srb:%s:new=%d:description=%s" % (tag, n, r.get("description")))
        ud = r.get("userdata")
        mark("srb:%s:new=%d:userdata=%s" % (
            tag, n, ",".join("%s=%s" % kv for kv in sorted(ud.items()))
            if isinstance(ud, dict) else ud))
        mark("srb:%s:new=%d:snapper-default=%s:active=%s" % (
            tag, n, r.get("default"), r.get("active")))
        if ro == "false" and sid == now:
            writable = sid
    return now, writable


def restore_and_delete(tag, orig, before):
    log("(outside the sandbox: put the default back, delete new snapshots)")
    if default_id() != orig:
        run([BTRFS, "subvolume", "set-default", str(orig), "/"])
    back = default_id()
    new = [n for n in snap_numbers() if n not in before]
    if new:
        run([SNAPPER, "-c", "root", "delete"] + [str(n) for n in new])
    left = [n for n in snap_numbers() if n not in before]
    run([BTRFS, "subvolume", "list", "/"])
    ok = back == orig and not left
    mark("srb:%s:restored=%s" % (tag, "yes" if ok else "no"))
    return ok


def log_offset():
    try:
        return os.path.getsize(SNAPPER_LOG)
    except OSError:
        return None


def log_since(off):
    if off is None:
        return ""
    try:
        with open(SNAPPER_LOG, "rb") as f:
            f.seek(off)
            return f.read(65536).decode("ascii", errors="backslashreplace")
    except OSError:
        return ""


def first_error(text):
    for ln in text.splitlines():
        s = ln.strip()
        if re.search(r"rror|failed|denied|Read-only|not permitted|EROFS|EPERM",
                     s):
            return s
    return ""


class Ctx:
    def __init__(self, orig, base_num, rollback_argv):
        self.orig = orig
        self.base = base_num
        self.argv = rollback_argv


def attempt(ctx, tag, props, diag=False):
    """One rollback in one sandbox (props None = no sandbox).

    Returns (passed, error text, journal and audit text) or None when the
    machine could not be put back.
    """
    COUNTER[0] += 1
    unit = "probe-srb-%d" % COUNTER[0]
    section("%s: %s" % (tag, "no sandbox" if props is None else
                        (" ".join("-p " + repr(p) for p in props) or "(none)")))
    before = snap_numbers()
    off = log_offset()
    t0 = int(time.time()) - 1
    if props is None:
        rc, out, err = run(ctx.argv)
    else:
        argv = ["systemd-run", "--wait", "--pipe", "--collect",
                "--unit=" + unit]
        for p in props:
            argv += ["-p", p]
        rc, out, err = run(argv + ctx.argv)
    mark("srb:%s:rc=%d" % (tag, rc))
    e = first_error(err + "\n" + out)
    if e:
        mark("srb:%s:err=%s" % (tag, e))
    extra = ""
    if props is not None:
        time.sleep(1)
        _, j, _ = run(["journalctl", "-q", "-u", unit + ".service", "-o",
                       "cat", "--no-pager"])
        _, k, _ = run(["journalctl", "-q", "-k", "--since", "@%d" % t0, "-o",
                       "cat", "--no-pager"], quiet=True)
        audit = "\n".join(ln for ln in k.splitlines()
                          if "type=1326" in ln or "seccomp" in ln.lower()
                          or "SECCOMP" in ln)
        log("(kernel audit lines since the start)\n" + (audit or "(none)"))
        for ln in audit.splitlines():
            m = re.search(r"comm=\"?([^\" ]+).*syscall=(\d+)", ln)
            if m:
                mark("srb:%s:audit:comm=%s:syscall=%s" % (tag, m.group(1),
                                                          m.group(2)))
        extra = j + "\n" + audit
    sl = log_since(off)
    log("(new lines in %s)\n%s" % (SNAPPER_LOG, sl or "(none)"))
    pids = sorted(set(re.findall(r"libsnapper\((\d+)\)", sl)))
    mark("srb:%s:snapper-log-pids=%s" % (tag, ",".join(pids) or "none"))
    for ln in sl.splitlines():
        if re.search(r"ERR|WAR|rror|failed|Read-only", ln):
            mark("srb:%s:snapper-log=%s" % (tag, ln.strip()[-140:]))
            break
    log("(outside the sandbox)")
    run([BTRFS, "subvolume", "get-default", "/"])
    new = [n for n in snap_numbers() if n not in before]
    mark("srb:%s:new-snapshots=%s" % (tag, ",".join(map(str, new)) or "none"))
    rows = listings(tag) if not diag else {}
    if diag and new:
        run([SNAPPER, "-c", "root", "list"])
    now, writable = describe_new(tag, new, rows, ctx.orig)
    changed = now != ctx.orig
    mark("srb:%s:default-changed=%s" % (tag, "yes" if changed else "no"))
    passed = rc == 0 and changed and writable is not None
    mark("srb:%s:passed=%s" % (tag, "yes" if passed else "no"))
    if not restore_and_delete(tag, ctx.orig, before):
        return None
    return passed, e + "\n" + err + "\n" + extra + "\n" + sl


def has_filter(props):
    return any(p.startswith("SystemCallFilter=") for p in props)


def diagnose(ctx, tag, props, text):
    """Why a variant failed: syscalls, @mount, then one writable path."""
    found = {}
    if has_filter(props):
        r = attempt(ctx, tag + "+eperm-log",
                    props + ["SystemCallErrorNumber=EPERM",
                             "SystemCallLog=~@system-service"], diag=True)
        if r is None:
            return None
        found["eperm-log"] = r[0]
        text += r[1]
        if not any("@mount" in p and "~" not in p.split("=", 1)[1]
                   for p in props if p.startswith("SystemCallFilter=")):
            r = attempt(ctx, tag + "+@mount",
                        props + ["SystemCallFilter=@mount"], diag=True)
            if r is None:
                return None
            found["@mount"] = r[0]
            text += r[1]
            if r[0]:
                mark("srb:%s:fixed-by=SystemCallFilter=@mount" % tag)
                return found
    if re.search(r"Read-only|EROFS", text) or "ProtectSystem=strict" in props:
        for path in RW_CANDIDATES:
            r = attempt(ctx, tag + "+rw" + path,
                        props + ["ReadWritePaths=" + path], diag=True)
            if r is None:
                return None
            found["rw" + path] = r[0]
            if r[0]:
                mark("srb:%s:fixed-by=ReadWritePaths=%s" % (tag, path))
                return found
        if any(p.startswith("CapabilityBoundingSet=") for p in props):
            r = attempt(ctx, tag + "+caps3", props + [CAPS3], diag=True)
            if r is None:
                return None
            if r[0]:
                mark("srb:%s:fixed-by=%s" % (tag, CAPS3))
                return found
        r = attempt(ctx, tag + "-as-full",
                    [p for p in props if not p.startswith(("ProtectSystem=",
                                                           "ReadWritePaths="))]
                    + ["ProtectSystem=full"], diag=True)
        if r is None:
            return None
        found["as-full"] = r[0]
    mark("srb:%s:not-fixed-by-one-step" % tag)
    return found


def shipped_unit_props():
    """The [Service] sandbox lines of pezate-rollback@.service from the .deb."""
    section("shipped pezate-rollback@.service")
    run(["systemctl", "cat", "pezate-rollback@.service"])
    debs = sorted(glob.glob(os.path.join(DIST, "*.deb")))
    if not debs:
        mark("srb:unit:no-deb")
        return None
    tmp = tempfile.mkdtemp(prefix="srb-deb-")
    try:
        run(["dpkg-deb", "-x", debs[0], tmp], quiet=True)
        path = os.path.join(tmp, "usr/lib/systemd/system/pezate-rollback@.service")
        if not os.path.isfile(path):
            path = os.path.join(tmp, "lib/systemd/system/pezate-rollback@.service")
        if not os.path.isfile(path):
            mark("srb:unit:not-in-deb")
            return None
        with open(path, encoding="ascii", errors="backslashreplace") as f:
            text = f.read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    log("(from %s)\n%s" % (os.path.basename(debs[0]), text))
    props, skipped, sect = [], [], ""
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("["):
            sect = s
            continue
        if sect != "[Service]" or "=" not in s:
            continue
        key = s.split("=", 1)[0]
        if key in NOT_SANDBOX:
            skipped.append(s)
            continue
        if key == "SystemCallFilter":
            skipped.append(s + "  (replaced)")
            continue
        props.append(s)
    log("(variant 6: passed from the unit)\n" + "\n".join(props)
        + "\n(not passed)\n" + "\n".join(skipped))
    for p in props:
        mark("srb:unit:prop=%s" % p)
    return props


def main():
    os.makedirs(OUT, exist_ok=True)
    section("versions")
    run(["uname", "-r"])
    run([BTRFS, "--version"])
    run(["systemctl", "--version"])
    run([SNAPPER, "--version"])

    if not os.path.isfile("/etc/snapper/configs/root"):
        section("snapper config (made by the probe)")
        rc, _, _ = run([SNAPPER, "-c", "root", "create-config", "/"])
        mark("srb:snapper-create-config:rc=%d" % rc)
        run([SNAPPER, "-c", "root", "set-config", "TIMELINE_CREATE=no"])
    else:
        mark("srb:snapper-config-from-image")
    run(["cat", "/etc/snapper/configs/root"])

    made_dirs = []
    for d in PEZATE_RW:
        if not os.path.isdir(d):
            run(["install", "-d", "-m", "0700", "-o", "root", "-g", "root", d])
            made_dirs.append(d)
    mark("srb:made-dirs=%s" % (",".join(made_dirs) or "none"))

    unit_props = shipped_unit_props()

    section("baseline (root, no sandbox)")
    orig = default_id()
    run([BTRFS, "subvolume", "list", "/"])
    run(["findmnt", "-t", "btrfs", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"])
    run(["ls", "-la", "/var/log/snapper.log"])
    mark("srb:orig-default=%s" % orig)
    if orig is None:
        return 1
    rc, out, _ = run([SNAPPER, "-c", "root", "create", "-d", "probe-base",
                      "--print-number"])
    num = out.strip().splitlines()[-1].strip() if rc == 0 and out.strip() else ""
    if not num.isdigit():
        mark("srb:snapper-create:rc=%d" % rc)
        return 1
    mark("srb:base-snapshot=%s:id=%s" % (num, subvol_id(
        "/.snapshots/%s/snapshot" % num)))
    listings("baseline")

    ctx = Ctx(orig, int(num), [SNAPPER, "--ambit", "classic", "-c", "root",
                               "rollback", num])
    v2 = STRICT_SNAP + ["SystemCallFilter=@system-service"]
    variants = [
        ("v1", STRICT_SNAP),
        ("v2", v2),
        ("v3", v2 + [CAPS3]),
        ("v4", STRICT_SNAP + ["SystemCallFilter=@system-service @mount"]),
        ("v5", ["ProtectSystem=strict",
                "ReadWritePaths=/.snapshots " + " ".join(PEZATE_RW),
                "SystemCallFilter=@system-service",
                "SystemCallFilter=~@mount",
                "RestrictNamespaces=yes",
                CAPS3]),
    ]
    if unit_props is not None:
        variants.append(("v6", unit_props + [
            "ProtectSystem=strict",
            "ReadWritePaths=/.snapshots " + " ".join(PEZATE_RW),
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@mount",
            "RestrictNamespaces=yes"]))

        # Controls: no writable path on the btrfs at all, then also no
        # CAP_SYS_ADMIN in the client. If these pass, the client does
        # neither the snapshots nor set-default itself.
        base6 = [q for q in variants[-1][1] if not q.startswith("ReadWritePaths=")]
        variants.append(("c1", base6 + ["ReadWritePaths=" + " ".join(PEZATE_RW)]))
        variants.append(("c2", base6 + ["CapabilityBoundingSet=~CAP_SYS_ADMIN"]))
    variants.append(("c3", ["ProtectSystem=strict",
                            "CapabilityBoundingSet=",
                            "SystemCallFilter=@system-service",
                            "SystemCallFilter=~@mount"]))

    section("snapperd")
    rc, out, _ = run(["systemctl", "show", "snapperd.service", "-p",
                      "MainPID,ActiveState,FragmentPath,ProtectSystem,"
                      "CapabilityBoundingSet,SystemCallFilter"])
    m = re.search(r"MainPID=(\d+)", out)
    mark("srb:snapperd:mainpid=%s" % (m.group(1) if m else "none"))
    run(["ps", "-o", "pid,user,comm,args", "-C", "snapperd"])

    status = 0
    try:
        r = attempt(ctx, "A", None)
        if r is None:
            return 1
        mark("srb:A:passed=%s" % ("yes" if r[0] else "no"))
        for tag, props in variants:
            r = attempt(ctx, tag, props)
            if r is None:
                status = 1
                break
            if not r[0]:
                if diagnose(ctx, tag, props, r[1]) is None:
                    status = 1
                    break
    finally:
        section("cleanup")
        if default_id() != orig:
            run([BTRFS, "subvolume", "set-default", str(orig), "/"])
        extra = [n for n in snap_numbers() if n != 0]
        if extra:
            run([SNAPPER, "-c", "root", "delete"] + [str(n) for n in extra])
        for d in made_dirs:
            run(["rmdir", d])
        run([BTRFS, "subvolume", "get-default", "/"])
        run([BTRFS, "subvolume", "list", "/"])
        run([SNAPPER, "-c", "root", "list"])
    rc, out, _ = run(["systemctl", "show", "snapperd.service", "-p", "MainPID"])
    mark("srb:snapperd:mainpid-end=%s" % out.strip().replace("MainPID=", ""))
    mark("srb:final-default=%s" % default_id())
    return status


if __name__ == "__main__":
    sys.exit(main())
