# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record how gpgv behaves for an unprivileged user and a given home dir.

Run by lib/gpgv_rohome_probe_guest.sh in a disposable test VM only, as
root: python3 -I gpgv_rohome_probe.py <out-dir> <work-dir>

A record, not a judgement. A system user and group pezate-gpgv are
made, and for each home directory variant gpgv is run as that user as
  setpriv --reuid=pezate-gpgv --regid=pezate-gpgv --clear-groups
      --inh-caps=-all --bounding-set=-all
      gpgv --homedir <H> --keyring <keyring> --status-fd 2
      --log-file /dev/null [--output -] <file>
with stdin from /dev/null and stdout to a file, on a good InRelease
file already in /var/lib/apt/lists (nothing is fetched), on a copy with
one byte of the signed text changed and on a file with no signature.
Every command, its exit code, the stdout length and SHA-256 (and whether
it equals the signed text), the stderr verbatim, find -ls of the home
before and after, and the files the user left anywhere are written to
<out-dir>/gpgv-rohome-probe.txt; short facts are printed on stdout, one
per line, and become path-present markers.

Written from the manuals only: gpgv(1), setpriv(1), runuser(1),
useradd(8) and find(1).
"""

import glob
import grp
import hashlib
import os
import pwd
import shutil
import subprocess
import sys

OUT = sys.argv[1]
WORK = sys.argv[2]
REPORT = os.path.join(OUT, "gpgv-rohome-probe.txt")
GPGV = "gpgv"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
USER = "pezate-gpgv"
STATUS_PREFIX = b"[GNUPG:] "
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
RUN_BASE = "/run/pezate-gpgv-rohome-probe"
SETPRIV = ["setpriv", "--reuid=" + USER, "--regid=" + USER,
           "--clear-groups", "--inh-caps=-all", "--bounding-set=-all"]
RUNUSER = ["runuser", "-u", USER, "--"]


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text if c.isalnum() or c in "@._:=-+,/")
    print(clean[:150], flush=True)


def show(b):
    return b.decode("ascii", errors="backslashreplace")


def plain(argv):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=ENV)
    log("$ %s\n[rc=%d]\n%s" % (" ".join(argv), p.returncode, show(p.stdout)))
    return p


def sha(b):
    return hashlib.sha256(b).hexdigest()


def mkdir(path, owner, group, mode):
    os.mkdir(path)
    os.chown(path, pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
    os.chmod(path, mode)


def find_ls(path):
    p = subprocess.run(["find", path, "-ls"], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=ENV)
    return "[rc=%d]\n%s" % (p.returncode, show(p.stdout))


def find_user_new(stamp):
    """Files owned by the user newer than the stamp, in /tmp /var/tmp /run
    and on the root file system."""
    res = []
    for argv in (["find", "/tmp", "/var/tmp", "/run", "-newer", stamp,
                  "-user", USER, "-ls"],
                 ["find", "/", "-xdev", "-newer", stamp, "-user", USER,
                  "-ls"]):
        p = subprocess.run(argv, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, env=ENV)
        res.append((" ".join(argv), p.stdout))
    return res


def pick_wrapper():
    p = subprocess.run(SETPRIV + ["id"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       env=ENV)
    log("$ %s id\n[rc=%d]\n%s" % (" ".join(SETPRIV), p.returncode,
                                  show(p.stdout)))
    if p.returncode == 0:
        return "setpriv", SETPRIV
    p = subprocess.run(RUNUSER + ["id"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       env=ENV)
    log("$ %s id\n[rc=%d]\n%s" % (" ".join(RUNUSER), p.returncode,
                                  show(p.stdout)))
    return "runuser", RUNUSER


def run(wrapper, variant, home, keyring, inp_name, inp, form, expected):
    extra = ["--output", "-"] if form == "output" else []
    argv = wrapper + [GPGV, "--homedir", home, "--keyring", keyring,
                      "--status-fd", "2", "--log-file", "/dev/null"] + \
        extra + [inp]
    tag = "%s:%s:%s" % (variant, inp_name, form)
    log("\n--- %s ---" % tag)
    log("home before (find -ls):\n" + find_ls(home))
    stamp = os.path.join(WORK, "stamp")
    # Anything the user owns that is newer than the stamp afterwards was
    # written (or had its directory changed) by the run.
    with open(stamp, "w"):
        pass
    before = find_user_new(stamp)
    for cmd, b in before:
        log("user files newer than stamp, before: $ %s\n%s" %
            (cmd, show(b) or "(none)"))
    outf = os.path.join(WORK, "stdout-" + tag.replace(":", "-"))
    with open(outf, "wb") as so:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=so,
                           stderr=subprocess.PIPE, env=ENV)
    data = open(outf, "rb").read()
    os.unlink(outf)
    lines = p.stderr.splitlines()
    others = [ln for ln in lines if not ln.startswith(STATUS_PREFIX)]
    kws = [ln[len(STATUS_PREFIX):].split(b" ")[0].decode("ascii", "replace")
           for ln in lines if ln.startswith(STATUS_PREFIX)]
    if not data:
        match = "empty"
    elif expected is not None and data == expected:
        match = "signed-text"
    else:
        match = "other"
    log("$ " + " ".join(argv) + " </dev/null >file")
    log("exit=%d" % p.returncode)
    log("stdout: %d bytes sha256=%s match=%s" % (len(data), sha(data), match))
    log("stderr: %d lines, %d not starting with '[GNUPG:] '" %
        (len(lines), len(others)))
    log("stderr verbatim:\n" + show(p.stderr))
    log("home after (find -ls):\n" + find_ls(home))
    after = find_user_new(stamp)
    left = 0
    for cmd, b in after:
        log("user files newer than stamp, after: $ %s\n%s" %
            (cmd, show(b) or "(none)"))
        left += len([x for x in b.splitlines() if x.strip()])
    try:
        in_home = len(os.listdir(home))
    except OSError:
        in_home = -1
    mark("gpgvro:%s:rc=%d" % (tag, p.returncode))
    mark("gpgvro:%s:status=%s" % (tag, ",".join(kws) or "none"))
    mark("gpgvro:%s:stdout=%d:%s" % (tag, len(data), match))
    mark("gpgvro:%s:only_status=%s" % (tag, "yes" if not others else
                                        "no-%d" % len(others)))
    mark("gpgvro:%s:home_entries=%d:user_new=%d" % (tag, in_home, left))


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    os.chmod(WORK, 0o755)
    log("==== versions ====")
    plain([GPGV, "--version"])
    plain(["setpriv", "--version"])
    plain(["runuser", "--version"])
    plain(["dpkg-query", "-W", "-f=${Package} ${Version}\n", "gpgv",
           "util-linux", "ubuntu-keyring", "passwd"])
    plain(["ls", "-la", KEYRING])

    log("\n==== user ====")
    plain(["userdel", USER])
    plain(["groupdel", USER])
    plain(["useradd", "--system", "--no-create-home", "--shell",
           "/usr/sbin/nologin", USER])
    plain(["id", USER])
    plain(["getent", "passwd", USER])
    plain(["getent", "group", USER])
    try:
        pwd.getpwnam(USER)
        grp.getgrnam(USER)
    except KeyError:
        mark("probe:gpgvro:no-user")
        return
    name, wrapper = pick_wrapper()
    log("wrapper used: %s" % name)
    mark("gpgvro:wrapper=%s" % name)

    found = sorted(glob.glob("/var/lib/apt/lists/*InRelease"))
    mark("gpgvro:inrelease_count=%d" % len(found))
    if not found:
        mark("probe:gpgvro:no-inrelease")
        return
    src = found[0]
    data = open(src, "rb").read()
    inputs = os.path.join(WORK, "inputs")
    os.mkdir(inputs, 0o755)
    os.chmod(inputs, 0o755)

    def put(n, b):
        p = os.path.join(inputs, n)
        with open(p, "wb") as fh:
            fh.write(b)
        os.chmod(p, 0o644)
        return p

    good = put("good.InRelease", data)
    start = data.find(b"\n\n")
    pos = start + 2 if start >= 0 else len(data) // 4
    old = data[pos:pos + 1]
    new = b"X" if old != b"X" else b"Y"
    bad = put("badsig.InRelease", data[:pos] + new + data[pos + 1:])
    unsigned = put("unsigned.txt", b"Origin: probe\nLabel: no signature here\n")
    log("\n==== inputs ====")
    log("good: copy of %s, %d bytes sha256=%s" % (src, len(data), sha(data)))
    log("badsig: offset %d changed from %r to %r" % (pos, old, new))
    log("unsigned: %d bytes" % os.path.getsize(unsigned))

    # The signed text, as root with a throwaway home, for comparison.
    ref_home = os.path.join(WORK, "ref-home")
    os.mkdir(ref_home, 0o700)
    p = subprocess.run([GPGV, "--homedir", ref_home, "--keyring", KEYRING,
                        "--status-fd", "2", "--log-file", "/dev/null",
                        "--output", "-", good], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
    expected = p.stdout if p.returncode == 0 else None
    log("reference (root, --output -): exit=%d stdout %d bytes sha256=%s\n%s" %
        (p.returncode, len(p.stdout), sha(p.stdout), show(p.stderr)))
    pb = subprocess.run([GPGV, "--homedir", ref_home, "--keyring", KEYRING,
                         "--status-fd", "2", "--log-file", "/dev/null",
                         "--output", "-", bad], stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
    expected_bad = pb.stdout
    log("reference badsig (root, --output -): exit=%d stdout %d bytes "
        "sha256=%s" % (pb.returncode, len(pb.stdout), sha(pb.stdout)))
    shutil.rmtree(ref_home, ignore_errors=True)
    mark("gpgvro:ref:rc=%d:stdout=%d" % (p.returncode, len(p.stdout)))

    # Home variants. H1 to H4 in WORK (0755 root); H5 and H6 under /run.
    homes = []
    h = os.path.join(WORK, "H1")
    mkdir(h, "root", "root", 0o755)
    homes.append(("H1", h, KEYRING))
    h = os.path.join(WORK, "H2")
    mkdir(h, "root", USER, 0o750)
    homes.append(("H2", h, KEYRING))
    h = os.path.join(WORK, "H3")
    mkdir(h, USER, USER, 0o700)
    homes.append(("H3", h, KEYRING))
    h = os.path.join(WORK, "H4")
    mkdir(h, "root", "root", 0o700)
    homes.append(("H4", h, KEYRING))
    shutil.rmtree(RUN_BASE, ignore_errors=True)
    mkdir(RUN_BASE, "root", "root", 0o755)
    parent5 = os.path.join(RUN_BASE, "pp-probe-5")
    mkdir(parent5, "root", USER, 0o710)
    h = os.path.join(parent5, "gpgv")
    mkdir(h, USER, USER, 0o700)
    homes.append(("H5", h, KEYRING))
    parent6 = os.path.join(RUN_BASE, "pp-probe-6")
    mkdir(parent6, "root", USER, 0o710)
    h = os.path.join(parent6, "gpgv")
    mkdir(h, "root", USER, 0o750)
    kr6 = os.path.join(h, os.path.basename(KEYRING))
    shutil.copyfile(KEYRING, kr6)
    os.chown(kr6, 0, grp.getgrnam(USER).gr_gid)
    os.chmod(kr6, 0o640)
    homes.append(("H6", h, kr6))
    log("\n==== layout ====")
    log(find_ls(WORK))
    log(find_ls(RUN_BASE))
    plain(["ls", "-ld", RUN_BASE, parent5, parent6])

    for variant, home, keyring in homes:
        log("\n==== %s home=%s keyring=%s ====" % (variant, home, keyring))
        for inp_name, inp, exp in (("good", good, expected),
                                   ("badsig", bad, expected_bad),
                                   ("unsigned", unsigned, None)):
            for form in ("exact", "output"):
                run(wrapper, variant, home, keyring, inp_name, inp, form, exp)

    shutil.rmtree(RUN_BASE, ignore_errors=True)
    plain(["userdel", USER])
    plain(["groupdel", USER])


if __name__ == "__main__":
    main()
    mark("probe:gpgvro:done")
