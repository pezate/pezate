# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record dpkg, apt, systemd and journald facts for a package-level restore.

Run by lib/diffbackup_probe_guest.sh in a disposable test VM only, as
root: python3 -I diffbackup_probe.py <out-dir> <work-dir>

A record, not a judgement. Every command and its output goes to
<out-dir>/diffbackup-probe.txt; short facts are printed on stdout, one
per line, and become path-present markers. Nothing here talks to the
network: the apt part uses a repository served on 127.0.0.1 by this
script. Only synthetic packages made here (pzt-probe, pzt-probe-epoch)
are installed or removed.

Written from the manuals only: dpkg(1), deb-conffiles(5), dpkg-deb(1),
dpkg-query(1), apt-get(8), apt.conf(5), apt-ftparchive(1),
sources.list(5), systemd-run(1), systemd.exec(5), systemd.resource-control(5),
journalctl(1), logger(1), systemd-cat(1), systemd.journal-fields(7),
and the journal native protocol of systemd-journald.service(8).
"""

import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import time

OUT = sys.argv[1]
WORK = sys.argv[2]
REPORT = os.path.join(OUT, "diffbackup-probe.txt")
LIB = os.path.dirname(os.path.abspath(__file__))
PKG = "pzt-probe"
CONF = "/etc/pzt-probe.conf"
DUMMY = "pzt-probe-dummy.service"
STATE = "/var/lib/pzt-probe"
LOCKF = "/var/lib/dpkg/lock-frontend"
PORT = 18431
TAG = "pezate-diffbackup"
BASE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C",
            "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
CONF_TEXT = {"1.0": "setting = one\n", "2.0": "setting = two\n"}


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text if c.isalnum() or c in "@._:=-+,/")
    print(clean[:150], flush=True)


def section(title):
    log("\n==== %s ====" % title)


def run(cmd, env=None, timeout=300, stdin=subprocess.DEVNULL, show=True):
    """Run cmd (a list), log it with its output, return (rc, out, err)."""
    e = dict(BASE_ENV)
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, env=e, stdin=stdin, capture_output=True,
                           timeout=timeout)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as x:
        rc, out, err = "timeout", x.stdout or b"", x.stderr or b""
    except OSError as x:
        rc, out, err = "oserror", b"", str(x).encode()
    out = out.decode("utf-8", "backslashreplace")
    err = err.decode("utf-8", "backslashreplace")
    if show:
        envs = " ".join("%s=%s" % kv for kv in sorted((env or {}).items()))
        log("$ %s%s\n[rc=%s]" % ((envs + " ") if envs else "", " ".join(cmd), rc))
        if out.strip():
            log("[stdout]\n" + out.rstrip())
        if err.strip():
            log("[stderr]\n" + err.rstrip())
    return rc, out, err


def sh(script, **kw):
    return run(["/bin/sh", "-c", script], **kw)


def conf_state():
    """What the conffile holds now: v1, v2, edited-*, missing or other."""
    try:
        with open(CONF, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return "missing"
    for v, t in CONF_TEXT.items():
        if data == t.encode():
            return "v" + v[0]
        if data.startswith(t.encode()) and b"admin edit" in data:
            return "edited-v" + v[0]
    return "other"


def record_pkg(label):
    rc, out, _ = run(["dpkg-query", "-W",
                      "-f=${Package} ${Version} ${Status}\\n${Conffiles}\\n", PKG])
    sh("ls -ln %s; sha256sum %s; cat %s" % (CONF, CONF, CONF))
    st = conf_state()
    ver = out.split(" ")[1] if rc == 0 and out.count(" ") >= 1 else "none"
    mark("%s:version=%s" % (label, ver))
    mark("%s:conf=%s" % (label, st))
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[0] == CONF:
            mark("%s:conffiles-hash=%s" % (label, parts[1][:12]))
            if len(parts) > 2:
                mark("%s:conffiles-flag=%s" % (label, parts[2]))
    return st


# ---------------------------------------------------------------- packages

POSTINST = """#!/bin/sh
# Synthetic maintainer script of a test-only package (pezate scenarios).
mkdir -p /var/lib/pzt-probe
L=/var/lib/pzt-probe/postinst.log
{
  echo "postinst $* version=@V@ uid=$(id -u) nnp=$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/self/status) capbnd=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status) invocation=${INVOCATION_ID:-none}"
  out=$(systemctl daemon-reload 2>&1); echo "daemon-reload rc=$? $out"
  out=$(systemctl try-restart pzt-probe-dummy.service 2>&1); echo "systemctl try-restart rc=$? $out"
  if command -v deb-systemd-invoke >/dev/null 2>&1; then
    out=$(deb-systemd-invoke try-restart pzt-probe-dummy.service 2>&1); echo "deb-systemd-invoke try-restart rc=$? $out"
  else
    echo "deb-systemd-invoke missing"
  fi
} 2>&1 | tee -a "$L"
exit 0
"""

UNIT = """[Unit]
Description=synthetic service of a test-only package (pezate scenarios)
# Restarted several times in a row by the probe (systemd.unit(5)).
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=/bin/sleep infinity
"""


def build(name, version, conf_text, d):
    root = os.path.join(d, "%s-%s" % (name, version.replace(":", "_")))
    os.makedirs(os.path.join(root, "DEBIAN"))
    os.makedirs(os.path.join(root, "etc"))
    os.makedirs(os.path.join(root, "usr/share", name))
    os.makedirs(os.path.join(root, "usr/lib/systemd/system"))
    with open(os.path.join(root, "DEBIAN/control"), "w") as f:
        f.write("Package: %s\nVersion: %s\nArchitecture: all\n"
                "Maintainer: pezate scenario tests <noreply@example.invalid>\n"
                "Priority: optional\nSection: misc\n"
                "Description: synthetic package for pezate scenario tests\n"
                " Test-only. Not a real package.\n" % (name, version))
    if name == PKG:
        with open(os.path.join(root, "DEBIAN/conffiles"), "w") as f:
            f.write(CONF + "\n")
        with open(os.path.join(root, "etc/pzt-probe.conf"), "w") as f:
            f.write(conf_text)
        with open(os.path.join(root, "DEBIAN/postinst"), "w") as f:
            f.write(POSTINST.replace("@V@", version))
        os.chmod(os.path.join(root, "DEBIAN/postinst"), 0o755)
        with open(os.path.join(root, "usr/lib/systemd/system", DUMMY), "w") as f:
            f.write(UNIT)
    with open(os.path.join(root, "usr/share", name, "version"), "w") as f:
        f.write(version + "\n")
    deb = os.path.join(d, "%s_%s_all.deb" % (name, version.replace(":", "%3a")))
    rc, _, _ = run(["dpkg-deb", "--root-owner-group", "--build", root, deb])
    if rc != 0:
        raise SystemExit("dpkg-deb failed")
    return deb


def purge():
    run(["systemctl", "stop", DUMMY])
    run(["systemctl", "reset-failed", DUMMY])
    run(["dpkg", "--purge", PKG, "pzt-probe-epoch"])
    run(["systemctl", "daemon-reload"])
    shutil.rmtree(STATE, ignore_errors=True)


def to_v2(debs, edit=False):
    """Install 1.0 then 2.0 by dpkg -i (fresh), optionally edit the conffile."""
    purge()
    run(["dpkg", "-i", debs["1.0"]])
    run(["dpkg", "-i", debs["2.0"]])
    if edit:
        with open(CONF, "a") as f:
            f.write("# admin edit\n")


# ------------------------------------------------------------ http server

class Repo(http.server.SimpleHTTPRequestHandler):
    stall = threading.Event()
    release = threading.Event()

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.stall.is_set() and self.path.endswith(".deb"):
            path = self.translate_path(self.path)
            with open(path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data[: len(data) // 2])
            self.wfile.flush()
            self.release.wait(60)
            try:
                self.wfile.write(data[len(data) // 2:])
            except OSError:
                pass
            return
        return super().do_GET()


def serve(repo):
    handler = lambda *a, **k: Repo(*a, directory=repo, **k)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ------------------------------------------------------------------ items

def item2_apt_cache(debs):
    section("2. /var/cache/apt/archives on this image")
    run(["ls", "-lnd", "/var/cache/apt", "/var/cache/apt/archives",
         "/var/cache/apt/archives/partial", "/var/cache/apt/archives/lock"])
    run(["ls", "-lna", "/var/cache/apt/archives", "/var/cache/apt/archives/partial"])
    _, out, _ = sh("ls /var/cache/apt/archives/*.deb 2>/dev/null | wc -l", show=False)
    mark("apt:fresh-debs=%s" % out.strip())
    log("cached .deb files on the image before this probe: %s" % out.strip())
    rc, out, _ = run(["apt-config", "dump"], show=False)
    keep = [l for l in out.splitlines() if "keep" in l.lower()]
    log("$ apt-config dump | grep -i keep\n" + ("\n".join(keep) or "(nothing)"))
    for l in keep:
        if "keep-downloaded-packages" in l.lower():
            mark("apt:%s" % l.replace(" ", "=").replace('"', ""))
    _, out, _ = run(["apt-config", "shell", "K", "APT::Keep-Downloaded-Packages",
                     "B", "Binary::apt::APT::Keep-Downloaded-Packages"])
    mark("apt:config-shell=%s" % out.strip().replace("\n", ",").replace("'", ""))
    sh("apt-config dump | grep -i -e '^Dir::Cache' -e '^APT::Sandbox' -e '^DPkg::Pre-Invoke'"
       " -e '^DPkg::Post-Invoke' -e '^APT::Update::Post-Invoke' -e 'Clean-Installed'")
    run(["ls", "-l", "/etc/apt/apt.conf.d"])
    sh("getent passwd _apt; id _apt")
    run(["apt-get", "--version"])

    # A local repository on 127.0.0.1 (no network), unsigned, Trusted: yes.
    repo = os.path.join(WORK, "repo")
    os.makedirs(repo)
    epoch = build("pzt-probe-epoch", "1:1.0~rc1+b1", "", os.path.join(WORK, "pkgs-epoch"))
    for d in list(debs.values()) + [epoch]:
        shutil.copy(d, repo)
    sh("cd %s && apt-ftparchive packages . > Packages && apt-ftparchive release . > Release && ls -l" % repo)
    src = "/etc/apt/sources.list.d/pzt-probe.sources"
    with open(src, "w") as f:
        f.write("Types: deb\nURIs: http://127.0.0.1:%d/\nSuites: ./\nTrusted: yes\n" % PORT)
    parts = os.path.join(WORK, "sources-only")
    os.makedirs(parts)
    shutil.copy(src, parts)
    srv = serve(repo)
    only = ["-o", "Dir::Etc::SourceList=/dev/null", "-o", "Dir::Etc::SourceParts=" + parts,
            "-o", "Acquire::http::Proxy=DIRECT", "-o", "Acquire::Languages=none"]
    run(["apt-get", "update"] + only, timeout=120)
    run(["apt-cache", "policy", PKG])
    # Download only, 1.0 and the epoch package.
    run(["apt-get", "install", "-y", "--download-only", "-o", "Acquire::http::Proxy=DIRECT",
         "%s=1.0" % PKG, "pzt-probe-epoch"], timeout=180)
    run(["ls", "-lna", "/var/cache/apt/archives", "/var/cache/apt/archives/partial"])
    for name in ("pzt-probe_1.0_all.deb", "pzt-probe-epoch_1%3a1.0~rc1+b1_all.deb"):
        p = os.path.join("/var/cache/apt/archives", name)
        try:
            s = os.lstat(p)
            mark("apt:download-only:%s=%d:%d:%o" % (name, s.st_uid, s.st_gid, s.st_mode & 0o7777))
        except FileNotFoundError:
            mark("apt:download-only:%s=missing" % name)
    _, out, _ = sh("ls /var/cache/apt/archives/ | grep -i epoch", show=False)
    mark("apt:epoch-file=%s" % (out.strip() or "none"))
    log("epoch package file name in archives: %s" % (out.strip() or "none"))

    # A download that stalls half way: what partial/ holds meanwhile.
    Repo.stall.set()
    p = subprocess.Popen(["apt-get", "install", "-y", "--download-only", "-o",
                          "Acquire::http::Proxy=DIRECT", "%s=2.0" % PKG],
                         env=BASE_ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    seen = False
    for _ in range(30):
        time.sleep(1)
        _, out, _ = sh("ls -lna /var/cache/apt/archives/partial", show=False)
        if "pzt-probe" in out:
            seen = True
            break
    log("---- while the 2.0 download is stalled half way")
    run(["ls", "-lna", "/var/cache/apt/archives/partial"])
    sh("for f in /var/cache/apt/archives/partial/*; do stat -c '%n %u:%g %a %s' \"$f\"; done")
    run(["ps", "-o", "user,pid,comm", "-C", "http,apt-get"])
    mark("apt:partial-seen=%s" % ("yes" if seen else "no"))
    _, out, _ = sh("stat -c '%u:%g:%a' /var/cache/apt/archives/partial/pzt-probe* 2>/dev/null", show=False)
    mark("apt:partial-file=%s" % (out.strip().replace("\n", ",") or "none"))
    Repo.release.set()
    try:
        o, _ = p.communicate(timeout=120)
        log("[stalled apt-get rc=%s]\n%s" % (p.returncode, o.decode("utf-8", "backslashreplace")))
    except subprocess.TimeoutExpired:
        p.kill()
        log("[stalled apt-get timed out]")
    Repo.stall.clear()
    run(["ls", "-lna", "/var/cache/apt/archives", "/var/cache/apt/archives/partial"])
    _, out, _ = sh("stat -c '%u:%g:%a' /var/cache/apt/archives/pzt-probe_2.0_all.deb 2>/dev/null", show=False)
    mark("apt:moved-from-partial=%s" % (out.strip() or "missing"))

    # Does apt-get keep the .deb after an install? And the apt binary?
    log("---- apt-get install of 1.0 (from cache), then apt install of 2.0")
    run(["apt-get", "install", "-y", "--allow-downgrades", "-o", "Acquire::http::Proxy=DIRECT",
         "%s=1.0" % PKG], timeout=180)
    mark("apt:apt-get-kept-1.0=%s" % ("yes" if os.path.exists(
        "/var/cache/apt/archives/pzt-probe_1.0_all.deb") else "no"))
    run(["rm", "-f", "/var/cache/apt/archives/pzt-probe_2.0_all.deb"])
    run(["apt", "install", "-y", "-o", "Acquire::http::Proxy=DIRECT", "%s=2.0" % PKG], timeout=180)
    mark("apt:apt-kept-2.0=%s" % ("yes" if os.path.exists(
        "/var/cache/apt/archives/pzt-probe_2.0_all.deb") else "no"))
    run(["ls", "-lna", "/var/cache/apt/archives"])
    srv.shutdown()
    return src


def item1_conffiles(debs):
    section("1. downgrade with conffiles (dpkg -i)")
    purge()
    run(["dpkg", "-i", debs["1.0"]])
    record_pkg("c1:after-install-1.0")
    run(["dpkg", "-i", debs["2.0"]])
    record_pkg("c1:after-upgrade-2.0")
    log("---- (a) conffile as shipped by 2.0, downgrade with confold/confdef")
    run(["dpkg", "-i", "--force-confold", "--force-confdef", debs["1.0"]])
    record_pkg("c1a:after-downgrade")
    log("---- (a2) the same with --force-downgrade given explicitly")
    to_v2(debs)
    run(["dpkg", "--force-downgrade", "--force-confold", "--force-confdef", "-i", debs["1.0"]])
    record_pkg("c1a2:after-downgrade")
    log("---- (b) conffile edited after the upgrade, then downgrade")
    to_v2(debs, edit=True)
    record_pkg("c1b:edited")
    run(["dpkg", "-i", "--force-confold", "--force-confdef", debs["1.0"]])
    record_pkg("c1b:after-downgrade")
    run(["ls", "-ln", "/etc/"], show=False)
    sh("ls -ln /etc/pzt-probe.conf*")
    log("---- (c) conffile edited under 1.0, upgrade with confold keeps it, then downgrade")
    purge()
    run(["dpkg", "-i", debs["1.0"]])
    with open(CONF, "a") as f:
        f.write("# admin edit\n")
    run(["dpkg", "-i", "--force-confold", "--force-confdef", debs["2.0"]])
    record_pkg("c1c:after-upgrade")
    run(["dpkg", "-i", "--force-confold", "--force-confdef", debs["1.0"]])
    record_pkg("c1c:after-downgrade")
    sh("ls -ln /etc/pzt-probe.conf*")
    log("---- (d) conffile deleted by the admin under 2.0, then downgrade")
    to_v2(debs)
    os.unlink(CONF)
    run(["dpkg", "-i", "--force-confold", "--force-confdef", debs["1.0"]])
    record_pkg("c1d:after-downgrade")


def dummy_invocation():
    _, out, _ = run(["systemctl", "show", "-p", "InvocationID", "--value", DUMMY], show=False)
    return out.strip()


def unit_downgrade(label, props, debs, edit=False):
    log("---- %s: systemd-run %s" % (label, " ".join(props)))
    to_v2(debs, edit=edit)
    run(["systemctl", "start", DUMMY])
    before = dummy_invocation()
    shutil.rmtree(STATE, ignore_errors=True)
    os.makedirs(STATE)
    cmd = ["systemd-run", "--wait", "--pipe", "--quiet", "--unit", "pzt-probe-%s" % label,
           "--setenv=LANG=C", "--setenv=DEBIAN_FRONTEND=noninteractive",
           "--setenv=PATH=/usr/sbin:/usr/bin"]
    for p in props:
        cmd += ["-p", p]
    cmd += ["/usr/bin/dpkg", "--force-downgrade", "--force-confold", "--force-confdef",
            "-i", debs["1.0"]]
    rc, out, err = run(cmd, timeout=600)
    after = dummy_invocation()
    sh("cat %s/postinst.log 2>/dev/null; dpkg --audit; ls -lnd /usr/share/pzt-probe /usr/share/pzt-probe/version %s" % (STATE, CONF))
    run(["journalctl", "-q", "--no-pager", "-o", "cat", "-u", "pzt-probe-%s" % label])
    st = record_pkg("u3:%s" % label)
    mark("u3:%s:rc=%s" % (label, rc))
    mark("u3:%s:dummy-restarted=%s" % (label, "yes" if before and after and before != after else "no"))
    try:
        with open(os.path.join(STATE, "postinst.log")) as f:
            for line in f:
                w = line.split()
                if len(w) >= 3 and w[0] in ("daemon-reload", "systemctl", "deb-systemd-invoke"):
                    key = w[0] if w[0] == "daemon-reload" else w[0] + "-" + w[1]
                    rcw = [x for x in w if x.startswith("rc=")]
                    mark("u3:%s:%s:%s" % (label, key, rcw[0] if rcw else "?"))
    except FileNotFoundError:
        mark("u3:%s:postinst-log=missing" % label)
    for word in ("Operation not permitted", "Read-only file system", "Permission denied",
                 "Address family not supported"):
        if word in out + err:
            mark("u3:%s:saw=%s" % (label, word.replace(" ", "-")))
    run(["systemctl", "reset-failed", "pzt-probe-%s.service" % label])
    return st


DROP = ("CAP_SYS_MODULE CAP_SYS_BOOT CAP_SYS_RAWIO CAP_SYS_PTRACE CAP_SYS_TIME "
        "CAP_MAC_ADMIN CAP_BPF CAP_NET_ADMIN")


def item3_units(debs):
    section("3. dpkg downgrade inside a hardened transient unit")
    base = ["RestrictAddressFamilies=AF_UNIX", "PrivateNetwork=yes"]
    unit_downgrade("plain", [], debs)
    unit_downgrade("nnp-full-caps", ["NoNewPrivileges=yes"] + base, debs)
    unit_downgrade("nnp-drop-caps", ["NoNewPrivileges=yes", "CapabilityBoundingSet=~" + DROP] + base, debs)
    unit_downgrade("restore-like", ["CapabilityBoundingSet=~" + DROP, "UMask=0077",
                                    "IPAddressDeny=any"] + base, debs)
    unit_downgrade("restore-like-nnp", ["NoNewPrivileges=yes", "CapabilityBoundingSet=~" + DROP,
                                        "UMask=0077", "IPAddressDeny=any"] + base, debs)
    unit_downgrade("restore-like-edited", ["CapabilityBoundingSet=~" + DROP, "UMask=0077",
                                           "IPAddressDeny=any"] + base, debs, edit=True)
    unit_downgrade("strict-rw", ["ProtectSystem=strict",
                                 "ReadWritePaths=/var/lib/dpkg /var/cache/apt /etc /usr"] + base, debs)
    run(["systemctl", "stop", DUMMY])

    log("---- fcntl write lock on %s inside ProtectSystem=strict" % LOCKF)
    lock = os.path.join(LIB, "diffbackup_lock.py")
    cases = [
        ("strict-rw-dir", ["ReadWritePaths=/var/lib/dpkg"]),
        ("strict-rw-file", ["ReadWritePaths=-/var/lib/dpkg/lock-frontend"]),
        ("strict-none", []),
        ("strict-rw-file-caps", ["ReadWritePaths=-/var/lib/dpkg/lock-frontend",
                                 "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN",
                                 "UMask=0077", "ProtectHome=yes"]),
    ]
    for label, props in cases:
        cmd = ["systemd-run", "--wait", "--pipe", "--quiet", "-p", "ProtectSystem=strict"]
        for p in props:
            cmd += ["-p", p]
        cmd += ["/usr/bin/python3", "-I", lock, "try", LOCKF]
        rc, out, _ = run(cmd, timeout=60)
        res = out.strip().splitlines()[-1] if out.strip() else "none"
        mark("u3:lock:%s=%s" % (label, res))


def item4_lock(debs, src):
    section("4. apt and dpkg while another process holds the lock-frontend write lock")
    to_v2(debs)
    lock = os.path.join(LIB, "diffbackup_lock.py")
    ready = os.path.join(WORK, "lock-ready")
    holder = subprocess.Popen(["python3", "-I", lock, "hold", LOCKF, ready, "90"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(50):
        if os.path.exists(ready):
            break
        time.sleep(0.1)
    sh("grep -n '' /proc/locks; ls -li %s" % LOCKF)
    tests = [
        ("apt-get-install", ["apt-get", "install", "-y", "--no-download", "--allow-downgrades",
                             "%s=1.0" % PKG], None),
        ("apt-get-check", ["apt-get", "check"], None),
        ("apt-get-install-timeout5", ["apt-get", "install", "-y", "--no-download",
                                      "--allow-downgrades", "-o", "DPkg::Lock::Timeout=5",
                                      "%s=1.0" % PKG], None),
        ("dpkg-i", ["dpkg", "-i", debs["1.0"]], None),
        ("dpkg-i-envset-other", ["dpkg", "-i", debs["1.0"]], {"DPKG_FRONTEND_LOCKED": "1"}),
    ]
    for label, cmd, env in tests:
        t0 = time.monotonic()
        rc, out, err = run(cmd, env=env, timeout=60)
        mark("u4:%s:rc=%s" % (label, rc))
        mark("u4:%s:secs=%d" % (label, time.monotonic() - t0))
        first = (err.strip() or out.strip()).splitlines()
        mark("u4:%s:first=%s" % (label, first[0][:100] if first else "none"))
        record_pkg("u4:%s" % label)
        if label == "dpkg-i-envset-other" and rc == 0:
            run(["dpkg", "-i", debs["2.0"]], env={"DPKG_FRONTEND_LOCKED": "1"})
    holder.terminate()
    o, _ = holder.communicate(timeout=30)
    log("[holder]\n" + o.decode("utf-8", "backslashreplace"))

    log("---- the lock holder runs dpkg -i as its own child")
    to_v2(debs)
    for label, env in (("child-with-env", "1"), ("child-without-env", "")):
        rc, out, _ = run(["python3", "-I", lock, "child", LOCKF, env, "dpkg", "-i", debs["1.0"]],
                         timeout=120)
        mark("u4:%s:rc=%s" % (label, rc))
        record_pkg("u4:%s" % label)
        to_v2(debs)
    log("---- apt-get as the child of the holder, with DPKG_FRONTEND_LOCKED=1")
    rc, _, _ = run(["python3", "-I", lock, "child", LOCKF, "1", "apt-get", "install", "-y",
                    "--no-download", "--allow-downgrades", "%s=1.0" % PKG], timeout=120)
    mark("u4:child-apt-get-with-env:rc=%s" % rc)
    record_pkg("u4:child-apt-get-with-env")


JOURNAL_SCRIPT = r"""
ctx=$1
echo "ctx=$ctx uid=$(id -u) tty=$(tty 2>&1)"
if [ -t 0 ]; then echo "ctx=$ctx test-t0=yes"; else echo "ctx=$ctx test-t0=no"; fi
echo "ctx=$ctx INVOCATION_ID=${INVOCATION_ID:-unset} JOURNAL_STREAM=${JOURNAL_STREAM:-unset} SUDO_UID=${SUDO_UID:-unset}"
echo "ctx=$ctx cgroup=$(cat /proc/self/cgroup)"
echo "ctx=$ctx loginuid=$(cat /proc/self/loginuid) sessionid=$(cat /proc/self/sessionid)"
logger -t pezate-diffbackup "probe ctx=$ctx via=logger"
echo "probe ctx=$ctx via=systemd-cat" | systemd-cat -t pezate-diffbackup
printf 'SYSLOG_IDENTIFIER=pezate-diffbackup\nMESSAGE=probe ctx=%s via=logger-journald\n' "$ctx" | logger --journald
python3 -I @LIB@/diffbackup_lock.py journal "probe ctx=$ctx via=native"
"""


def item5_journal():
    section("5. journal lines from a root shell and from a unit")
    script = os.path.join(WORK, "j5.sh")
    with open(script, "w") as f:
        f.write(JOURNAL_SCRIPT.replace("@LIB@", LIB))
    # A root login over ssh -tt to 127.0.0.1 with a key made here, for this VM only.
    key = os.path.join(WORK, "j5key")
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pzt-probe", "-f", key])
    os.makedirs("/root/.ssh", mode=0o700, exist_ok=True)
    ak = "/root/.ssh/authorized_keys"
    with open(key + ".pub") as f:
        pub = f.read()
    with open(ak, "a") as f:
        f.write(pub)
    os.chmod(ak, 0o600)
    ssh = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10"]
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 2))
    rc, out, _ = run(ssh + ["-tt", "root@127.0.0.1", "sh %s ssh-tty" % script], timeout=60)
    mark("u5:ssh-tty:rc=%s" % rc)
    run(ssh + ["-T", "root@127.0.0.1", "sh %s ssh-notty" % script], timeout=60)
    run(["/bin/sh", script, "guest-sh"], timeout=60)
    run(["systemd-run", "--wait", "--pipe", "--quiet", "-p", "RestrictAddressFamilies=AF_UNIX",
         "-p", "PrivateNetwork=yes", "/bin/sh", script, "unit-pipe"], timeout=60)
    run(["systemd-run", "--wait", "--quiet", "-p", "RestrictAddressFamilies=AF_UNIX",
         "-p", "PrivateNetwork=yes", "-p", "SyslogIdentifier=pezate-diffbackup",
         "/bin/sh", "-c", "sh %s unit-journal; echo 'probe ctx=unit-journal via=stderr' >&2" % script],
        timeout=60)
    # Remove the key again.
    with open(ak) as f:
        keep = [l for l in f if l != pub and l.strip() != pub.strip()]
    with open(ak, "w") as f:
        f.writelines(keep)
    time.sleep(1)
    run(["journalctl", "--sync"])
    run(["journalctl", "--no-pager", "-t", TAG, "--since", since, "-o", "verbose"])
    rc, out, _ = run(["journalctl", "--no-pager", "-t", TAG, "--since", since, "-o",
                      "json"], show=False)
    fields = ("MESSAGE", "_UID", "_SYSTEMD_UNIT", "_TRANSPORT", "SYSLOG_IDENTIFIER",
              "_SYSTEMD_SESSION", "_AUDIT_LOGINUID", "_AUDIT_SESSION", "_SYSTEMD_INVOCATION_ID",
              "_COMM", "_SYSTEMD_SLICE", "_SYSTEMD_OWNER_UID")
    log("---- summary (journalctl -o json, selected fields)")
    for line in out.splitlines():
        try:
            kv = json.loads(line)
        except ValueError:
            continue
        if not isinstance(kv.get("MESSAGE"), str):
            continue
        log(" ".join("%s=%s" % (f, kv.get(f, "-")) for f in fields))
        msg = kv["MESSAGE"].split()
        ctx = [w for w in msg if w.startswith("ctx=")]
        via = [w for w in msg if w.startswith("via=")]
        if ctx and via:
            mark("u5:%s:%s:uid=%s:unit=%s:transport=%s:session=%s" % (
                ctx[0][4:], via[0][4:], kv.get("_UID", "-"), kv.get("_SYSTEMD_UNIT", "-"),
                kv.get("_TRANSPORT", "-"), kv.get("_SYSTEMD_SESSION", "-")))


def main():
    os.makedirs(OUT, exist_ok=True)
    with open(REPORT, "w") as f:
        f.write("diffbackup probe record\n")
    run(["uname", "-r"])
    run(["dpkg-query", "-W", "-f=${Package} ${Version}\\n", "dpkg", "apt", "systemd",
         "init-system-helpers", "util-linux", "bsdutils"])
    pk = os.path.join(WORK, "pkgs")
    debs = {v: build(PKG, v, CONF_TEXT[v], pk) for v in ("1.0", "2.0")}
    run(["dpkg-deb", "-I", debs["2.0"]])
    for name, fn in (("item2", lambda: item2_apt_cache(debs)),
                     ("item1", lambda: item1_conffiles(debs)),
                     ("item3", lambda: item3_units(debs)),
                     ("item4", lambda: item4_lock(debs, None)),
                     ("item5", item5_journal)):
        try:
            fn()
            mark("probe:diffbackup:%s=ran" % name)
        except Exception as x:  # a record: keep going
            log("!!!! %s stopped: %r" % (name, x))
            mark("probe:diffbackup:%s=stopped" % name)
    purge()
    for p in ("/etc/apt/sources.list.d/pzt-probe.sources",):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
