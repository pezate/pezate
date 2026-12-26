# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record what PackageKit's simulate flag asks of polkit and of dpkg.

Run by lib/pk_simulate_probe_guest.sh in a disposable test VM only, as
root: python3 -I pk_simulate_probe.py <out-dir> <work-dir> <client.py>

A plain user pk-sim-probe (no admin group, no polkit rule of its own)
asks PackageKit, through lib/pk_simulate_client.py run with setpriv (no
PAM session), for three transactions on one package of the image's
apt lists that is not installed (the first of CANDIDATES with a
candidate version):

  resolve       Resolve of the name (to learn the package id)
  sim-install   InstallPackages with flags 6 (only-trusted 1<<1 and
                simulate 1<<2)
  real-install  InstallPackages with flags 2 (only-trusted, no simulate)

Around each, as root: busctl --system monitor --json=short (every
polkit CheckAuthorization call, its action id and the reply's
is_authorized), a watch of /proc every 20 ms for processes named dpkg*
or apt* (their argv), and before and after: dpkg-query's list of every
package (name, version, status), /var/log/dpkg.log, /var/lib/dpkg/status
and the .deb files in /var/cache/apt/archives. Everything is written to
<out-dir>/pk-simulate-probe.txt; short facts are printed on stdout, one
per line, and become path-present markers (listed in the guest file).

Written from the manuals and published interface descriptions only:
busctl(1), setpriv(8), useradd(8), dpkg-query(1), apt-cache(8),
pkaction(1), polkit(8), PackageKit's D-Bus interface description.
"""

import hashlib
import json
import os
import pwd
import signal
import subprocess
import sys
import threading
import time

OUT = sys.argv[1]
WORK = sys.argv[2]
CLIENT = sys.argv[3]
REPORT = os.path.join(OUT, "pk-simulate-probe.txt")
USER = "pk-sim-probe"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
CANDIDATES = ["hello", "sl", "cowsay", "figlet", "tree", "units", "dc", "bc", "pv"]
ADMIN_GROUPS = {"sudo", "admin", "wheel", "adm", "root"}
POLKIT = "org.freedesktop.PolicyKit1.Authority"
SIMULATE = 1 << 2
ONLY_TRUSTED = 1 << 1
CHANGE_ARGS = ("--unpack", "--install", "-i", "--configure", "--remove", "-r",
               "--purge", "-P", "--triggers-only", "--set-selections",
               "--clear-selections", "--update-avail", "--merge-avail")


def log(text):
    with open(REPORT, "a", encoding="utf-8", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text if c.isalnum() or c in "@._:=-+,/~")
    print(clean[:200], flush=True)


def run(argv, log_it=True):
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=ENV)
    out = p.stdout.decode("utf-8", "backslashreplace")
    if log_it:
        log("$ %s\n[rc=%d]\n%s" % (" ".join(argv), p.returncode, out))
    return p.returncode, out


def file_fact(path):
    try:
        with open(path, "rb") as f:
            b = f.read()
        return "%d:%s" % (len(b), hashlib.sha256(b).hexdigest())
    except OSError:
        return "absent"


def target_state(name):
    rc, out = run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Version}", name], False)
    if rc != 0:
        return "not-installed"
    st, _, ver = out.partition("|")
    st = st.strip()
    if st.startswith("ii"):
        return "installed:" + ver.strip()
    return "status-" + st.replace(" ", "")


def state(name):
    rc, lst = run(["dpkg-query", "-W", "-f",
                   "${binary:Package} ${Version} ${db:Status-Abbrev}\n"], False)
    try:
        debs = sorted(x for x in os.listdir("/var/cache/apt/archives") if x.endswith(".deb"))
    except OSError:
        debs = []
    return {
        "list": lst,
        "list_rc": rc,
        "dpkg_log": file_fact("/var/log/dpkg.log"),
        "status": file_fact("/var/lib/dpkg/status"),
        "apt_history": file_fact("/var/log/apt/history.log"),
        "debs": debs,
        "target": target_state(name),
    }


class ProcWatch(threading.Thread):
    """Every process named dpkg* or apt* seen while running, with argv."""

    def __init__(self):
        super().__init__(daemon=True)
        self.stop = threading.Event()
        self.seen = {}

    def run(self):
        me = os.getpid()
        while not self.stop.is_set():
            try:
                pids = [p for p in os.listdir("/proc") if p.isdigit()]
            except OSError:
                pids = []
            for p in pids:
                if int(p) == me or p in self.seen:
                    continue
                try:
                    with open("/proc/%s/comm" % p, "rb") as f:
                        comm = f.read().decode("utf-8", "replace").strip()
                except OSError:
                    continue
                if not (comm.startswith("dpkg") or comm.startswith("apt")):
                    continue
                try:
                    with open("/proc/%s/cmdline" % p, "rb") as f:
                        argv = [a.decode("utf-8", "replace")
                                for a in f.read().split(b"\0") if a]
                except OSError:
                    argv = []
                self.seen[p] = (comm, argv)
            time.sleep(0.02)


def start_monitor(step):
    path = os.path.join(WORK, "bus-%s.json" % step)
    f = open(path, "wb")
    argv = ["busctl", "--system", "monitor", "--json=short"]
    if os.path.exists("/usr/bin/stdbuf"):
        argv = ["stdbuf", "-oL"] + argv
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=f,
                         stderr=subprocess.DEVNULL, env=ENV)
    time.sleep(2)
    return p, f, path


def stop_monitor(p, f):
    time.sleep(1)
    p.send_signal(signal.SIGINT)
    try:
        p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    f.close()


def polkit_checks(path):
    """(action id, is_authorized or None, sender) of each CheckAuthorization."""
    calls = {}
    order = []
    try:
        with open(path, "rb") as f:
            raw = f.read(64 << 20)
    except OSError:
        return None
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict):
            continue
        typ = j.get("type")
        payload = j.get("payload") if isinstance(j.get("payload"), dict) else {}
        data = payload.get("data") if isinstance(payload.get("data"), list) else []
        if (typ == "method_call" and j.get("interface") == POLKIT
                and j.get("member") == "CheckAuthorization"):
            action = data[1] if len(data) > 1 and isinstance(data[1], str) else "unknown"
            key = (j.get("sender"), j.get("cookie"))
            calls[key] = [action, None, j.get("sender")]
            order.append(key)
        elif typ in ("method_return", "method_error", "error"):
            key = (j.get("destination"), j.get("reply_cookie"))
            if key in calls:
                if typ == "method_return" and data and isinstance(data[0], list) and data[0]:
                    calls[key][1] = bool(data[0][0])
                else:
                    calls[key][1] = "error"
    return [calls[k] for k in order]


def client(step, args):
    argv = ["setpriv", "--reuid=" + USER, "--regid=" + USER, "--init-groups",
            "--", "python3", "-I", CLIENT] + args
    w = ProcWatch()
    mon, mf, mpath = start_monitor(step)
    w.start()
    t0 = time.monotonic()
    p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, env=ENV, cwd="/")
    secs = time.monotonic() - t0
    time.sleep(1)
    w.stop.set()
    w.join(5)
    stop_monitor(mon, mf)
    out = p.stdout.decode("utf-8", "backslashreplace")
    log("\n--- %s ---\n$ %s\n[rc=%d, %.1f s]\nstdout:\n%s\nstderr:\n%s" % (
        step, " ".join(argv), p.returncode, secs, out,
        p.stderr.decode("utf-8", "backslashreplace")[:4000]))
    try:
        res = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        res = None
    checks = polkit_checks(mpath)
    log("polkit CheckAuthorization calls (action, is_authorized, sender): %r" % (checks,))
    log("dpkg/apt processes seen: %r" % (sorted(w.seen.values()),))
    return p.returncode, res, checks, w.seen


def step_marks(step, rc, res, checks, seen):
    mark("pksim:%s:client-rc=%d" % (step, rc))
    if res is None:
        mark("pksim:%s:client-output=none" % step)
        return
    for m, name in res.get("call_errors", []):
        mark("pksim:%s:call-error=%s:%s" % (step, m, name))
    fin = res.get("finished")
    mark("pksim:%s:finished-exit=%s" % (step, "none" if fin is None else fin))
    if res.get("timed_out"):
        mark("pksim:%s:timed-out" % step)
    if res.get("errors"):
        for code, _details in res["errors"]:
            mark("pksim:%s:error-code=%d" % (step, code))
    else:
        mark("pksim:%s:error-code=none" % step)
    mark("pksim:%s:package-signals=%d" % (step, len(res.get("packages", []))))
    if checks is None:
        mark("pksim:%s:bus=none" % step)
    else:
        pk = [c for c in checks if c[0].startswith("org.freedesktop.packagekit.")]
        mark("pksim:%s:polkit-checks=%d" % (step, len(checks)))
        mark("pksim:%s:polkit-pk-checks=%d" % (step, len(pk)))
        for action, ok, _sender in checks:
            v = "none" if ok is None else ("yes" if ok is True else ("no" if ok is False else ok))
            mark("pksim:%s:polkit-action=%s:%s" % (step, action, v))
    procs = list(seen.values())
    change = [a for c, a in procs if c.startswith("dpkg") and any(
        x in CHANGE_ARGS or x.startswith("--status-fd") for x in a[1:])]
    mark("pksim:%s:dpkg-procs=%d" % (step, sum(1 for c, _ in procs if c.startswith("dpkg"))))
    mark("pksim:%s:dpkg-change-procs=%d" % (step, len(change)))
    mark("pksim:%s:apt-procs=%d" % (step, sum(1 for c, _ in procs if c.startswith("apt"))))
    for c, a in procs:
        mark("pksim:%s:proc=%s:%s" % (step, c, "_".join(a[1:4])[:80]))


def compare(step, before, after, name):
    same = before["list"] == after["list"] and before["list_rc"] == 0
    mark("pksim:%s:dpkg-list=%s" % (step, "unchanged" if same else "changed"))
    if not same:
        b = set(before["list"].splitlines())
        a = set(after["list"].splitlines())
        log("%s: dpkg-query list, gone: %r new: %r" % (step, sorted(b - a), sorted(a - b)))
    for key, label in (("dpkg_log", "dpkg-log"), ("status", "dpkg-status"),
                       ("apt_history", "apt-history")):
        mark("pksim:%s:%s=%s" % (step, label,
                                 "unchanged" if before[key] == after[key] else "changed"))
    new_debs = sorted(set(after["debs"]) - set(before["debs"]))
    mark("pksim:%s:debs-new=%d" % (step, len(new_debs)))
    mark("pksim:%s:target-before=%s" % (step, before["target"]))
    mark("pksim:%s:target-after=%s" % (step, after["target"]))
    log("%s: before %r after %r new debs %r" % (
        step, {k: v for k, v in before.items() if k != "list"},
        {k: v for k, v in after.items() if k != "list"}, new_debs))


def main():
    open(REPORT, "w").close()
    run(["dpkg-query", "-W", "-f", "${Version}\n", "packagekit"])
    rc, out = run(["dpkg-query", "-W", "-f", "${Version}", "packagekit"], False)
    mark("ver:packagekit=%s" % (out.strip() if rc == 0 else "absent"))
    rc, out = run(["dpkg-query", "-W", "-f", "${Version}", "polkitd"], False)
    mark("ver:polkitd=%s" % (out.strip() if rc == 0 else "absent"))
    for tool in ("busctl", "setpriv", "dpkg-query", "apt-cache"):
        rc, _ = run(["sh", "-c", "command -v " + tool], False)
        mark("tool:%s=%s" % (tool, "present" if rc == 0 else "absent"))
    rc, _ = run(["python3", "-I", "-c", "from gi.repository import Gio"])
    mark("tool:python3-gi=%s" % ("present" if rc == 0 else "absent"))
    if rc != 0:
        return 3

    # The user: a regular account with only its own group.
    try:
        pwd.getpwnam(USER)
    except KeyError:
        rc, _ = run(["useradd", "--no-create-home", "--shell", "/usr/sbin/nologin",
                     "--user-group", USER])
        if rc != 0:
            mark("pksim:user:useradd-failed")
            return 2
    rc, out = run(["id", "-nG", USER])
    groups = out.split()
    mark("pksim:user:groups=%s" % ",".join(groups))
    mark("pksim:user:admin-group=%s" % ("yes" if ADMIN_GROUPS & set(groups) else "no"))
    run(["id", USER])

    # What polkit has to say about the action, and rules naming PackageKit.
    run(["pkaction", "--action-id", "org.freedesktop.packagekit.package-install", "--verbose"])
    rules = []
    for d in ("/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            p = os.path.join(d, n)
            try:
                with open(p, "rb") as f:
                    body = f.read(1 << 20).decode("utf-8", "replace")
            except OSError:
                continue
            if "packagekit" in body.lower():
                rules.append(p)
                log("rules file naming packagekit: %s\n%s" % (p, body))
            if USER in body:
                mark("pksim:user:named-in-rules=%s" % p)
    mark("pksim:rules-naming-packagekit=%d" % len(rules))
    for p in rules:
        mark("pksim:rules-file=%s" % p)

    # The target: not installed, with a candidate in the apt lists.
    name = None
    cand = None
    for n in CANDIDATES:
        if target_state(n) != "not-installed":
            continue
        rc, out = run(["apt-cache", "policy", n])
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("Candidate:"):
                v = line.split(":", 1)[1].strip()
                if v and v != "(none)":
                    name, cand = n, v
        if name:
            break
    if not name:
        mark("pksim:target:none")
        return 4
    mark("pksim:target=%s" % name)
    mark("pksim:target:candidate=%s" % cand)

    rc, res, checks, seen = client("resolve", ["resolve", name])
    step_marks("resolve", rc, res, checks, seen)
    pid = None
    for info, p in (res or {}).get("packages", []):
        parts = p.split(";")
        if len(parts) == 4 and parts[0] == name and parts[1] == cand \
                and not parts[3].startswith("installed"):
            pid = p
    if not pid:
        mark("pksim:target:no-package-id")
        return 5
    mark("pksim:target:package-id=%s" % pid)

    for step, flags in (("sim-install", ONLY_TRUSTED | SIMULATE),
                        ("real-install", ONLY_TRUSTED)):
        before = state(name)
        rc, res, checks, seen = client(step, ["install", str(flags), pid])
        after = state(name)
        mark("pksim:%s:flags=%d" % (step, flags))
        step_marks(step, rc, res, checks, seen)
        if res is not None:
            names = [(i, p) for i, p in res.get("packages", []) if p.split(";")[0] == name]
            mark("pksim:%s:target-reported=%s" % (step, "yes" if names else "no"))
            for i, p in names:
                mark("pksim:%s:target-info=%d" % (step, i))
        compare(step, before, after, name)
        if after["target"] != "not-installed":
            mark("pksim:%s:target-changed" % step)
            return 6
    return 0


if __name__ == "__main__":
    sys.exit(main())
