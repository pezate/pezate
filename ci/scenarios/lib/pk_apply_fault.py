# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Make a fault during the PackageKit apply and record dpkg at its end.

Runs inside the test VM as root, in a transient unit started by pkx-arm
(lib/pk_apply_guest.sh):

    python3 -I pk_apply_fault.py <mode> <exec audit log> <lines before> <out> <dir>

It follows the executor's audit log after its first <lines before>
lines. <mode>:

    kill    once snapshot_recorded is there (the apply comes next) and the
            1.1 postinst of TEST_REPO=synthetic-slow-postinst has started
            (/run/scenario-synth-a.postinst-started), SIGKILL to the main
            process of packagekit.service (packagekitd)
    idle    once state_changed to running is there (the check just before
            running is over: PackageKit's simulation has finished; the
            snapshot and the apply come next), SIGSTOP to the main process
            of pezated-exec, wait until PackageKit's name has no owner on
            the system bus (packagekitd exited when idle), SIGCONT
    watch   nothing is done

In every mode, when package_apply_result comes and again when the plan
leaves running (state_changed from running), dpkg is looked at:
`dpkg --audit` (its text to <dir>/dpkg-audit-at-<when>.txt), the
target's status and version, whether apt, apt-get or dpkg runs, whether
packagekit.service is active, the postinst's progress and the files in
apt's partial download directory. Writes one key=value line per fact to
<out> (read by pkx-facts):

    trigger=seen|timed-out
    kill: postinst=started|not-started, packagekitd-pid=found|none,
          killed=yes|no, dpkg-after-kill-2s=running|gone,
          packagekit-after-kill-2s=<systemctl is-active>
    idle: executor-pid=found|none, stopped=yes|no,
          owner-at-stop=yes|no|unknown, snapshot-before-stop=yes|no,
          owner-gone=yes|no, owner-gone-after=le10s|le30s|le60s|le90s,
          continued=yes|no
    result=seen|timed-out|none, result-code=<code>, result-after-trigger=<bucket>
    not-run-to=<state>   (result=none: the plan left approved, not to running)
    <when>-audit=clean|not-clean, <when>-status=<dpkg status, - for ' '>,
    <when>-version=<v>|none, <when>-pm-proc=running|none,
    <when>-packagekit=<systemctl is-active>, <when>-postinst=not-started|running|done,
    <when>-partial-debs=<n>      (<when> is at-result or at-leave-running)
    leave-running=seen|timed-out, leave-running-to=<state>
    done=yes
"""

import json
import os
import re
import signal
import subprocess
import sys
import time

PKG = "scenario-synth-a"
STARTED = "/run/scenario-synth-a.postinst-started"
DONE = "/run/scenario-synth-a.postinst-done"
PARTIAL = "/var/cache/apt/archives/partial"
WORD = re.compile(r"[a-z0-9][a-z0-9_.+~-]{0,63}")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class Tail:
    """New complete lines of a growing file, after the first `skip`."""

    def __init__(self, path, skip):
        self.path = path
        self.skip = skip
        self.seen = 0
        self.pos = 0
        self.part = b""

    def events(self):
        try:
            with open(self.path, "rb") as f:
                f.seek(self.pos)
                chunk = f.read(1 << 20)
                self.pos = f.tell()
        except OSError:
            return []
        out = []
        lines = (self.part + chunk).split(b"\n")
        self.part = lines.pop()
        for raw in lines:
            self.seen += 1
            if self.seen <= self.skip or not raw.strip():
                continue
            try:
                j = json.loads(raw)
            except ValueError:
                continue
            if isinstance(j, dict):
                d = j.get("data")
                out.append((j.get("event"), d if isinstance(d, dict) else {}))
        return out


def run(argv, limit=1 << 16):
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, env=ENV, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None, b""
    return p.returncode, p.stdout[:limit]


def word(v, default="other"):
    v = v.strip().replace(" ", "-")
    return v if WORD.fullmatch(v) else default


def main_pid(unit):
    rc, out = run(["systemctl", "show", "-p", "MainPID", "--value", unit])
    try:
        pid = int(out.decode().strip())
    except ValueError:
        return None
    return pid if rc == 0 and pid > 1 else None


def is_active(unit):
    _, out = run(["systemctl", "is-active", unit])
    return word(out.decode("utf-8", "replace") or "unknown", "unknown")


def pm_running():
    rc, _ = run(["pgrep", "-x", "apt|apt-get|dpkg"])
    return "running" if rc == 0 else "none"


def pk_owned():
    rc, out = run(["busctl", "--system", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                   "org.freedesktop.DBus", "NameHasOwner", "s", "org.freedesktop.PackageKit"])
    text = out.decode("utf-8", "replace").strip()
    if rc != 0:
        return "unknown"
    return {"b true": "yes", "b false": "no"}.get(text, "unknown")


def dpkg_look(out, when, dirname):
    _, text = run(["dpkg", "--audit"])
    try:
        with open(os.path.join(dirname, "dpkg-audit-%s.txt" % when), "wb") as f:
            f.write(text)
    except OSError:
        pass
    out.write("%s-audit=%s\n" % (when, "clean" if not text.strip() else "not-clean"))
    rc, st = run(["dpkg-query", "-W", "-f", "${Status}", PKG])
    out.write("%s-status=%s\n" % (when, word(st.decode("utf-8", "replace")) if rc == 0 else "none"))
    rc, v = run(["dpkg-query", "-W", "-f", "${Version}", PKG])
    out.write("%s-version=%s\n" % (when, word(v.decode("utf-8", "replace"), "none") if rc == 0 else "none"))
    out.write("%s-pm-proc=%s\n" % (when, pm_running()))
    out.write("%s-packagekit=%s\n" % (when, is_active("packagekit.service")))
    if os.path.exists(DONE):
        pi = "done"
    elif os.path.exists(STARTED):
        pi = "running"
    else:
        pi = "not-started"
    out.write("%s-postinst=%s\n" % (when, pi))
    try:
        n = len([e for e in os.listdir(PARTIAL) if e.endswith(".deb")])
    except OSError:
        n = 0
    out.write("%s-partial-debs=%d\n" % (when, n))


def bucket(secs):
    for limit, name in ((10, "le10s"), (60, "le60s"), (300, "le300s"), (1800, "le1800s"),
                        (2100, "le2100s"), (3600, "le3600s")):
        if secs <= limit:
            return name
    return "later"


class Events:
    """The audit events after the first lines, read in order, none lost."""

    def __init__(self, tail):
        self.tail = tail
        self.buf = []

    def poll(self):
        self.buf.extend(self.tail.events())

    def seen(self, kind):
        self.poll()
        return any(e == kind for e, _ in self.buf)

    def next(self, pred, seconds, idle=None):
        """The first event matching pred (those before it are dropped)."""
        end = time.monotonic() + seconds
        while True:
            self.poll()
            while self.buf:
                e, d = self.buf.pop(0)
                if pred(e, d):
                    return e, d
            if time.monotonic() >= end:
                return None
            if idle and idle():
                return None
            time.sleep(0.02)


def main(argv):
    mode, audit, skip, out_path, dirname = argv[1], argv[2], int(argv[3]), argv[4], argv[5]
    out = open(out_path, "w", buffering=1)
    ev = Events(Tail(audit, skip))
    t0 = time.monotonic()
    if mode == "kill":
        got = ev.next(lambda e, d: e == "snapshot_recorded", 900)
        out.write("trigger=%s\n" % ("seen" if got else "timed-out"))
        if got:
            end = time.monotonic() + 600
            while time.monotonic() < end and not os.path.exists(STARTED):
                time.sleep(0.02)
            started = os.path.exists(STARTED)
            out.write("postinst=%s\n" % ("started" if started else "not-started"))
            pid = main_pid("packagekit.service")
            out.write("packagekitd-pid=%s\n" % ("found" if pid else "none"))
            killed = False
            if started and pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed = True
                except OSError:
                    pass
            out.write("killed=%s\n" % ("yes" if killed else "no"))
            t0 = time.monotonic()
            time.sleep(2)
            out.write("dpkg-after-kill-2s=%s\n" % ("running" if pm_running() == "running" else "gone"))
            out.write("packagekit-after-kill-2s=%s\n" % is_active("packagekit.service"))
    elif mode == "idle":
        got = ev.next(lambda e, d: e == "state_changed" and d.get("to") == "running", 900)
        out.write("trigger=%s\n" % ("seen" if got else "timed-out"))
        if got:
            pid = main_pid("pezated-exec.service")
            out.write("executor-pid=%s\n" % ("found" if pid else "none"))
            stopped = False
            if pid:
                try:
                    os.kill(pid, signal.SIGSTOP)
                    stopped = True
                except OSError:
                    pass
            out.write("stopped=%s\n" % ("yes" if stopped else "no"))
            out.write("snapshot-before-stop=%s\n" % ("yes" if ev.seen("snapshot_recorded") else "no"))
            out.write("owner-at-stop=%s\n" % pk_owned())
            ts = time.monotonic()
            gone = False
            while time.monotonic() - ts < 90:
                if pk_owned() == "no":
                    gone = True
                    break
                time.sleep(0.5)
            out.write("owner-gone=%s\n" % ("yes" if gone else "no"))
            if gone:
                secs = time.monotonic() - ts
                for limit, name in ((10, "le10s"), (30, "le30s"), (60, "le60s"), (90, "le90s")):
                    if secs <= limit:
                        out.write("owner-gone-after=%s\n" % name)
                        break
            # Let the name stay released a moment before the executor goes on.
            time.sleep(1)
            cont = False
            if stopped:
                try:
                    os.kill(pid, signal.SIGCONT)
                    cont = True
                except OSError:
                    pass
            out.write("continued=%s\n" % ("yes" if cont else "no"))
            t0 = time.monotonic()
    else:
        out.write("trigger=seen\n")

    # The plan may never run (refused just before running): then stop.
    got = ev.next(lambda e, d: e == "package_apply_result" or (
        e == "state_changed" and d.get("from") == "approved" and d.get("to") != "running"), 3600)
    if got and got[0] != "package_apply_result":
        to = got[1].get("to")
        out.write("result=none\n")
        if isinstance(to, str) and WORD.fullmatch(to):
            out.write("not-run-to=%s\n" % to)
        out.write("done=yes\n")
        return 0
    out.write("result=%s\n" % ("seen" if got else "timed-out"))
    if got:
        code = got[1].get("code")
        if isinstance(code, str) and WORD.fullmatch(code):
            out.write("result-code=%s\n" % code)
        out.write("result-after-trigger=%s\n" % bucket(time.monotonic() - t0))
        dpkg_look(out, "at-result", dirname)
    left = ev.next(lambda e, d: e == "state_changed" and d.get("from") == "running", 1200)
    out.write("leave-running=%s\n" % ("seen" if left else "timed-out"))
    if left:
        to = left[1].get("to")
        if isinstance(to, str) and WORD.fullmatch(to):
            out.write("leave-running-to=%s\n" % to)
        dpkg_look(out, "at-leave-running", dirname)
    out.write("done=yes\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
