# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Print this process's credentials, a test child's, then run the save.

Run by lib/dfb_userroot_probe.py in a disposable test VM only, as the
command of a unit (or by hand), from a copy outside /var/tmp (the unit
has PrivateTmp=yes):
  python3 -I dfb_userroot_mimic.py <plan id> <helper> wait|nowait

With "wait" it first waits (at most 15 s) until a tracer is attached
(TracerPid in /proc/self/status, proc(5)), so strace sees everything
after. It prints, one per line and prefixed "mimic:", the lines of
/proc/self/status that hold the ids, the groups and the capability sets,
the names of its environment variables, and the same lines of a test
child that does what the comment of the helper's gpgv runner says the
standard library does for a uid and gid with no groups: setgid(2), an
empty setgroups(2), setuid(2), to the user pezate-gpgv (each errno
printed). Then it replaces itself with "<helper> save <plan id>", so the
save runs in the same process, with the same credentials and the same
unit settings.

Written from proc(5), setgroups(2), setgid(2), setuid(2) and the
comments of the pezate code only.
"""

import os
import pwd
import sys
import time

KEYS = (
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
    "Seccomp_filters",
    "TracerPid",
)


def picks(text):
    out = []
    for line in text.splitlines():
        k = line.split(":", 1)[0]
        if k in KEYS:
            out.append(" ".join(line.split()))
    return out


def own_status():
    with open("/proc/self/status") as f:
        return f.read()


def tracer():
    for line in own_status().splitlines():
        if line.startswith("TracerPid:"):
            return line.split()[1]
    return "?"


def say(s):
    sys.stdout.write("mimic:" + s + "\n")


def child_test(uid, gid):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        lines = []
        for name, call in (
            ("setgid", lambda: os.setgid(gid)),
            ("setgroups", lambda: os.setgroups([])),
            ("setuid", lambda: os.setuid(uid)),
        ):
            try:
                call()
                lines.append("child:%s=ok" % name)
            except OSError as e:
                lines.append("child:%s=errno-%d" % (name, e.errno))
        try:
            lines.append("child:getgroups=" + ",".join(str(g) for g in os.getgroups()))
        except OSError as e:
            lines.append("child:getgroups=errno-%d" % e.errno)
        lines += ["child:status:" + x for x in picks(own_status())]
        os.write(w, ("\n".join(lines) + "\n").encode())
        os._exit(0)
    os.close(w)
    data = b""
    while True:
        b = os.read(r, 65536)
        if not b:
            break
        data += b
    os.close(r)
    os.waitpid(pid, 0)
    for line in data.decode(errors="replace").splitlines():
        say(line)


def main():
    plan, helper, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    if mode == "wait":
        end = time.monotonic() + 15
        while tracer() == "0" and time.monotonic() < end:
            time.sleep(0.05)
    say("tracer=" + tracer())
    for x in picks(own_status()):
        say("self:status:" + x)
    say("self:getgroups=" + ",".join(str(g) for g in os.getgroups()))
    say("self:env-names=" + ",".join(sorted(os.environ)))
    try:
        u = pwd.getpwnam("pezate-gpgv")
        child_test(u.pw_uid, u.pw_gid)
    except KeyError:
        say("child:no-user")
    sys.stdout.flush()
    os.execv(helper, [helper, "save", plan])


main()
