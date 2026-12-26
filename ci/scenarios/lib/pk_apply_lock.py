# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Hold dpkg's locks while the executor applies (PKX_CHECK=lock).

Runs inside the test VM as root, in a transient unit started by pkx-arm
(lib/pk_apply_guest.sh):

    python3 -I pk_apply_lock.py <exec audit log> <lines before> <hold s> <out>

Waits (at most 15 minutes) until the executor's audit log has a
snapshot_recorded event after its first <lines before> lines: the plan
has passed the checks just before running and taken its snapshot, and
the apply comes next. Then takes a POSIX record lock (fcntl F_SETLK, the
kind apt and dpkg take) on /var/lib/dpkg/lock-frontend and then on
/var/lib/dpkg/lock, keeps both for <hold s> seconds while it watches
for the plan's package_apply_result, and lets them go. Writes one
key=value line per fact to <out> (read by pkx-facts):

    trigger=seen|timed-out
    frontend=taken|missed     dpkg=taken|missed
    apply-result-while-held=yes|no
    apply-result-code=<code>  (when it came while held)
    apply-result-after=le10s|le60s|le240s|later   (seconds after the lock)
    released=yes
"""

import fcntl
import json
import os
import re
import sys
import time

LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")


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


def main(argv):
    audit, skip, hold, out_path = argv[1], int(argv[2]), int(argv[3]), argv[4]
    out = open(out_path, "w", buffering=1)
    tail = Tail(audit, skip)
    end = time.monotonic() + 900
    seen = False
    while time.monotonic() < end and not seen:
        seen = any(e == "snapshot_recorded" for e, _ in tail.events())
        if not seen:
            time.sleep(0.02)
    out.write("trigger=%s\n" % ("seen" if seen else "timed-out"))
    if not seen:
        return 0
    fds = []
    for path, key in zip(LOCKS, ("frontend", "dpkg")):
        try:
            fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fds.append(fd)
            out.write("%s=taken\n" % key)
        except OSError:
            out.write("%s=missed\n" % key)
    t0 = time.monotonic()
    got = None
    while time.monotonic() - t0 < hold:
        for e, d in tail.events():
            if e == "package_apply_result" and got is None:
                got = (time.monotonic() - t0, d.get("code"))
        time.sleep(0.2)
    if got is None:
        out.write("apply-result-while-held=no\n")
    else:
        secs, code = got
        out.write("apply-result-while-held=yes\n")
        if isinstance(code, str) and CODE.fullmatch(code):
            out.write("apply-result-code=%s\n" % code)
        for limit, name in ((10, "le10s"), (60, "le60s"), (240, "le240s")):
            if secs <= limit:
                out.write("apply-result-after=%s\n" % name)
                break
        else:
            out.write("apply-result-after=later\n")
    for fd in fds:
        os.close(fd)
    out.write("released=yes\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
