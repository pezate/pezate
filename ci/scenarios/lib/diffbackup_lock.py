# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Small helper of diffbackup_probe.py (disposable test VM only, as root).

  try <path>                     open read-write, take an fcntl F_SETLK
                                 F_WRLCK lock on the whole file, print
                                 what happened, release
  hold <path> <ready> <secs>     take the lock, create <ready>, sleep
  child <path> <val> <cmd>...    take the lock, run <cmd> as a child with
                                 DPKG_FRONTEND_LOCKED=<val> (unset if
                                 <val> is empty), print and exit with its
                                 status
  journal <message>              send one entry to journald's native
                                 socket (SYSLOG_IDENTIFIER pezate-diffbackup)

From fcntl(2) and the journal native protocol described with
systemd-journald.service(8). Standard library only.
"""

import errno
import fcntl
import os
import socket
import struct
import subprocess
import sys
import time


def flock_arg(kind):
    # struct flock: l_type, l_whence, l_start, l_len, l_pid (+ padding).
    return struct.pack("hhqqi", kind, os.SEEK_SET, 0, 0, 0) + b"\0" * 4


def take(path, flags=os.O_RDWR):
    fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
    fcntl.fcntl(fd, fcntl.F_SETLK, flock_arg(fcntl.F_WRLCK))
    return fd


def name(e):
    return errno.errorcode.get(e.errno, str(e.errno))


def cmd_try(path):
    res = []
    for label, flags in (("rdwr", os.O_RDWR), ("rdonly", os.O_RDONLY)):
        try:
            fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW)
        except OSError as e:
            res.append("%s-open=%s" % (label, name(e)))
            continue
        try:
            fcntl.fcntl(fd, fcntl.F_SETLK, flock_arg(fcntl.F_WRLCK))
            res.append("%s-lock=ok" % label)
            print("locks: " + " ".join(
                l.strip() for l in open("/proc/locks") if "POSIX" in l), flush=True)
        except OSError as e:
            res.append("%s-lock=%s" % (label, name(e)))
        os.close(fd)
    print(",".join(res), flush=True)


def main(argv):
    if argv[1] == "try":
        cmd_try(argv[2])
        return 0
    if argv[1] == "hold":
        fd = take(argv[2])
        print("holding pid=%d" % os.getpid(), flush=True)
        with open(argv[3], "w") as f:
            f.write("ready\n")
        time.sleep(int(argv[4]))
        os.close(fd)
        return 0
    if argv[1] == "child":
        fd = take(argv[2])
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C",
               "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1"}
        if argv[3]:
            env["DPKG_FRONTEND_LOCKED"] = argv[3]
        p = subprocess.run(argv[4:], env=env, stdin=subprocess.DEVNULL)
        print("child rc=%d" % p.returncode, flush=True)
        os.close(fd)
        return p.returncode
    if argv[1] == "journal":
        msg = ("SYSLOG_IDENTIFIER=pezate-diffbackup\nPRIORITY=5\nMESSAGE=%s\n" % argv[2]).encode()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            s.sendto(msg, "/run/systemd/journal/socket")
            print("native-journal=sent", flush=True)
        except OSError as e:
            print("native-journal=%s" % name(e), flush=True)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
