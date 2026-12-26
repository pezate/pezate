# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/guest.sh and the lib/*_guest.sh scripts inside a disposable
# test VM, as root. In place of `script -qec <command> /dev/null` fed
# with "y" lines: runs one command on a pseudo-terminal (pty(7)) that is
# its controlling terminal and answers its questions only once they are
# on the screen, as a person would.
#
#   sign_tty.py --pass-file <file> --answer <y|n> -- <command> [<arg>...]
#
# A question of pezate ending with "[y/N] " is answered with <answer>
# (40 times at most). A passphrase question of ssh-keygen(1) (a line
# with "passphrase" that ends with ":") is answered with the first line
# of <file>, 3 times at most; after that the end of input is typed. The
# scenario's approval key has a passphrase made up for the test (pezate
# refuses a key without one), kept in that file so it is on no command
# line. ssh-keygen discards typed-ahead input when it turns echo off
# and pezate does so before each question, so nothing is typed before
# its question is shown.
#
# What the terminal showed goes to standard output as it came, carriage
# returns included (as script(1) writes it). The exit status is the
# command's; 128 + n when signal n ended it; 124 when it was killed
# (with its process group) after --limit seconds (default 600).
# Standard library only. Judges nothing.

import fcntl
import os
import re
import select
import signal
import sys
import termios
import time

ASK = re.compile(rb"\[y/N\] \Z")
PASS = re.compile(rb"(?i)passphrase[^\r\n]*: ?\Z")
ASK_MAX = 40
PASS_MAX = 3
SETTLE = 0.3


def usage():
    sys.stderr.write("usage: sign_tty.py --pass-file <file> --answer <y|n> "
                     "[--limit <seconds>] -- <command> [<arg>...]\n")
    sys.exit(2)


def parse(argv):
    if "--" not in argv:
        usage()
    cut = argv.index("--")
    opts, command = argv[:cut], argv[cut + 1:]
    if not command or len(opts) % 2:
        usage()
    o = dict(zip(opts[0::2], opts[1::2]))
    if set(o) - {"--pass-file", "--answer", "--limit"} or "--pass-file" not in o:
        usage()
    answer = o.get("--answer", "y")
    if answer not in ("y", "n"):
        usage()
    with open(o["--pass-file"], "rb") as f:
        secret = f.read().split(b"\n")[0]
    return answer.encode("ascii"), secret, int(o.get("--limit", "600")), command


def child(slave_name, command):
    os.setsid()
    fd = os.open(slave_name, os.O_RDWR)
    fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
    for n in (0, 1, 2):
        os.dup2(fd, n)
    os.closerange(3, 256)
    env = dict(os.environ)
    env.setdefault("TERM", "xterm")
    try:
        os.execvpe(command[0], command, env)
    except OSError as e:
        sys.stderr.write("sign_tty.py: cannot run %s: %s\n" % (command[0], e.strerror))
        os._exit(127)


def main():
    answer, secret, limit, command = parse(sys.argv[1:])
    master, slave = os.openpty()
    pid = os.fork()
    if pid == 0:
        os.close(master)
        slave_name = os.ttyname(slave)
        os.close(slave)
        child(slave_name, command)
    out = sys.stdout.buffer
    screen = b""
    pos = 0
    asked = 0
    passes = 0
    status = None
    deadline = time.monotonic() + limit
    drain_until = None
    quiet_since = time.monotonic()
    timed_out = False
    while True:
        if status is None:
            got, st = os.waitpid(pid, os.WNOHANG)
            if got == pid:
                status = st
                drain_until = time.monotonic() + 2
        if drain_until is not None and time.monotonic() > drain_until:
            break
        if status is None and time.monotonic() > deadline:
            timed_out = True
            for f in (os.killpg, os.kill):
                try:
                    f(pid, signal.SIGKILL)
                except OSError:
                    pass
            _, status = os.waitpid(pid, 0)
            drain_until = time.monotonic() + 2
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                chunk = b""
            if chunk:
                screen += chunk
                out.write(chunk)
                out.flush()
                quiet_since = time.monotonic()
                continue
            if status is not None:
                break
            time.sleep(0.05)
        elif status is not None:
            break
        if status is not None or time.monotonic() - quiet_since < SETTLE:
            continue
        # The screen has been still for a moment: is a question at its end?
        if ASK.search(screen, pos):
            pos = len(screen)
            asked += 1
            os.write(master, answer + b"\n" if asked <= ASK_MAX else b"\x04")
        elif PASS.search(screen, pos):
            pos = len(screen)
            passes += 1
            os.write(master, secret + b"\n" if passes <= PASS_MAX else b"\x04")
    os.close(master)
    os.close(slave)
    if timed_out:
        return 124
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return 128 + os.WTERMSIG(status)


if __name__ == "__main__":
    sys.exit(main())
