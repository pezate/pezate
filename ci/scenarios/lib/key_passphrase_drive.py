# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/key_passphrase_guest.sh inside a disposable test VM, as
# root. Runs one command on a pseudo-terminal (pty(7)) that is the
# command's controlling terminal, as a person at a terminal would, and
# types answers when their questions have been printed. ssh-keygen asks
# for a passphrase on the controlling terminal, and pezate drops
# typed-ahead input before each question, so every answer is sent only
# after the text it answers is on the screen.
#
#   key_passphrase_drive.py <run> <prefix> [--limit <seconds>]
#       [--no-tty] [--env NAME=VALUE]... [--rule <regex> <actions>]...
#       -- <command> [<arg>...]
#
# --rule <regex> <actions>: when the screen shows <regex> (searched in
# what was printed after the last answered question), do <actions>, a
# comma-separated list of
#   send=<text>       type <text> and Enter
#   sendfile=<path>   type the first line of <path> and Enter (a
#                     passphrase made up for the test is kept in a file,
#                     so it is on no command line)
#   enter             type Enter alone
#   eof               type the end of input (Ctrl-D)
#   swap=<src>:<dst>  before typing, rename(2) <src> to <dst>
#   max=<n>           answer this way at most <n> times (default 1);
#                     when the question comes again after that, the end
#                     of input is typed instead
# --no-tty: no pseudo-terminal: the command is a session leader without
# a controlling terminal, standard input is a pipe that holds "y" and a
# newline, output goes to <prefix>.tty all the same. Rules are not used.
# --env adds a variable to the command's environment (the driver's own,
# as root's shell gave it).
#
# Writes <prefix>.tty (what the terminal showed, carriage returns
# removed) and prints one marker per line:
#   <run>:exit=<n> | <run>:signal=<n> | <run>:timeout (the command and
#     its process group were killed after --limit seconds, default 60)
#   <run>:rule<i>=<n>      how many times rule <i> (from 1) was answered
#   <run>:rule<i>-over=<n> how many more times its question came
# Standard library only. Judges nothing.

import argparse
import fcntl
import os
import re
import select
import signal
import sys
import termios
import time

SETTLE = 0.3


def parse_actions(text):
    out = {"max": 1, "do": []}
    for part in text.split(","):
        if part.startswith("max="):
            out["max"] = int(part[4:])
        elif part.startswith("send="):
            out["do"].append(("send", part[5:].encode("ascii") + b"\n"))
        elif part.startswith("sendfile="):
            with open(part[9:], "rb") as f:
                line = f.read().split(b"\n")[0]
            out["do"].append(("send", line + b"\n"))
        elif part == "enter":
            out["do"].append(("send", b"\n"))
        elif part == "eof":
            out["do"].append(("send", b"\x04"))
        elif part.startswith("swap="):
            src, dst = part[5:].split(":", 1)
            out["do"].append(("swap", (src, dst)))
        else:
            raise SystemExit("unknown action: " + part)
    return out


def child_tty(slave_name, argv, env):
    os.setsid()
    fd = os.open(slave_name, os.O_RDWR)
    fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
    for n in (0, 1, 2):
        os.dup2(fd, n)
    os.closerange(3, 256)
    os.execve(argv[0], argv, env)


def child_no_tty(read_end, write_fd, argv, env):
    os.setsid()
    os.dup2(read_end, 0)
    os.dup2(write_fd, 1)
    os.dup2(write_fd, 2)
    os.closerange(3, 256)
    os.execve(argv[0], argv, env)


def kill_group(pid):
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("prefix")
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument("--no-tty", action="store_true")
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--rule", action="append", nargs=2, default=[])
    argv = sys.argv[1:]
    if "--" not in argv:
        raise SystemExit("usage: key_passphrase_drive.py <run> <prefix> [options] -- <command>")
    cut = argv.index("--")
    a = ap.parse_args(argv[:cut])
    a.command = argv[cut + 1:]
    if not a.command or not a.command[0].startswith("/"):
        raise SystemExit("the command must be an absolute path")
    env = dict(os.environ)
    env.setdefault("TERM", "xterm")
    for e in a.env:
        k, v = e.split("=", 1)
        env[k] = v
    rules = [(re.compile(r.encode("ascii")), parse_actions(x)) for r, x in a.rule]
    fired = [0] * len(rules)
    over = [0] * len(rules)

    if a.no_tty:
        r_in, w_in = os.pipe()
        r_out, w_out = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(w_in)
            os.close(r_out)
            child_no_tty(r_in, w_out, a.command, env)
        os.close(r_in)
        os.close(w_out)
        os.write(w_in, b"y\n")
        os.close(w_in)
        master = r_out
    else:
        master, slave = os.openpty()
        slave_name = os.ttyname(slave)
        pid = os.fork()
        if pid == 0:
            os.close(master)
            os.close(slave)
            child_tty(slave_name, a.command, env)
        # The slave side stays open here until the end, so the master
        # never reports a hangup between the fork and the child's open.

    screen = b""
    pos = 0
    status = None
    timed_out = False
    deadline = time.monotonic() + a.limit
    eof = False
    drain_until = None
    while True:
        if status is None:
            got, st = os.waitpid(pid, os.WNOHANG)
            if got == pid:
                status = st
                # Output still on its way is read for two more seconds
                # at most (a descendant may hold the terminal open).
                drain_until = time.monotonic() + 2
        if drain_until is not None and time.monotonic() > drain_until:
            break
        if time.monotonic() > deadline and status is None:
            timed_out = True
            kill_group(pid)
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
            else:
                eof = True
        elif status is not None:
            break
        if eof and status is not None:
            break
        if eof and status is None:
            time.sleep(0.05)
        if a.no_tty or status is not None:
            continue
        # The earliest question on the new part of the screen.
        best = None
        for i, (rx, _) in enumerate(rules):
            m = rx.search(screen, pos)
            if m and (best is None or m.start() < best[1].start()):
                best = (i, m)
        if best is None:
            continue
        i, m = best
        pos = m.end()
        time.sleep(SETTLE)
        act = rules[i][1]
        if fired[i] >= act["max"]:
            over[i] += 1
            os.write(master, b"\x04")
            continue
        fired[i] += 1
        for kind, arg in act["do"]:
            if kind == "swap":
                os.rename(arg[0], arg[1])
            else:
                os.write(master, arg)
    os.close(master)
    if not a.no_tty:
        os.close(slave)

    with open(a.prefix + ".tty", "wb") as f:
        f.write(screen.replace(b"\r", b""))
    if timed_out:
        print(a.run + ":timeout")
    elif os.WIFEXITED(status):
        print("%s:exit=%d" % (a.run, os.WEXITSTATUS(status)))
    else:
        print("%s:signal=%d" % (a.run, os.WTERMSIG(status)))
    for i in range(len(rules)):
        print("%s:rule%d=%d" % (a.run, i + 1, fired[i]))
        if over[i]:
            print("%s:rule%d-over=%d" % (a.run, i + 1, over[i]))


if __name__ == "__main__":
    sys.exit(main())
