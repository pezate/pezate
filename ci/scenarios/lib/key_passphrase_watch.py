# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/key_passphrase_guest.sh inside a disposable test VM, as
# root, in the background.
#
#   key_passphrase_watch.py watch <log.jsonl> <stop-file>
#   key_passphrase_watch.py marks <log.jsonl> <secret-file>...
#
# watch: until <stop-file> exists, look at the processes started after
# this one (proc(5): /proc/<pid>/cmdline, environ, stat) every few
# milliseconds and write one JSON line for each ssh-keygen seen: its
# arguments, which of the variables an agent or an askpass program is
# found through are in its environment, and the command name of its
# parent. A run that ends within the gap between two looks is missed:
# the log says what was seen, not everything that ran.
#
# marks: read the log and print one marker per line (the secret files
# hold the passphrases made up for the test, one a file):
#   kp:argv:check-seen           a "-y -P '' -f <key>" run whose parent is
#                                pezate
#   kp:argv:sign-seen=<n>        "-Y sign" runs whose parent is pezate
#   kp:argv:new-passphrase-option  a run whose parent is pezate has -N
#   kp:argv:passphrase-option-not-empty  such a run has -P with a value
#                                that is not the empty string
#   kp:argv:secret-on-command-line  any ssh-keygen seen has one of the
#                                secrets in its arguments
#   kp:env:sign-read=<n>         "-Y sign" runs of pezate whose
#                                environment could be read
#   kp:env:sign-has:<NAME>       one of them has the variable <NAME>
#   kp:env:check-has:<NAME>      the same for a "-y -P ''" run
# Standard library only. Judges nothing.

import json
import os
import sys
import time

VARS = ("SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY", "WAYLAND_DISPLAY")
GAP = 0.004


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def parent_comm(pid):
    st = read("/proc/%d/stat" % pid)
    if st is None:
        return None
    # proc(5): pid (comm) state ppid ...; comm may hold spaces and ")".
    rest = st.rsplit(b")", 1)[-1].split()
    if len(rest) < 2:
        return None
    comm = read("/proc/%s/comm" % rest[1].decode("ascii", "replace"))
    return comm.decode("ascii", "replace").strip() if comm else None


def watch(log, stop):
    base = os.getpid()
    done = set()
    with open(log, "a", encoding="ascii") as out:
        while not os.path.exists(stop):
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                pid = int(name)
                if pid <= base or pid in done:
                    continue
                raw = read("/proc/%d/cmdline" % pid)
                if not raw:
                    continue
                argv = raw.split(b"\0")
                if argv and argv[-1] == b"":
                    argv.pop()
                if not argv or os.path.basename(argv[0]) != b"ssh-keygen":
                    continue
                env = read("/proc/%d/environ" % pid)
                names = None
                if env is not None:
                    have = {e.split(b"=", 1)[0] for e in env.split(b"\0") if e}
                    names = [v for v in VARS if v.encode("ascii") in have]
                done.add(pid)
                out.write(json.dumps({
                    "pid": pid,
                    "argv": [x.decode("ascii", "backslashreplace") for x in argv],
                    "vars": names,
                    "parent": parent_comm(pid),
                }, sort_keys=True) + "\n")
                out.flush()
            time.sleep(GAP)


def marks(log, secret_files):
    secrets = []
    for p in secret_files:
        with open(p, "r", encoding="ascii") as f:
            s = f.read().split("\n")[0]
        if s:
            secrets.append(s)
    out = set()
    signs = 0
    sign_read = 0
    with open(log, "r", encoding="ascii") as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            argv = e["argv"]
            if any(s in a for s in secrets for a in argv):
                out.add("kp:argv:secret-on-command-line")
            if e.get("parent") != "pezate":
                continue
            if "-N" in argv:
                out.add("kp:argv:new-passphrase-option")
            for i, a in enumerate(argv):
                if a == "-P" and (i + 1 >= len(argv) or argv[i + 1] != ""):
                    out.add("kp:argv:passphrase-option-not-empty")
            check = argv[1:4] == ["-y", "-P", ""] and "-f" in argv
            sign = "-Y" in argv and "sign" in argv
            if check:
                out.add("kp:argv:check-seen")
            if sign:
                signs += 1
            if e.get("vars") is not None:
                if sign:
                    sign_read += 1
                for v in e["vars"]:
                    if sign:
                        out.add("kp:env:sign-has:" + v)
                    if check:
                        out.add("kp:env:check-has:" + v)
    out.add("kp:argv:sign-seen=%d" % signs)
    out.add("kp:env:sign-read=%d" % sign_read)
    for m in sorted(out):
        print(m)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "watch":
        watch(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 3 and sys.argv[1] == "marks":
        marks(sys.argv[2], sys.argv[3:])
    else:
        raise SystemExit("usage: key_passphrase_watch.py watch|marks ...")


if __name__ == "__main__":
    main()
