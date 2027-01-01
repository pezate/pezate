# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Starts pezate-setup-front on a pseudo-terminal the way its launcher
# does, for the terminal tests of the setup pages (test_setup_front.py
# in this folder). Standard library only; no root, no network.
#
# Written from the front's documented protocol (crate pezate-setup-front,
# frame.rs and real.rs: pezate-setup-ctl/1 and pezate-setup-ai/1, a
# 4-byte tag, a 4-byte big-endian length, the payload):
#
# - The front's standard input and output are one end of a Unix socket
#   pair (the control socket). It writes DMPS first. The launcher's side
#   (this file) then sends HELO "pezate-setup-ctl/1 lang=<tag>" with two
#   descriptors (SCM_RIGHTS): the terminal and the front's end of a
#   second socket pair, the AI socket; then FACT and NOCF (or CONF).
# - The environment holds PATH and TERM only (the front refuses more).
# - A fake AI part on the other end of the AI socket records every frame
#   until the front shuts its side down, then answers with one frame
#   (PROP with a proposal, or RFSD with a refusal code).
# - After the facts were sent, when the person goes back from the page
#   of the changes, the front closes its end of the AI socket and
#   writes AINW (empty) on the control socket. The launcher's side
#   (class Launcher below) then answers AISK (empty) with exactly one
#   descriptor (SCM_RIGHTS): the front's end of a new AI socket, with a
#   new fake AI part on the other end. Without that answer the front
#   ends with ai_failed after 30 seconds.
# - At the end the front writes BNDL (the bundle) or STOP (a reason
#   code) on the control socket and exits.
#
# The facts are synthetic (an invented Debian 12 server) in the form
# the inspector writes (crate pezate-setup-inspect, render).

import json
import os
import signal
import socket
import struct
import termios
import threading
import time

import tui_drive as d

FACTS = {
    "schema": "pezate-setup-facts/1",
    "os": {"id": "debian", "version_id": "12", "version_codename": "bookworm"},
    "package_manager": {"apt": True, "dnf": False},
    "packages": [["nginx", "1.22.1-9"], ["openssh-server", "1:9.2p1-2"]],
    "units": ["nginx.service", "ssh.service"],
    "listening": [["tcp", 22], ["tcp", 443]],
    "snapper_configs": ["root"],
    "root_fs": {"type": "btrfs", "subvolume": "subvolume"},
    "fstab": {"root_entry": True, "root_type": "btrfs"},
    "swap": "none",
    "tools": {"btrfs": True, "needrestart": True, "packagekitd": True,
              "polkitd": True, "snapper": True, "ssh_keygen": True},
    "dropped": {"os": 0, "packages": 0, "units": 0, "listening": 0,
                "snapper_configs": 0},
    "refused": {"units": 0},
    "over_limit": {"packages": 0, "units": 0, "listening": 0,
                   "snapper_configs": 0},
    "unread_entries": {"units": 0, "snapper_configs": 0},
    "unread": [],
}


def facts_bytes(facts=None):
    """The facts as the inspector writes them: one line of compact
    JSON, keys in the order above, then a line feed."""
    return (json.dumps(facts or FACTS, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


# A proposal of the form the AI part accepts (pezate-setup-proposal/1),
# with invented values and reasons.
PROPOSAL = {
    "schema": "pezate-setup-proposal/1",
    "kind": "propose",
    "changes": [
        {"field": "allow.units", "op": "add", "value": "nginx.service",
         "reason": "The web server runs here."},
        {"field": "healthcheck.settle", "op": "set", "value": 120,
         "reason": "Give the services two minutes to settle."},
        {"field": "rollback.mode", "op": "set", "value": "manual",
         "reason": "Roll back by hand."},
    ],
    "summary": "Allow the web server and give it longer to settle.",
}


def proposal_bytes(p=None):
    return json.dumps(p or PROPOSAL, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


# The answers used by the tests: another OpenAI-compatible service at a
# name that never resolves, a dummy key (no real key), a model name.
ENDPOINT = b"https://ai.example.invalid/v1"
KEY = b"sk-test-dummy-key-not-real-0000"
MODEL = b"test-model-1"


def frame(tag, payload):
    return tag + struct.pack(">I", len(payload)) + payload


def read_exact(sock, n):
    got = b""
    while len(got) < n:
        chunk = sock.recv(n - len(got))
        if not chunk:
            return None
        got += chunk
    return got


def read_frame(sock):
    """(tag, payload), or None at the end of the stream."""
    h = read_exact(sock, 8)
    if h is None:
        return None
    n = struct.unpack(">I", h[4:])[0]
    if n > 1 << 20:
        raise AssertionError("frame of %d bytes" % n)
    p = read_exact(sock, n) if n else b""
    if p is None:
        return None
    return h[:4], p


class FakeAi(threading.Thread):
    """The AI part's side of the AI socket: records every frame until
    the front ends its side, then answers with (tag, payload)."""

    def __init__(self, sock, answer, delay=0.0):
        super().__init__(daemon=True)
        self.sock = sock
        self.answer = answer
        self.delay = delay
        self.frames = []
        self.wire = b""
        self.done = threading.Event()

    def run(self):
        try:
            while True:
                f = read_frame(self.sock)
                if f is None:
                    break
                self.frames.append(f)
                self.wire += frame(*f)
            if self.frames and self.answer is not None:
                time.sleep(self.delay)
                self.sock.sendall(frame(*self.answer))
        except OSError:
            pass
        finally:
            self.done.set()

    def tags(self):
        return [t for t, _ in self.frames]


class Launcher(threading.Thread):
    """The launcher's side of the control socket once the front runs:
    reads every frame the front writes (kept in <frames>, in order) and
    answers each AINW as <renew> says:

    - "answer": AISK with the front's end of a new socket pair, a new
      FakeAi on the other end (its answer the next of <answers>, or the
      last one when they run out);
    - "silent": nothing (the front gives up by itself);
    - "pipe": AISK with one descriptor that is not a socket (a pipe);
    - "nofd": AISK with no descriptor.

    For each AINW it notes whether the front had already closed its end
    of the AI socket then (<closed_first>)."""

    def __init__(self, front, renew, answers):
        super().__init__(daemon=True)
        self.front = front
        self.renew = renew
        self.answers = list(answers)
        self.frames = []
        self.closed_first = []
        self.buf = b""
        self.stopped = threading.Event()

    def tags(self):
        return [t for t, _ in self.frames]

    def run(self):
        sock = self.front.ctl
        try:
            while not self.stopped.is_set():
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                self.buf += chunk
                while len(self.buf) >= 8:
                    n = struct.unpack(">I", self.buf[4:8])[0]
                    if len(self.buf) < 8 + n:
                        break
                    f = (self.buf[:4], self.buf[8:8 + n])
                    self.buf = self.buf[8 + n:]
                    self.frames.append(f)
                    if f[0] == b"AINW":
                        self.again()
        except OSError:
            pass

    def old_closed(self):
        """Whether the front's end of the current AI socket is closed."""
        try:
            return self.front.ai.sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
        except BlockingIOError:
            return False
        except OSError:
            return True

    def again(self):
        self.front.ai.done.wait(2)
        self.closed_first.append(self.old_closed())
        sock = self.front.ctl
        if self.renew == "silent":
            return
        if self.renew == "nofd":
            sock.sendall(frame(b"AISK", b""))
            return
        if self.renew == "pipe":
            r, w = os.pipe()
            try:
                socket.send_fds(sock, [frame(b"AISK", b"")], [r])
            finally:
                os.close(r)
                os.close(w)
            return
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        ai = FakeAi(parent, answer, self.front.ai_delay)
        ai.start()
        self.front.ais.append(ai)
        self.front.ai = ai
        try:
            socket.send_fds(sock, [frame(b"AISK", b"")], [child.fileno()])
        finally:
            child.close()


class Front(d.Pty):
    """pezate-setup-front on a pseudo-terminal of cols x rows, started
    as its launcher starts it. term: the value of TERM (None: unset).
    answer: the first AI part's answer; later: the answers of the AI
    parts started after each AINW, in order; renew: how AINW is
    answered (class Launcher). ais: every fake AI part, in order; ai:
    the current one."""

    def __init__(self, binary, lang="en", cols=80, rows=24, term="xterm-256color",
                 facts=None, config=None, answer=None, ai_delay=0.0, limit=20.0,
                 user=None, later=None, renew="answer"):
        super().__init__([binary], cols, rows, None, limit)
        self.user = user
        self.lang = lang
        self.term = term
        self.facts = facts_bytes() if facts is None else facts
        self.config = config
        self.answer = answer if answer is not None else (b"PROP", proposal_bytes())
        self.ai_delay = ai_delay
        self.later = list(later) if later else [self.answer]
        self.renew = renew
        self.ais = []
        self.ctl_frames = []

    def start(self):
        self.master, self.slave = os.openpty()
        d.winsize(self.slave, self.cols, self.rows)
        self.before = termios.tcgetattr(self.slave)
        slave_name = os.ttyname(self.slave)
        ctl_parent, ctl_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        ai_parent, ai_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        env = {"PATH": "/usr/bin:/bin"}
        if self.term is not None:
            env["TERM"] = self.term
        err_path = os.path.join(self.tmp.name, "stderr")
        pid = os.fork()
        if pid == 0:
            try:
                os.setsid()
                # The terminal is the session's controlling terminal, as
                # for a person's shell; the front gets it only by HELO.
                t = os.open(slave_name, os.O_RDWR)
                import fcntl
                fcntl.ioctl(t, termios.TIOCSCTTY, 0)
                c = ctl_child.fileno()
                os.dup2(c, 0)
                os.dup2(c, 1)
                e = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.dup2(e, 2)
                os.closerange(3, 1024)
                if self.user is not None:
                    # As the launcher's helper leaves it: another user,
                    # no supplementary group (the front checks both).
                    os.setgroups([])
                    os.setgid(self.user[1])
                    os.setuid(self.user[0])
                os.execve(self.argv[0], self.argv, env)
            finally:
                os._exit(127)
        self.pid = pid
        self.deadline = time.monotonic() + self.limit
        ctl_child.close()
        self.ctl = ctl_parent
        self.ctl.settimeout(self.limit)
        f = read_frame(self.ctl)
        if f is None or f[0] != b"DMPS":
            raise AssertionError("no DMPS from the front: %r" % (f,))
        hello = ("pezate-setup-ctl/1 lang=%s" % self.lang).encode("ascii")
        socket.send_fds(self.ctl, [frame(b"HELO", hello)], [self.slave, ai_child.fileno()])
        ai_child.close()
        self.ctl.sendall(frame(b"FACT", self.facts))
        if self.config is None:
            self.ctl.sendall(frame(b"NOCF", b""))
        else:
            self.ctl.sendall(frame(b"CONF", self.config))
        self.ai = FakeAi(ai_parent, self.answer, self.ai_delay)
        self.ai.start()
        self.ais.append(self.ai)
        self.err_path = err_path
        # From here on the control socket is read by the launcher's side.
        self.ctl.settimeout(0.5)
        self.launcher = Launcher(self, self.renew, self.later)
        self.launcher.start()
        return self

    def result(self):
        """The front's last frame on the control socket, after it ended:
        (tag, payload) of BNDL or STOP, or None. ctl_frames: every frame
        it wrote there after DMPS."""
        self.launcher.join(5)
        self.ctl_frames = list(self.launcher.frames)
        return self.ctl_frames[-1] if self.ctl_frames else None

    def stderr(self):
        try:
            with open(self.err_path, "rb") as f:
                return f.read()
        except OSError:
            return b""

    def close(self):
        if hasattr(self, "launcher"):
            self.launcher.stopped.set()
        for s in ("ctl",):
            if hasattr(self, s):
                try:
                    getattr(self, s).close()
                except OSError:
                    pass
        for ai in getattr(self, "ais", []):
            try:
                ai.sock.close()
            except OSError:
                pass
        super().close()

    # ---------------------------------------------------------- helpers

    def settle(self, quiet=0.3):
        """Read the output until nothing came for <quiet> seconds: the
        page is drawn and its dropping of earlier input is over."""
        last = len(self.out)
        t = time.monotonic()
        while time.monotonic() - t < quiet:
            self._pump(0.02)
            if len(self.out) != last:
                last = len(self.out)
                t = time.monotonic()
            self._check_time("a quiet terminal")

    def keys(self, *seq, gap=0.05):
        """Write each item of <seq> (bytes) on its own, with a pause."""
        for k in seq:
            self.write(k)
            time.sleep(gap)
            self._pump(0.01)

    def wait_screen_count(self, needle, count):
        while self.screen().text().count(needle) < count:
            self._pump(0.02)
            self._check_time("%r %d times on the screen" % (needle, count))

    def wait_end(self):
        code = self.wait_exit()
        return code, self.result()


KEY_END = b"\x1b[F"
KEY_DOWN = b"\x1b[B"
KEY_UP = b"\x1b[A"
KEY_PGDN = b"\x1b[6~"
KEY_F1 = b"\x1bOP"
ENTER = b"\r"
SPACE = b" "
CTRL_C = b"\x03"
ESC = b"\x1b"


def stop_signal(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except OSError:
        pass
