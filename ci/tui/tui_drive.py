# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Drives a full-screen program on a pseudo-terminal (pty(7)) and reads
# what it shows, for the terminal tests of pezate-term (test_term_probe.py
# in this folder). Standard library only; needs no root and no network.
#
# - Child: openpty, then in the child setsid, TIOCSCTTY, TIOCSWINSZ,
#   standard input, output and error on the terminal, a fixed small
#   environment, exec. The parent keeps its own descriptor of the
#   terminal's side to compare its modes (tcgetattr) before and after.
# - Input: bytes written to the master side, at once, one by one, or
#   cut in two; bracketed paste only when the program turned it on.
# - Screen: a small terminal reader that knows only the sequences in
#   the R5 table below. Any other control sequence (a query the
#   terminal would answer, a control string such as OSC, a stray ESC)
#   makes it fail: a program under test must not write it.
#
# The sequences are those of ECMA-48 and the xterm control sequences
# document; the widths are the East Asian Width property (UAX #11) from
# the standard library's unicodedata module.

import errno
import fcntl
import os
import re
import select
import signal
import struct
import tempfile
import termios
import time
import unicodedata

# R5 TABLE BEGIN (read by crates/pezate-term/tests/design_screen.rs)
# The names a control sequence is known by (see name_of below). A
# program under test may write only these.
ALLOWED_SEQUENCES = (
    "CR",
    "LF",
    "SI",
    "CSI H",
    "CSI n;nH",
    "CSI J",
    "CSI nJ",
    "CSI K",
    "CSI nK",
    "CSI m",
    "CSI r",
    "CSI ?1049h",
    "CSI ?1049l",
    "CSI ?25h",
    "CSI ?25l",
    "CSI ?2004h",
    "CSI ?2004l",
    "CSI ?1h",
    "CSI ?1l",
    "CSI ?6l",
    "CSI ?7h",
    "CSI ?9l",
    "CSI ?1000l",
    "CSI ?1002l",
    "CSI ?1003l",
    "CSI ?1005l",
    "CSI ?1006l",
    "CSI ?1015l",
    "ESC =",
    "ESC >",
    "ESC ( B",
)
# A mode a program may turn on, and what turns it off again: each
# second item must be in the bytes written when the terminal is given
# back.
RESTORED_BY_RESET = (
    ("CSI ?1049h", "CSI ?1049l"),
    ("CSI ?2004h", "CSI ?2004l"),
    ("CSI ?25l", "CSI ?25h"),
    ("CSI ?1h", "CSI ?1l"),
    ("ESC =", "ESC >"),
    ("CSI m", "CSI m"),
)
# Allowed sequences that set no mode.
NO_RESTORE_NEEDED = (
    "CR",
    "LF",
    "SI",
    "CSI H",
    "CSI n;nH",
    "CSI J",
    "CSI nJ",
    "CSI K",
    "CSI nK",
)
# R5 TABLE END

# SGR parameters a program may use: reset, bold, reverse, the 16
# colours and the default colours. No RGB and no 256-colour forms.
SGR_ALLOWED = {0, 1, 7, 39, 49} | set(range(30, 38)) | set(range(40, 48)) | set(range(90, 98))

MOUSE_MODES = (9, 1000, 1002, 1003, 1005, 1006, 1015)
# The modes whose state is checked after the end (on means not given
# back): cursor keys in application mode, bracketed paste, mouse.
TRACKED_MODES = (1, 2004) + MOUSE_MODES

ENV = {
    "TERM": "xterm-256color",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/bin:/bin",
}


class ScreenError(Exception):
    """The program wrote something a strict terminal does not take."""


def name_of(seq):
    """The name of the escape sequence <seq> (str, starting with ESC),
    as in ALLOWED_SEQUENCES. Raises ScreenError for a malformed one."""
    if seq.startswith("\x1b["):
        body, final = seq[2:-1], seq[-1]
        if not body or body[0] not in "?<=>":
            if final == "m":
                if not re.fullmatch(r"[0-9;]*", body):
                    raise ScreenError("bad SGR %r" % seq)
                return "CSI m"
            return "CSI " + re.sub(r"[0-9]+", "n", body) + final
        return "CSI " + body + final
    return "ESC " + " ".join(seq[1:])


def width(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


class Screen:
    """A strict terminal: a main and an alternate screen of text cells,
    the cursor, and the modes a program can turn on."""

    def __init__(self, cols, rows):
        self.cols, self.rows = cols, rows
        self.main = self._blank()
        self.alt = self._blank()
        self.in_alt = False
        self.row = self.col = 0
        self.saved = None
        self.cursor_visible = True
        self.modes = set()  # DEC private modes on (numbers)
        self.keypad_app = False
        self.sgr = set()  # SGR attributes not at their default
        self.seen = []  # the names of every sequence, in order

    def _blank(self):
        return [[" "] * self.cols for _ in range(self.rows)]

    def resize(self, cols, rows):
        for name in ("main", "alt"):
            old = getattr(self, name)
            new = [[" "] * cols for _ in range(rows)]
            for r in range(min(rows, len(old))):
                for c in range(min(cols, len(old[r]))):
                    new[r][c] = old[r][c]
            setattr(self, name, new)
        self.cols, self.rows = cols, rows
        self.row = min(self.row, rows - 1)
        self.col = min(self.col, cols - 1)

    @property
    def grid(self):
        return self.alt if self.in_alt else self.main

    def lines(self, alt=None):
        g = self.grid if alt is None else (self.alt if alt else self.main)
        return ["".join(c for c in r if c is not None).rstrip() for r in g]

    def text(self, alt=None):
        return "\n".join(self.lines(alt))

    def _put(self, ch):
        w = width(ch)
        if w == 0:
            return
        if self.col + w > self.cols:
            self.col = 0
            self._down()
        g = self.grid
        g[self.row][self.col] = ch
        if w == 2:
            g[self.row][self.col + 1] = None
        self.col += w

    def _down(self):
        if self.row + 1 < self.rows:
            self.row += 1
        else:
            g = self.grid
            g.pop(0)
            g.append([" "] * self.cols)

    def _mode(self, name):
        m = re.fullmatch(r"CSI \?([0-9]+)([hl])", name)
        if m:
            n, on = int(m.group(1)), m.group(2) == "h"
            if n == 1049:
                if on and not self.in_alt:
                    self.saved = (self.row, self.col)
                    self.in_alt = True
                    self.alt = self._blank()
                elif not on and self.in_alt:
                    self.in_alt = False
                    if self.saved:
                        self.row, self.col = self.saved
                return
            if n == 25:
                self.cursor_visible = on
                return
            if n not in TRACKED_MODES:
                return
            if on:
                self.modes.add(n)
            else:
                self.modes.discard(n)

    def _csi(self, seq, name):
        body = seq[2:-1]
        nums = [int(x) if x else 0 for x in body.split(";")] if body and body[0].isdigit() else []
        final = seq[-1]
        if name in ("CSI H", "CSI n;nH"):
            r = (nums[0] if nums else 1) or 1
            c = (nums[1] if len(nums) > 1 else 1) or 1
            self.row, self.col = min(r, self.rows) - 1, min(c, self.cols) - 1
        elif final == "J":
            n = nums[0] if nums else 0
            g = self.grid
            if n == 2:
                for r in range(self.rows):
                    g[r] = [" "] * self.cols
            elif n == 0:
                g[self.row][self.col:] = [" "] * (self.cols - self.col)
                for r in range(self.row + 1, self.rows):
                    g[r] = [" "] * self.cols
            else:
                raise ScreenError("ED %r not expected" % seq)
        elif final == "K":
            n = nums[0] if nums else 0
            if n != 0:
                raise ScreenError("EL %r not expected" % seq)
            self.grid[self.row][self.col:] = [" "] * (self.cols - self.col)
        elif name == "CSI m":
            params = [int(x) if x else 0 for x in body.split(";")] if body else [0]
            for p in params:
                if p not in SGR_ALLOWED:
                    raise ScreenError("SGR %d not allowed" % p)
                if p == 0:
                    self.sgr.clear()
                elif p in (39, 49):
                    self.sgr -= {x for x in self.sgr if (x // 10) * 10 == p - 9}
                else:
                    self.sgr.add(p)
        else:
            self._mode(name)

    def feed(self, data, final=True):
        """Read <data> (bytes) from the start. With final, a sequence
        cut at the end is an error; without, it is left for later.
        Returns the number of bytes taken."""
        if final:
            try:
                text = data.decode("utf-8", errors="strict")
            except UnicodeDecodeError as e:
                raise ScreenError("not UTF-8 at %d" % e.start)
        else:
            text = _decode_prefix(data)
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if ch == "\x1b":
                m = re.compile(r"\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]").match(text, i)
                if m is None and not final and len(text) - i < 64 and re.fullmatch(
                        r"\x1b(\[[\x30-\x3f]*[\x20-\x2f]*|[\x20-\x2f]*)", text[i:]):
                    break
                if m is None:
                    m = re.compile(r"\x1b[\x20-\x2f]*[\x30-\x7e]").match(text, i)
                    if m is not None and m.group(0)[-1] in "[]PX^_":
                        raise ScreenError("control string or bad CSI at %d: %r" % (i, text[i:i + 16]))
                if m is None:
                    raise ScreenError("unknown sequence at %d: %r" % (i, text[i:i + 16]))
                seq = m.group(0)
                name = name_of(seq)
                if name not in ALLOWED_SEQUENCES:
                    raise ScreenError("sequence not in the table: %r (%s)" % (seq, name))
                self.seen.append(name)
                if seq.startswith("\x1b["):
                    self._csi(seq, name)
                elif name == "ESC =":
                    self.keypad_app = True
                elif name == "ESC >":
                    self.keypad_app = False
                i = m.end()
                continue
            o = ord(ch)
            if ch == "\r":
                self.seen.append("CR")
                self.col = 0
            elif ch == "\n":
                self.seen.append("LF")
                self._down()
            elif ch == "\x0f":
                self.seen.append("SI")
            elif o < 0x20 or o == 0x7f or 0x80 <= o <= 0x9f:
                raise ScreenError("control character %#x at %d" % (o, i))
            elif unicodedata.category(ch) in ("Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
                raise ScreenError("invisible or unassigned character U+%04X at %d" % (o, i))
            else:
                self._put(ch)
            i += 1
        return len(text[:i].encode("utf-8"))

    def restored(self):
        """What is not back as it was before the program: [] when the
        terminal is fully given back."""
        left = []
        if self.in_alt:
            left.append("alternate screen")
        if not self.cursor_visible:
            left.append("cursor hidden")
        for m in sorted(self.modes):
            left.append("mode ?%d on" % m)
        if self.keypad_app:
            left.append("keypad application mode")
        if self.sgr:
            left.append("SGR %s" % sorted(self.sgr))
        return left


def _decode_prefix(data):
    """The longest prefix of <data> that is whole UTF-8 (a character cut
    at the end is left out); an error in the middle raises."""
    for cut in range(0, 4):
        try:
            return data[:len(data) - cut].decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            if e.start < len(data) - 4:
                raise ScreenError("not UTF-8 at %d" % e.start)
    raise ScreenError("not UTF-8")


def winsize(fd, cols, rows):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class Pty:
    """One program on a pseudo-terminal, with a time limit."""

    def __init__(self, argv, cols=80, rows=24, env=None, limit=10.0):
        self.argv = list(argv)
        self.cols, self.rows = cols, rows
        self.limit = limit
        self.tmp = tempfile.TemporaryDirectory(prefix="pezate-tui-")
        self.log_path = os.path.join(self.tmp.name, "events.log")
        e = dict(ENV)
        e["HOME"] = self.tmp.name
        e.update(env or {})
        self.env = {k: v for k, v in e.items() if v is not None}
        self.out = b""
        self.status = None
        self.pid = None

    def start(self):
        self.master, self.slave = os.openpty()
        winsize(self.slave, self.cols, self.rows)
        self.before = termios.tcgetattr(self.slave)
        slave_name = os.ttyname(self.slave)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(self.master)
                os.setsid()
                fd = os.open(slave_name, os.O_RDWR)
                fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
                for n in (0, 1, 2):
                    os.dup2(fd, n)
                os.closerange(3, 1024)
                os.execve(self.argv[0], self.argv, self.env)
            finally:
                os._exit(127)
        self.pid = pid
        self.deadline = time.monotonic() + self.limit
        return self

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self.pid is not None and self.status is None:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except OSError:
                pass
            _, self.status = os.waitpid(self.pid, 0)
        for fd in ("master", "slave"):
            if hasattr(self, fd):
                try:
                    os.close(getattr(self, fd))
                except OSError:
                    pass
                delattr(self, fd)
        self.tmp.cleanup()

    def _pump(self, timeout):
        if not hasattr(self, "master"):
            return
        r, _, _ = select.select([self.master], [], [], timeout)
        if r:
            try:
                chunk = os.read(self.master, 65536)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                chunk = b""
            self.out += chunk

    def _check_time(self, what):
        if time.monotonic() > self.deadline:
            raise AssertionError("time limit waiting for %s; screen:\n%s\nlog:\n%s"
                                 % (what, self._safe_text(), self.log()))

    def _safe_text(self):
        s = Screen(self.cols, self.rows)
        try:
            s.feed(self.out, final=False)
        except ScreenError as e:
            return "(screen error: %s) %r" % (e, self.out[-400:])
        return s.text()

    def screen(self, final=False):
        s = Screen(self.cols, self.rows)
        s.feed(self.out, final=final)
        return s

    def write(self, data):
        os.write(self.master, data)

    def write_slowly(self, data, gap=0.005):
        for b in data:
            os.write(self.master, bytes([b]))
            time.sleep(gap)

    def resize(self, cols, rows):
        self.cols, self.rows = cols, rows
        winsize(self.master, cols, rows)

    def log(self):
        try:
            with open(self.log_path, encoding="utf-8") as f:
                return f.read().splitlines()
        except FileNotFoundError:
            return []

    def wait_screen(self, needle):
        while True:
            self._pump(0.02)
            if needle in self.screen().text():
                return
            self._check_time("%r on the screen" % needle)

    def wait_output(self, needle, count=1):
        while self.out.count(needle) < count:
            self._pump(0.02)
            self._check_time("%r in the output" % needle)

    def wait_log(self, line, count=1):
        while self.log().count(line) < count:
            self._pump(0.02)
            self._reap()
            if self.status is not None and self.log().count(line) < count:
                raise AssertionError("ended before %r; log %r" % (line, self.log()))
            self._check_time("%r in the log" % line)

    def _reap(self):
        if self.status is None:
            got, st = os.waitpid(self.pid, os.WNOHANG | os.WUNTRACED)
            if got == self.pid:
                if os.WIFSTOPPED(st):
                    raise AssertionError("the program was stopped by signal %d"
                                         % os.WSTOPSIG(st))
                self.status = st

    def wait_exit(self):
        while self.status is None:
            self._pump(0.02)
            self._reap()
            self._check_time("the end of the program")
        # What is still on its way.
        for _ in range(5):
            self._pump(0.02)
        return self.exit_code()

    def exit_code(self):
        if os.WIFEXITED(self.status):
            return os.WEXITSTATUS(self.status)
        return 128 + os.WTERMSIG(self.status)

    def after(self):
        return termios.tcgetattr(self.slave)

    def paste(self, text):
        """<text> as a terminal pastes it: inside the marks when the
        program turned bracketed paste on."""
        if 2004 in self.screen().modes:
            self.write(b"\x1b[200~" + text + b"\x1b[201~")
        else:
            self.write(text)

    def echo_check(self):
        """After the end: a typed x is echoed (the terminal is cooked
        with ECHO again)."""
        before = len(self.out)
        self.write(b"x")
        end = time.monotonic() + 2
        while time.monotonic() < end:
            self._pump(0.05)
            if b"x" in self.out[before:]:
                return True
        return False
