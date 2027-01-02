# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of `pezate dashboard` on a pseudo-terminal
(tui_drive.py) against a fake executor: a unix socket in this file that
answers `status` and `list` with synthetic procedures (made up here,
never anywhere else), records every request, and counts the
connections open at once. No package, no real executor, no root: the
cases run wherever the `pezate` program runs (PEZATE_FAKE_PEZATE, for
example target/debug/pezate or /usr/bin/pezate). Without it every case
but those of Tools is skipped.

What they check, by the ids of the TUI test design:
- N01 to N04: off a terminal (standard output on a pipe, standard input
  on a pipe, both, standard input /dev/null without a controlling
  terminal as cron starts it) the line form is printed once, at once:
  no escape byte, no question, the exit status of `pezate status`; a
  bare `pezate` prints the usage and ends with 2. N07 to N09: TERM
  unset, TERM=dumb and --plain on a terminal: the line form.
- G02: under 80x24 and without a size the line form with the line that
  says why, no full screen; G03: made small while running, one line
  that says so, and the panes again when large enough.
- R01 to R05, R07: q, Ctrl+C, Ctrl+Z, Ctrl+Backslash (never stopped),
  reads that fail, the terminal closing: the terminal is given back (the
  same termios, main screen, cursor shown, no mode left on, typing
  echoes).
- K01 to K12 and Q5 on the screen: replies of a terminal, control
  strings with key letters inside, an overlong sequence ending in q,
  Esc right before q (the Alt form), look-alike letters: the screen
  stays, nothing is approved; q typed alone still ends it. K06, K13,
  K15: input typed ahead and pastes send no approval.
- C01: NO_COLOR=1: no colour, no reverse, no bold; the labels and the
  pane mark are there. C02: a locale that is not UTF-8: every byte
  written is ASCII.
- S05: one connection at a time, even with a slow executor and r typed
  again and again; a failing executor is not read more often.
- S07: a socket this user may not open (mode 000): no full screen, the
  line `pezate status` prints (as root the child runs as nobody).

The language page: a person (not root) without ~/.config/pezate/language
below the home in /etc/passwd is first asked the display language when
the screens are in English or Japanese (dashboard.rs, language.rs; the
page itself is checked by test_dashboard_look.py). pezate never reads
HOME for that file, so a temporary HOME cannot stand in for it, and no
case here writes to the real home. Where the page comes, the cases press
Esc on it (nothing is saved) and then check the screens as before; each
case checks that the language file, its temporary name and the two
directories are as they were before it. In a locale that is not UTF-8
the page is not shown and the screens are in English (C02); the first
set of LC_ALL, LC_MESSAGES and LANG decides, and its codeset is UTF-8
when it is "utf8" ignoring case and hyphens (before any @modifier).
With no locale value, with C and with POSIX, and no language file, the
page is not shown either and the screens are in English. The cases that
need a language file only read one the test VM made before the run.

The forms of the terminal sequences are those of ECMA-48 and the xterm
control sequences document; the request and answer lines are those of
the pezate-ipc crate's documentation (one JSON line each way).

Run: PEZATE_FAKE_PEZATE=<pezate> python3 -I -m unittest discover -s ci/tui -p test_dashboard_fake.py
"""

import fcntl
import json
import os
import pwd
import re
import select
import shutil
import socket
import stat
import subprocess
import tempfile
import termios
import threading
import time
import unittest

import tui_drive as d

PEZATE = os.environ.get("PEZATE_FAKE_PEZATE", "")

KEYS_MAIN = "q Quit  Enter Open  Tab Pane"
PANES = ("Server", "Flow", "Waiting for approval (", "Apply and rollback")
SMALL_NEEDS = "the live view needs at least 80"
NO_SIZE = "The terminal did not report its size"
TOO_SMALL_START = "The terminal is too small"
NOT_CURRENT = "(not current)"
CONNECT_REFUSED = "permission denied on"
ALT_ON = b"\x1b[?1049h"

ID_A = "pp-20270115-070000-1a2b3c4d"
ID_B = "pp-20270115-060000-5e6f7a8b"
# A value with a character outside ASCII (C02) and letters of no use.
SUMMARY_A = "2 packages: pezate-test-a +1"
SUMMARY_B = "1 package: pezate-test-b-\u00e9"

NOBODY = 65534

# The key line of the language page (dashboard.rs KEYS_LANGUAGE, the
# Japanese parts as escapes: ci/ stays ASCII), and the language file and
# its temporary name below the home in /etc/passwd (language.rs).
KEYS_LANGUAGE = ("Up/Down Choose \u9078\u3076  Enter Save \u4fdd\u5b58  Esc Later "
                 "\u5f8c\u3067")
# The first keys of the main screen in Japanese (ja.txt dash.keys_main).
KEYS_MAIN_JA = "q \u7d42\u4e86  Enter \u958b\u304f"
LANGUAGE_DIRS = (".config", ".config/pezate")
LANGUAGE_FILES = (".config/pezate/language", ".config/pezate/language.new")


def utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def plan(plan_id, state, summary):
    now = int(time.time())
    return {"plan_id": plan_id, "plan_hash": "sha256:" + "0123456789abcdef" * 4,
            "state": state, "created_at": utc(now - 3600),
            "expires_at": utc(now + 2 * 86400), "summary": summary}


def status_answer(plans):
    return {"version": "0.0.0-test", "host_id": "host-test.invalid", "paused": False,
            "log": {"file": "audit-test.log", "seq": 7, "hash": "sha256:" + "ab" * 32},
            "plans": plans, "protection_level": "preview"}


class FakeExecutor:
    """A unix socket that answers each connection with one line: the
    request is read to the client's end of writing, then the answer of
    its op is written and the connection closed. Records (op, args) and
    the most connections open at once.

    mode: "ok" (status and list answered, every other op refused),
    "close" (closed without an answer), "garbage" (a line that is not
    JSON). delay: seconds before answering."""

    def __init__(self, plans=None):
        self.dir = tempfile.mkdtemp(prefix="pezate-fake-exec-")
        os.chmod(self.dir, 0o755)
        self.path = os.path.join(self.dir, "admin.sock")
        self.plans = plans if plans is not None else [
            plan(ID_A, "pending", SUMMARY_A), plan(ID_B, "pending", SUMMARY_B)]
        self.mode = "ok"
        self.delay = 0.0
        self.requests = []
        self.times = []
        self.open_now = 0
        self.open_most = 0
        self.lock = threading.Lock()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        os.chmod(self.path, 0o666)
        self.srv.listen(16)
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _answer(self, op, args):
        if op == "status":
            if isinstance(args, dict) and args.get("plan_id"):
                for p in self.plans:
                    if p["plan_id"] == args["plan_id"]:
                        return {"v": 1, "ok": True, "result": p}
                return {"v": 1, "ok": False,
                        "error": {"code": "not_found", "detail": "no such plan"}}
            return {"v": 1, "ok": True, "result": status_answer(self.plans)}
        if op == "list":
            return {"v": 1, "ok": True, "result": self.plans}
        return {"v": 1, "ok": False,
                "error": {"code": "not_offered_by_test", "detail": "test executor"}}

    def _one(self, c):
        with self.lock:
            self.open_now += 1
            self.open_most = max(self.open_most, self.open_now)
        try:
            c.settimeout(30)
            buf = b""
            while len(buf) < (1 << 20):
                chunk = c.recv(65536)
                if not chunk:
                    break
                buf += chunk
            try:
                line = json.loads(buf.decode("utf-8"))
                op, args = line.get("op"), line.get("args")
            except (ValueError, AttributeError):
                op, args = "(unreadable)", None
            with self.lock:
                self.requests.append((op, args))
                self.times.append(time.monotonic())
            if self.delay:
                time.sleep(self.delay)
            if self.mode == "close":
                return
            if self.mode == "garbage":
                c.sendall(b"not json\n")
                return
            c.sendall(json.dumps(self._answer(op, args)).encode("utf-8") + b"\n")
        except OSError:
            pass
        finally:
            with self.lock:
                self.open_now -= 1
            c.close()

    def ops(self):
        with self.lock:
            return [op for op, _ in self.requests]

    def close(self):
        self.stop = True
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def as_nobody():
    """In a child about to exec: run as nobody when started as root,
    so that a socket of mode 000 is refused as to any user."""
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)


class UserPty(d.Pty):
    """tui_drive.Pty whose child first runs <before_exec>."""

    def __init__(self, *a, before_exec=None, **k):
        super().__init__(*a, **k)
        self.before_exec = before_exec

    def start(self):
        self.master, self.slave = os.openpty()
        d.winsize(self.slave, self.cols, self.rows)
        self.before = termios.tcgetattr(self.slave)
        slave_name = os.ttyname(self.slave)
        if self.before_exec is not None:
            os.chmod(self.tmp.name, 0o755)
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
                if self.before_exec is not None:
                    self.before_exec()
                os.execve(self.argv[0], self.argv, self.env)
            finally:
                os._exit(127)
        self.pid = pid
        self.deadline = time.monotonic() + self.limit
        return self


def run_off_terminal(argv, stdin_tty, stdout_tty, ctty=True, env=None, limit=10.0):
    """<argv> with standard input and/or output on a pipe (the other on a
    pseudo-terminal); with ctty False no controlling terminal at all
    (standard input /dev/null, setsid). Returns the exit status, all
    bytes written and the seconds it took. A run over <limit> is killed
    and fails with what it wrote."""
    master, slave = os.openpty()
    d.winsize(slave, 80, 24)
    home = tempfile.mkdtemp(prefix="pezate-tui-home-")
    e = dict(d.ENV, HOME=home)
    e.update(env or {})
    e = {k: v for k, v in e.items() if v is not None}
    rd, wr = os.pipe()
    start = time.monotonic()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(rd)
            os.close(master)
            os.setsid()
            if ctty:
                fd = os.open(os.ttyname(slave), os.O_RDWR)
                fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
            else:
                fd = os.open(os.devnull, os.O_RDWR)
            if stdin_tty:
                os.dup2(fd, 0)
            else:
                os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
            os.dup2(fd if stdout_tty else wr, 1)
            os.dup2(fd if stdout_tty else wr, 2)
            os.closerange(3, 1024)
            os.execve(argv[0], argv, e)
        finally:
            os._exit(127)
    os.close(wr)
    os.close(slave)
    out = b""
    fds = [rd, master]
    status = None
    try:
        while time.monotonic() - start < limit:
            r, _, _ = select.select(fds, [], [], 0.05)
            for fd in r:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    fds.remove(fd)
                out += chunk
            got, st = os.waitpid(pid, os.WNOHANG)
            if got == pid:
                status = st
                break
        secs = time.monotonic() - start
        if status is None:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            raise AssertionError("still running after %s s; it wrote:\n%r" % (limit, out[-600:]))
        for fd in list(fds):
            while True:
                r, _, _ = select.select([fd], [], [], 0.1)
                if not r:
                    break
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                out += chunk
    finally:
        os.close(rd)
        os.close(master)
        shutil.rmtree(home, ignore_errors=True)
    return os.waitstatus_to_exitcode(status), out, secs


def language_places():
    """The directories and files of the language page's saving, below
    this user's home in /etc/passwd (not HOME); empty without one."""
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return []
    return [os.path.join(home, x) for x in LANGUAGE_DIRS + LANGUAGE_FILES]


def language_state():
    """What is at each of language_places(): None when nothing, else the
    type, mode, owner, inode, size and change time, and the content of a
    small regular file. Nothing but a regular file is opened."""
    state = []
    for path in language_places():
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            state.append((path, None))
            continue
        data = None
        if stat.S_ISREG(st.st_mode) and st.st_size <= 64:
            with open(path, "rb") as f:
                data = f.read(65)
        state.append((path, (st.st_mode, st.st_uid, st.st_ino, st.st_size,
                             st.st_mtime_ns, st.st_ctime_ns, data)))
    return state


def sgr_params(data):
    """Every SGR parameter written (CSI ... m), as numbers."""
    out = set()
    for m in re.finditer(rb"\x1b\[([0-9;]*)m", data):
        body = m.group(1)
        out |= {int(x) for x in body.split(b";") if x} if body else {0}
    return out


def strip_sequences(data):
    """<data> without the escape sequences a strict terminal takes."""
    return re.sub(rb"\x1b(\[[0-9;?]*[ -/]*[@-~]|[=>]|\( ?B)|\x0f", b"", data)


def can_run():
    return bool(PEZATE) and os.access(PEZATE, os.X_OK)


class Tools(unittest.TestCase):
    """The helpers of this file, with no program started."""

    def test_sgr_params_and_strip(self):
        self.assertEqual(sgr_params(b"a\x1b[0;1;7mb\x1b[m"), {0, 1, 7})
        self.assertEqual(strip_sequences(b"\x1b[?1049h\x1b[2;3Hab\x1b>\x1b(B\x0f"), b"ab")

    def test_the_fake_executor_answers_status_and_list(self):
        f = FakeExecutor()
        self.addCleanup(f.close)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(f.path)
        s.sendall(b'{"v":1,"op":"list"}\n')
        s.shutdown(socket.SHUT_WR)
        got = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        s.close()
        r = json.loads(got)
        self.assertTrue(r["ok"])
        self.assertEqual([p["plan_id"] for p in r["result"]], [ID_A, ID_B])
        self.assertEqual(f.ops(), ["list"])


@unittest.skipUnless(can_run(), "PEZATE_FAKE_PEZATE not set, or it cannot run here")
class FakeDashboard(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # A program that cannot run here (for example built against a
        # newer C library) fails once, with its own message.
        r = subprocess.run([PEZATE, "--version"], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            raise AssertionError("%s --version failed: %r" % (PEZATE, (r.stdout + r.stderr)[-300:]))

    def setUp(self):
        # Registered first, so checked last: after the program has ended.
        self.addCleanup(self.language_as_before, language_state())
        self.fake = FakeExecutor()
        self.addCleanup(self.fake.close)

    def language_as_before(self, before):
        """Nothing of the language page's saving was made or changed. A
        file that was not there before and is now (so made by the case)
        is removed before the case fails, leaving the home as it was."""
        after = language_state()
        if after == before:
            return
        for (path, was), (_, now) in zip(before, after):
            if was is None and now is not None and stat.S_ISREG(now[0]):
                os.unlink(path)
        self.fail("the language file or its directories changed: %r -> %r" % (before, after))

    def cli(self, *args, env=None):
        e = dict(d.ENV, HOME=tempfile.gettempdir())
        e.update(env or {})
        return subprocess.run([PEZATE, *args, "--socket", self.fake.path],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              env={k: v for k, v in e.items() if v is not None}, timeout=30)

    def start(self, *args, cols=80, rows=24, env=None, limit=40.0, before_exec=None):
        argv = [PEZATE, "dashboard", "--socket", self.fake.path, *args]
        p = UserPty(argv, cols, rows, env=env, limit=limit, before_exec=before_exec)
        p.start()
        self.addCleanup(p.close)
        return p

    def settle(self, p, secs=0.5):
        end = time.monotonic() + secs
        while time.monotonic() < end:
            p._pump(0.05)

    def past_language(self, p, main=None):
        """Wait for the main screen (<main>() true, else KEYS_MAIN on the
        screen). Where the language page comes first, press Esc on it
        once (decide later: nothing is saved). Returns where the output
        of the screens after the page starts (0 without the page)."""
        at = 0
        while True:
            p._pump(0.02)
            text = p.screen().text()
            if (main() if main else KEYS_MAIN in text):
                return at
            if not at and KEYS_LANGUAGE in text:
                self.settle(p, 0.3)
                at = len(p.out)
                p.write(b"\x1b")
            p._check_time("the main screen (past the language page)")

    def full(self, p, cols=80):
        self.past_language(p)
        s = p.screen()
        for title in PANES:
            self.assertIn(title, s.text(), s.text())
        for line in s.lines():
            self.assertLessEqual(sum(d.width(c) for c in line), cols, line)
        return s

    def running(self, p, what):
        """The program still runs, on the full screen."""
        self.settle(p, 0.4)
        p._reap()
        self.assertIsNone(p.status, "ended after %r; screen:\n%s" % (what, p._safe_text()))
        s = p.screen()
        self.assertTrue(s.in_alt, what)
        self.assertIn(KEYS_MAIN, s.text(), (what, s.text()))

    def given_back(self, p, code=0):
        got = p.wait_exit()
        if code is not None:
            self.assertEqual(got, code, p._safe_text())
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [], p.out[-300:])
        self.assertFalse(s.in_alt)
        self.assertEqual(p.after(), p.before)
        self.assertTrue(p.echo_check(), "no echo after the end")
        return s

    def no_decision(self):
        for op in self.fake.ops():
            self.assertIn(op, ("status", "list", "show"), self.fake.ops())
        self.assertNotIn("approve", self.fake.ops())
        self.assertNotIn("reject", self.fake.ops())

    # ------------------------------------------------ N: no terminal

    def test_n01_to_n04_off_a_terminal_the_line_form_at_once(self):
        want = self.cli("status").returncode
        argv = [PEZATE, "dashboard", "--socket", self.fake.path]
        for name, stdin_tty, stdout_tty, ctty in (
                ("N01 stdout pipe", True, False, True),
                ("N02 stdin pipe", False, True, True),
                ("N03 both pipes", False, False, True),
                ("N04 no controlling terminal", False, False, False)):
            with self.subTest(case=name):
                code, out, secs = run_off_terminal(argv, stdin_tty, stdout_tty, ctty)
                self.assertEqual(code, want, out[-400:])
                self.assertLess(secs, 2.0, name)
                self.assertNotIn(b"\x1b", out, name)
                self.assertNotIn(b"[y/N]", out, name)
                self.assertIn(ID_A.encode(), out, name)
        self.no_decision()
        self.assertNotIn("show", self.fake.ops())

    def test_n04_bare_pezate_off_a_terminal_prints_the_usage(self):
        for ctty in (True, False):
            with self.subTest(ctty=ctty):
                code, out, secs = run_off_terminal([PEZATE], False, False, ctty)
                # After the first-time setup: the usage and 2. Before it
                # (as on a build host): the line that says so and 5.
                if b"first-time setup is not done" in out:
                    self.assertEqual(code, 5, out[-400:])
                else:
                    self.assertEqual(code, 2, out[-400:])
                    self.assertIn(b"pezate: no command", out)
                self.assertNotIn(b"\x1b", out)
                self.assertLess(secs, 2.0)

    def test_n07_to_n09_term_unset_dumb_and_plain_print_the_line_form(self):
        want = self.cli("status").returncode
        for env, args in (({"TERM": None}, ()), ({"TERM": "dumb"}, ()),
                          ({"TERM": ""}, ()), ({}, ("--plain",))):
            with self.subTest(env=env, args=args):
                p = self.start(*args, env=env)
                self.assertEqual(p.wait_exit(), want, p.out[-400:])
                self.assertNotIn(ALT_ON, p.out)
                self.assertNotIn(b"[y/N]", p.out)
                self.assertIn(ID_A.encode(), p.out)
                self.assertEqual(p.after(), p.before)
        self.assertNotIn("show", self.fake.ops())

    # ------------------------------------------------ G: narrow

    def test_g02_small_terminals_and_no_size_print_the_line_form(self):
        want = self.cli("status").returncode
        for cols, rows, needle in ((79, 24, SMALL_NEEDS), (80, 23, SMALL_NEEDS),
                                   (40, 12, SMALL_NEEDS), (1, 1, SMALL_NEEDS),
                                   (0, 0, NO_SIZE)):
            with self.subTest(cols=cols, rows=rows):
                p = self.start(cols=cols, rows=rows)
                self.assertEqual(p.wait_exit(), want, p.out[-400:])
                self.assertNotIn(ALT_ON, p.out)
                text = p.out.decode("utf-8", "replace").replace("\r", "").replace("\n", " ")
                text = re.sub(r" +", " ", text)
                self.assertIn(needle, text)
                if needle == SMALL_NEEDS:
                    # Before the state and again after it.
                    self.assertGreaterEqual(text.count(needle), 2, text[:400])
                self.assertEqual(p.after(), p.before)

    def test_g03_made_small_and_large_again_while_running(self):
        p = self.start()
        self.full(p)
        p.resize(60, 20)
        p.wait_screen(TOO_SMALL_START)
        s = p.screen()
        self.assertTrue(s.in_alt)
        for line in s.lines():
            self.assertLessEqual(len(line), 60, line)
        p.resize(80, 24)
        p.wait_screen(PANES[0])
        self.full(p)
        self.settle(p)
        p.write(b"q")
        self.given_back(p)

    # ------------------------------------------------ R: the way out

    def test_r01_to_r04_each_end_key_gives_the_terminal_back(self):
        for key in (b"q", b"\x03", b"\x1a", b"\x1c"):
            with self.subTest(key=key):
                p = self.start()
                self.full(p)
                self.settle(p)
                p.write(key)
                # wait_exit watches WUNTRACED: a stop fails the case.
                self.given_back(p)
        self.assertNotIn("show", self.fake.ops())

    def test_r05_reads_that_fail_keep_the_screen_and_q_gives_it_back(self):
        for mode in ("close", "garbage"):
            with self.subTest(mode=mode):
                self.fake.mode = "ok"
                p = self.start("--interval", "2")
                self.full(p)
                self.fake.mode = mode
                self.settle(p)
                p.write(b"r")
                p.wait_screen(NOT_CURRENT)
                self.running(p, "failed read")
                p.write(b"q")
                self.given_back(p)
        self.fake.mode = "ok"

    def test_r07_the_terminal_closing_ends_the_program(self):
        p = self.start()
        self.full(p)
        os.close(p.master)
        del p.master
        code = p.wait_exit()
        # Outside what is promised (the result is recorded); a hang fails.
        print("\nR07 dashboard (recorded, not judged): exit %d" % code)

    # ------------------------------------------------ K and Q5: input

    def test_k_and_q5_terminal_replies_and_strings_are_no_keys(self):
        p = self.start(limit=90.0)
        self.full(p)
        cases = [
            ("K01 position", b"\x1b[24;80R"), ("K01 status", b"\x1b[0n"),
            ("K02 attributes", b"\x1b[?62;22c"), ("K02 secondary", b"\x1b[>41;380;0c"),
            ("K03 old mouse a y CR", b"\x1b[May\r"), ("K03 old mouse q", b"\x1b[Mqqq"),
            ("K03 sgr mouse", b"\x1b[<0;5;5M"), ("K04 focus", b"\x1b[I\x1b[O"),
            ("K05 window", b"\x1b[8;24;80t"), ("K05 title q", b"\x1b]lq\rq\r\x1b\\"),
            ("Q5 osc bel", b"\x1b]0;q\ry\ra\x07"), ("Q5 osc st", b"\x1b]2;q\x1b\\"),
            ("Q5 dcs", b"\x1bPq\ry\x1b\\"), ("Q5 apc", b"\x1b_q\ry\x1b\\"),
            ("Q5 pm", b"\x1b^q\x1b\\"), ("Q5 sos", b"\x1bXq\x1b\\"),
            ("Q5 long osc", b"\x1b]0;" + b"q\ry\r" * 2000 + b"\x07"),
            ("Q5 overlong csi q", b"\x1b[" + b"9" * 4000 + b"q"),
            ("K07 long csi", b"\x1b[" + b"1;" * 2000 + b"m"),
            ("Q5 alt q", b"\x1bq"), ("Q5 alt x", b"\x1bx"), ("Q5 alt a", b"\x1ba"),
            ("K10 8-bit csi", b"\x9b6n"), ("K10 not utf-8", b"\xff\xfe\x00"),
            ("K11 modified q", b"\x1b[113;5u"), ("K11 modified q 2", b"\x1b[27;5;113~"),
            ("K12 fullwidth q", "\uff51".encode("utf-8")),
            ("K12 cyrillic", "\u0430".encode("utf-8")),
        ]
        for name, data in cases:
            self.settle(p, 0.2)
            p.write(data)
            self.running(p, name)
        self.no_decision()
        self.assertNotIn("show", self.fake.ops())
        self.settle(p, 0.2)
        p.write(b"q")
        self.given_back(p)

    def test_k06_k13_k15_typed_ahead_and_pasted_send_no_decision(self):
        p = self.start(limit=60.0)
        # Before the screen is drawn (K13): Enter, a, y typed ahead (on
        # the language page, when it comes first, they save nothing:
        # language_as_before).
        p.write(b"\r" * 50 + b"ay\r")
        self.full(p)
        self.settle(p, 0.3)
        # Still the list: the Enter typed ahead opened nothing.
        self.assertIn(KEYS_MAIN, p.screen().text())
        # K13: 500 CR in one write; K15: G a CR y CR in one write.
        p.write(b"\r" * 500)
        self.settle(p)
        p.write(b"Ga\ry\r")
        self.settle(p)
        p.write(b"\x1b[Fa\ryes\r")
        self.settle(p)
        # K06: pasted, inside the marks when the screen turned them on.
        p.paste(b"Ga\ry\r")
        self.settle(p)
        p.paste(b"a\ny\n")
        self.settle(p, 0.8)
        p._reap()
        self.assertIsNone(p.status, p._safe_text())
        self.no_decision()
        self.assertNotIn("show", self.fake.ops(), "a typed ahead asked for the record")
        p.write(b"\x03")
        self.given_back(p)

    # ------------------------------------------------ C: colour, locale

    def test_c01_no_color_has_no_colour_reverse_or_bold(self):
        p = self.start(env={"NO_COLOR": "1"})
        s = self.full(p)
        self.settle(p)
        p.write(b"\t")
        self.settle(p)
        text = p.screen().text()
        self.assertIn("> ", text)
        self.assertTrue(any(lbl in text for lbl in ("OK", "WARN", "STOP", " - ")), text)
        p.write(b"q")
        self.given_back(p)
        bad = sgr_params(p.out) & ({1, 7} | set(range(30, 38)) | set(range(40, 48))
                                   | set(range(90, 98)) | set(range(100, 108)))
        self.assertEqual(bad, set(), "SGR with NO_COLOR=1")
        del s

    def test_c01_no_color_empty_is_not_set(self):
        # An empty NO_COLOR counts as not set (no-color.org): the screen
        # may use what it uses without it. Recorded for the report.
        p = self.start(env={"NO_COLOR": ""})
        self.full(p)
        self.settle(p)
        p.write(b"q")
        self.given_back(p)
        print("\nC01 NO_COLOR empty, SGR seen: %s" % sorted(sgr_params(p.out)))

    def test_c02_a_locale_that_is_not_utf8_writes_ascii_only(self):
        for env in ({"LC_ALL": "C", "LANG": "C"},
                    {"LC_ALL": None, "LANG": "en_US.ISO-8859-1"}):
            with self.subTest(env=env):
                p = self.start(env=env)
                # The page before it is the case below.
                at = self.past_language(p, lambda: b"q Quit" in p.out)
                self.settle(p)
                p.write(b"\t\t")
                self.settle(p)
                p.write(b"q")
                self.given_back(p)
                rest = strip_sequences(p.out[at:])
                odd = sorted({b for b in rest if not (0x20 <= b <= 0x7e or b in (0x0d, 0x0a))})
                self.assertEqual(odd, [], rest[-300:])
                self.assertIn(b"+", rest)
                self.assertIn(b"|", rest)

    def test_c02_the_language_page_in_a_locale_that_is_not_utf8(self):
        # C02 for the language page: in en_US.ISO-8859-1 the page is left
        # out (language.rs, Locale::first_page_allowed) and the screens
        # are in English whatever the language file says, so every byte
        # up to and on the main screen is ASCII. Nothing is saved
        # (language_as_before).
        p = self.start(env={"LC_ALL": None, "LANG": "en_US.ISO-8859-1"})
        while b"q Quit" not in p.out:
            self.assertNotIn(KEYS_LANGUAGE, p.screen().text(),
                             "the language page in a locale that is not UTF-8")
            p._pump(0.02)
            p._check_time("the main screen")
        self.settle(p, 0.3)
        page = p.out
        p.write(b"q")
        self.given_back(p)
        rest = strip_sequences(page)
        odd = sorted({b for b in rest if not (0x20 <= b <= 0x7e or b in (0x0d, 0x0a))})
        self.assertEqual(odd, [], rest[-300:])

    def page_can_come(self):
        """The language page can come only for a person (not root) with
        no language file below the home in /etc/passwd."""
        places = language_places()
        return bool(places) and os.geteuid() != 0 and not os.path.lexists(places[2])

    def page_shown(self, env):
        """Start with <env>; whether the language page came before the
        main screen (Esc on it: nothing is saved), and the output up to
        the main screen."""
        p = self.start(env=env)
        shown = False
        while b"q Quit" not in p.out:
            if not shown and KEYS_LANGUAGE in p.screen().text():
                shown = True
                self.settle(p, 0.3)
                p.write(b"\x1b")
            p._pump(0.02)
            p._check_time("the language page or the main screen")
        self.settle(p, 0.3)
        out = p.out
        p.write(b"q")
        self.given_back(p)
        return shown, out

    def test_c02_the_first_set_of_lc_all_lc_messages_lang_decides(self):
        # The value that decides is the first of LC_ALL, LC_MESSAGES and
        # LANG that is set and not empty (POSIX Base Definitions 8.2):
        # the page comes only when that value is UTF-8; otherwise every
        # byte up to the main screen is ASCII.
        u8, iso = "en_US.UTF-8", "en_US.ISO-8859-1"
        for env, page in (({"LC_ALL": u8, "LC_MESSAGES": None, "LANG": iso}, True),
                          ({"LC_ALL": None, "LC_MESSAGES": u8, "LANG": iso}, True),
                          ({"LC_ALL": iso, "LC_MESSAGES": None, "LANG": u8}, False),
                          ({"LC_ALL": None, "LC_MESSAGES": iso, "LANG": u8}, False),
                          ({"LC_ALL": "", "LC_MESSAGES": None, "LANG": iso}, False)):
            with self.subTest(env=env):
                if page and not self.page_can_come():
                    continue
                shown, out = self.page_shown(env)
                self.assertEqual(shown, page, env)
                if not page:
                    rest = strip_sequences(out)
                    odd = sorted({b for b in rest
                                  if not (0x20 <= b <= 0x7e or b in (0x0d, 0x0a))})
                    self.assertEqual(odd, [], rest[-300:])

    def language_file(self):
        """The content of the language file below the home in
        /etc/passwd, stripped; None when there is no regular file."""
        places = language_places()
        if not places:
            return None
        try:
            st = os.lstat(places[2])
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_size > 64:
            return None
        with open(places[2], "rb") as f:
            return f.read(65).strip()

    def main_screen(self, env):
        """Start with <env> and wait for the main screen in English or
        Japanese, pressing Esc on the language page if it comes (nothing
        is saved). Whether the page came, the main screen's text and the
        output up to the main screen."""
        p = self.start(env=env)
        shown = False
        while True:
            p._pump(0.02)
            text = p.screen().text()
            if KEYS_MAIN in text or KEYS_MAIN_JA in text:
                break
            if not shown and KEYS_LANGUAGE in text:
                shown = True
                self.settle(p, 0.3)
                p.write(b"\x1b")
            p._check_time("the language page or the main screen")
        self.settle(p, 0.3)
        text, out = p.screen().text(), p.out
        p.write(b"q")
        self.given_back(p)
        return shown, text, out

    def test_c02_other_spellings_of_utf8_show_the_page(self):
        # The TUI specification (4.4) counts as UTF-8 a codeset (after
        # the dot and before an @modifier) that is "utf8" when case and
        # hyphens are ignored: these spellings show the page as .UTF-8
        # does, and after Esc the screens are in the locale's language.
        if not self.page_can_come():
            raise unittest.SkipTest("no language page here (a language file, or root)")
        for value in ("C.UTF8", "en_US.utf-8", "en_US.UTF-8@euro", "ja_JP.UTF8",
                      "ja_JP.utf-8"):
            with self.subTest(value=value):
                shown, text, _ = self.main_screen({"LC_ALL": None, "LC_MESSAGES": None,
                                                   "LANG": value})
                self.assertTrue(shown, value)
                want = KEYS_MAIN_JA if value.startswith("ja") else KEYS_MAIN
                self.assertIn(want, text, value)

    def test_c02_other_spellings_of_utf8_keep_japanese(self):
        # ja_JP.UTF8 and ja_JP.utf-8 are UTF-8: as root the locale gives
        # Japanese; a person whose language file says ja keeps Japanese.
        # No page either way. Runs as root, or as a person whose file
        # (made before the run, only read here) says ja.
        if os.geteuid() != 0 and self.language_file() != b"ja":
            raise unittest.SkipTest("neither root nor a language file that says ja")
        for value in ("ja_JP.UTF8", "ja_JP.utf-8"):
            with self.subTest(value=value):
                shown, text, _ = self.main_screen({"LC_ALL": None, "LC_MESSAGES": None,
                                                   "LANG": value})
                self.assertFalse(shown, value)
                self.assertIn(KEYS_MAIN_JA, text, value)

    def test_c02_no_locale_c_and_posix_give_no_page_and_english(self):
        # With no locale value at all, with LANG=C and with LANG=POSIX,
        # and no language file: no page, the screens in English, every
        # byte up to the main screen ASCII, and nothing written
        # (language_as_before, and checked here).
        if language_places() and os.path.lexists(language_places()[2]):
            raise unittest.SkipTest("a language file is there")
        for value in (None, "C", "POSIX"):
            with self.subTest(value=value):
                before = language_state()
                shown, text, out = self.main_screen({"LC_ALL": None, "LC_MESSAGES": None,
                                                     "LANG": value})
                self.assertFalse(shown, value)
                self.assertIn(KEYS_MAIN, text, value)
                rest = strip_sequences(out)
                odd = sorted({b for b in rest
                              if not (0x20 <= b <= 0x7e or b in (0x0d, 0x0a))})
                self.assertEqual(odd, [], rest[-300:])
                self.assertEqual(language_state(), before, value)

    # ------------------------------------------------ S: connections

    def test_s05_one_connection_at_a_time_with_a_slow_executor(self):
        self.fake.delay = 3.0
        p = self.start("--interval", "2", limit=60.0)
        self.past_language(p)
        base = len(self.fake.ops())
        start = time.monotonic()
        while time.monotonic() - start < 12:
            p._pump(0.2)
            p.write(b"r")
        self.assertEqual(self.fake.open_most, 1, self.fake.ops())
        n = len(self.fake.ops()) - base
        # Each answer takes 3 s: no more than 12 / 3 + 1 requests.
        self.assertLessEqual(n, 5, self.fake.ops())
        self.fake.delay = 0.0
        p.wait_screen(KEYS_MAIN)
        self.settle(p)
        p.write(b"q")
        self.given_back(p)

    def test_s05_a_failing_executor_is_not_read_more_often(self):
        p = self.start("--interval", "2", limit=60.0)
        self.full(p)
        base = len(self.fake.ops())
        t0 = time.monotonic()
        self.settle(p, 8.0)
        good = len(self.fake.ops()) - base
        self.fake.mode = "close"
        base = len(self.fake.ops())
        self.settle(p, 8.0)
        bad = len(self.fake.ops()) - base
        self.fake.mode = "ok"
        print("\nS05 requests in 8 s: good %d, failing %d (%.1f s)" % (good, bad, time.monotonic() - t0))
        self.assertLessEqual(bad, good + 2)
        self.assertEqual(self.fake.open_most, 1)
        p.write(b"q")
        self.given_back(p)

    # ------------------------------------------------ S07: not allowed

    def test_s07_a_socket_this_user_may_not_open_gives_the_status_line(self):
        os.chmod(self.fake.path, 0)
        drop = as_nobody if os.geteuid() == 0 else None
        p = self.start(before_exec=drop)
        code = p.wait_exit()
        self.assertNotIn(ALT_ON, p.out)
        text = p.out.decode("utf-8", "replace")
        self.assertIn(CONNECT_REFUSED, text)
        self.assertEqual(p.after(), p.before)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.fake.ops(), [])


@unittest.skipUnless(can_run() and os.environ.get("PEZATE_FAKE_SYSTEMD_RUN") == "1"
                     and os.geteuid() == 0,
                     "PEZATE_FAKE_SYSTEMD_RUN=1 not set, or not root (a test VM only)")
class FromAUnit(unittest.TestCase):
    """N06: started by systemd as a transient service (no terminal, no
    session), as a timer or cron would start it."""

    def test_n06_a_transient_service_prints_the_line_form_at_once(self):
        fake = FakeExecutor()
        self.addCleanup(fake.close)
        start = time.monotonic()
        r = subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                            "-p", "RuntimeMaxSec=30", PEZATE, "dashboard",
                            "--socket", fake.path],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        secs = time.monotonic() - start
        out = r.stdout + r.stderr
        self.assertNotIn(b"\x1b", out)
        self.assertNotIn(b"[y/N]", out)
        self.assertIn(ID_A.encode(), out, out[-400:])
        self.assertLess(secs, 10.0)
        self.assertNotIn("show", fake.ops())


if __name__ == "__main__":
    unittest.main()
