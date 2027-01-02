# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of `pezate dashboard` on a pseudo-terminal
(tui_drive.py), against the TUI specification (dashboard section,
acceptance criteria 1, 2, 4, 5, 8, 10, 11, 14, 15, 36 and 55 to 61, the
bare `pezate` on a terminal).

The cases run the installed `pezate` (PEZATE_DASHBOARD, for example
/usr/bin/pezate) against the running executor, in practice inside a
disposable test VM with the package installed and a procedure waiting
for approval (the synthetic plan of a scenario). Without
PEZATE_DASHBOARD every case is skipped. They only read: no key sent
approves or rejects anything.

For the cases of criteria 55 to 61 the relay changes the executor's
answers before the screen reads them: it puts synthetic procedures
(made up here, never submitted) in place of the real ones, sets the
executor's warnings, or closes a connection without an answer, so the
screen meets a read that fails. The executor itself is never changed.

The screen's requests go through a small relay in this file (--socket
<relay>), which passes each connection on to the executor's admin
socket (PEZATE_DASHBOARD_SOCKET, by default
/run/pezate-exec/admin/admin.sock) and records the kind of each
request and how many connections were open at once. The relay needs
to be able to connect to the admin socket (root, or a member of
pezate-admin).

More, each only when its variable is set:
- PEZATE_DASHBOARD_LONG=<seconds>: the long case keeps the screen open
  that long (the specification's 10 minutes is 600).
- PEZATE_DASHBOARD_STRACE=<strace>: the long case runs the screen under
  strace -f and fails on a file opened for writing, a file made,
  removed or renamed, a program started other than busctl and
  systemctl, and a connection to anything but the relay and the
  system bus.
- PEZATE_DASHBOARD_AUDIT=<folder>: the executor's audit log folder;
  the count of approval_issued in it must not change while the screen
  is open.
- PEZATE_DASHBOARD_BARE=1: the first-time setup is done on this
  server, so `pezate` alone opens the screen on a terminal and prints
  the usage with exit status 2 off a terminal.
- PEZATE_DASHBOARD_OUTSIDER=<user>: a user outside pezate-admin (the
  cases run as root): the screen is refused with the line of `pezate
  status` and no full screen.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard.py
"""

import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import tui_drive as d

PEZATE = os.environ.get("PEZATE_DASHBOARD", "")
ADMIN = os.environ.get("PEZATE_DASHBOARD_SOCKET", "/run/pezate-exec/admin/admin.sock")
LONG = int(os.environ.get("PEZATE_DASHBOARD_LONG", "0") or "0")
STRACE = os.environ.get("PEZATE_DASHBOARD_STRACE", "")
AUDIT = os.environ.get("PEZATE_DASHBOARD_AUDIT", "")
BARE = os.environ.get("PEZATE_DASHBOARD_BARE") == "1"
OUTSIDER = os.environ.get("PEZATE_DASHBOARD_OUTSIDER", "")

# The screen's texts (English).
PANES = ("Server", "Flow", "Waiting for approval (", "Apply and rollback",
         "Recent events (seen by this screen)")
KEYS_MAIN = "q Quit  Enter Open  Tab Pane  m Menu  ? Help"
# The first and last line of the line form on a terminal under 80x24:
# with the size the terminal reports, or the text for a terminal that
# reports none (0x0).
SMALL_LINE = ("The terminal is {cols} columns by {rows} rows; the live view needs "
              "at least 80 by 24. Make the window or pane larger and run pezate "
              "dashboard again.")
NO_SIZE_LINE = ("The terminal did not report its size; the live view needs at least "
                "80 columns by 24 rows. Run stty cols 80 rows 24 (or your real size), "
                "then pezate dashboard again.")
# What both texts say.
SMALL_NEEDS = "the live view needs at least 80"
TOO_SMALL = "The terminal is too small: the live view needs at least 80x24."
# What fits on one line of a 60-column terminal.
TOO_SMALL_START = "The terminal is too small"
OPEN_APPROVE = "To read it in full and approve it, leave this screen and type:"
OPEN_SECOND = ("It waits for its second stage. The command below shows only the "
               "marked steps, one at a time; any answer other than yes rejects the "
               "whole plan. To go on, leave this screen and type:")
# With approvals offered on the screen (dashboard.rs OPEN_KEYS and
# OPEN_MENU): an open plan points to the keys or the Menu, no line to
# type.
OPEN_KEYS = "Press a to read it in full and approve it, or x to reject it."
OPEN_MENU = ("It waits for its second approval. Press q, then m, and choose Second "
             "approval. To reject it, choose Reject there.")
L_TYPE = "To approve one, type the line under it:"
NO_COMMAND = "pezate: no command"
NOT_CURRENT = "(not current)"
FROM_THAT_READ = "Values from that read:"
NOT_READ = "STOP The executor could not be read:"
NEVER_GOOD = "Last good read: none"
NO_DATA = "- no data"
DETAILS = "More: m, then Details"
# The help on a terminal, where the first approval and the rejection of
# an open plan are offered: its first line on them takes the place of
# the line that says the screen only reads.
HELP_APPROVE = "In an open plan that waits for its first approval"
HELP_READ_ONLY = "This screen only reads."
LABELS = ("OK", "WARN", "STOP", "-")
PARTS = ("Collector", "Planner", "Executor", "Scanner")
# The names the Notes line gives the planner's two warnings this version
# always gives, in the order of the line.
NOTE_NAMES = (("planner_network_not_narrowed", "network not narrowed"),
              ("ai_sending", "data goes to an AI"))

# Synthetic procedures (criteria 55 and 58): ids of the real length (27
# characters), a long summary and both waiting states.
ID_A = "pp-20270115-070000-1a2b3c4d"
ID_B = "pp-20270115-060000-5e6f7a8b"
ID_C = "pp-20270115-075000-9c0d1e2f"
LONG_SUMMARY = "3 packages: linux-modules-extra-6.8.0-51-generic +2"
SHORT_SUMMARY = "1 package: openssl"
# Two labelled STOP and three WARN (the specification's table), STOP
# given last so that the screen has to put them first.
WARNINGS_GIVEN = ["host_id_cloned", "running_kernel_older", "protection_level_not_preview",
                  "polkit_rules_outdated", "state_inside_snapshot"]
ALT_ON = b"\x1b[?1049h"

# The requests the screen may send (the "op" of the request line).
READ_ONLY = {"status", "list"}

KEY_TAB = b"\t"
KEY_ENTER = b"\r"
KEY_CTRL_C = b"\x03"
KEY_CTRL_Z = b"\x1a"
KEY_CTRL_BACKSLASH = b"\x1c"


def settle(p, secs=0.5):
    """Let the screen settle: keys typed right after a new screen is
    drawn are dropped on purpose (input typed ahead is not taken)."""
    end = time.monotonic() + secs
    while time.monotonic() < end:
        p._pump(0.05)


def key(p, data):
    settle(p)
    p.write(data)


def can_run():
    return bool(PEZATE) and os.access(PEZATE, os.X_OK)


class Relay:
    """A unix socket that passes each connection on to the admin
    socket: the request up to the end of the client's writing, then the
    whole answer. Records each request's op and arguments and the most
    connections open at once."""

    def __init__(self, upstream):
        self.upstream = upstream
        self.dir = tempfile.mkdtemp(prefix="pezate-relay-")
        os.chmod(self.dir, 0o755)
        self.path = os.path.join(self.dir, "admin.sock")
        self.requests = []
        self.open_now = 0
        self.open_most = 0
        self.lock = threading.Lock()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.path)
        os.chmod(self.path, 0o666)
        self.srv.listen(16)
        self.stop = False
        # rewrite(op, answer) -> answer, or None to close the connection
        # without one (a read that fails). None: answers pass unchanged.
        self.rewrite = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    @staticmethod
    def _read_all(s, limit=1 << 24):
        buf = b""
        while len(buf) <= limit:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        return buf

    def _one(self, c):
        with self.lock:
            self.open_now += 1
            self.open_most = max(self.open_most, self.open_now)
        try:
            c.settimeout(60)
            req = self._read_all(c)
            try:
                line = json.loads(req.decode("utf-8"))
                op, args = line.get("op"), line.get("args")
            except (ValueError, AttributeError):
                op, args = "(unreadable)", None
            with self.lock:
                self.requests.append((op, args))
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            u.settimeout(60)
            try:
                u.connect(self.upstream)
                u.sendall(req)
                u.shutdown(socket.SHUT_WR)
                answer = self._read_all(u)
            finally:
                u.close()
            rewrite = self.rewrite
            if rewrite is not None:
                answer = self._rewritten(rewrite, op, answer)
            if answer is not None:
                c.sendall(answer)
        except OSError:
            pass
        finally:
            # Counted as closed before the client can see the end of the
            # answer, so the next connection is never counted with it.
            with self.lock:
                self.open_now -= 1
            c.close()

    @staticmethod
    def _rewritten(rewrite, op, answer):
        try:
            obj = json.loads(answer.decode("utf-8"))
        except ValueError:
            return answer
        new = rewrite(op, obj)
        if new is None:
            return None
        end = b"\n" if answer.endswith(b"\n") else b""
        return json.dumps(new).encode("utf-8") + end

    def ops(self):
        with self.lock:
            return [op for op, _ in self.requests]

    def close(self):
        self.stop = True
        self.srv.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def tree(path):
    """Every name below <path> with its kind, size and sha256 of the
    content (regular files), to compare before and after."""
    import hashlib
    out = {}
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            p = os.path.join(root, n)
            st = os.lstat(p)
            h = ""
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as f:
                    h = hashlib.sha256(f.read()).hexdigest()
            out[os.path.relpath(p, path)] = (st.st_mode, st.st_size, h)
    return out


def approvals_issued():
    n = 0
    for root, _, files in os.walk(AUDIT):
        for name in files:
            with open(os.path.join(root, name), "rb") as f:
                n += f.read().count(b'"approval_issued"')
    return n


def cli(*args, socket_path=None):
    argv = [PEZATE, *args]
    if socket_path:
        argv += ["--socket", socket_path]
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                          env=dict(d.ENV, HOME=tempfile.gettempdir()), timeout=60)


def waiting_ids(socket_path):
    """The procedures waiting for approval, as `pezate list --json` gives
    them."""
    r = cli("list", "--json", socket_path=socket_path)
    if r.returncode != 0:
        return []
    return [p["plan_id"] for p in json.loads(r.stdout)["plans"]
            if p.get("state") in ("pending", "awaiting_second")]


def utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def synthetic_plan(plan_id, state, summary):
    """A procedure made up for the screen only: never submitted to the
    executor, so nothing can approve or apply it."""
    now = int(time.time())
    return {"plan_id": plan_id, "plan_hash": "sha256:" + "0123456789abcdef" * 4,
            "state": state, "created_at": utc(now - 3600),
            "expires_at": utc(now + 2 * 86400), "summary": summary}


def answers_with(plans=None, warnings=None):
    """A rewrite for the relay: the executor's real answers, with
    <plans> in place of its procedures (status and list) and <warnings>
    in place of its warnings (status)."""
    def rewrite(op, obj):
        if not obj.get("ok"):
            return obj
        r = obj.get("result")
        if op == "list" and plans is not None:
            if isinstance(r, dict) and "plans" in r:
                r["plans"] = json.loads(json.dumps(plans))
            else:
                obj["result"] = json.loads(json.dumps(plans))
        if op == "status" and isinstance(r, dict):
            if plans is not None:
                r["plans"] = json.loads(json.dumps(plans))
            if warnings is not None:
                r["warnings"] = list(warnings)
        return obj
    return rewrite


def no_answer(op, obj):
    """A rewrite for the relay: every read fails (no answer)."""
    return None


def panes(lines):
    """The panes of a full screen: {title: [rows]}, each row without the
    frame. The first band of rows holds two panes side by side (Server
    and Flow); the others are one pane each. A title keeps its marks,
    such as "(more)" or "(not current)"."""
    borders = [i for i, l in enumerate(lines) if l.startswith("+")]
    out = {}
    for a, b in zip(borders, borders[1:]):
        top = lines[a]
        if a == borders[0]:
            split = top.index("+", 1)
            names = [top[:split], top[split:]]
            cuts = [(1, split), (split + 1, len(top) - 1)]
        else:
            names = [top]
            cuts = [(1, len(top) - 1)]
        for name, (x, y) in zip(names, cuts):
            title = name.strip("+").strip("-").strip()
            title = re.sub(r"-{2,}.*$", "", title).strip()
            # The pane that has the focus is marked "> " before its title.
            if title.startswith("> "):
                title = title[2:]
            rows = []
            for l in lines[a + 1:b]:
                cell = l[x:y] if len(l) > x else ""
                rows.append(cell[1:].rstrip() if cell.startswith(" ") else cell.rstrip())
            out[title] = rows
    return out, borders


def pane(ps, start):
    """The pane whose title starts with <start>: (title, rows)."""
    for title, rows in ps.items():
        if title.startswith(start):
            return title, rows
    raise AssertionError("no pane %r in %r" % (start, list(ps)))


def unit_show(unit):
    r = subprocess.run(["systemctl", "show", "-p", "Result,ExecMainExitTimestampMonotonic,"
                        "ActiveState", unit], capture_output=True, text=True, timeout=30)
    return dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)


def planner_codes():
    r = cli("status", "--json")
    try:
        return [w.get("code") for w in json.loads(r.stdout).get("planner_warnings") or []]
    except ValueError:
        return []


def run_off_terminal(argv, stdin_tty, stdout_tty, ctty=True, env=None, limit=20.0):
    """<argv> with standard input and/or output on a pipe (the other on a
    pseudo-terminal): its exit status, the bytes it wrote to the pipe or
    the terminal and the seconds it took. With ctty False the program
    has no controlling terminal at all (stdin /dev/null, setsid, as
    cron starts it)."""
    master, slave = os.openpty()
    d.winsize(slave, 80, 24)
    e = dict(d.ENV, HOME=tempfile.mkdtemp(prefix="pezate-tui-home-"))
    e.update(env or {})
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
                import fcntl
                import termios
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
    import select
    fds = [rd, master]
    status = None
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
        _, status = os.waitpid(pid, 0)
        raise AssertionError("still running after %s s: %r" % (limit, out[-400:]))
    for fd in fds:
        try:
            while True:
                r, _, _ = select.select([fd], [], [], 0.1)
                if not r:
                    break
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                out += chunk
        except OSError:
            pass
    os.close(rd)
    os.close(master)
    shutil.rmtree(e["HOME"], ignore_errors=True)
    return os.waitstatus_to_exitcode(status), out, secs


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD not set, or it cannot run here")
class Dashboard(unittest.TestCase):

    def setUp(self):
        self.relay = Relay(ADMIN)
        self.addCleanup(self.relay.close)
        self.status_exit = cli("status").returncode

    def start(self, *args, cols=80, rows=24, argv=None, limit=30.0, env=None):
        argv = argv or [PEZATE, "dashboard", "--socket", self.relay.path, *args]
        p = d.Pty(argv, cols, rows, env=env, limit=limit)
        p.start()
        self.addCleanup(p.close)
        return p

    def assert_given_back(self, p, code=0):
        got = p.wait_exit()
        if code is not None:
            self.assertEqual(got, code)
        s = p.screen(final=True)  # strict: an unexpected sequence fails
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)
        self.assertEqual(p.after(), p.before)
        self.assertTrue(p.echo_check())
        return s

    def assert_full_screen(self, p, cols):
        p.wait_screen(KEYS_MAIN)
        s = p.screen()
        text = s.text()
        for title in PANES:
            self.assertIn(title, text)
        for line in s.lines():
            self.assertLessEqual(sum(d.width(c) for c in line), cols, line)
        return s

    # ------------------------------------------------- the full screen

    def test_80x24_shows_the_five_panes_the_keys_and_the_waiting_plans(self):
        ids = waiting_ids(ADMIN)
        p = self.start()
        s = self.assert_full_screen(p, 80)
        self.assertIn(">", s.text())
        for plan_id in ids[:1]:
            self.assertIn(plan_id[:8], s.text())
        key(p, b"q")
        self.assert_given_back(p)

    def test_a_wider_terminal_has_the_legend(self):
        p = self.start(cols=100, rows=30)
        self.assert_full_screen(p, 100)
        key(p, b"q")
        self.assert_given_back(p)

    def test_help_and_open_and_back_send_no_show(self):
        ids = waiting_ids(ADMIN)
        p = self.start()
        p.wait_screen(KEYS_MAIN)
        key(p, b"?")
        p.wait_screen(HELP_APPROVE)
        self.assertNotIn(HELP_READ_ONLY, p.screen().text())
        key(p, b"q")
        p.wait_screen(KEYS_MAIN)
        if ids:
            before_open = self.relay.ops().count("status")
            key(p, KEY_ENTER)
            p.wait_screen(OPEN_KEYS)
            opened = self.relay.ops().count("status")
            self.assertNotIn("pezate approve " + ids[0], p.screen().text())
            key(p, b"q")
            p.wait_screen(KEYS_MAIN)
        key(p, b"r")
        time.sleep(1.5)
        key(p, b"q")
        self.assert_given_back(p)
        ops = self.relay.ops()
        self.assertTrue(set(ops) <= READ_ONLY, ops)
        self.assertIn("status", ops)
        self.assertIn("list", ops)
        self.assertEqual(self.relay.open_most, 1)
        # `status <plan_id>` is the same status request: no argument.
        for op, args in self.relay.requests:
            self.assertIn(args, (None, {}), (op, args))
        if ids:
            self.assertGreater(opened, before_open)

    # ------------------------------------------------ the line forms

    def test_small_terminals_print_the_line_form_once(self):
        for cols, rows in ((79, 24), (80, 23), (40, 12)):
            p = self.start(cols=cols, rows=rows)
            code = p.wait_exit()
            self.assertEqual(code, self.status_exit, (cols, rows))
            self.assertNotIn(ALT_ON, p.out, (cols, rows))
            self.assertNotIn(KEYS_MAIN.encode(), p.out)
            lines = [x for x in p.out.decode("utf-8").splitlines() if x.strip()]
            want = SMALL_LINE.format(cols=cols, rows=rows)
            # First, so the reason comes first; last, so it is still on the
            # screen after a long state; and only there.
            self.assertEqual(lines[0], want, (cols, rows))
            self.assertEqual(lines[-1], want, (cols, rows))
            self.assertEqual(lines.count(want), 2, (cols, rows))
            self.assertNotIn(NO_SIZE_LINE, lines, (cols, rows))
            p.screen(final=True)
            self.assertEqual(p.after(), p.before)
            p.close()

    def test_a_terminal_without_a_size_gets_the_stty_line(self):
        # 0x0: the terminal did not set its size. The screen is not
        # replayed (it has no cells); the bytes are read as lines.
        p = self.start(cols=0, rows=0)
        self.assertEqual(p.wait_exit(), self.status_exit)
        self.assertNotIn(ALT_ON, p.out)
        self.assertNotIn(KEYS_MAIN.encode(), p.out)
        lines = [x for x in p.out.decode("utf-8").splitlines() if x.strip()]
        self.assertEqual(lines[0], NO_SIZE_LINE)
        self.assertEqual(lines[-1], NO_SIZE_LINE)
        self.assertEqual(lines.count(NO_SIZE_LINE), 2)
        self.assertFalse([x for x in lines if x.startswith("The terminal is ")], lines)
        self.assertEqual(p.after(), p.before)
        p.close()

    def test_plain_prints_the_line_form_once_on_a_terminal(self):
        ids = waiting_ids(ADMIN)
        for args, env in ((["--plain"], None), ([], {"TERM": "dumb"}), ([], {"TERM": None})):
            p = self.start(*args, env=env)
            self.assertEqual(p.wait_exit(), self.status_exit, (args, env))
            self.assertNotIn(b"\x1b", p.out, (args, env))
            text = p.out.decode("utf-8")
            self.assertNotIn(SMALL_NEEDS, text, (args, env))
            self.assertNotIn(KEYS_MAIN, text)
            if ids:
                self.assertIn(L_TYPE, text)
                self.assertIn("    pezate approve " + ids[0], text)
            p.close()

    def test_off_a_terminal_it_prints_once_and_does_not_wait(self):
        argv = [PEZATE, "dashboard", "--socket", self.relay.path]
        for stdin_tty, stdout_tty, ctty in ((True, False, True), (False, True, True),
                                            (False, False, True), (False, False, False)):
            code, out, secs = run_off_terminal(argv, stdin_tty, stdout_tty, ctty)
            what = (stdin_tty, stdout_tty, ctty)
            self.assertEqual(code, self.status_exit, what)
            self.assertLess(secs, 5, what)
            self.assertNotIn(b"\x1b", out, what)
            self.assertNotIn(KEYS_MAIN.encode(), out, what)
        self.assertTrue(set(self.relay.ops()) <= READ_ONLY, self.relay.ops())

    # ---------------------------------------- the terminal given back

    def test_q_and_the_stop_keys_give_the_terminal_back(self):
        for stop in (b"q", KEY_CTRL_C, KEY_CTRL_Z, KEY_CTRL_BACKSLASH):
            p = self.start()
            p.wait_screen(KEYS_MAIN)
            key(p, stop)
            self.assert_given_back(p)
            p.close()

    def test_keys_while_a_read_is_running_and_after_a_resize(self):
        p = self.start("--interval", "2")
        p.wait_screen(KEYS_MAIN)
        p.resize(60, 20)
        key(p, KEY_TAB)
        p.wait_screen(TOO_SMALL_START)
        p.resize(80, 24)
        key(p, KEY_TAB)
        p.wait_screen(KEYS_MAIN)
        for _ in range(10):
            p.write(KEY_TAB)
        key(p, KEY_CTRL_C)
        self.assert_given_back(p)

    # ------------------------------------------- it only reads

    def test_open_for_long_it_reads_status_and_list_only(self):
        if LONG <= 0:
            self.skipTest("PEZATE_DASHBOARD_LONG not set")
        before_issued = approvals_issued() if AUDIT else None
        home = tempfile.mkdtemp(prefix="pezate-tui-home-")
        self.addCleanup(shutil.rmtree, home, True)
        tmpdir = tempfile.mkdtemp(prefix="pezate-tui-tmp-")
        self.addCleanup(shutil.rmtree, tmpdir, True)
        env = {"HOME": home, "TMPDIR": tmpdir, "XDG_RUNTIME_DIR": tmpdir}
        trace = os.path.join(tempfile.mkdtemp(prefix="pezate-tui-trace-"), "trace")
        self.addCleanup(shutil.rmtree, os.path.dirname(trace), True)
        argv = [PEZATE, "dashboard", "--socket", self.relay.path]
        if STRACE:
            argv = [STRACE, "-f", "-qq", "-o", trace, "-s", "256",
                    "-e", "trace=%file,%network,%process", *argv]
        before_home, before_tmp = tree(home), tree(tmpdir)
        p = self.start(argv=argv, env=env, limit=LONG + 60.0)
        p.wait_screen(KEYS_MAIN)
        ids = waiting_ids(ADMIN)
        end = time.monotonic() + LONG
        n = 0
        while time.monotonic() < end:
            # Now and then open the waiting procedure and go back.
            if ids and n % 6 == 0:
                key(p, KEY_ENTER)
                p.wait_screen(OPEN_KEYS)
                key(p, b"q")
                p.wait_screen(KEYS_MAIN)
            n += 1
            p._pump(5.0)
            p.deadline = time.monotonic() + 60
        key(p, b"q")
        self.assert_given_back(p)
        ops = self.relay.ops()
        counts = {op: ops.count(op) for op in set(ops)}
        print("\nlong case: %d s, requests %s, most open at once %d"
              % (LONG, counts, self.relay.open_most))
        self.assertTrue(set(ops) <= READ_ONLY, counts)
        # At least one read every interval (5 s by default).
        self.assertGreaterEqual(counts.get("list", 0), LONG // 5 - 2)
        self.assertEqual(self.relay.open_most, 1)
        self.assertEqual(tree(home), before_home)
        self.assertEqual(tree(tmpdir), before_tmp)
        if AUDIT:
            self.assertEqual(approvals_issued(), before_issued)
        if STRACE:
            self.check_trace(trace)

    def check_trace(self, trace):
        bad = []
        programs = set()
        with open(trace, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r'execve\("([^"]*)"', line)
                if m and "= 0" in line.rsplit(")", 1)[-1]:
                    programs.add(m.group(1))
                if re.search(r"\b(openat|open|creat)\(", line) and \
                        re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC", line):
                    if not re.search(r'"/dev/(tty|pts/[0-9]+|null)"', line):
                        bad.append(line.strip())
                if re.search(r"\b(unlink|unlinkat|rename|renameat2?|mkdir|mkdirat|"
                             r"rmdir|link|linkat|symlink|symlinkat|truncate|chmod|"
                             r"fchmodat|chown|fchownat)\(", line) and "= -1" not in line:
                    bad.append(line.strip())
                m = re.search(r'connect\(.*sun_path="([^"]*)"', line)
                if m and m.group(1) not in (self.relay.path,
                                            "/run/dbus/system_bus_socket",
                                            "/var/run/dbus/system_bus_socket",
                                            "/run/systemd/private",
                                            "/run/systemd/io.systemd.ManagedOOM",
                                            "/run/systemd/userdb/io.systemd.DynamicUser"):
                    bad.append(line.strip())
        programs.discard(STRACE)
        allowed = {PEZATE, "/usr/bin/busctl", "/usr/bin/systemctl", "/bin/systemctl"}
        print("programs started: %s" % sorted(programs))
        self.assertTrue(programs <= allowed, sorted(programs))
        self.assertEqual(bad, [])

    # ---------------------- criteria 55 to 61, with synthetic answers

    def full(self, p):
        p.wait_screen(KEYS_MAIN)
        settle(p, 1.0)
        s = p.screen()
        return s, s.lines()

    def test_rows_that_do_not_fit_are_two_rows_each_from_the_start(self):
        plans = [synthetic_plan(ID_B, "awaiting_second", SHORT_SUMMARY),
                 synthetic_plan(ID_A, "pending", LONG_SUMMARY)]
        self.relay.rewrite = answers_with(plans)
        p = self.start()
        p.wait_screen(ID_A)
        s, lines = self.full(p)
        all_text = "\n".join(lines)
        ps, borders = panes(lines)
        title, rows = pane(ps, "Waiting for approval (2)")
        self.assertNotIn("(more)", title, all_text)
        self.assertEqual(len(rows), 5, all_text)
        self.assertEqual(rows[0].split(), ["ID", "STATE", "EXPIRES"], all_text)
        col = rows[0].index("STATE")
        for i, plan in enumerate(plans):
            first, second = rows[1 + 2 * i], rows[2 + 2 * i]
            words = first.lstrip("> ").split()
            self.assertEqual(words, [plan["plan_id"], plan["state"], plan["expires_at"]],
                             all_text)
            self.assertEqual(first.find(plan["state"]), col, all_text)
            self.assertEqual(second.strip(), plan["summary"], all_text)
        self.assertTrue(rows[1].startswith("> " + ID_B), all_text)
        self.assertTrue(lines[s.row].lstrip("| ").startswith("> " + ID_B), all_text)
        # The second chosen: both its rows in view, the cursor on its first.
        key(p, b"j")
        p.wait_screen("> " + ID_A)
        s, lines = self.full(p)
        all_text = "\n".join(lines)
        _, rows = pane(panes(lines)[0], "Waiting for approval (2)")
        at = [i for i, r in enumerate(rows) if r.startswith("> " + ID_A)]
        self.assertEqual(len(at), 1, all_text)
        self.assertLess(at[0] + 1, len(rows), all_text)
        self.assertEqual(rows[at[0] + 1].strip(), LONG_SUMMARY, all_text)
        self.assertIn("> " + ID_A, lines[s.row], all_text)
        key(p, b"q")
        self.assert_given_back(p)
        self.assertTrue(set(self.relay.ops()) <= READ_ONLY, self.relay.ops())

    def test_80x24_bands_are_8_5_3_2_and_flow_has_one_line_per_part(self):
        self.relay.rewrite = answers_with([synthetic_plan(ID_A, "pending", SHORT_SUMMARY)], [])
        p = self.start()
        p.wait_screen(ID_A)
        _, lines = self.full(p)
        all_text = "\n".join(lines)
        ps, borders = panes(lines)
        heights = [b - a - 1 for a, b in zip(borders, borders[1:])]
        self.assertEqual(heights, [8, 5, 3, 2], all_text)
        self.assertIn(KEYS_MAIN, lines[23], all_text)
        title, flow = pane(ps, "Flow")
        flow_all = self.flow_lines()
        # One line for each part, each with a label, in the order of the
        # flow; the next starts of the timers on one line.
        at = []
        for part in PARTS:
            hits = [i for i, l in enumerate(flow_all)
                    if l.split()[1:2] == [part] and l.split()[0] in LABELS]
            self.assertEqual(len(hits), 1, (part, flow_all))
            at.append(hits[0])
        self.assertEqual(at, sorted(at), flow_all)
        self.assertEqual(len([l for l in flow_all if l.startswith("Next:")]), 1, flow_all)
        if "(more)" not in title:
            for part in PARTS:
                self.assertTrue(any(l.split()[1:2] == [part] for l in flow if l.split()),
                                all_text)
            self.assertTrue(any(l.startswith("Next:") for l in flow), all_text)
        # Criterion 61: a part that never ran is "-" (or the label of the
        # warnings under it, never OK), a result that is not success is
        # STOP, from systemd's own values for the two units.
        for part, unit in (("Collector", "pezate-fetch.service"),
                           ("Scanner", "pezate-scan.service")):
            v = unit_show(unit)
            i = [i for i, l in enumerate(flow_all) if l.split()[1:2] == [part]][0]
            line = flow_all[i]
            under = []
            for l in flow_all[i + 1:]:
                if l.split()[1:2] and l.split()[1] in PARTS or l.startswith(("Next:", "Notes:")):
                    break
                under.append(l)
            print("\n%s: %s %s | %s" % (part, line, under, v))
            if v.get("Result", "success") != "success":
                self.assertEqual(line.split()[0], "STOP", (line, v))
            elif v.get("ExecMainExitTimestampMonotonic", "0") == "0" and \
                    v.get("ActiveState") != "activating":
                self.assertEqual(line.split(None, 1)[1], "%s  never ran" % part, (line, v))
                if under:
                    self.assertIn(line.split()[0], ("WARN", "STOP"), (line, under))
                    self.assertEqual(line.split()[0],
                                     "STOP" if any(u.startswith("STOP") for u in under)
                                     else "WARN", (line, under))
                else:
                    self.assertEqual(line.split()[0], "-", (line, v))
        key(p, b"q")
        self.assert_given_back(p)

    def flow_lines(self):
        """Every line of the Flow pane, on a terminal tall enough to show
        all of them, with a Notes line of two rows joined."""
        p = self.start(cols=80, rows=100)
        p.wait_screen(KEYS_MAIN)
        settle(p, 1.0)
        lines = p.screen().lines()
        title, rows = pane(panes(lines)[0], "Flow")
        # All of it is shown (the pane does not say there is more).
        self.assertNotIn("(more)", title, lines)
        key(p, b"q")
        self.assert_given_back(p)
        rows = [r for r in rows if r.strip()]
        out = []
        for r in rows:
            if out and out[-1].startswith("Notes:") and not out[-1].endswith(")"):
                out[-1] += " " + r.strip()
            else:
                out.append(r.strip())
        return out

    def test_notes_name_the_two_notices_and_nothing_else(self):
        self.relay.rewrite = answers_with([], [])
        codes = planner_codes()
        flow = self.flow_lines()
        notes = [l for l in flow if l.startswith("Notes:")]
        names = [name for code, name in NOTE_NAMES if code in codes]
        print("\nplanner warnings %s; flow %s" % (codes, flow))
        if not names:
            self.assertEqual(notes, [], flow)
            return
        self.assertEqual(notes, ["Notes: %s (see m, Details)" % "; ".join(names)], flow)
        # The two notices are no warning of their own (no code row).
        for code, _ in NOTE_NAMES:
            self.assertNotIn("(%s)" % code, flow, flow)
        # Any other warning of the planner is words under a label, with
        # its code on the row after the words.
        for code in codes:
            if code not in dict(NOTE_NAMES):
                self.assertIn("(%s)" % code, flow, (code, flow))
                above = [l for l in flow[:flow.index("(%s)" % code)]
                         if l.split()[:1] and (l.split()[0] in LABELS or l.startswith("("))]
                self.assertTrue(above and above[-1].split()[0] in LABELS, (code, flow))

    def test_a_failed_read_after_a_good_one_marks_the_old_values(self):
        plans = [synthetic_plan(ID_A, "pending", SHORT_SUMMARY),
                 synthetic_plan(ID_B, "awaiting_second", SHORT_SUMMARY)]
        good = answers_with(plans, [])
        self.relay.rewrite = good
        p = self.start()
        p.wait_screen(ID_A)
        settle(p, 1.0)
        self.relay.rewrite = no_answer
        key(p, b"r")
        p.wait_screen(NOT_READ)
        _, lines = self.full(p)
        all_text = "\n".join(lines)
        ps, _ = panes(lines)
        title, server = pane(ps, "Server")
        self.assertIn(NOT_CURRENT, title, all_text)
        self.assertEqual(server[0], NOT_READ, all_text)
        # In the 8 rows of 80x24: the mark, then the old values indented.
        self.assertIn(FROM_THAT_READ, server, all_text)
        at = server.index(FROM_THAT_READ)
        self.assertTrue(any(l.startswith("Last good read: ") and l != NEVER_GOOD
                            for l in server[:at]), all_text)
        old = [l for l in server[at + 1:] if l.startswith("  ") and l.strip()]
        self.assertTrue(old, all_text)
        self.assertTrue(old[0].strip().startswith("Executor: "), all_text)
        wt, wrows = pane(ps, "Waiting for approval (2)")
        self.assertIn(NOT_CURRENT, wt, all_text)
        self.assertIn(ID_A, all_text)
        at_title, _ = pane(ps, "Apply and rollback")
        self.assertIn(NOT_CURRENT, at_title, all_text)
        ft, _ = pane(ps, "Flow")
        self.assertIn(NOT_CURRENT, ft, all_text)
        et, _ = pane(ps, "Recent events")
        self.assertNotIn(NOT_CURRENT, et, all_text)
        # Read again: the marks go.
        self.relay.rewrite = good
        key(p, b"r")
        deadline = time.monotonic() + 20
        while NOT_CURRENT in p.screen().text() and time.monotonic() < deadline:
            p._pump(0.2)
        self.assertNotIn(NOT_CURRENT, p.screen().text())
        key(p, b"q")
        self.assert_given_back(p)

    def tall_pane(self, start):
        """The rows of a pane on a terminal tall enough to show them all,
        with the relay as it is now."""
        p = self.start(cols=80, rows=100)
        p.wait_screen(KEYS_MAIN)
        settle(p, 1.5)
        title, rows = pane(panes(p.screen().lines())[0], start)
        self.assertNotIn("(more)", title, rows)
        key(p, b"q")
        self.assert_given_back(p)
        return rows

    def test_never_read_claims_nothing(self):
        self.relay.rewrite = no_answer
        p = self.start()
        p.wait_screen(NOT_READ)
        _, lines = self.full(p)
        all_text = "\n".join(lines)
        ps, _ = panes(lines)
        self.assertNotIn("Nothing is", all_text)
        self.assertNotIn(FROM_THAT_READ, all_text)
        self.assertNotIn("Waiting for approval (0", all_text)
        wt, wrows = pane(ps, "Waiting for approval")
        self.assertIn(NOT_CURRENT, wt, all_text)
        self.assertEqual(wrows[0].strip(), NO_DATA, all_text)
        _, arows = pane(ps, "Apply and rollback")
        self.assertEqual(arows[0].strip(), NO_DATA, all_text)
        self.assertIn(NEVER_GOOD, self.tall_pane("Server"))
        key(p, b"q")
        # The exit status after a failed read is not part of these criteria.
        self.assert_given_back(p, code=None)

    def test_the_chosen_procedure_is_kept_by_its_id(self):
        def ids(*names):
            return answers_with([synthetic_plan(i, "pending", SHORT_SUMMARY) for i in names], [])
        self.relay.rewrite = ids(ID_A, ID_B)
        p = self.start()
        p.wait_screen(ID_B)
        key(p, b"j")
        p.wait_screen("> " + ID_B)
        for names in ((ID_C, ID_A, ID_B), (ID_C, ID_B)):
            self.relay.rewrite = ids(*names)
            key(p, b"r")
            want = [i for i in names if i not in (ID_B,)]
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                p._pump(0.2)
                if "Waiting for approval (%d)" % len(names) in p.screen().text():
                    break
            settle(p, 0.5)
            s = p.screen()
            lines = s.lines()
            _, rows = pane(panes(lines)[0], "Waiting for approval (%d)" % len(names))
            listed = "\n".join(rows)
            self.assertIn("> " + ID_B, listed, names)
            self.assertIn("> " + ID_B, lines[s.row], ("\n".join(lines), names))
            # Three procedures of two rows each do not fit in five rows:
            # the list scrolls so that the chosen one stays in view.
            for i in want:
                self.assertNotIn("> " + i, listed, names)
        # It went away: the one nearest its place.
        self.relay.rewrite = ids(ID_C)
        key(p, b"r")
        p.wait_screen("> " + ID_C)
        settle(p, 0.5)
        _, rows = pane(panes(p.screen().lines())[0], "Waiting for approval (1)")
        self.assertNotIn(ID_B, "\n".join(rows))
        key(p, KEY_ENTER)
        p.wait_screen(OPEN_KEYS)
        self.assertIn("Procedure " + ID_C, p.screen().text())
        self.assertNotIn("pezate approve " + ID_C, p.screen().text())
        key(p, b"q")
        p.wait_screen(KEYS_MAIN)
        key(p, b"q")
        self.assert_given_back(p)
        self.assertTrue(set(self.relay.ops()) <= READ_ONLY, self.relay.ops())

    def test_warnings_are_codes_stop_first_up_to_three(self):
        self.relay.rewrite = answers_with([], WARNINGS_GIVEN)
        server = self.tall_pane("Server")
        print("\nserver %s" % server)
        at = [i for i, l in enumerate(server) if re.match(r"^(OK|WARN|STOP) Warnings: \d+$", l)]
        self.assertEqual(len(at), 1, server)
        head = server[at[0]].split()
        self.assertEqual(head[0], "STOP", server)
        self.assertIn(int(head[2]), (len(WARNINGS_GIVEN), len(WARNINGS_GIVEN) + 1), server)
        # Each warning: its label and words (words too long for the pane
        # go on on rows of their own), then its code on the next row.
        shown, i = [], at[0] + 1
        while len(shown) < 3:
            self.assertTrue(server[i].startswith(("  STOP ", "  WARN ")), (i, server))
            label, i = server[i].split()[0], i + 1
            while server[i].startswith("    ") and not server[i].startswith("       ("):
                i += 1
            self.assertTrue(re.match(r"^       \([a-z0-9_]+\)$", server[i]), (i, server))
            shown.append((label, server[i].strip()))
            i += 1
        self.assertEqual(shown[:2], [("STOP", "(polkit_rules_outdated)"),
                                     ("STOP", "(state_inside_snapshot)")], server)
        self.assertEqual(shown[2][0], "WARN", server)
        self.assertEqual(server[i], DETAILS, server)
        # Only WARN ones: the count is WARN; none: OK and no Details line.
        self.relay.rewrite = answers_with([], ["host_id_cloned"])
        server = self.tall_pane("Server")
        self.assertTrue(any(re.match(r"^WARN Warnings: [12]$", l) for l in server), server)
        self.relay.rewrite = answers_with([], [])
        server = self.tall_pane("Server")
        if any(re.match(r"^OK Warnings: 0$", l) for l in server):
            self.assertNotIn(DETAILS, server)

    def test_an_open_procedure_says_its_packages_and_what_approve_does(self):
        plans = [synthetic_plan(ID_A, "pending", LONG_SUMMARY),
                 synthetic_plan(ID_B, "awaiting_second", SHORT_SUMMARY)]
        self.relay.rewrite = answers_with(plans, [])
        p = self.start()
        p.wait_screen(ID_A)
        key(p, KEY_ENTER)
        p.wait_screen(OPEN_KEYS)
        settle(p, 0.5)
        lines = [l.strip("| ").rstrip("|").rstrip() for l in p.screen().lines()]
        self.assertEqual(lines[1], "Packages: " + LONG_SUMMARY, lines)
        self.assertIn(OPEN_KEYS, lines)
        self.assertNotIn(OPEN_APPROVE, lines)
        self.assertFalse([l for l in lines if l.strip().startswith("pezate approve")], lines)
        key(p, b"q")
        p.wait_screen(KEYS_MAIN)
        key(p, b"j")
        p.wait_screen("> " + ID_B)
        key(p, KEY_ENTER)
        p.wait_screen("Packages: " + SHORT_SUMMARY)
        settle(p, 1.0)
        text = p.screen().text()
        lines = [l.strip("| ").rstrip("|").rstrip() for l in p.screen().lines()]
        self.assertEqual(lines[1], "Packages: " + SHORT_SUMMARY, lines)
        self.assertNotIn("in full", text)
        # Without spaces: a line broken to fit may lose the space where
        # it broke.
        joined = "".join("".join(l.strip() for l in lines if l.strip()).split()).replace("~", "")
        self.assertIn("".join(OPEN_MENU.split()), joined, text)
        self.assertNotIn("".join(OPEN_SECOND.split()), joined, text)
        typed = [i for i, l in enumerate(lines) if l.strip().startswith("pezate approve")]
        self.assertFalse(typed, text)
        key(p, b"q")
        p.wait_screen(KEYS_MAIN)
        key(p, b"q")
        self.assert_given_back(p)
        self.assertTrue(set(self.relay.ops()) <= READ_ONLY, self.relay.ops())

    # ------------------------------------------------- who and how

    def test_bare_pezate_opens_the_dashboard_on_a_terminal(self):
        if not BARE:
            self.skipTest("PEZATE_DASHBOARD_BARE not set")
        p = self.start(argv=[PEZATE])
        self.assert_full_screen(p, 80)
        key(p, b"q")
        self.assert_given_back(p)

    def test_bare_pezate_off_a_terminal_prints_the_usage(self):
        if not BARE:
            self.skipTest("PEZATE_DASHBOARD_BARE not set")
        for stdin_tty, stdout_tty in ((True, False), (False, True), (False, False)):
            code, out, secs = run_off_terminal([PEZATE], stdin_tty, stdout_tty)
            self.assertEqual(code, 2, (stdin_tty, stdout_tty, out))
            self.assertIn(NO_COMMAND.encode(), out)
            self.assertNotIn(b"\x1b", out)
            self.assertLess(secs, 5)

    def test_a_user_outside_the_group_gets_the_refusal_and_no_screen(self):
        if not OUTSIDER or os.getuid() != 0:
            self.skipTest("PEZATE_DASHBOARD_OUTSIDER not set, or not root")
        pw = pwd.getpwnam(OUTSIDER)
        status = subprocess.run(
            ["setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid,
             "--clear-groups", PEZATE, "status"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
            env=dict(d.ENV, HOME="/"))
        argv = ["/usr/bin/setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid,
                "--clear-groups", PEZATE, "dashboard"]
        p = self.start(argv=argv, env={"HOME": "/"})
        code = p.wait_exit()
        self.assertEqual(code, status.returncode)
        self.assertNotEqual(code, 0)
        self.assertNotIn(ALT_ON, p.out)
        self.assertIn(b"cannot connect to the executor", p.out)
        self.assertIn(b"pezate-admin", p.out)
        self.assertIn(status.stderr.strip().splitlines()[0], p.out)
        p.screen(final=True)
        self.assertEqual(p.after(), p.before)


if __name__ == "__main__":
    unittest.main()
