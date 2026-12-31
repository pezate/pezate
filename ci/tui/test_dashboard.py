# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of `pezate dashboard` on a pseudo-terminal
(tui_drive.py), against the TUI specification (dashboard section,
acceptance criteria 1, 2, 4, 5, 8, 10, 11, 14, 15 and 36, the bare
`pezate` on a terminal).

The cases run the installed `pezate` (PEZATE_DASHBOARD, for example
/usr/bin/pezate) against the running executor, in practice inside a
disposable test VM with the package installed and a procedure waiting
for approval (the synthetic plan of a scenario). Without
PEZATE_DASHBOARD every case is skipped. They only read: no key sent
approves or rejects anything.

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
KEYS_MAIN = "q Quit  r Refresh  Enter Open  Tab Next pane  ? Help"
NARROW_LINE = "The live view needs a terminal of at least 80x24."
TOO_SMALL = "The terminal is too small: the live view needs at least 80x24."
# What fits on one line of a 60-column terminal.
TOO_SMALL_START = "The terminal is too small"
OPEN_APPROVE = "To approve it, leave this screen and type:"
L_TYPE = "To approve one, type the line under it:"
NO_COMMAND = "pezate: no command"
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
                c.sendall(self._read_all(u))
            finally:
                u.close()
        except OSError:
            pass
        finally:
            # Counted as closed before the client can see the end of the
            # answer, so the next connection is never counted with it.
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
        self.assertEqual(p.wait_exit(), code)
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
        p.wait_screen("This screen only reads.")
        key(p, b"q")
        p.wait_screen(KEYS_MAIN)
        if ids:
            before_open = self.relay.ops().count("status")
            key(p, KEY_ENTER)
            p.wait_screen(OPEN_APPROVE)
            opened = self.relay.ops().count("status")
            self.assertIn("pezate approve " + ids[0], p.screen().text())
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
            self.assertEqual(lines[-1], NARROW_LINE, (cols, rows))
            p.screen(final=True)
            self.assertEqual(p.after(), p.before)
            p.close()

    def test_plain_prints_the_line_form_once_on_a_terminal(self):
        ids = waiting_ids(ADMIN)
        for args, env in ((["--plain"], None), ([], {"TERM": "dumb"}), ([], {"TERM": None})):
            p = self.start(*args, env=env)
            self.assertEqual(p.wait_exit(), self.status_exit, (args, env))
            self.assertNotIn(b"\x1b", p.out, (args, env))
            text = p.out.decode("utf-8")
            self.assertNotIn(NARROW_LINE, text)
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
                p.wait_screen(OPEN_APPROVE)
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
