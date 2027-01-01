# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Release checks of `pezate dashboard` next to the command line, on a
pseudo-terminal (tui_drive.py), inside a disposable test VM only:

- Every command of the manual page's synopsis is still there in the
  installed `pezate`: `pezate help` names it, and the command is not
  refused as an unknown one. The commands that only read answer with
  exit status 0 (the screen adds to the command line, it takes nothing
  away).
- The screen approves through the path of `pezate approve`: a default
  approval key that is not in signers.d is refused on the screen with
  the same lines `pezate approve` prints, and nothing is shown or sent.
- One session that rejects a plan, approves another to its first stage,
  opens it again once it waits for its second stage and, with
  PEZATE_GATE_HAND_OFF_PLAN, writes a stored hand-off out as files from
  the Menu, run under strace -f: the only files the screen or any
  program it starts writes, makes, removes, renames or links are the
  hand-off's folder and the files in it, and, with
  PEZATE_GATE_LANGUAGE_PAGE=1, the person's language file, written
  (as en) from the dashboard's first page (otherwise it stays as it
  was);
  nothing below the approving user's home, /etc/pezate or
  /var/lib/pezate is written by them; no connection leaves the machine
  (no connect to an inet address); and the programs started are pezate,
  setpriv, ssh-keygen, busctl and systemctl only. Once the plan
  waits for its second stage the open plan points to Second approval in
  the Menu (no line to type), and `a` and `x` send nothing there: the
  second approval is given from the Menu only.

What the runner does before the run, inside the VM, as root (steps 1
to 4 of test_dashboard_approve.py, with plans of their own):

1. Install the package and finish the first-time setup as the
   scenarios do, with two packages to plan for (synthetic-two-update).
2. PEZATE_GATE_APPROVER: a member of pezate-admin with the default
   approval key, made with a passphrase made up for the test, its .pub
   in /etc/pezate/signers.d; the passphrase on the first line of
   PEZATE_GATE_PASS_FILE (read by root only).
   PEZATE_GATE_NOSIGNER: another member of pezate-admin with a default
   approval key with a passphrase, whose .pub is NOT in signers.d.
3. Submit two plans from recorded answers, one for each package:
   PEZATE_GATE_APPROVE_PLAN (its screen longer than one window of an
   80x24 terminal) and PEZATE_GATE_REJECT_PLAN.
4. Optional: pause the executor, so that the approved plan waits.
   Optional: PEZATE_GATE_HAND_OFF_PLAN, a plan the executor stored as a
   hand-off (see test_dashboard_hand_off.py, runner step 1).
5. Run, as root, with PEZATE_DASHBOARD=/usr/bin/pezate and
   PEZATE_GATE_STRACE=/usr/bin/strace:
   python3 -I -m unittest discover -s ci/tui -p test_dashboard_gate.py
   The plans are used up by the run.

Without PEZATE_DASHBOARD every case is skipped; without the plans, the
cases that need them are skipped. The check of the texts against the
source runs in a checkout only.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_gate.py
"""

import json
import os
import pwd
import re
import shutil
import subprocess
import tempfile
import unittest

import test_dashboard as td
import test_dashboard_approve as ta
import test_dashboard_hand_off as th
import tui_drive as d

PEZATE = td.PEZATE
APPROVE_PLAN = os.environ.get("PEZATE_GATE_APPROVE_PLAN", "")
REJECT_PLAN = os.environ.get("PEZATE_GATE_REJECT_PLAN", "")
APPROVER = os.environ.get("PEZATE_GATE_APPROVER", "")
NOSIGNER = os.environ.get("PEZATE_GATE_NOSIGNER", "")
PASS_FILE = os.environ.get("PEZATE_GATE_PASS_FILE", "")
STRACE = os.environ.get("PEZATE_GATE_STRACE", "")
HAND_OFF_PLAN = os.environ.get("PEZATE_GATE_HAND_OFF_PLAN", "")
# "1": the approving user has no language file and the session starts
# without LC_ALL=C, so the dashboard asks the language on its first page;
# English is chosen there and written (the one other write allowed).
LANGUAGE_PAGE = os.environ.get("PEZATE_GATE_LANGUAGE_PAGE") == "1"
# The first page of the dashboard for a person without a language file
# (dashboard.rs KEYS_LANGUAGE), and what choosing English writes.
KEYS_LANGUAGE = ("Up/Down Choose \u9078\u3076  Enter Save \u4fdd\u5b58  Esc Later "
                 "\u5f8c\u3067")
LANGUAGE_EN = b"en\n"

# The commands of the synopsis of man/pezate.1.
COMMANDS = ("show", "approve", "reject", "rollback", "keep", "pause", "resume",
            "status", "list", "integrity", "hand-off", "check", "audit",
            "dashboard", "setup", "help")
# A socket no executor listens on: each command that needs one fails on
# it, with its own words, before it changes anything.
NO_SOCKET = "/nonexistent/pezate-gate.sock"
UNKNOWN = "frobnicate"
USAGE_EXIT = 2
# The programs the screen may start, as their paths.
PROGRAMS = {"/usr/bin/setpriv", "/usr/bin/ssh-keygen", "/usr/bin/busctl",
            "/usr/bin/systemctl", "/bin/systemctl"}
# The sockets the screen and the programs it starts may connect to,
# besides the relay.
SOCKETS = ("/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket",
           "/run/systemd/private", "/run/systemd/io.systemd.ManagedOOM",
           "/run/systemd/userdb/io.systemd.DynamicUser",
           "/run/systemd/userdb/io.systemd.Multiplexer")
# Calls that change a name in the file system.
NAME_CALLS = re.compile(r"\b(unlink|unlinkat|rename|renameat2?|mkdir|mkdirat|rmdir|link|"
                        r"linkat|symlink|symlinkat|mknod|mknodat|truncate|ftruncate|chmod|"
                        r"fchmodat2?|"
                        r"chown|lchown|fchownat|utimensat|utimes|setxattr|lsetxattr|"
                        r"removexattr|lremovexattr)\(")
OPEN_CALLS = re.compile(r"\b(openat2?|open|creat)\(")
WRITE_FLAGS = re.compile(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND")
TERMINALS = re.compile(r'"/dev/(tty|pts/[0-9]+|null)"')
LANGUAGE_FILE = ".config/pezate/language"
# The result of a call that failed, as strace writes it.
FAILED = re.compile(r"\) = -1 E[A-Z0-9]+")
# Calls on a descriptor that change a file (their path shown by -y).
FD_CALLS = re.compile(r"\b(fchmod|fchown)\(")
# A connection or a datagram to an inet address: leaves the machine.
INET = re.compile(r"\b(connect|sendto|sendmsg|sendmmsg)\(.*sa_family=AF_INET6?\b")
# The places the screen must never write below, even where a write is
# allowed.
NEVER = ("/etc/pezate", "/var/lib/pezate")


def can_run():
    return td.can_run()


def can_decide():
    return can_run() and bool(APPROVE_PLAN and REJECT_PLAN and APPROVER and PASS_FILE)


def squeezed(text):
    """<text> without any white space: a line wrapped by the screen
    compares equal to the same line unwrapped."""
    return re.sub(r"\s+", "", text)


def inside(screen):
    """The text of <screen> without the frame of its panes: each row
    that starts and ends with | loses both."""
    rows = []
    for row in screen.lines():
        if len(row) > 1 and row.startswith("|") and row.rstrip().endswith("|"):
            row = row.rstrip()[1:-1]
        rows.append(row)
    return "\n".join(rows)


def run_as(user, *args):
    """`pezate <args>` as <user> (or root), input from /dev/null."""
    argv = ta.user_argv(user, PEZATE, *args)
    env = dict(d.ENV, HOME=pwd.getpwnam(user).pw_dir if user else tempfile.gettempdir())
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                          timeout=120)


def stat_of(path):
    st = os.lstat(path)
    return (st.st_mode & 0o7777, st.st_uid)


def allowed_write(line, folder, language):
    """Whether <line> (a call that writes or changes a name, traced with
    -y) is about the hand-off's folder <folder> or a name in it, or the
    language file <language>: nothing below NEVER."""
    if any(n + "/" in line or n + ">" in line or n + '"' in line for n in NEVER):
        return False
    if language:
        ldir = os.path.dirname(language)
        if language + ">" in line or language + '"' in line or language + ".new" in line:
            return True
        if ("<%s>" % ldir) in line and ('"language"' in line or '"language.new"' in line):
            return True
    if folder:
        dest, name = os.path.split(folder)
        if folder + "/" in line or folder + ">" in line or folder + '"' in line:
            return True
        # mkdirat(<fd of the destination>, "<plan_id>", ...)
        if ("<%s>" % dest) in line and ('"%s"' % name) in line:
            return True
    return False


def trace_findings(trace, relay_path, folder=None, language=None):
    """What the trace shows written, made, removed or connected to that
    the screen may not, the programs started, and the allowed writes (in
    the hand-off's <folder>, or the <language> file)."""
    bad, programs, allowed = [], set(), []
    with open(trace, encoding="utf-8", errors="replace") as f:
        for line in f:
            failed = FAILED.search(line) is not None
            m = re.search(r'execve\("([^"]*)"', line)
            if m and not failed and (re.search(r"\) = 0$", line.rstrip())
                                     or "<unfinished ...>" in line):
                programs.add(m.group(1))
            writes = False
            if OPEN_CALLS.search(line) and WRITE_FLAGS.search(line):
                if not TERMINALS.search(line) and not failed:
                    writes = True
            if (NAME_CALLS.search(line) or FD_CALLS.search(line)) and not failed:
                writes = True
            if writes:
                if allowed_write(line, folder, language):
                    allowed.append(line.strip())
                else:
                    bad.append(line.strip())
            m = re.search(r'connect\(.*sun_path="([^"]*)"', line)
            if m and not failed and m.group(1) not in (relay_path,) + SOCKETS:
                bad.append(line.strip())
            # Tried or done: none may leave the machine.
            if INET.search(line):
                bad.append(line.strip())
    return bad, programs, allowed


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD not set, or it cannot run here")
class Gate(ta.Base):
    """The cases run in the order of their names."""

    # -------------------------------------- the command line stays

    def test_1_every_command_is_still_there(self):
        r = run_as("", "help")
        self.assertEqual(r.returncode, 0, r.stderr)
        words = set(re.findall(r"[a-z][a-z-]*", r.stdout.decode("utf-8", "replace")))
        self.assertEqual([c for c in COMMANDS if c not in words], [], r.stdout)
        unknown = run_as("", UNKNOWN, "--socket", NO_SOCKET)
        self.assertNotEqual(unknown.returncode, 0)
        self.assertTrue(unknown.stderr)
        for cmd in COMMANDS:
            if cmd in ("help", "setup"):
                args = (cmd,)
            else:
                args = (cmd, "--socket", NO_SOCKET)
            got = run_as("", *args)
            self.assertNotEqual((got.returncode, got.stderr),
                                (unknown.returncode, unknown.stderr), cmd)
        # The commands that only read, against the running executor.
        plans = json.loads(run_as("", "list", "--json").stdout)["plans"]
        some = plans[0]["plan_id"] if plans else None
        reads = [("status",), ("status", "--json"), ("list",), ("list", "--json"),
                 ("dashboard", "--plain")]
        if some:
            reads.append(("status", some))
        for args in reads:
            got = run_as(APPROVER, *args)
            self.assertEqual(got.returncode, 0, (args, got.stderr))
        for args in (("integrity",), ("audit",)):
            got = run_as("", *args)
            self.assertNotEqual(got.returncode, USAGE_EXIT, (args, got.stderr))

    # ---------------------------- the screen signs as the CLI signs

    def test_2_a_key_not_in_signers_is_refused_as_pezate_approve_refuses(self):
        if not (can_decide() and NOSIGNER):
            self.skipTest("the plans, PEZATE_GATE_APPROVER or PEZATE_GATE_NOSIGNER not set")
        self.assertEqual(ta.state_of(APPROVE_PLAN), "pending")
        cli = run_as(NOSIGNER, "approve", APPROVE_PLAN)
        self.assertNotEqual(cli.returncode, 0)
        lines = [l for l in cli.stderr.decode("utf-8").splitlines() if l.strip()]
        self.assertTrue(lines)
        p = self.start(user=NOSIGNER)
        mark = len(p.out)
        self.open_plan(p, APPROVE_PLAN)
        td.key(p, b"a")
        first = squeezed(re.sub(r"^pezate: ", "", lines[0]))
        for _ in range(100):
            p._pump(0.1)
            if first in squeezed(inside(p.screen())):
                break
        screen = squeezed(inside(p.screen()))
        for line in lines:
            self.assertIn(squeezed(re.sub(r"^pezate: ", "", line)), screen,
                          (line, p.screen().text()))
        self.assert_nothing_sent(p.out[mark:])
        self.assertNotIn("show", self.relay.ops())
        self.leave(p)
        self.assertEqual(ta.state_of(APPROVE_PLAN), "pending")

    # ------------------------- one session under strace: no writes

    def test_3_reject_approve_and_second_stage_write_no_file(self):
        if not can_decide():
            self.skipTest("the plans, PEZATE_GATE_APPROVER or PEZATE_GATE_PASS_FILE not set")
        if not STRACE:
            self.skipTest("PEZATE_GATE_STRACE not set")
        self.assertEqual(ta.state_of(APPROVE_PLAN), "pending")
        self.assertEqual(ta.state_of(REJECT_PLAN), "pending")
        home = pwd.getpwnam(APPROVER).pw_dir
        language = os.path.join(home, LANGUAGE_FILE)
        had_language = os.path.lexists(language)
        language_before = td.tree(os.path.dirname(language))
        if LANGUAGE_PAGE:
            self.assertFalse(had_language, "PEZATE_GATE_LANGUAGE_PAGE needs no language file")
        before_home, before_etc = td.tree(home), td.tree("/etc/pezate")
        tdir = tempfile.mkdtemp(prefix="pezate-gate-trace-")
        self.addCleanup(shutil.rmtree, tdir, True)
        trace = os.path.join(tdir, "trace")
        # With the hand-off: its destination, the person's, outside the
        # home (the home is compared whole below).
        folder = None
        if HAND_OFF_PLAN:
            work = th.make_work()
            self.addCleanup(shutil.rmtree, work, True)
            dest = th.user_dir(os.path.join(work, "dest"), APPROVER)
            folder = os.path.join(dest, HAND_OFF_PLAN)
        # -y: the path of each descriptor, so that a call on one (mkdirat,
        # openat, fchmod) is seen with the place it changes.
        argv = [STRACE, "-f", "-qq", "-y", "-o", trace, "-s", "256",
                "-e", "trace=%file,%network,%process,ftruncate,fchmod,fchown,"
                      "rename,renameat2,link,symlink,unlink,mkdir",
                *ta.user_argv(APPROVER, PEZATE, "dashboard", "--socket", self.relay.path,
                              "--interval", "2")]
        p = d.Pty(argv, 80, 24, env=ta.user_env(APPROVER, english=not LANGUAGE_PAGE),
                  limit=600.0)
        p.start()
        self.addCleanup(p.close)
        if LANGUAGE_PAGE:
            # The first page: the cursor is on English (the screens are in
            # English with C.UTF-8); Enter saves it.
            p.wait_screen(KEYS_LANGUAGE)
            td.settle(p, 1.0)
            td.key(p, td.KEY_ENTER)
            p.wait_screen(td.KEYS_MAIN)
            td.settle(p, 1.0)
        # Reject the one plan.
        self.open_plan(p, REJECT_PLAN)
        td.key(p, b"x")
        p.wait_output(ta.REASON_ASK.encode())
        td.settle(p, 0.5)
        p.write(ta.REASON.encode() + td.KEY_ENTER)
        p.wait_output(ta.REJECT_ASK.encode())
        td.settle(p, 0.5)
        p.write(b"y" + td.KEY_ENTER)
        p.wait_output(ta.REJECTED.encode())
        p.wait_output(ta.BACK.encode())
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        # Approve the other, read to its end.
        self.read_plan(p, APPROVE_PLAN)
        td.key(p, b"G")
        p.wait_screen(ta.KEYS_READ)
        mark = len(p.out)
        td.key(p, b"a")
        p.wait_output(ta.APPROVE_ASK.encode())
        td.settle(p, 0.5)
        p.write(b"y" + td.KEY_ENTER)
        self.wait_re(p, ta.PASS_ASK, mark)
        td.settle(p, 0.3)
        with open(PASS_FILE, "rb") as f:
            p.write(f.readline().rstrip(b"\r\n") + td.KEY_ENTER)
        self.wait_re(p, ta.APPROVED, mark)
        p.wait_output(ta.BACK.encode())
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        p.wait_screen(ta.EV_APPROVED)
        after = ta.state_of(APPROVE_PLAN)
        self.assertIn(after, ("approved", "awaiting_second"))
        ops_after_approve = list(self.relay.ops())
        second = after == "awaiting_second"
        if second:
            # Waiting for its second stage: the open plan points to the
            # Menu, and neither `a` nor `x` sends anything.
            td.settle(p, 2.5)
            p.wait_screen(td.KEYS_MAIN)
            for _ in range(12):
                _, rows = td.pane(td.panes(p.screen().lines())[0], "Waiting for approval (")
                if any(("> " + APPROVE_PLAN) in r for r in rows):
                    break
                td.key(p, b"j")
                td.settle(p, 0.3)
            td.key(p, td.KEY_ENTER)
            p.wait_screen(td.OPEN_MENU[:40])
            td.settle(p, 0.5)
            text = squeezed(p.screen().text())
            # The rows inside the frame, one after the other (the text
            # is broken over rows to fit).
            inside = squeezed("".join(l[2:].rstrip("|") for l in p.screen().lines()
                                      if l.startswith("| ")))
            self.assertIn(squeezed(td.OPEN_MENU), inside.replace("~", ""))
            self.assertNotIn(squeezed("pezate approve --dangerous " + APPROVE_PLAN), text)
            self.assertNotIn(ta.KEYS_OPEN, p.screen().text())
            at = len(p.out)
            for k in (b"a", b"G", b"a", b"x", td.KEY_ENTER):
                td.key(p, k)
            out = self.quiet(p)
            self.assertNotIn(ta.APPROVE_ASK.encode(), p.out[at:] + out)
            self.assertNotIn(ta.REASON_ASK.encode(), p.out[at:] + out)
            self.assertIsNone(ta.PASS_ASK.search(p.out[at:] + out))
            self.assertEqual(ta.state_of(APPROVE_PLAN), "awaiting_second")
        ops_before_hand_off = list(self.relay.ops())
        if folder:
            # Back to the panes first (the open plan or its Menu).
            th.back_to_main(self, p, english=True)
            got = th.write_out(self, p, dest, english=True, plan=HAND_OFF_PLAN)
            self.assertTrue(th.has(got, th.text("written", True)), got)
            self.assertIn("run.sh", os.listdir(folder))
        self.leave(p)
        ops = self.relay.ops()
        self.assertEqual(ops.count("approve"), 1, ops)
        self.assertEqual(ops.count("reject"), 1, ops)
        self.assertEqual(ops.count("show"), 1, ops)
        self.assertEqual(ops.count("hand_off"), 1 if folder else 0, ops)
        self.assertEqual([o for o in ops[len(ops_after_approve):len(ops_before_hand_off)]
                          if o not in td.READ_ONLY], [], ops)
        self.assertEqual([o for o in ops[len(ops_before_hand_off):]
                          if o not in td.READ_ONLY and o != "hand_off"], [], ops)
        self.assertEqual(ta.state_of(REJECT_PLAN), "rejected")
        bad, programs, allowed = trace_findings(trace, self.relay.path, folder, language)
        programs.discard(STRACE)
        programs.discard(PEZATE)
        print("\nsecond stage seen: %s; hand-off written: %s; programs started: %s"
              % (second, bool(folder), sorted(programs)))
        for line in bad:
            print("not allowed: %s" % line)
        for line in allowed:
            print("allowed: %s" % line)
        self.assertEqual(bad, [])
        # The language file is written only from the first page.
        lang_writes = [l for l in allowed if os.path.dirname(language) in l]
        if LANGUAGE_PAGE:
            self.assertTrue(lang_writes, allowed)
        else:
            self.assertEqual(lang_writes, [])
        if folder:
            self.assertTrue([l for l in allowed if folder in l or
                             os.path.dirname(folder) in l], allowed)
            uid = pwd.getpwnam(APPROVER).pw_uid
            for n in [folder] + [os.path.join(folder, x) for x in os.listdir(folder)]:
                self.assertEqual(os.lstat(n).st_uid, uid, n)
        elif not LANGUAGE_PAGE:
            self.assertEqual(allowed, [])
        self.assertTrue(programs <= PROGRAMS, sorted(programs))
        self.assertIn("/usr/bin/ssh-keygen", programs)
        after_home = td.tree(home)
        if LANGUAGE_PAGE:
            rel = os.path.relpath(language, home)
            got = after_home.pop(rel, None)
            self.assertIsNotNone(got, "no language file")
            self.assertEqual(stat_of(language), (0o600, pwd.getpwnam(APPROVER).pw_uid))
            with open(language, "rb") as f:
                self.assertEqual(f.read(), LANGUAGE_EN)
            # Its folder holds one name more: the folder's size (a count
            # of its entries' bytes on btrfs) may change, not its mode.
            d_rel = os.path.dirname(rel)
            if d_rel in after_home and d_rel in before_home:
                self.assertEqual(after_home.pop(d_rel)[0], before_home.pop(d_rel)[0])
        self.assertEqual(after_home, before_home)
        self.assertEqual(td.tree("/etc/pezate"), before_etc)
        if not LANGUAGE_PAGE:
            self.assertEqual(os.path.lexists(language), had_language)
            self.assertEqual(td.tree(os.path.dirname(language)), language_before)


# The source of the texts, in a checkout (not in the VM's copy of ci/).
SOURCE = ta.SOURCE


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class GateTexts(unittest.TestCase):
    """In a checkout, without a VM: the lists above are those of the
    source and the manual page."""

    def read(self, *path):
        with open(os.path.join(SOURCE, "..", *path), encoding="utf-8") as f:
            return f.read()

    def test_the_commands_are_those_of_the_synopsis(self):
        page = self.read("man", "pezate.1")
        synopsis = page.split(".SH SYNOPSIS", 1)[1].split(".SH ", 1)[0]
        named = set(re.findall(r"^\.B pezate ([a-z][a-z\\-]*)", synopsis, re.M))
        named = {n.replace("\\-", "-") for n in named}
        self.assertEqual(named, set(COMMANDS))

    def test_the_second_stage_line_is_that_of_the_source(self):
        src = self.read("crates", "pezate-cli", "src", "dashboard.rs")
        self.assertIn('"    pezate approve --dangerous {id}"', src)
        self.assertIn(td.OPEN_SECOND[:60], re.sub(r'"\s*\n\s*"', "", src))
        self.assertIn('"' + td.OPEN_MENU + '"', src)
        self.assertIn('"' + td.OPEN_KEYS + '"', src)

    def test_a_trace_with_a_write_is_found(self):
        tdir = tempfile.mkdtemp(prefix="pezate-gate-unit-")
        self.addCleanup(shutil.rmtree, tdir, True)
        path = os.path.join(tdir, "trace")
        with open(path, "w", encoding="ascii") as f:
            f.write('10 execve("/usr/bin/ssh-keygen", ["ssh-keygen"], 0x0 /* 3 vars */) = 0\n'
                    '10 openat(AT_FDCWD, "/dev/tty", O_RDWR|O_CLOEXEC) = 3\n'
                    '10 openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 4\n'
                    '11 openat(AT_FDCWD, "/home/x/.config/pezate/language.new", '
                    'O_WRONLY|O_CREAT|O_EXCL, 0600) = 5\n'
                    '11 openat(AT_FDCWD, "/tmp/y", O_WRONLY|O_CREAT, 0600) = -1 EACCES '
                    '(Permission denied)\n'
                    '11 renameat2(AT_FDCWD, "a", AT_FDCWD, "b", 0) = 0\n'
                    '11 mkdir("/tmp/z", 0700) = -1 EEXIST (File exists)\n'
                    '12 connect(6, {sa_family=AF_UNIX, sun_path="/run/nscd/socket"}, 20) = -1 '
                    'ENOENT (No such file or directory)\n'
                    '12 connect(6, {sa_family=AF_UNIX, sun_path="/run/other.sock"}, 20) = 0\n'
                    '12 connect(6, {sa_family=AF_UNIX, sun_path="/r/relay.sock"}, 20) = 0\n')
        bad, programs, allowed = trace_findings(path, "/r/relay.sock")
        self.assertEqual(programs, {"/usr/bin/ssh-keygen"})
        self.assertEqual(len(bad), 3, bad)
        self.assertIn("language.new", bad[0])
        self.assertIn("renameat2", bad[1])
        self.assertIn("/run/other.sock", bad[2])
        self.assertEqual(allowed, [])

    def test_a_trace_allows_only_the_hand_off_folder(self):
        tdir = tempfile.mkdtemp(prefix="pezate-gate-unit-")
        self.addCleanup(shutil.rmtree, tdir, True)
        path = os.path.join(tdir, "trace")
        d_ = "/var/tmp/pezate-ho-x/dest"
        f_ = d_ + "/pp-20261122-0004"
        with open(path, "w", encoding="ascii") as f:
            f.write('10 mkdirat(3<%s>, "pp-20261122-0004", 0700) = 0\n' % d_
                    + '10 openat(5<%s>, "run.sh", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|'
                      'O_CLOEXEC, 0600) = 6<%s/run.sh>\n' % (f_, f_)
                    + '10 fchmod(6<%s/run.sh>, 0600) = 0\n' % f_
                    + '10 fchmod(7</etc/pezate/pezate.toml>, 0644) = 0\n'
                    + '10 mkdirat(3<%s>, "other", 0700) = 0\n' % d_
                    + '10 openat(AT_FDCWD</home/x>, "/var/lib/pezate/x", O_WRONLY|O_CREAT, '
                      '0600) = 8</var/lib/pezate/x>\n'
                    + '11 connect(6<socket:[1]>, {sa_family=AF_INET, sin_port=htons(443), '
                      'sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network is '
                      'unreachable)\n'
                    + '11 connect(6<socket:[2]>, {sa_family=AF_INET6, sin6_port=htons(53)}, '
                      '28) = 0\n')
        with open(path, "a", encoding="ascii") as f:
            f.write('12 openat(5</home/x/.config/pezate>, "language.new", O_WRONLY|O_CREAT|'
                    'O_EXCL, 0600) = 6</home/x/.config/pezate/language.new>\n'
                    '12 renameat2(5</home/x/.config/pezate>, "language.new", '
                    '5</home/x/.config/pezate>, "language", RENAME_NOREPLACE) = 0\n')
        bad, _, allowed = trace_findings(path, "/r/relay.sock", f_, "/home/x/.config/pezate/"
                                         "language")
        self.assertEqual(len(allowed), 5, allowed)
        self.assertEqual(len(bad), 5, bad)
        self.assertIn("/etc/pezate", bad[0])
        self.assertIn('"other"', bad[1])
        self.assertIn("/var/lib/pezate", bad[2])
        self.assertIn("AF_INET,", bad[3])
        self.assertIn("AF_INET6", bad[4])

    def test_squeezed_joins_a_wrapped_line(self):
        self.assertEqual(squeezed("approve with:\n  pezate approve pp-1"),
                         squeezed("approve with: pezate approve pp-1"))


if __name__ == "__main__":
    unittest.main()
