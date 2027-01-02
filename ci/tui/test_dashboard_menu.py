# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the Menu of `pezate dashboard` (key m; crate
pezate-cli, dashboard_menu.rs and dashboard_decider.rs), on a
pseudo-terminal (tui_drive.py).

The Menu offers pause and resume (each after a question in line form
that only y, Y or yes answers, with what was typed before the question
dropped), check (sent at once when chosen), All plans (f chooses the
state), and the views of integrity, audit and audit --planner. It
calls the functions of the command line, so each case compares what
the Menu did with what the command does on the same server: the
requests (through the relay of test_dashboard.py), the executor's audit
lines and the texts.

Unlike test_dashboard.py these cases change the executor's state: they
pause and resume it and start one check. They run only inside a
disposable test VM, as root, never on a real server or a workstation.
Without PEZATE_DASHBOARD every case but those of Texts is skipped.

What the runner does before the run, inside the VM, as root:
1. Install the pezate package under test and finish the first-time
   setup, as the scenarios do (lib/guest.sh prepare), then submit at
   least one synthetic plan, so that a plan waits for its first
   approval (for example lib/guest.sh sup-submit of a synthetic case
   with two plans). Stop the fetch timer (still enabled), so that no
   collector or planner run comes in between. Leave the executor not
   paused.
2. Make a member of pezate-admin who is not root
   (PEZATE_MENU_USER, for example pzt-approver). Without it the cases
   as another user are skipped.
3. Optional: PEZATE_MENU_STRACE=<strace>: the planner's record as
   PEZATE_MENU_USER runs under strace and fails on any file opened
   below the planner's directory and on any program started.
4. Optional: PEZATE_MENU_CHECK_WAIT=<seconds> (at least 600): the check
   case starts one check with `pezate check` first, waits that long
   (the executor starts at most one check in 10 minutes, for everyone),
   then starts one from the Menu, and compares the two. Without it
   only the refusal (check_rate_limited) is compared.
5. Run, as root: python3 -I -m unittest discover -s ci/tui -p
   test_dashboard_menu.py (the check case is last: it leaves a check
   that was accepted less than 10 minutes before).

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_menu.py
"""

import json
import os
import pwd
import re
import subprocess
import tempfile
import time
import unittest

import test_dashboard as td
import tui_drive as d

PEZATE = td.PEZATE
USER = os.environ.get("PEZATE_MENU_USER", "")
STRACE = os.environ.get("PEZATE_MENU_STRACE", "")
CHECK_WAIT = int(os.environ.get("PEZATE_MENU_CHECK_WAIT", "0") or "0")
AUDIT_DIR = "/var/log/pezate-exec"
PLANNER_DIR = "/var/lib/pezate"

# The texts of the Menu (dashboard_menu.rs), in English.
T_MENU = "Menu"
SERVER_HEAD = "This server"
READ_IN_FULL = "Read in full"
REJECT = "Reject"
PLANNER = "Show the planner's record"
PAUSE = "Pause new plans"
DETAILS = "Details"
RESUME = "Resume"
CHECK = "Look for updates now"
ALL_PLANS = "All plans"
INTEGRITY = "Programs found by the scan"
AUDIT = "Check the audit log"
SETUP_LINE = "To change the settings, leave this screen and type: pezate setup"
KEYS_MENU = "Up/Down Choose  Enter Open  q Back  ? Help"
KEYS_LIST = "Up/Down Choose  Enter Open  f State  q Back  ? Help"
PAUSE_ABOUT = ("No approved plan starts until you resume. A plan that is already "
               "running is not stopped; if its health check fails, it is still "
               "rolled back.")
PAUSE_ASK = "Pause new plans? [y/N] "
NOT_PAUSED = "not paused"
PAUSED_BY = "Paused by {who} since {time}."
RESUME_ASK = "Resume? Approved plans can start right away. [y/N] "
CHECK_ASK = ("Look for updates now? pezate downloads the security data and scans "
             "this server in the background. [y/N] ")
NOT_STARTED = "not started"
BACK = "Press Enter to go back to the dashboard."
NOT_RESUMED_ANSWER = "not resumed"
NOT_RESUMED = "Not resumed. These plans need a person first:"
STARTED = "Started. Progress and the result appear at the top of the dashboard."
# The lines after STARTED (dashboard_words.rs CHECK_STARTED_MORE, then the
# waiting line of pezate check), in place of the lines per unit.
STARTED_MORE = "You can keep using the dashboard or close it."
RATE_LIMITED = "Not started: this runs at most once in 10 minutes. Try again later."
T_ALL_PLANS = "All plans ({n})"
FILTER_ALL = "State: all but superseded and expired (f chooses a state)"
FILTER_ONE = "State: {state} (f chooses another)"
CHECKING = "Checking..."
# An open plan waiting for its first approval, when the screen offers
# approvals (dashboard.rs OPEN_KEYS).
OPEN_KEYS = "Press a to read it in full and approve it, or x to reject it."
PLANNER_ROOT = ("Only root can read the planner's record: its files belong to the "
                "planner's user, mode 0600. This screen does not run sudo. To read "
                "it, leave this screen and type:")
# The lines the command line prints (main.rs pause_send, resume_send).
PAUSED = "Paused."
RESUMED = "Resumed."
# The states f goes through (list.rs STATE_NAMES), then all again.
STATES = ("pending", "awaiting_second", "approved", "running", "verifying", "done",
          "rejected", "expired", "invalid", "rolling_back", "rolled_back",
          "awaiting_reboot", "needs_attention", "superseded")
# The labels of the exit status of `pezate audit` (audit_label).
AUDIT_LABELS = {0: "OK", 3: "WARN incomplete", 2: "STOP broken"}
# The line of `pezate status` while paused (as lib/pause_guest.sh reads it).
PAUSED_SINCE = re.compile(r"^Paused since (\S+) by (\S+)")
# The executor's detail of a resume refused with host_blocked
# (pezated-exec server.rs), for the relay's made-up refusal.
BLOCKED_DETAIL = "not resumed: nothing can start while these remain: {parts}"
FAKE_ID = "pp-20270115-070000-1a2b3c4d"

# The keys of a page of lines (dashboard.rs).
KEYS_BACK = "q Back  Up Down PgUp PgDn Scroll  ? Help"
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")

# What the executor writes after check_requested (event_kind.rs).
CHECK_AFTER = {"check_started", "check_running", "check_unit_failed_to_start",
               "check_start_unconfirmed"}

KEY_ESC = b"\x1b"
KEY_BACKSPACE = b"\x7f"
# The inside of the page, between "| " and " |", at 80 columns.
INNER = 76
# Keys typed right after a new screen are dropped on purpose.
WAIT_QUIET = 3.0


def enter_then(p, typed):
    """Enter alone (a CR in a read of its own is the Enter key), then
    <typed> at once, before the question is asked."""
    td.settle(p, 0.5)
    p.write(td.KEY_ENTER)
    time.sleep(0.05)
    p.write(typed)


def can_run():
    return td.can_run()


def user_argv(user, *rest):
    pw = pwd.getpwnam(user)
    return ["/usr/bin/setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid,
            "--init-groups", *rest]


def run(argv, user=None):
    """<argv> (the pezate command and its arguments), as root or as
    <user> in a new process; stdout, stderr, exit status."""
    if user:
        argv = user_argv(user, *argv)
        env = dict(d.ENV, HOME=pwd.getpwnam(user).pw_dir)
    else:
        env = dict(d.ENV, HOME=tempfile.gettempdir())
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                       timeout=120)
    return r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"), r.returncode


def line_rows(out, ask):
    """The lines written in line form after the question <ask> and its
    answer, up to the line to go back."""
    text = out.decode("utf-8", "replace").replace("\r", "")
    text = text.split(ask, 1)[1].split("\n", 1)[1]
    text = text.split(BACK, 1)[0]
    return [l.rstrip() for l in text.split("\n") if l.strip()]


def status_json():
    out, _, _ = run([PEZATE, "status", "--json"])
    return json.loads(out)


def paused_since_lines():
    out, _, _ = run([PEZATE, "status"])
    return [m for m in (PAUSED_SINCE.match(l) for l in out.splitlines()) if m]


class AuditMark:
    """Where each file of the executor's audit log ended, to read the
    lines written after."""

    def __init__(self):
        self.sizes = {}
        for n in self.names():
            self.sizes[n] = os.path.getsize(os.path.join(AUDIT_DIR, n))

    @staticmethod
    def names():
        try:
            return sorted(n for n in os.listdir(AUDIT_DIR) if n.endswith(".jsonl"))
        except OSError:
            return []

    def new_lines(self):
        out = []
        for n in self.names():
            with open(os.path.join(AUDIT_DIR, n), "rb") as f:
                f.seek(self.sizes.get(n, 0))
                data = f.read()
            for raw in data.decode("utf-8", "replace").splitlines():
                if raw.strip():
                    out.append(json.loads(raw))
        return out


# Values compared between the Menu and the command (times, sequence
# numbers and hashes differ between two runs).
SAME_VALUES = ("event", "op", "code", "uid", "was_paused", "already_paused", "units",
               "running", "unit", "started", "timer")


def shape(obj, uid_too=True):
    """An audit line as compared: its event, the names of its fields
    (one level into objects), and the values of SAME_VALUES."""
    names, values = [], []
    for k, v in sorted(obj.items()):
        if isinstance(v, dict):
            for k2, v2 in sorted(v.items()):
                names.append(k + "." + k2)
                if k2 in SAME_VALUES and (uid_too or k2 != "uid"):
                    values.append((k2, json.dumps(v2, sort_keys=True)))
        else:
            names.append(k)
            if k in SAME_VALUES and (uid_too or k != "uid"):
                values.append((k, json.dumps(v, sort_keys=True)))
    return (tuple(names), tuple(values))


def shapes(lines, uid_too=True):
    return [shape(o, uid_too) for o in lines]


def inner_rows(s):
    """The inside of each row of a full-screen page between its borders."""
    out = []
    for l in s.lines()[1:-2]:
        if l.startswith("| "):
            out.append(l[2:].rstrip("|").rstrip())
    while out and not out[-1]:
        out.pop()
    return out


class Base(unittest.TestCase):

    def setUp(self):
        self.relay = td.Relay(td.ADMIN)
        self.addCleanup(self.relay.close)
        self.addCleanup(self.not_paused)

    @staticmethod
    def not_paused():
        if status_json().get("paused"):
            run([PEZATE, "resume"])

    def start(self, argv=None, env=None, limit=180.0):
        argv = argv or [PEZATE, "dashboard", "--socket", self.relay.path, "--interval", "2"]
        p = d.Pty(argv, 80, 24, env=env, limit=limit)
        p.start()
        self.addCleanup(p.close)
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 1.0)
        return p

    def bottom(self, p):
        return p.screen().lines()[-1]

    def quiet(self, p, secs=WAIT_QUIET):
        mark = len(p.out)
        td.settle(p, secs)
        return p.out[mark:]

    def open_menu(self, p):
        td.key(p, b"m")
        p.wait_screen(KEYS_MENU)
        td.settle(p, 0.5)
        self.assertIn(KEYS_MENU, self.bottom(p))
        return inner_rows(p.screen())

    def choose(self, p, entry):
        """In the Menu: Home, then Down until <entry> has the mark."""
        td.key(p, b"g")
        for _ in range(20):
            td.settle(p, 0.3)
            if ("> " + entry) in inner_rows(p.screen()):
                return
            p.write(b"j")
        self.fail("%r is not in the Menu:\n%s" % (entry, p.screen().text()))

    def back_to_main(self, p):
        while td.KEYS_MAIN not in p.screen().text():
            td.key(p, b"q")
            td.settle(p, 0.5)

    def leave(self, p):
        self.back_to_main(p)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def answer(self, p, data, expect, seen_back):
        """Answer a question in line form with <data>: then <expect> one
        more time than before, the line to go back, Enter, the panes
        again."""
        needle = expect.encode("utf-8")
        seen = p.out.count(needle)
        p.write(data)
        p.wait_output(needle, seen + 1)
        p.wait_output(BACK.encode(), seen_back + 1)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 1.0)

    def assert_rows_are_lines(self, rows, lines, what, marks=False):
        """The lines of the command, in order, are the rows of the page
        (rows with a 2-character mark when <marks>), as far as the page
        shows them. A line longer than the page is folded over rows, so
        both sides are compared without their white space."""
        if marks:
            rows = [r[2:] for r in rows]
        page = "".join("".join(r.split()) for r in rows)
        at = 0
        checked = 0
        for l in lines:
            want = "".join(l.split())
            if not want:
                continue
            if at + len(want) > len(page):
                break
            got = page.find(want, at)
            self.assertEqual(got, at, "%s: %r is not the next row of the page\n"
                             "rows: %r\nlines: %r" % (what, l, rows, lines))
            at = got + len(want)
            checked += 1
        self.assertGreater(checked, 0, "%s: no line compared\nrows: %r\nlines: %r"
                           % (what, rows, lines))


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD not set")
class Menu(Base):

    def assert_check_lines(self, menu, cli):
        """One check_requested each, the same fields and values, then
        only the lines of how the starts went (whether a job had ended
        within the executor's short look depends on timing)."""
        what = "check\nmenu: %r\ncli: %r" % (menu, cli)
        for got in (menu, cli):
            self.assertTrue(got, what)
            self.assertEqual(got[0].get("event"), "check_requested", what)
            self.assertEqual([o.get("event") for o in got].count("check_requested"), 1, what)
            self.assertTrue({o.get("event") for o in got[1:]} <= CHECK_AFTER, what)
        self.assertEqual(shape(menu[0]), shape(cli[0]), what)

    def test_1_the_key_line_and_the_menu_opens_lists_and_closes(self):
        p = self.start()
        self.assertEqual(self.bottom(p).split("  updated")[0].strip(), td.KEYS_MAIN)
        self.assertNotIn("r Refresh", self.bottom(p))
        waiting = td.waiting_ids(td.ADMIN)
        rows = self.open_menu(p)
        head = re.match(r"^Plan (\S+)   (\S+)$", rows[0])
        self.assertIsNotNone(head, rows)
        self.assertIn(head.group(1), waiting)
        self.assertEqual(head.group(2), "pending")
        entries = [
            "> " + READ_IN_FULL, "  " + REJECT, "  " + PLANNER, SERVER_HEAD,
            "  " + DETAILS, "  " + PAUSE, "  " + CHECK, "  " + ALL_PLANS,
            "  " + INTEGRITY, "  " + AUDIT, "", SETUP_LINE]
        self.assertEqual(rows[1:1 + len(entries)], entries)
        # Under it, the line with the chosen entry's command, then its
        # description (dashboard_menu.rs about_line).
        self.assertTrue(rows[1 + len(entries)].startswith("---"), rows)
        self.assertTrue(rows[1 + len(entries)].endswith(" pezate show <id> ---"), rows)
        self.assertIn(T_MENU, p.screen().lines()[0])
        # Down, End, Up, Home move the mark only.
        td.key(p, b"G")
        td.settle(p, 0.5)
        self.assertIn("> " + AUDIT, inner_rows(p.screen()))
        td.key(p, b"k")
        td.settle(p, 0.5)
        self.assertIn("> " + INTEGRITY, inner_rows(p.screen()))
        for close in (KEY_ESC, b"q", KEY_BACKSPACE):
            if T_MENU not in p.screen().lines()[0]:
                self.open_menu(p)
            td.key(p, close)
            p.wait_screen(td.KEYS_MAIN)
            td.settle(p, 0.5)
            self.assertNotIn(KEYS_MENU, p.screen().text())
        # `r` is not on the key line and still reads again.
        before = self.relay.ops().count("status")
        td.key(p, b"r")
        td.settle(p, 1.0)
        self.assertGreater(self.relay.ops().count("status"), before)
        self.leave(p)
        self.assertTrue(set(self.relay.ops()) <= td.READ_ONLY, self.relay.ops())

    def test_2_pause_and_resume_as_the_commands(self):
        self.assertFalse(status_json().get("paused"))
        p = self.start()
        self.open_menu(p)
        self.choose(p, PAUSE)
        # Enter, then a yes typed before the question: the yes is dropped.
        backs = p.out.count(BACK.encode())
        asks = p.out.count(PAUSE_ASK.encode())
        enter_then(p, b"y\r")
        p.wait_output(PAUSE_ASK.encode(), asks + 1)
        self.assertIn(PAUSE_ABOUT.split(";")[0].split(". ")[0].encode(), p.out)
        self.quiet(p)
        self.assertNotIn("pause", self.relay.ops())
        self.assertFalse(status_json().get("paused"))
        self.answer(p, td.KEY_ENTER, NOT_PAUSED, backs)
        self.assertNotIn("pause", self.relay.ops())

        # Then yes, typed after the question: one pause.
        mark = AuditMark()
        self.open_menu(p)
        self.choose(p, PAUSE)
        backs = p.out.count(BACK.encode())
        asks = p.out.count(PAUSE_ASK.encode())
        td.key(p, td.KEY_ENTER)
        p.wait_output(PAUSE_ASK.encode(), asks + 1)
        td.settle(p, 1.0)
        self.answer(p, b"yes\r", PAUSED, backs)
        self.assertEqual(self.relay.ops().count("pause"), 1)
        menu_pause = mark.new_lines()
        s = status_json()
        self.assertTrue(s.get("paused"), s)
        self.assertEqual(s.get("paused_by_uid"), 0)
        at = s.get("paused_at")
        self.assertTrue(at)
        self.assertEqual([m.group(2) for m in paused_since_lines()], ["root"])

        # The Menu now offers Resume, not Pause; who and when before the
        # question; a yes typed ahead is dropped.
        rows = self.open_menu(p)
        self.assertIn("  " + RESUME, [r.replace("> ", "  ") for r in rows])
        self.assertNotIn("  " + PAUSE, [r.replace("> ", "  ") for r in rows])
        self.choose(p, RESUME)
        backs = p.out.count(BACK.encode())
        asks = p.out.count(RESUME_ASK.encode())
        enter_then(p, b"Y\r")
        p.wait_output(RESUME_ASK.encode(), asks + 1)
        who = PAUSED_BY.format(who="root", time=at).encode()
        self.assertIn(who, p.out)
        self.quiet(p)
        self.assertNotIn("resume", self.relay.ops())
        self.answer(p, b"n\r", NOT_RESUMED_ANSWER, backs)
        self.assertTrue(status_json().get("paused"))

        mark = AuditMark()
        self.open_menu(p)
        self.choose(p, RESUME)
        backs = p.out.count(BACK.encode())
        asks = p.out.count(RESUME_ASK.encode())
        td.key(p, td.KEY_ENTER)
        p.wait_output(RESUME_ASK.encode(), asks + 1)
        td.settle(p, 1.0)
        self.answer(p, b"Y\r", RESUMED, backs)
        self.assertEqual(self.relay.ops().count("resume"), 1)
        menu_resume = mark.new_lines()
        self.assertFalse(status_json().get("paused"))
        self.assertEqual(paused_since_lines(), [])
        self.leave(p)
        ops = self.relay.ops()
        self.assertTrue(set(ops) <= td.READ_ONLY | {"pause", "resume"}, ops)

        # The same with the command line: the same audit lines.
        mark = AuditMark()
        out, err, code = run([PEZATE, "pause"])
        self.assertEqual((out, code), (PAUSED + "\n", 0), err)
        cli_pause = mark.new_lines()
        s = status_json()
        self.assertEqual(s.get("paused_by_uid"), 0)
        self.assertEqual([m.group(2) for m in paused_since_lines()], ["root"])
        mark = AuditMark()
        out, err, code = run([PEZATE, "resume"])
        self.assertEqual((out, code), (RESUMED + "\n", 0), err)
        cli_resume = mark.new_lines()
        self.assertTrue(menu_pause, "the Menu's pause wrote no audit line")
        self.assertTrue(menu_resume, "the Menu's resume wrote no audit line")
        self.assertEqual(shapes(menu_pause), shapes(cli_pause),
                         "pause\nmenu: %r\ncli: %r" % (menu_pause, cli_pause))
        self.assertEqual(shapes(menu_resume), shapes(cli_resume),
                         "resume\nmenu: %r\ncli: %r" % (menu_resume, cli_resume))

    def test_3_a_resume_refused_for_plans_that_hold_the_host_lists_them(self):
        # The relay gives the screen a refusal with host_blocked in place
        # of the executor's answer (the executor itself resumes).
        waiting = td.waiting_ids(td.ADMIN)
        self.assertTrue(waiting)
        real = waiting[0]
        parts = [real + " awaiting_reboot synthetic_reason",
                 FAKE_ID + " needs_attention synthetic_reason (class B)"]
        detail = BLOCKED_DETAIL.format(parts="; ".join(parts))

        def rewrite(op, obj):
            if op == "resume":
                return {"v": 1, "ok": False,
                        "error": {"code": "host_blocked", "detail": detail}}
            return obj
        run([PEZATE, "pause"])
        self.assertTrue(status_json().get("paused"))
        self.relay.rewrite = rewrite
        p = self.start()
        self.open_menu(p)
        self.choose(p, RESUME)
        backs = p.out.count(BACK.encode())
        asks = p.out.count(RESUME_ASK.encode())
        td.key(p, td.KEY_ENTER)
        p.wait_output(RESUME_ASK.encode(), asks + 1)
        td.settle(p, 1.0)
        p.write(b"y\r")
        p.wait_output(NOT_RESUMED.encode())
        for part in parts:
            p.wait_output(("  " + part).encode())
        p.wait_output(BACK.encode(), backs + 1)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(NOT_RESUMED)
        td.settle(p, 1.0)
        s = p.screen()
        self.assertIn(RESUME, s.lines()[0])
        rows = inner_rows(s)
        self.assertEqual(rows[0], NOT_RESUMED)
        self.assertIn("> " + parts[0], rows)
        self.assertIn("  " + parts[1], rows)
        self.assertIn(KEYS_MENU, self.bottom(p))
        # Only the listed plan this server has can be opened.
        td.key(p, b"j")
        td.settle(p, 0.5)
        self.assertIn("> " + parts[0], inner_rows(p.screen()))
        td.key(p, td.KEY_ENTER)
        # The screen offers approvals: the open plan points to a and x,
        # not to a line to type.
        p.wait_screen(OPEN_KEYS)
        self.assertIn("Procedure " + real, p.screen().text())
        self.assertNotIn("pezate approve " + real, p.screen().text())
        self.leave(p)
        self.assertEqual(self.relay.ops().count("resume"), 1)

    def test_4_all_plans_and_f_are_pezate_list(self):
        p = self.start()
        self.open_menu(p)
        self.choose(p, ALL_PLANS)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(FILTER_ALL)
        td.settle(p, 1.0)
        self.assertIn(KEYS_LIST, self.bottom(p))
        out, _, _ = run([PEZATE, "list", "--socket", td.ADMIN])
        lines = out.splitlines()
        s = p.screen()
        rows = inner_rows(s)
        self.assertEqual(rows[0][2:], FILTER_ALL)
        self.assert_rows_are_lines(rows[1:], lines, "list", marks=True)
        ids = {w.split(" ")[0] for w in lines}
        n = len([i for i in td.waiting_ids(td.ADMIN) if i in ids])
        listed = sum(1 for l in lines if l.split(" ")[0].startswith("pp-"))
        self.assertIn(T_ALL_PLANS.format(n=listed), s.lines()[0])
        self.assertGreaterEqual(listed, n)
        for state in STATES:
            td.key(p, b"f")
            want = FILTER_ONE.format(state=state)
            p.wait_screen(want)
            td.settle(p, 0.5)
            out, _, _ = run([PEZATE, "list", "--state", state, "--socket", td.ADMIN])
            lines = out.splitlines()
            rows = inner_rows(p.screen())
            self.assertEqual(rows[0][2:], want)
            if lines:
                self.assert_rows_are_lines(rows[1:], lines, "list --state " + state,
                                           marks=True)
            listed = sum(1 for l in lines if l.split(" ")[0].startswith("pp-"))
            self.assertIn(T_ALL_PLANS.format(n=listed), p.screen().lines()[0], state)
        td.key(p, b"f")
        p.wait_screen(FILTER_ALL)
        # q goes back to the Menu.
        td.key(p, b"q")
        p.wait_screen(KEYS_MENU)
        td.settle(p, 0.5)
        self.assertIn(T_MENU, p.screen().lines()[0])
        # Enter opens the plan with the mark.
        self.choose(p, ALL_PLANS)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(FILTER_ALL)
        td.settle(p, 0.5)
        chosen = [r for r in inner_rows(p.screen()) if r.startswith("> ")]
        self.assertTrue(chosen, p.screen().text())
        plan_id = chosen[0][2:].split(" ")[0]
        td.key(p, td.KEY_ENTER)
        p.wait_screen("Plan " + plan_id)
        self.leave(p)
        self.assertTrue(set(self.relay.ops()) <= td.READ_ONLY, self.relay.ops())

    def test_5_integrity_and_audit_are_the_commands_text(self):
        p = self.start()
        self.open_menu(p)
        self.choose(p, INTEGRITY)
        before = list(self.relay.ops())
        td.key(p, td.KEY_ENTER)
        p.wait_screen(KEYS_BACK)
        td.settle(p, 1.0)
        self.assertIn(INTEGRITY, p.screen().lines()[0])
        out, err, code = run([PEZATE, "integrity"])
        if code != 0:
            # No scan yet: the page is the command's error.
            out = err[len("pezate: "):] if err.startswith("pezate: ") else err
        self.assert_rows_are_lines(inner_rows(p.screen()), out.splitlines(), "integrity")
        self.assertEqual(self.relay.ops()[len(before):].count("check"), 0)
        td.key(p, b"q")
        p.wait_screen(KEYS_MENU)
        n_status = self.relay.ops().count("status")
        # Through the relay, as `pezate audit --socket <relay>`: the
        # answer's sender is then the relay, not the executor's user, and
        # the check says so the same way on both.
        self.assert_audit_page(p, ["--socket", self.relay.path])
        self.assertGreaterEqual(self.relay.ops().count("status"), n_status + 1)
        self.leave(p)
        ops = self.relay.ops()
        self.assertTrue(set(ops) <= td.READ_ONLY, ops)

    def test_5b_audit_on_the_executors_socket_is_pezate_audit(self):
        p = self.start(argv=[PEZATE, "dashboard", "--interval", "2"])
        self.open_menu(p)
        self.assert_audit_page(p, [])
        self.leave(p)

    def assert_audit_page(self, p, socket_args):
        self.choose(p, AUDIT)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(KEYS_BACK)
        deadline = time.monotonic() + 60
        while CHECKING in p.screen().text() and time.monotonic() < deadline:
            td.settle(p, 0.5)
        td.settle(p, 1.0)
        out, err, code = run([PEZATE, "audit", *socket_args])
        rows = inner_rows(p.screen())
        self.assertIn(AUDIT, p.screen().lines()[0])
        self.assertEqual(rows[0], AUDIT_LABELS.get(code, "STOP"),
                         "%r\nrows: %r\ncommand: %r" % ((code, err), rows, out))
        self.assert_rows_are_lines(rows[1:], out.splitlines(), "audit")
        td.key(p, b"q")
        p.wait_screen(KEYS_MENU)

    def test_6_the_planners_record_as_root_is_the_command(self):
        p = self.start()
        rows = self.open_menu(p)
        plan_id = re.match(r"^Plan (\S+)", rows[0]).group(1)
        self.choose(p, PLANNER)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(KEYS_BACK)
        td.settle(p, 1.0)
        out, err, code = run([PEZATE, "audit", "--planner", plan_id])
        rows = inner_rows(p.screen())
        self.assertIn(PLANNER, p.screen().lines()[0])
        self.assertEqual(rows[0], AUDIT_LABELS.get(code, "STOP"), (code, err))
        self.assert_rows_are_lines(rows[1:], out.splitlines(), "audit --planner")
        self.leave(p)
        self.assertTrue(set(self.relay.ops()) <= td.READ_ONLY, self.relay.ops())

    @unittest.skipUnless(USER, "PEZATE_MENU_USER not set")
    def test_7_the_planners_record_as_another_user_reads_nothing(self):
        pw = pwd.getpwnam(USER)
        trace = None
        argv = user_argv(USER, PEZATE, "dashboard", "--socket", self.relay.path,
                         "--interval", "2")
        if STRACE:
            trace = tempfile.mktemp(prefix="pezate-menu-strace-")
            self.addCleanup(lambda: os.path.exists(trace) and os.remove(trace))
            argv = [STRACE, "-f", "-qq", "-o", trace, "-s", "256",
                    "-e", "trace=%file,%process", *argv]
        p = self.start(argv=argv, env={"HOME": pw.pw_dir, "LC_ALL": "C"})
        rows = self.open_menu(p)
        plan_id = re.match(r"^Plan (\S+)", rows[0]).group(1)
        self.choose(p, PLANNER)
        td.key(p, td.KEY_ENTER)
        p.wait_screen("sudo pezate audit --planner " + plan_id)
        td.settle(p, 1.0)
        rows = inner_rows(p.screen())
        self.assertIn(PLANNER, p.screen().lines()[0])
        text = " ".join(r for r in rows if not r.startswith("    sudo "))
        self.assertTrue(" ".join(text.split()).startswith(PLANNER_ROOT), rows)
        self.assertIn("    sudo pezate audit --planner " + plan_id, rows)
        self.assertNotIn("OK", rows[0:1])
        self.leave(p)
        if trace:
            with open(trace, encoding="utf-8", errors="replace") as f:
                calls = f.read().splitlines()
            # The panes read the planner's status file (status/); its log
            # and the directory that holds it are not opened.
            opened = [c for c in calls if re.search(r'\bopen(at2?)?\(', c)
                      and re.search(r'"%s(/|")' % re.escape(PLANNER_DIR), c)
                      and not re.search(r'"%s/status/' % re.escape(PLANNER_DIR), c)]
            self.assertEqual(opened, [], "the planner's directory was opened")
            execs = [c for c in calls if "execve(" in c and "= 0" in c]
            progs = [re.search(r'execve\("([^"]+)"', c).group(1) for c in execs]
            self.assertEqual(progs[:2], ["/usr/bin/setpriv", PEZATE], progs)
            # The screen's own readers only (as test_dashboard.py allows).
            self.assertTrue({os.path.basename(x) for x in progs[2:]}
                            <= {"busctl", "systemctl"}, progs)
            self.assertFalse(any("sudo" in c for c in calls if "execve(" in c))

    def test_9_check_is_sent_once_and_the_refusal_is_the_commands(self):
        cli_started = None
        cli_out = None
        t0 = time.monotonic()
        if CHECK_WAIT:
            mark = AuditMark()
            cli_out, err, code = run([PEZATE, "check"])
            self.assertEqual(code, 0, err)
            cli_started = mark.new_lines()
        cli_refused = None
        cli_err = None
        if USER and CHECK_WAIT:
            # Refused as the check just above was started (check_rate_limited).
            mark = AuditMark()
            _, cli_err, code = run([PEZATE, "check"], user=USER)
            self.assertNotEqual(code, 0)
            cli_refused = mark.new_lines()
        if CHECK_WAIT:
            time.sleep(max(0.0, CHECK_WAIT - (time.monotonic() - t0)))
        p = self.start()
        # Enter, then a yes typed before the question: dropped; then no.
        self.open_menu(p)
        self.choose(p, CHECK)
        n = self.relay.ops().count("check")
        backs = p.out.count(BACK.encode())
        asks = p.out.count(CHECK_ASK.encode())
        enter_then(p, b"y\r")
        p.wait_output(CHECK_ASK.encode(), asks + 1)
        self.quiet(p)
        self.assertEqual(self.relay.ops().count("check"), n)
        self.answer(p, b"n\r", NOT_STARTED, backs)
        self.assertEqual(self.relay.ops().count("check"), n)
        # Then y: one check, and its lines in line form.
        self.open_menu(p)
        self.choose(p, CHECK)
        mark = AuditMark()
        backs = p.out.count(BACK.encode())
        at0 = len(p.out)
        td.key(p, td.KEY_ENTER)
        p.wait_output(CHECK_ASK.encode(), asks + 2)
        td.settle(p, 1.0)
        self.answer(p, b"y\r", BACK, backs)
        self.assertEqual(self.relay.ops().count("check"), n + 1)
        rows = line_rows(p.out[at0:], CHECK_ASK)
        if CHECK_WAIT:
            got = " ".join(rows)
            self.assertTrue(" ".join(got.split()).startswith(" ".join(STARTED.split())), rows)
            self.assertIn(" ".join(STARTED_MORE.split()), " ".join(got.split()), rows)
            wait = [l for l in cli_out.splitlines() if l.startswith("This usually takes")]
            self.assertTrue(wait and " ".join(wait[0].split()) in " ".join(got.split()), rows)
            self.assertNotIn("Asked systemd to start", got, rows)
            time.sleep(3)
            menu_started = mark.new_lines()
            self.assert_check_lines(menu_started, cli_started)
            # Chosen again at once: refused.
            self.open_menu(p)
            self.choose(p, CHECK)
            mark = AuditMark()
            backs = p.out.count(BACK.encode())
            at0 = len(p.out)
            td.key(p, td.KEY_ENTER)
            p.wait_output(CHECK_ASK.encode(), asks + 3)
            td.settle(p, 1.0)
            self.answer(p, b"y\r", BACK, backs)
            self.assertEqual(self.relay.ops().count("check"), n + 2)
            rows = line_rows(p.out[at0:], CHECK_ASK)
        self.assertEqual(" ".join(rows[0].split()), " ".join(RATE_LIMITED.split()), rows)
        self.assertTrue(rows[1].startswith("executor refused: check_rate_limited ("), rows)
        menu_refused = mark.new_lines()
        self.leave(p)
        if cli_err is not None:
            want = cli_err.splitlines()
            if want and want[0].startswith("pezate: "):
                want[0] = want[0][len("pezate: "):]
            self.assert_rows_are_lines(rows[1:], want, "check refused")
            self.assertEqual(shapes(menu_refused, uid_too=False),
                             shapes(cli_refused, uid_too=False),
                             "refused\nmenu: %r\ncli: %r" % (menu_refused, cli_refused))
            self.assertEqual([o.get("uid", (o.get("data") or {}).get("uid"))
                              for o in menu_refused], [0] * len(menu_refused))


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):
    """In a checkout, without a VM: the texts above are the ones of the
    source."""

    def source(self, *path):
        with open(os.path.join(SOURCE, *path), encoding="utf-8") as f:
            return re.sub(r'"\s*\n\s*"', "", f.read())

    def test_the_menu_texts_are_those_of_the_source(self):
        src = self.source("pezate-cli", "src", "dashboard_menu.rs")
        for text in (T_MENU, SERVER_HEAD, READ_IN_FULL, REJECT, PLANNER, PAUSE, DETAILS, RESUME,
                     CHECK, ALL_PLANS, INTEGRITY, AUDIT, SETUP_LINE, KEYS_MENU, KEYS_LIST,
                     PAUSE_ABOUT, PAUSE_ASK.replace(" [y/N] ", ""), NOT_PAUSED, PAUSED_BY,
                     RESUME_ASK.replace(" [y/N] ", ""), NOT_RESUMED_ANSWER, NOT_RESUMED,
                     CHECK_ASK.replace(" [y/N] ", ""), NOT_STARTED,
                     STARTED, RATE_LIMITED, T_ALL_PLANS, FILTER_ALL, FILTER_ONE, CHECKING,
                     PLANNER_ROOT):
            self.assertIn('"' + text + '"', src)
        for code, label in AUDIT_LABELS.items():
            self.assertIn('%d => "%s"' % (code, label), src)
        self.assertIn('format!("    sudo pezate audit --planner {}"', src)
        words = self.source("pezate-cli", "src", "dashboard_words.rs")
        self.assertIn('"' + STARTED_MORE + '"', words)
        dash = self.source("pezate-cli", "src", "dashboard.rs")
        self.assertIn('"' + OPEN_KEYS + '"', dash)

    def test_the_key_line_and_the_command_lines_are_those_of_the_source(self):
        dash = self.source("pezate-cli", "src", "dashboard.rs")
        self.assertIn('const KEYS_MAIN: &str = "%s";' % td.KEYS_MAIN, dash)
        self.assertIn('const KEYS_BACK: &str = "%s";' % KEYS_BACK, dash)
        self.assertIn("Key::Char('m') => self.open_menu()", dash)
        self.assertIn("Key::Char('q') | Key::Esc | Key::Backspace => self.screen = Screen::Main",
                      dash)
        main = self.source("pezate-cli", "src", "main.rs")
        self.assertIn('const PAUSED: &str = "%s";' % PAUSED, main)
        self.assertIn('const RESUMED: &str = "%s";' % RESUMED, main)
        lst = self.source("pezate-cli", "src", "list.rs")
        names = re.search(r"pub const STATE_NAMES: &\[&str\] = &\[(.*?)\];", lst, re.S)
        self.assertEqual(tuple(re.findall(r'"([a-z_]+)"', names.group(1))), STATES)

    def test_the_confirm_drops_typed_ahead_and_takes_y_yes(self):
        term = self.source("pezate-term", "src", "term.rs")
        body = term.split("pub fn confirm(", 1)[1].split("\n    }\n", 1)[0]
        self.assertIn("self.settle()", body)
        self.assertIn('"y" | "Y" | "yes"', body)
        menu = self.source("pezate-cli", "src", "dashboard_menu.rs")
        self.assertEqual(menu.count("lent.confirm(t(lang, PAUSE_ASK))"), 1)
        self.assertEqual(menu.count("lent.confirm(t(lang, RESUME_ASK))"), 1)
        self.assertEqual(menu.count("lent.confirm(t(lang, CHECK_ASK))"), 1)

    def test_the_audit_shape_ignores_times_and_keeps_codes(self):
        a = {"event": "paused", "ts": "1", "data": {"uid": 0, "paused_at": "x"}}
        b = {"event": "paused", "ts": "2", "data": {"uid": 0, "paused_at": "y"}}
        c = {"event": "paused", "ts": "2", "data": {"uid": 5, "paused_at": "y"}}
        self.assertEqual(shape(a), shape(b))
        self.assertNotEqual(shape(a), shape(c))
        self.assertEqual(shape(a, uid_too=False), shape(c, uid_too=False))

    def test_rows_of_a_page(self):
        class S:
            def lines(self):
                return ["+- Menu -+", "| > Pause new plans |", "| This server |",
                        "+--+", "keys"]
        self.assertEqual(inner_rows(S()), ["> Pause new plans", "This server"])


if __name__ == "__main__":
    unittest.main()
