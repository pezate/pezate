# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the first approval and the rejection of a plan
from `pezate dashboard` (crate pezate-cli, dashboard_approve.rs and
dashboard_decider.rs), on a pseudo-terminal (tui_drive.py).

Unlike test_dashboard.py these cases send decisions: one approves a
plan (it is signed with the approval key, the passphrase typed when
ssh-keygen asks for it) and one rejects another. They run only inside a
disposable test VM prepared as below, never on a real server or a
workstation. Without PEZATE_DASHBOARD and PEZATE_DASHBOARD_APPROVE_PLAN
every case is skipped.

The screen's requests go through the relay of test_dashboard.py
(--socket <relay>), which passes each connection on to the executor's
admin socket and records the op of each request. For the case of a
plan that changes while it is read, the relay gives the screen a new
plan_hash for that plan in each `status` answer: no second plan is
submitted for it, and the executor is never changed.

What the runner does before the run, inside the VM, as root:

1. Install the pezate package under test and finish the first-time
   setup, as the scenarios do (lib/guest.sh prepare). The synthetic
   repository synthetic-two-update (scenario-synth-a and
   scenario-synth-b, 1.0 installed, 1.1 offered) and the case's notice
   give two packages to plan for. Stop the fetch timer, so that no
   collector or planner run comes in between (as k28 and k62 do).
2. Make the approving user (PEZATE_DASHBOARD_APPROVER, for example
   pzt-approver): a member of pezate-admin, with the default approval
   key ~/.config/pezate/approval_ed25519 below its home in /etc/passwd
   (the dashboard approves with the default key only), made with a
   passphrase made up for the test (pezate refuses a key without one),
   and its .pub in /etc/pezate/signers.d. Write the passphrase to the
   first line of a file only root reads (PEZATE_DASHBOARD_PASS_FILE),
   so it is on no command line. Without PEZATE_DASHBOARD_APPROVER the
   cases run as root, with root's default approval key.
3. Submit two plans from recorded answers (synthetic, as
   lib/plan_superseded_guest.sh sup_submit does: the planner writes the
   request, the answer template is filled in, the planner runs again):
   PEZATE_DASHBOARD_APPROVE_PLAN for scenario-synth-a only and
   PEZATE_DASHBOARD_REJECT_PLAN for scenario-synth-b only, so that
   neither replaces the other. The answer of the first carries an
   explanation of at least 30 lines, so that its screen of `pezate
   approve` does not fit one window of an 80x24 terminal (20 rows):
   the cases on keys before the end need a plan longer than one window.
   The answers ask for no dangerous step (but see step 4).
4. Pause the executor (as lib/pause_guest.sh does), so that the
   approved plan waits and its state can be read: `approved`
   (PEZATE_DASHBOARD_APPROVED_STATES, comma-separated, to change it).
   On the scenario images the synthetic repository has no verified
   official list, so the executor marks the upgrade (custom_package)
   and the approved plan waits for its second stage: there, set
   PEZATE_DASHBOARD_APPROVED_STATES=awaiting_second (pezate show
   <plan> --json lists the step in second_stage). Run test_dashboard.py,
   if at all, before this pause: it expects an executor that runs.
5. For the case in Japanese: a second member of pezate-admin
   (PEZATE_DASHBOARD_JA_USER) who finished the first-time setup in
   Japanese, so that ~/.config/pezate/language below its home says ja.
   Copy crates/pezate-i18n/ja.txt next to this file for the run and
   name it in PEZATE_DASHBOARD_JA_TABLE (no translated text is written
   in ci/), and remove it after. When that user also has an approval
   key as in step 2, the lines under the plan are checked in Japanese
   too; the case never approves or rejects anything.
6. Optional: PEZATE_DASHBOARD_ADVISORY_MARK=<text>: a synthetic mark put
   in the free text of the advisory the plan was made from (the title
   of the notice in the collector's input). The text of an advisory
   never reaches the approval screen: the mark must not be anywhere in
   what the screen writes while the plan is read to its end.
   Optional: PEZATE_DASHBOARD_AUDIT=<folder> (the executor's audit log
   folder): the approval case then also counts approval_issued.
7. Run, as root: python3 -I -m unittest discover -s ci/tui -p
   test_dashboard_approve.py (the classes run in the order of their
   names: Reading, which only reads, before Sending). The approve and
   reject plans are used up by the run: submit new ones before a run
   again.

PEZATE_DASHBOARD_X_REOPENS=0: for a build in which `x`, after the line
that says the plan changed, still asks for the reason (before that
line also told to open the plan again): the case then checks that the
reason is asked and answers with an empty line, so nothing is sent.
The default, 1, expects the line that says to open the plan again.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_approve.py
"""

import json
import os
import pwd
import re
import time
import unittest

import test_dashboard as td
import tui_drive as d

PEZATE = td.PEZATE
APPROVE_PLAN = os.environ.get("PEZATE_DASHBOARD_APPROVE_PLAN", "")
REJECT_PLAN = os.environ.get("PEZATE_DASHBOARD_REJECT_PLAN", "")
APPROVER = os.environ.get("PEZATE_DASHBOARD_APPROVER", "")
PASS_FILE = os.environ.get("PEZATE_DASHBOARD_PASS_FILE", "")
JA_USER = os.environ.get("PEZATE_DASHBOARD_JA_USER", "")
JA_TABLE = os.environ.get("PEZATE_DASHBOARD_JA_TABLE", "")
APPROVED_STATES = tuple(s for s in os.environ.get(
    "PEZATE_DASHBOARD_APPROVED_STATES", "approved").split(",") if s)
X_REOPENS = os.environ.get("PEZATE_DASHBOARD_X_REOPENS", "1") != "0"
ADVISORY_MARK = os.environ.get("PEZATE_DASHBOARD_ADVISORY_MARK", "")

# The texts of the flow (dashboard_approve.rs), in English. The key
# of each in the translation tables, for the case in Japanese.
READ_TO_END = "Read to the end to approve."
KEYS_READ = "a Approve  x Reject  q Back"
CHANGED = "This plan changed while you were reading it. Open it again to approve."
BACK = "Press Enter to go back to the dashboard."
APPROVE_ASK = "Approve this procedure? [y/N] "
NOT_APPROVED = "not approved"
REASON_ASK = "Why are you rejecting this plan?"
REJECT_ASK = "Reject this plan? [y/N] "
NOT_REJECTED = "not rejected"
REJECTED = "Rejected."
REASON_EMPTY = "A reason is needed to reject a plan."
KEYS_OPEN = "a Read to approve  x Reject  q Back  ? Help"
EV_APPROVED = "approved on this screen"
EV_REJECTED = "rejected on this screen"
# The result line of `pezate approve` (stage 1 with no second stage,
# or with one).
APPROVED = re.compile(rb"Approved\.|Approved \(stage 1\)\.")
# The lines to confirm on, before the question (screen.rs
# confirm_lines): their labels, in order.
CONFIRM_LABELS = (b"Plan: ", b"Packages: ", b"plan_hash ", b" approval_id ",
                  b"Stage: 1", b"Signing key: ", b"Key fingerprint: ")
# A passphrase question of ssh-keygen(1), as lib/sign_tty.py sees it.
PASS_ASK = re.compile(rb"(?i)passphrase[^\r\n]*: ?\Z")
JA_KEYS = {
    "read_to_end": "dash.read_to_end",
    "keys_read": "dash.keys_read",
    "reason_ask": "dash.reason_ask",
    "reject_ask": "dash.reject_ask",
    "not_rejected": "dash.not_rejected",
    "back": "dash.back",
    "keys_main": "dash.keys_main",
    "waiting": "dash.t_waiting",
    "open_keys": "dash.open_keys",
    "keys_open": "dash.keys_open",
}
# The same texts in English, as the checks below use them.
EN = {
    "keys_main": td.KEYS_MAIN,
    "waiting": "Waiting for approval (",
    "open_keys": td.OPEN_KEYS,
    "keys_open": KEYS_OPEN,
}
# A hash no plan of the run has, for the plan that changes.
OTHER_HASH = "sha256:" + "fedcba9876543210" * 4
REASON = "synthetic test reason: rejected from the dashboard"
WAIT_QUIET = 3.0


def can_run():
    return td.can_run() and bool(APPROVE_PLAN)


def user_argv(user, *rest):
    """<rest> run as <user> (uid, gid and its groups, pezate-admin among
    them), or as it is without a user."""
    if not user:
        return list(rest)
    pw = pwd.getpwnam(user)
    return ["/usr/bin/setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid,
            "--init-groups", *rest]


def user_env(user, english=True):
    """The environment of <user>. English is chosen explicitly (LC_ALL=C
    comes before the person's language file), so the English texts
    checked here are the same whatever the person chose; english=False
    leaves the choice to the language file."""
    if not user:
        return {"LC_ALL": "C"} if english else None
    env = {"HOME": pwd.getpwnam(user).pw_dir}
    if english:
        env["LC_ALL"] = "C"
    return env


def has_key(user):
    home = pwd.getpwnam(user).pw_dir if user else os.path.expanduser("~root")
    return os.path.isfile(os.path.join(home, ".config/pezate/approval_ed25519"))


def read_table(path):
    """{key: text} of a table in the format of crates/pezate-i18n: one
    "key = text" per line, lines that start with # are comments."""
    with open(path, "rb") as f:
        data = f.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("the language table is too large")
    table = {}
    for line in data.decode("utf-8").split("\n"):
        if " = " in line and not line.startswith("#"):
            k, v = line.split(" = ", 1)
            table[k] = v
    return table


def fixed_part(text):
    """The part of a text of the table before its first {name}: what
    the screen shows whatever the values are."""
    return text.split("{", 1)[0].rstrip()


def passphrase():
    with open(PASS_FILE, "rb") as f:
        return f.readline().rstrip(b"\r\n")


def state_of(plan_id):
    r = td.cli("status", "--json")
    for p in json.loads(r.stdout).get("plans") or []:
        if p.get("plan_id") == plan_id:
            return p.get("state")
    return None


def changed_hash(plan_id):
    """A rewrite for the relay: the executor's real answers, the plan
    <plan_id> given OTHER_HASH in each `status` (as if it had been
    issued again under the same id)."""
    def rewrite(op, obj):
        r = obj.get("result") if obj.get("ok") else None
        if op == "status" and isinstance(r, dict):
            for p in r.get("plans") or []:
                if isinstance(p, dict) and p.get("plan_id") == plan_id:
                    p["plan_hash"] = OTHER_HASH
        return obj
    return rewrite


class Base(unittest.TestCase):

    def setUp(self):
        self.relay = td.Relay(td.ADMIN)
        self.addCleanup(self.relay.close)

    def start(self, user=APPROVER, limit=120.0, english=True):
        argv = user_argv(user, PEZATE, "dashboard", "--socket", self.relay.path,
                         "--interval", "2")
        p = d.Pty(argv, 80, 24, env=user_env(user, english), limit=limit)
        p.start()
        self.addCleanup(p.close)
        return p

    def wait_re(self, p, pattern, start):
        while not pattern.search(p.out[start:]):
            p._pump(0.02)
            p._check_time("%r in the output" % pattern.pattern)

    def quiet(self, p, secs=WAIT_QUIET):
        """What the screen writes in the next <secs> seconds."""
        mark = len(p.out)
        td.settle(p, secs)
        return p.out[mark:]

    def open_plan(self, p, plan_id, t=EN):
        """From the panes: choose <plan_id> in the Waiting for approval
        pane and open it (Enter). <t>: the texts of the language shown."""
        p.wait_screen(t["keys_main"])
        td.settle(p, 1.0)
        for _ in range(12):
            _, rows = td.pane(td.panes(p.screen().lines())[0], t["waiting"])
            if any(("> " + plan_id) in r for r in rows):
                break
            td.key(p, b"j")
            td.settle(p, 0.3)
        else:
            self.fail("%s is not in the Waiting for approval pane" % plan_id)
        td.key(p, td.KEY_ENTER)
        # The screen offers approvals: the open plan points to a and x,
        # not to a line to type.
        p.wait_screen(t["open_keys"])
        # The page is drawn top down: let its last line (the keys) be
        # drawn too before it is read.
        td.settle(p, 0.5)
        self.assertNotIn("pezate approve " + plan_id, p.screen().text())

    def bottom(self, p):
        return p.screen().lines()[-1]

    def read_plan(self, p, plan_id, read_to_end=READ_TO_END, t=EN):
        """In the open plan: `a`, then the first window of the plan with
        the line that says to read to the end."""
        self.open_plan(p, plan_id, t)
        self.assertIn(t["keys_open"], self.bottom(p))
        needle = read_to_end.encode("utf-8")
        seen = p.out.count(needle)
        td.key(p, b"a")
        p.wait_output(needle, seen + 1)
        td.settle(p, 0.5)
        if read_to_end not in self.bottom(p):
            self.fail("the plan's screen fits one window: give its answer an "
                      "explanation of at least 30 lines (runner step 3)")

    def assert_nothing_sent(self, out=b""):
        ops = self.relay.ops()
        self.assertNotIn("approve", ops)
        self.assertNotIn("reject", ops)
        self.assertNotIn(APPROVE_ASK.encode(), out)
        self.assertIsNone(PASS_ASK.search(out))

    def leave(self, p, keys_main=td.KEYS_MAIN):
        """Back to the panes and out; the terminal is given back."""
        while keys_main not in p.screen().text():
            td.key(p, b"q")
            td.settle(p, 0.5)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD or PEZATE_DASHBOARD_APPROVE_PLAN not set")
class Reading(Base):
    """Cases that send nothing: each ends with the approve plan still
    pending. Each needs runner steps 1 to 3."""

    def tearDown(self):
        self.assertEqual(state_of(APPROVE_PLAN), "pending")

    def test_before_the_end_a_and_enter_do_nothing(self):
        p = self.start()
        mark = len(p.out)
        self.read_plan(p, APPROVE_PLAN)
        for k in (b"a", td.KEY_ENTER, b"a"):
            td.key(p, k)
        out = self.quiet(p)
        self.assertIn(READ_TO_END, self.bottom(p))
        self.assertNotIn(KEYS_READ, self.bottom(p))
        self.assert_nothing_sent(p.out[mark:] + out)
        # One line down keeps it before the end too.
        td.key(p, b"j")
        td.settle(p, 0.5)
        self.assertIn(READ_TO_END, self.bottom(p))
        # `show` was sent once, for `a` in the open plan.
        self.assertEqual(self.relay.ops().count("show"), 1)
        self.leave(p)
        self.assert_nothing_sent(p.out[mark:])

    def test_typed_ahead_g_a_y_in_one_burst_signs_nothing(self):
        p = self.start()
        mark = len(p.out)
        for burst in (b"Gay\r", b"G a y\r"):
            self.read_plan(p, APPROVE_PLAN)
            # One write: the keys arrive together, before the end is drawn.
            p.write(burst)
            out = self.quiet(p)
            # G went to the end; what came with it was dropped.
            self.assertIn(KEYS_READ, self.bottom(p), burst)
            self.assert_nothing_sent(out)
            td.key(p, b"q")
            p.wait_screen(td.KEYS_MAIN)
        self.leave(p)
        self.assert_nothing_sent(p.out[mark:])

    def test_the_advisory_text_is_not_on_the_approval_screen(self):
        if not ADVISORY_MARK:
            self.skipTest("PEZATE_DASHBOARD_ADVISORY_MARK not set")
        p = self.start()
        mark = len(p.out)
        self.read_plan(p, APPROVE_PLAN)
        # Every window of the plan, one page at a time, then the end.
        for _ in range(40):
            if KEYS_READ in self.bottom(p):
                break
            td.key(p, b"\x1b[6~")
            td.settle(p, 0.3)
        td.key(p, b"G")
        td.settle(p, 0.5)
        self.assertIn(KEYS_READ, self.bottom(p))
        self.assertNotIn(ADVISORY_MARK.encode("utf-8"), p.out[mark:])
        self.assert_nothing_sent(p.out[mark:])
        self.leave(p)

    def test_a_plan_that_changes_while_read_shows_the_line_and_stops_a(self):
        p = self.start()
        mark = len(p.out)
        self.read_plan(p, APPROVE_PLAN)
        td.key(p, b"G")
        p.wait_screen(KEYS_READ)
        # Another shell issues the plan again under a new hash (the
        # relay gives the screen that hash from now on).
        self.relay.rewrite = changed_hash(APPROVE_PLAN)
        p.wait_screen(CHANGED)
        td.settle(p, 0.5)
        td.key(p, b"a")
        td.settle(p, 1.0)
        # A page that says to open the plan again: no question.
        p.wait_screen(CHANGED)
        self.assertNotIn(KEYS_READ, self.bottom(p))
        self.assert_nothing_sent(p.out[mark:])
        td.key(p, b"q")
        p.wait_screen(td.KEYS_MAIN)
        # x after the same line.
        self.relay.rewrite = None
        self.read_plan(p, APPROVE_PLAN)
        self.relay.rewrite = changed_hash(APPROVE_PLAN)
        p.wait_screen(CHANGED)
        td.settle(p, 0.5)
        at = len(p.out)
        td.key(p, b"x")
        if X_REOPENS:
            # The line that says to open it again; no reason is asked.
            td.settle(p, 1.0)
            p.wait_screen(CHANGED)
            self.assertNotIn(KEYS_READ, self.bottom(p))
            self.assertNotIn(REASON_ASK.encode(), p.out[at:])
        else:
            # The reason is asked; an empty one sends nothing.
            p.wait_output(REASON_ASK.encode())
            td.settle(p, 0.5)
            p.write(td.KEY_ENTER)
            p.wait_output(REASON_EMPTY.encode())
            p.wait_output(BACK.encode())
            td.settle(p, 0.5)
            p.write(td.KEY_ENTER)
            p.wait_screen(td.KEYS_MAIN)
        self.relay.rewrite = None
        self.leave(p)
        self.assert_nothing_sent(p.out[mark:])

    def test_the_flow_is_in_japanese_for_who_set_up_in_japanese(self):
        if not JA_USER or not JA_TABLE:
            self.skipTest("PEZATE_DASHBOARD_JA_USER or PEZATE_DASHBOARD_JA_TABLE not set")
        table = read_table(JA_TABLE)
        ja = {name: fixed_part(table[k]) for name, k in JA_KEYS.items()}
        p = self.start(user=JA_USER, english=False)
        mark = len(p.out)
        if has_key(JA_USER):
            # The lines under the plan, before and at the end.
            self.read_plan(p, APPROVE_PLAN, read_to_end=ja["read_to_end"], t=ja)
            self.assertNotIn(READ_TO_END, self.bottom(p))
            td.key(p, b"G")
            p.wait_screen(ja["keys_read"])
            td.key(p, b"q")
            p.wait_screen(ja["keys_main"])
        # The rejection's questions, answered no: nothing is sent.
        self.open_plan(p, APPROVE_PLAN, ja)
        td.key(p, b"x")
        p.wait_output(ja["reason_ask"].encode("utf-8"))
        self.assertNotIn(REASON_ASK.encode(), p.out[mark:])
        td.settle(p, 0.5)
        p.write(REASON.encode() + td.KEY_ENTER)
        p.wait_output(ja["reject_ask"].encode("utf-8"))
        td.settle(p, 0.5)
        p.write(b"n" + td.KEY_ENTER)
        p.wait_output(ja["not_rejected"].encode("utf-8"))
        p.wait_output(ja["back"].encode("utf-8"))
        self.assertNotIn(BACK.encode(), p.out[mark:])
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(ja["keys_main"])
        self.leave(p, ja["keys_main"])
        self.assert_nothing_sent(p.out[mark:])


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD or PEZATE_DASHBOARD_APPROVE_PLAN not set")
class Sending(Base):
    """Cases that send a decision; each uses up its plan."""

    def test_read_to_the_end_a_then_y_approves(self):
        if not PASS_FILE:
            self.skipTest("PEZATE_DASHBOARD_PASS_FILE not set")
        self.assertEqual(state_of(APPROVE_PLAN), "pending")
        before = td.approvals_issued() if td.AUDIT else None
        p = self.start(limit=300.0)
        self.read_plan(p, APPROVE_PLAN)
        td.key(p, b"G")
        p.wait_screen(KEYS_READ)
        mark = len(p.out)
        td.key(p, b"a")
        # In line form: the lines to confirm on, then the question.
        p.wait_output(APPROVE_ASK.encode())
        shown = p.out[mark:]
        at = [shown.find(label) for label in CONFIRM_LABELS]
        self.assertNotIn(-1, at, shown)
        self.assertEqual(at, sorted(at), shown)
        self.assertIn(b"Plan: " + APPROVE_PLAN.encode(), shown)
        self.assertLess(shown.rfind(b"Key fingerprint: SHA256:"),
                        shown.find(APPROVE_ASK.encode()), shown)
        self.assertNotIn("approve", self.relay.ops())
        td.settle(p, 0.5)
        p.write(b"y" + td.KEY_ENTER)
        # ssh-keygen asks for the passphrase on the terminal.
        self.wait_re(p, PASS_ASK, mark)
        td.settle(p, 0.3)
        p.write(passphrase() + td.KEY_ENTER)
        self.wait_re(p, APPROVED, mark)
        p.wait_output(BACK.encode())
        self.assertNotIn(NOT_APPROVED.encode(), p.out[mark:])
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        p.wait_screen(EV_APPROVED)
        self.leave(p)
        ops = self.relay.ops()
        self.assertEqual(ops.count("approve"), 1, ops)
        self.assertEqual(ops.count("show"), 1, ops)
        self.assertNotIn("reject", ops)
        self.assertIn(state_of(APPROVE_PLAN), APPROVED_STATES)
        if before is not None:
            self.assertEqual(td.approvals_issued(), before + 1)

    def test_x_asks_a_reason_then_y_rejects(self):
        if not REJECT_PLAN:
            self.skipTest("PEZATE_DASHBOARD_REJECT_PLAN not set")
        self.assertEqual(state_of(REJECT_PLAN), "pending")
        p = self.start()
        self.open_plan(p, REJECT_PLAN)
        mark = len(p.out)
        td.key(p, b"x")
        p.wait_output(REASON_ASK.encode())
        self.assertIn(b"Plan: " + REJECT_PLAN.encode(), p.out[mark:])
        td.settle(p, 0.5)
        p.write(REASON.encode() + td.KEY_ENTER)
        p.wait_output(REJECT_ASK.encode())
        self.assertNotIn("reject", self.relay.ops())
        td.settle(p, 0.5)
        p.write(b"y" + td.KEY_ENTER)
        p.wait_output(REJECTED.encode())
        p.wait_output(BACK.encode())
        # The reason typed is not shown again (its echo is the only copy).
        self.assertEqual(p.out[mark:].count(REASON.encode()), 1)
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        p.wait_screen(EV_REJECTED)
        self.leave(p)
        ops = self.relay.ops()
        self.assertEqual(ops.count("reject"), 1, ops)
        self.assertNotIn("approve", ops)
        self.assertNotIn("show", ops)
        self.assertEqual(state_of(REJECT_PLAN), "rejected")


# The source of the texts, in a checkout (not in the VM's copy of ci/).
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):
    """In a checkout, without a VM: the texts above are the ones of the
    source, and the keys of the case in Japanese are in its table."""

    def source(self, *path):
        with open(os.path.join(SOURCE, *path), encoding="utf-8") as f:
            return f.read()

    def test_the_english_texts_are_those_of_the_source(self):
        src = self.source("pezate-cli", "src", "dashboard_approve.rs")
        flat = re.sub(r'"\s*\n\s*"', "", src)
        for text in (READ_TO_END, KEYS_READ, CHANGED, BACK, NOT_APPROVED, REASON_ASK,
                     REJECT_ASK.replace(" [y/N] ", ""), NOT_REJECTED, REJECTED,
                     REASON_EMPTY, KEYS_OPEN, EV_APPROVED, EV_REJECTED,
                     APPROVE_ASK.replace(" [y/N] ", "")):
            self.assertIn('"' + text, flat)

    def test_the_japanese_table_has_the_keys(self):
        path = os.path.join(SOURCE, "pezate-i18n", "ja.txt")
        table = read_table(path)
        for k in JA_KEYS.values():
            self.assertIn(k, table)
            self.assertTrue(fixed_part(table[k]))

    def test_the_relay_gives_the_plan_another_hash_in_status_only(self):
        rewrite = changed_hash("pp-1")
        obj = {"ok": True, "result": {"plans": [{"plan_id": "pp-1", "plan_hash": "h"},
                                                 {"plan_id": "pp-2", "plan_hash": "h"}]}}
        got = rewrite("status", json.loads(json.dumps(obj)))["result"]["plans"]
        self.assertEqual([p["plan_hash"] for p in got], [OTHER_HASH, "h"])
        self.assertEqual(rewrite("list", json.loads(json.dumps(obj))), obj)


if __name__ == "__main__":
    unittest.main()
