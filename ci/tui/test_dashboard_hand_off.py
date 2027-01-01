# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of writing a stored hand-off (Depth-B, prepared for a
person to run) out as files from the Menu of `pezate dashboard`
(crate pezate-cli, dashboard_write_out.rs, dashboard_menu.rs and
dashboard_decider.rs), next to `pezate hand-off <plan_id> --out <dir>`,
on a pseudo-terminal (tui_drive.py).

The Menu offers "Plans prepared for you to run" when the last status
lists a stored hand-off; choosing one opens the Menu about it with
"Write it out as files". The write-out asks for a folder (a full path
starting with /), shows the full path of the folder it creates, asks
once more and writes only on a yes, with the functions of the command
line. So the cases compare what the Menu wrote with what the command
writes for the same plan, and check each refusal:

- test_1: the files, their names, modes, owner (the uid and gid of the
  person who runs the dashboard) and bytes are those `pezate hand-off`
  writes as the same person, and the text under the result line is the
  command's output (with the other folder's path). One hand_off request
  is sent.
- test_2: a path that does not start with /, a folder where the plan's
  name already exists (a folder or a link), the folder given as a link,
  and a folder reached through a link in a parent are each refused and
  the folder is asked for again; nothing is written anywhere, the link
  targets stay as they were, and no hand_off request is sent. Then an
  empty Enter goes back.
- test_3: no at the question writes nothing and sends nothing.
  (test_1 to test_3 leave the hand-off stored: writing it out does not
  change its state.)
- test_4: an empty Enter at the first question goes back at once.
- test_5: the dashboard run as root refuses before it asks anything.
- test_6: under the plans waiting for approval, the line with the count
  of the stored hand-offs (as status has them; none: no line).
- test_7: the Menu of a stored hand-off offers Reject; when the hand-off
  stops being stored between the question and the yes (status, made to
  say so through the relay), nothing is sent.
- test_8: Reject sends the bytes `pezate reject <plan_id> --reason <r>`
  sends (the command's request caught on a socket of the test's own),
  the executor's audit log has the reason's SHA-256 and not its text,
  the count line goes down by one, and the Menu of the rejected hand-off
  offers neither Write it out as files nor Reject.

These cases fetch the hand-off from the executor (an event in its
audit log). They run only inside a disposable test VM, as root, never
on a real server or a workstation. Without PEZATE_DASHBOARD and
PEZATE_HAND_OFF_PLAN every case but those of Texts is skipped.

What the runner does before the run, inside the VM, as root:
1. Install the pezate package under test and finish the first-time
   setup (lib/guest.sh prepare), then make the executor store one plan
   as a hand-off (for example: snapper does not let pezate-exec take a
   snapshot when the plan is submitted, as in the case
   k21-ub24-top-hand-off-write). Its plan id: PEZATE_HAND_OFF_PLAN.
   test_8 rejects it: a run in another language needs another one.
2. PEZATE_HAND_OFF_USER: a member of pezate-admin who is not root.
3. Optional: PEZATE_HAND_OFF_JA_TABLE (a copy of
   crates/pezate-i18n/ja.txt made for the run; no translated text is
   written in ci/): the person chose Japanese (their language file says
   ja), and the texts of the screen are checked in Japanese. The case as
   root stays in English (root reads no language file).
4. Run, as root: python3 -I -m unittest discover -s ci/tui -p
   test_dashboard_hand_off.py

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_hand_off.py
"""

import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest

import test_dashboard as td
import test_dashboard_approve as ta
import test_dashboard_menu as tm
import test_dashboard_signed as ts
import tui_drive as d

PEZATE = td.PEZATE
PLAN = os.environ.get("PEZATE_HAND_OFF_PLAN", "")
USER = os.environ.get("PEZATE_HAND_OFF_USER", "")
JA_TABLE = os.environ.get("PEZATE_HAND_OFF_JA_TABLE", "")
# The parent of the folders the cases make (root's, mode 0755, so that
# the person can reach the folders made for them below it).
WORK_PARENT = os.environ.get("PEZATE_HAND_OFF_WORK", "/var/tmp")

# The texts of the flow, in English (dashboard_write_out.rs,
# dashboard_menu.rs, dashboard_approve.rs, dashboard.rs), with the key
# of each in the language tables.
TEXTS = {
    "keys_main": (td.KEYS_MAIN, "dash.keys_main"),
    "keys_menu": (tm.KEYS_MENU, "dash.keys_menu"),
    "hand_offs": ("Plans prepared for you to run", "dash.menu_hand_offs"),
    "write_out": ("Write it out as files", "dash.menu_write_out"),
    "about": ("pezate does not run this plan and makes no restore point for it. This "
              "writes its steps into a new folder, for you to read and run by hand.",
              "dash.hand_off_about"),
    "ask_dir": ("Write into which folder? Give the full path of a folder that exists, is "
                "yours, and only you can write to (empty = go back):",
                "dash.hand_off_ask_dir"),
    "not_absolute": ("Give the full path, starting with /.", "dash.hand_off_not_absolute"),
    "create_ask": ("Create the folder above and write the files there?",
                   "dash.hand_off_create_ask"),
    "not_written": ("Not written.", "dash.hand_off_not_written"),
    "written": ("Written. Nothing was run. Read run.sh and each step before you run them; "
                "pezate cannot undo what they do.", "dash.hand_off_written"),
    "dest_unsafe": ("This folder cannot be used. It must exist, belong to you, not be "
                    "writable by others, and not be reached through a link. Use only "
                    "letters, digits and . _ - / in the path.", "dash.hand_off_dest_unsafe"),
    "dest_exists": ("This plan was already written there. Nothing was replaced. Choose "
                    "another folder, or remove the old one yourself.",
                    "dash.hand_off_dest_exists"),
    "as_root": ("Not available as root. Open the dashboard from your own account to write "
                "the files.", "dash.hand_off_as_root"),
    "back": (tm.BACK, "dash.back"),
    "count": ("Prepared for you to run: {n}. Press m to open them.", "dash.t_hand_offs"),
    "waiting": ("Waiting for approval ({n})", "dash.t_waiting"),
    "reject": ("Reject", "dash.menu_reject"),
    "reject_note": ("After this, pezate no longer writes this plan out. Files already written "
                    "stay where they are.", "dash.hand_off_reject_note"),
    "not_waiting": ("This plan is no longer waiting for you (now {state}). Nothing was sent.",
                    "dash.hand_off_not_waiting"),
    "reason_ask": ("Why are you rejecting this plan? Only a hash of this text goes to the "
                   "audit log; the text itself is not kept. (up to {max} bytes):",
                   "dash.reason_ask"),
    "reject_ask": ("Reject this plan?", "dash.reject_ask"),
    "rejected": ("Rejected.", "dash.rejected_done"),
}
# The reason of the rejection (test_8); made up for the test.
REASON = "synthetic test reason: hand-off rejected from the dashboard"
# The codes said after a refused folder (hand_off.rs).
DEST_UNSAFE = "hand_off_dest_unsafe"
DEST_EXISTS = "hand_off_dest_exists"
YN = " [y/N] "
# A page of the Menu (dashboard.rs).
KEYS_PAGE = "q Back  Up Down PgUp PgDn Scroll  ? Help"
TABLE = ta.read_table(JA_TABLE) if JA_TABLE else {}
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


def text(name, english=False):
    """The text <name> in the language of the run (English for root)."""
    en, key = TEXTS[name]
    return TABLE[key] if JA_TABLE and not english else en


def filled(name, english=False, **values):
    """The text <name> with its values."""
    t = text(name, english)
    for k, v in values.items():
        t = t.replace("{" + k + "}", str(v))
    return t


def has_parts(out, name, english=False):
    """Whether <out> (bytes) has every part of the text <name> around
    its values."""
    o = squash(out.decode("utf-8", "replace"))
    parts = [x for x in re.split(r"\{[a-z_]+\}", text(name, english)) if x.strip()]
    return all(squash(x) in o for x in parts)


def wait_parts(p, name, start, english=False):
    while not has_parts(p.out[start:], name, english):
        p._pump(0.05)
        p._check_time("%r in the output" % name)


def stored_count():
    """How many hand-offs `pezate status --json` lists as stored."""
    s = tm.status_json()
    return sum(1 for x in s.get("hand_offs") or [] if x.get("state") == "stored")


def hand_off_state(plan_id):
    for x in tm.status_json().get("hand_offs") or []:
        if x.get("plan_id") == plan_id:
            return x.get("state")
    return None


def pending_pane(p, english=False):
    """The rows of the pane of the plans waiting for approval, squashed
    into one string (a line folded to fit is whole again)."""
    _, rows = td.pane(td.panes(p.screen().lines())[0],
                      ta.fixed_part(text("waiting", english)))
    return squash("".join(rows))


def as_state(plan_id, state):
    """A rewrite for the relay: the executor's real answers, the
    hand-off <plan_id> in each `status` given <state>."""
    def rewrite(op, obj):
        r = obj.get("result") if obj.get("ok") else None
        if op == "status" and isinstance(r, dict):
            for x in r.get("hand_offs") or []:
                if isinstance(x, dict) and x.get("plan_id") == plan_id:
                    x["state"] = state
        return obj
    return rewrite


def caught_request(argv, env):
    """Run <argv> against a socket of the test's own, which keeps the
    bytes of the one request and answers with an error: the request, and
    the socket's path is given as the last argument."""
    import socket
    import threading
    tdir = tempfile.mkdtemp(prefix="pezate-ho-catch-")
    os.chmod(tdir, 0o755)
    path = os.path.join(tdir, "catch.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o666)
    srv.listen(1)
    got = []

    def one():
        try:
            srv.settimeout(60)
            c, _ = srv.accept()
            c.settimeout(60)
            got.append(td.Relay._read_all(c))
            c.sendall(json.dumps({"ok": False, "error": {
                "code": "test_caught", "detail": "caught by the test"}}).encode() + b"\n")
            c.close()
        except OSError:
            pass
    t = threading.Thread(target=one, daemon=True)
    t.start()
    try:
        subprocess.run(argv + [path], stdin=subprocess.DEVNULL, capture_output=True,
                       env=env, timeout=120)
        t.join(60)
    finally:
        srv.close()
        shutil.rmtree(tdir, True)
    return got[0] if got else None


def squash(t):
    """<t> without its white space: a line folded to fit loses the
    space where it broke, and Japanese lines break without spaces."""
    return "".join(t.split())


def has(out, t):
    return squash(t) in squash(out.decode("utf-8", "replace"))


def count(out, t):
    return squash(out.decode("utf-8", "replace")).count(squash(t))


def can_run():
    return td.can_run() and bool(PLAN and USER)


def owner_ids(user):
    pw = pwd.getpwnam(user)
    return pw.pw_uid, pw.pw_gid


def listing(folder):
    """{relative name: (kind, mode bits, uid, gid, bytes)} of <folder>
    (".") and of everything below it, links not followed."""
    def one(p):
        st = os.lstat(p)
        kind, data = "other", None
        if stat.S_ISDIR(st.st_mode):
            kind = "dir"
        elif stat.S_ISREG(st.st_mode):
            kind = "file"
            with open(p, "rb") as f:
                data = f.read()
        return (kind, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, data)
    out = {".": one(folder)}
    for root, dirs, files in os.walk(folder):
        for n in dirs + files:
            p = os.path.join(root, n)
            out[os.path.relpath(p, folder)] = one(p)
    return out


def snapshot(path):
    """Every name below <path> (links not followed) with its kind, mode,
    owner and content: to compare before and after."""
    out = {}
    for root, dirs, files in os.walk(path):
        for n in dirs + files:
            p = os.path.join(root, n)
            st = os.lstat(p)
            data = None
            if stat.S_ISREG(st.st_mode):
                with open(p, "rb") as f:
                    data = f.read()
            elif stat.S_ISLNK(st.st_mode):
                data = os.readlink(p).encode()
            out[os.path.relpath(p, path)] = (st.st_mode, st.st_uid, st.st_gid, data)
    return out


def make_work():
    """A new folder for the case below WORK_PARENT: root's, mode 0755."""
    w = tempfile.mkdtemp(prefix="pezate-ho-", dir=WORK_PARENT)
    os.chmod(w, 0o755)
    return w


def user_dir(path, user, mode=0o700):
    """A new folder <path> that belongs to <user>, mode <mode>."""
    os.mkdir(path)
    uid, gid = owner_ids(user)
    os.chown(path, uid, gid)
    os.chmod(path, mode)
    return path


def cli_hand_off(user, dest):
    """`pezate hand-off PLAN --out <dest>` as <user> on the executor's
    socket: stdout, stderr, exit status."""
    argv = ta.user_argv(user, PEZATE, "hand-off", PLAN, "--out", dest)
    env = dict(d.ENV, **(ta.user_env(user, english=not JA_TABLE) or {}))
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                       timeout=120)
    return r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"), r.returncode


def wait_text(p, t, start, n=1):
    """Until <t> (squashed) is in the output after <start> <n> times."""
    while count(p.out[start:], t) < n:
        p._pump(0.05)
        p._check_time("%r in the output" % t[:60])


def inner(p):
    return tm.inner_rows(p.screen())


def choose_row(case, p, entry, prefix=True):
    """In a Menu or a list: Home, then Down until the row with the mark
    starts with <entry> (holds it, without <prefix>)."""
    td.key(p, b"g")
    for _ in range(20):
        td.settle(p, 0.3)
        rows = inner(p)
        if any(r.startswith("> ") and (r[2:].startswith(entry) if prefix else entry in r)
               for r in rows):
            return
        p.write(b"j")
    case.fail("%r cannot be chosen:\n%s" % (entry, p.screen().text()))


def back_to_main(case, p, english=False):
    """q until the panes are shown; a bounded number of times (a screen
    that q does not leave fails the case instead of waiting for ever)."""
    for _ in range(12):
        if text("keys_main", english) in p.screen().text():
            return
        td.key(p, b"q")
        td.settle(p, 0.5)
        p._check_time("the panes after q")
    case.fail("q does not lead back to the panes:\n%s" % p.screen().text())


def open_hand_off_menu(case, p, english=False, plan=None):
    """From the panes: m, Plans prepared for you to run, the plan,
    Enter: the Menu about the hand-off, with Write it out as files."""
    plan = plan or PLAN
    p.wait_screen(text("keys_main", english))
    td.settle(p, 1.0)
    td.key(p, b"m")
    p.wait_screen(text("keys_menu", english))
    td.settle(p, 0.5)
    choose_row(case, p, text("hand_offs", english))
    td.key(p, td.KEY_ENTER)
    for _ in range(50):
        td.settle(p, 0.2)
        if any(plan in r for r in inner(p)) and text("keys_menu", english) in p.screen().text():
            break
    else:
        case.fail("the hand-off is not listed:\n%s" % p.screen().text())
    choose_row(case, p, plan, prefix=False)
    td.key(p, td.KEY_ENTER)
    for _ in range(50):
        td.settle(p, 0.2)
        if any(text("write_out", english) in r for r in inner(p)):
            break
    else:
        case.fail("no %r in the Menu:\n%s" % (text("write_out", english), p.screen().text()))
    choose_row(case, p, text("write_out", english))


def write_out(case, p, dest, answer=b"y", english=False, plan=None):
    """From the panes: the Menu about the hand-off, Write it out as
    files, <dest> at the question of the folder, then <answer> at the
    question to create it. What was written in line form from the first
    question to the line to go back (the Enter after it is typed)."""
    plan = plan or PLAN
    open_hand_off_menu(case, p, english, plan)
    mark = len(p.out)
    td.key(p, td.KEY_ENTER)
    wait_text(p, text("ask_dir", english), mark)
    td.settle(p, 0.5)
    p.write(dest.encode() + td.KEY_ENTER)
    folder = dest.rstrip("/") + "/" + plan
    wait_text(p, text("create_ask", english) + YN.strip(), mark)
    td.settle(p, 0.5)
    p.write(answer + td.KEY_ENTER)
    wait_text(p, text("back", english), mark)
    td.settle(p, 0.5)
    out = p.out[mark:]
    td.key(p, td.KEY_ENTER)
    p.wait_screen(text("keys_main", english))
    td.settle(p, 1.0)
    case.assertTrue(has(out, folder), out)
    return out


def lines_after(out, first, last):
    """The lines of <out> (bytes) after the line where <first> (squashed,
    maybe folded over several lines) ends, and before the first line
    after it that holds <last>."""
    rows = out.decode("utf-8", "replace").replace("\r", "").split("\n")
    seen, got, on = "", [], False
    for r in rows:
        if on:
            if squash(last) in squash(r):
                return got
            got.append(r)
            continue
        seen += squash(r)
        if squash(first) in seen:
            on = True
    return got


class Base(unittest.TestCase):

    def setUp(self):
        self.relay = td.Relay(td.ADMIN)
        self.addCleanup(self.relay.close)

    def start_as(self, user, relay=None):
        argv = ta.user_argv(user, PEZATE, "dashboard", "--socket",
                            (relay or self.relay).path, "--interval", "2")
        env = ta.user_env(user, english=not JA_TABLE or not user)
        p = d.Pty(argv, 80, 24, env=env, limit=400.0)
        p.start()
        self.addCleanup(p.close)
        return p

    def choose_row(self, p, entry, prefix=True):
        choose_row(self, p, entry, prefix)

    def leave(self, p, english=False):
        back_to_main(self, p, english)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])

    def main_within(self, p, secs):
        """Whether the panes come back within <secs>."""
        end = time.monotonic() + secs
        while time.monotonic() < end:
            if text("keys_main") in p.screen().text():
                return True
            p._pump(0.1)
        return False

    def hand_offs_sent(self):
        return self.relay.ops().count("hand_off")

    def work(self):
        w = make_work()
        self.addCleanup(shutil.rmtree, w, True)
        return w


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD, PEZATE_HAND_OFF_PLAN or _USER not set")
class HandOff(Base):
    """The cases run in the order of their names."""

    def test_1_the_menu_writes_what_pezate_hand_off_writes(self):
        w = self.work()
        cli_dest = user_dir(os.path.join(w, "cli"), USER)
        dash_dest = user_dir(os.path.join(w, "dash"), USER)
        out, err, rc = cli_hand_off(USER, cli_dest)
        self.assertEqual(rc, 0, err)
        cli_folder = os.path.join(cli_dest, PLAN)
        dash_folder = os.path.join(dash_dest, PLAN)
        p = self.start_as(USER)
        sent0 = self.hand_offs_sent()
        got = write_out(self, p, dash_dest)
        self.leave(p)
        self.assertEqual(self.hand_offs_sent() - sent0, 1, self.relay.ops())
        self.assertTrue(has(got, text("about")), got)
        self.assertTrue(has(got, text("written")), got)
        self.assertFalse(has(got, text("not_written")), got)
        # The same names, kinds, modes, owner and bytes.
        uid, gid = owner_ids(USER)
        a, b = listing(cli_folder), listing(dash_folder)
        self.assertEqual(sorted(a), sorted(b))
        for name in a:
            self.assertEqual(a[name], b[name], name)
            kind, mode, fu, fg, _ = b[name]
            self.assertEqual((fu, fg), (uid, gid), name)
            self.assertEqual(mode, 0o700 if kind == "dir" else 0o600, name)
            self.assertIn(kind, ("dir", "file"), name)
        self.assertIn("run.sh", b)
        print("\nfiles: %s" % sorted(b))
        # Under the result line: the command's output, with this folder.
        shown = lines_after(got, text("written"), text("back"))
        want = out.replace(cli_folder, dash_folder).rstrip("\n").split("\n")
        self.assertEqual([l.rstrip() for l in shown if l.strip()],
                         [l.rstrip() for l in want if l.strip()], got)
        # Nothing else was made next to the folder.
        self.assertEqual(os.listdir(dash_dest), [PLAN])
        self.assertEqual(os.listdir(cli_dest), [PLAN])

    def test_2_refused_folders_are_asked_again_and_nothing_is_written(self):
        w = self.work()
        uid, gid = owner_ids(USER)
        # The plan's name already there: a folder with a file in it.
        exists = user_dir(os.path.join(w, "exists"), USER)
        user_dir(os.path.join(exists, PLAN), USER)
        with open(os.path.join(exists, PLAN, "mine.txt"), "wb") as f:
            f.write(b"left as it was\n")
        os.chown(os.path.join(exists, PLAN, "mine.txt"), uid, gid)
        # The plan's name already there as a link to a folder of the
        # person's.
        victim = user_dir(os.path.join(w, "victim"), USER)
        linked = user_dir(os.path.join(w, "linked"), USER)
        os.symlink(victim, os.path.join(linked, PLAN))
        os.lchown(os.path.join(linked, PLAN), uid, gid)
        # The folder itself a link to a good folder.
        real = user_dir(os.path.join(w, "real"), USER)
        os.symlink(real, os.path.join(w, "dlink"))
        os.lchown(os.path.join(w, "dlink"), uid, gid)
        # A parent a link: w/plink -> w/realp, the folder realp/sub.
        realp = user_dir(os.path.join(w, "realp"), USER, 0o755)
        user_dir(os.path.join(realp, "sub"), USER)
        os.symlink(realp, os.path.join(w, "plink"))
        os.lchown(os.path.join(w, "plink"), uid, gid)
        before = snapshot(w)
        tries = [
            ("var/tmp/relative", "not_absolute", None),
            (exists, "dest_exists", DEST_EXISTS),
            (linked, "dest_exists", DEST_EXISTS),
            (os.path.join(w, "dlink"), "dest_unsafe", DEST_UNSAFE),
            (os.path.join(w, "plink", "sub"), "dest_unsafe", DEST_UNSAFE),
        ]
        p = self.start_as(USER)
        sent0 = self.hand_offs_sent()
        open_hand_off_menu(self, p)
        mark = len(p.out)
        td.key(p, td.KEY_ENTER)
        ask = text("ask_dir")
        wait_text(p, ask, mark)
        n = 1
        for dest, said, code in tries:
            td.settle(p, 0.5)
            at = len(p.out)
            p.write(dest.encode() + td.KEY_ENTER)
            n += 1
            wait_text(p, ask, mark, n)
            part = p.out[at:]
            self.assertTrue(has(part, text(said)), (dest, part))
            if code:
                self.assertTrue(has(part, "(" + code + ")"), (dest, part))
            self.assertFalse(has(part, text("create_ask")), (dest, part))
            print("\n%s -> %s" % (dest, said))
        # An empty Enter goes back.
        td.settle(p, 0.5)
        at = len(p.out)
        p.write(td.KEY_ENTER)
        wait_text(p, text("back"), at)
        self.assertFalse(has(p.out[at:], text("create_ask")))
        td.settle(p, 0.5)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(text("keys_main"))
        self.leave(p)
        self.assertEqual(self.hand_offs_sent(), sent0, self.relay.ops())
        self.assertEqual(snapshot(w), before)
        self.assertEqual(os.listdir(victim), [])
        self.assertEqual(os.listdir(real), [])
        self.assertEqual(os.listdir(os.path.join(realp, "sub")), [])

    def test_3_no_at_the_question_writes_nothing(self):
        w = self.work()
        dest = user_dir(os.path.join(w, "dest"), USER)
        p = self.start_as(USER)
        sent0 = self.hand_offs_sent()
        for answer in (b"n", b""):
            got = write_out(self, p, dest, answer=answer)
            self.assertTrue(has(got, text("not_written")), got)
            self.assertFalse(has(got, text("written")), got)
            self.assertEqual(os.listdir(dest), [])
        self.leave(p)
        self.assertEqual(self.hand_offs_sent(), sent0, self.relay.ops())

    def test_4_an_empty_answer_goes_back(self):
        p = self.start_as(USER)
        sent0 = self.hand_offs_sent()
        open_hand_off_menu(self, p)
        mark = len(p.out)
        td.key(p, td.KEY_ENTER)
        wait_text(p, text("ask_dir"), mark)
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        wait_text(p, text("back"), mark)
        self.assertFalse(has(p.out[mark:], text("create_ask")))
        self.assertEqual(count(p.out[mark:], text("ask_dir")), 1)
        td.settle(p, 0.5)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(text("keys_main"))
        self.leave(p)
        self.assertEqual(self.hand_offs_sent(), sent0, self.relay.ops())

    def test_5_as_root_nothing_is_asked(self):
        w = self.work()
        before = snapshot(w)
        p = self.start_as("")
        sent0 = self.hand_offs_sent()
        open_hand_off_menu(self, p, english=True)
        mark = len(p.out)
        td.key(p, td.KEY_ENTER)
        wait_text(p, text("back", True), mark)
        out = p.out[mark:]
        self.assertTrue(has(out, text("as_root", True)), out)
        self.assertFalse(has(out, text("ask_dir", True)), out)
        self.assertFalse(has(out, text("about", True)), out)
        td.settle(p, 0.5)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(text("keys_main", True))
        self.leave(p, english=True)
        self.assertEqual(self.hand_offs_sent(), sent0, self.relay.ops())
        self.assertEqual(snapshot(w), before)

    def test_6_the_pending_pane_counts_the_stored_hand_offs(self):
        n = stored_count()
        self.assertEqual(hand_off_state(PLAN), "stored")
        self.assertGreaterEqual(n, 1)
        p = self.start_as(USER)
        p.wait_screen(text("keys_main"))
        td.settle(p, 2.0)
        self.assertIn(squash(filled("count", n=n)), pending_pane(p), p.screen().text())
        self.leave(p)

    def reject_until_ask(self, p):
        """In the Menu of the hand-off: Reject, the note, the reason, up
        to the question to reject. The mark of the output before it."""
        open_hand_off_menu(self, p)
        rows = inner(p)
        self.assertIn("> " + text("write_out"), rows)
        self.assertIn(text("reject"), [r[2:] for r in rows], rows)
        choose_row(self, p, text("reject"))
        mark = len(p.out)
        td.key(p, td.KEY_ENTER)
        wait_parts(p, "reason_ask", mark)
        self.assertTrue(has(p.out[mark:], text("reject_note")), p.out[mark:])
        td.settle(p, 0.5)
        p.write(REASON.encode() + td.KEY_ENTER)
        wait_text(p, text("reject_ask"), mark)
        td.settle(p, 0.5)
        return mark

    def test_7_no_longer_stored_at_the_yes_sends_nothing(self):
        self.assertEqual(hand_off_state(PLAN), "stored")
        p = self.start_as(USER)
        mark = self.reject_until_ask(p)
        # From now, status says the hand-off expired.
        self.relay.rewrite = as_state(PLAN, "expired")
        p.write(b"y" + td.KEY_ENTER)
        wait_text(p, filled("not_waiting", state="expired"), mark)
        wait_text(p, text("back"), mark)
        self.assertFalse(has(p.out[mark:], text("rejected")))
        td.settle(p, 0.5)
        self.relay.rewrite = None
        # Enter about a second after the line to go back is shown, as a
        # person would; when it does not lead back, the screen is printed
        # and Enter is pressed again later (at most 3 times, 4 s apart),
        # and the case fails: the first Enter was dropped.
        back_at = time.monotonic()
        td.key(p, td.KEY_ENTER)
        tries = []
        for i in range(4):
            if self.main_within(p, 4.0):
                break
            tries.append("%.1fs after the back line: not back\n%s"
                         % (time.monotonic() - back_at, p.screen().text()))
            if i < 3:
                td.key(p, td.KEY_ENTER)
        else:
            self.fail("Enter does not lead back:\n" + "\n".join(tries))
        if tries:
            print("\ntest_7: Enter pressed %d times to go back" % (len(tries) + 1))
            for t in tries:
                print(t)
        self.leave(p)
        self.assertEqual(tries, [], "the first Enter after the back line was dropped")
        self.assertNotIn("reject", self.relay.ops())
        self.assertEqual(hand_off_state(PLAN), "stored")

    def test_8_reject_is_the_commands_request_and_only_its_hash_is_kept(self):
        self.assertEqual(hand_off_state(PLAN), "stored")
        n = stored_count()
        env = dict(d.ENV, **(ta.user_env(USER, english=not JA_TABLE) or {}))
        cli = caught_request(ta.user_argv(USER, PEZATE, "reject", PLAN, "--reason", REASON,
                                          "--socket"), env)
        self.assertIsNotNone(cli)
        self.assertEqual(json.loads(cli.decode())["op"], "reject")
        relay = ts.HupRelay(td.ADMIN)
        self.addCleanup(relay.close)
        audit = tm.AuditMark()
        p = self.start_as(USER, relay)
        mark = self.reject_until_ask(p)
        p.write(b"y" + td.KEY_ENTER)
        wait_text(p, text("rejected"), mark)
        wait_text(p, text("back"), mark)
        td.settle(p, 0.5)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(text("keys_main"))
        td.settle(p, 3.0)
        self.assertEqual(hand_off_state(PLAN), "rejected")
        # The count line follows the new status.
        pane = pending_pane(p)
        if n > 1:
            self.assertIn(squash(filled("count", n=n - 1)), pane, p.screen().text())
        else:
            self.assertNotIn(squash(text("count").split("{", 1)[0]), pane,
                             p.screen().text())
        # The rejected hand-off's Menu: neither entry.
        td.key(p, b"m")
        p.wait_screen(text("keys_menu"))
        td.settle(p, 0.5)
        choose_row(self, p, text("hand_offs"))
        td.key(p, td.KEY_ENTER)
        td.settle(p, 1.5)
        choose_row(self, p, PLAN, prefix=False)
        td.key(p, td.KEY_ENTER)
        td.settle(p, 1.5)
        rows = [r[2:] for r in inner(p)]
        self.assertNotIn(text("write_out"), rows, p.screen().text())
        self.assertNotIn(text("reject"), rows, p.screen().text())
        self.leave(p)
        sent = relay.of("reject")
        self.assertEqual(len(sent), 1, relay.ops())
        self.assertEqual(sent[0]["raw"], cli)
        print("\nreject request: %d bytes, same as pezate reject" % len(cli))
        # The audit: the hash of the reason, never its text.
        digest = hashlib.sha256(REASON.encode()).hexdigest()
        lines = [o for o in audit.new_lines() if o.get("event") == "plan_rejected"]
        self.assertEqual(len(lines), 1, lines)
        data = lines[0].get("data") or {}
        self.assertEqual(data.get("op"), "reject", lines)
        self.assertIs(data.get("hand_off"), True, lines)
        self.assertEqual(data.get("from"), "stored", lines)
        self.assertEqual(data.get("reason_hash"), "sha256:" + digest, lines)
        self.assertNotIn("reason", data, lines)
        for n_ in tm.AuditMark.names():
            with open(os.path.join(tm.AUDIT_DIR, n_), "rb") as f:
                self.assertNotIn(REASON.encode(), f.read(), n_)
        j = subprocess.run(["journalctl", "-u", "pezated-exec.service", "--no-pager", "-o",
                            "cat"], capture_output=True, timeout=120)
        self.assertNotIn(REASON.encode(), j.stdout)


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):

    def source(self, *path):
        with open(os.path.join(SOURCE, *path), encoding="utf-8") as f:
            return re.sub(r'"\s*\n\s*"', "", f.read())

    def test_the_texts_are_those_of_the_source(self):
        src = "".join(self.source("pezate-cli", "src", n) for n in (
            "dashboard_write_out.rs", "dashboard_menu.rs", "dashboard_approve.rs",
            "dashboard.rs"))
        for name, (english, _) in TEXTS.items():
            if english in (td.KEYS_MAIN, tm.KEYS_MENU):
                continue
            self.assertIn('"' + english + '"', src, name)
        ho = self.source("pezate-cli", "src", "hand_off.rs")
        for code in (DEST_UNSAFE, DEST_EXISTS):
            self.assertIn('"' + code + '"', ho)

    def test_the_keys_are_in_the_tables(self):
        table = ta.read_table(os.path.join(SOURCE, "pezate-i18n", "ja.txt"))
        for name, (_, key) in TEXTS.items():
            self.assertIn(key, table, name)

    def test_lines_after_takes_the_lines_between(self):
        out = b"a\r\nWritten. x\r\none\r\n  two\r\nPress Enter to go back\r\n"
        self.assertEqual(lines_after(out, "Written. x", "Press Enter to go back"),
                         ["one", "  two"])

    def test_listing_and_snapshot_see_links_without_following(self):
        w = tempfile.mkdtemp(prefix="pezate-ho-unit-")
        self.addCleanup(shutil.rmtree, w, True)
        os.mkdir(os.path.join(w, "t"))
        os.symlink(os.path.join(w, "t"), os.path.join(w, "l"))
        with open(os.path.join(w, "t", "f"), "wb") as f:
            f.write(b"x")
        s = snapshot(w)
        self.assertEqual(s["l"][3], os.path.join(w, "t").encode())
        self.assertNotIn(os.path.join("l", "f"), s)
        li = listing(w)
        self.assertEqual(li["l"][0], "other")
        self.assertEqual(li[os.path.join("t", "f")][4], b"x")


if __name__ == "__main__":
    unittest.main()
