# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the manual rollback and the keep of a plan from the
Menu of `pezate dashboard` (crate pezate-cli, dashboard_signed.rs and
dashboard_decider.rs), and of the same actions with `pezate rollback`
and `pezate keep`, on a pseudo-terminal (tui_drive.py).

The Menu calls the functions of the command line, so each action is
done one way per run (PEZATE_SIGNED_WAY=menu or cli) and the run writes
what it sent and what the executor's audit log got to PEZATE_SIGNED_OUT.
The class Compare then compares a menu run with a cli run made from the
same state in another disposable VM: the request bytes with the
signature cut out, the form of the signature (sshsig armour, version,
key type, namespace, hash), and the audit lines.

These cases sign and send a keep and a rollback. They run only inside a
disposable test VM, as root, never on a real server or a workstation.
Without PEZATE_DASHBOARD and PEZATE_SIGNED_WAY every case but those of
Texts and Compare is skipped.

What the runner does before the run, inside the VM, as root:
1. Install the pezate package under test and finish the first-time
   setup (lib/guest.sh prepare) with [rollback] mode = "manual" and
   [approval] second_signer = "other", and a synthetic update whose
   service fails its health check (TEST_REPO=synthetic-unit-broken):
   round 1 (pp-20261122-0001) plan, approve, run ends needs_attention
   with rollback_manual_required. next-while-held puts the target back
   by hand, then round 2 (pp-20261122-0002) plan and approve: it waits
   while round 1 holds the host.
2. Make two members of pezate-admin (PEZATE_SIGNED_FIRST and
   PEZATE_SIGNED_SECOND), each with its own default approval key
   ~/.config/pezate/approval_ed25519 made inside the VM with a
   passphrase made up for the test, its .pub in /etc/pezate/signers.d,
   and the passphrase on the first line of a file only root reads
   (PEZATE_SIGNED_FIRST_PASS, PEZATE_SIGNED_SECOND_PASS).
3. Run test_1 (-k test_1) with PEZATE_SIGNED_KEEP_PLAN: the first
   person signs, the same key is refused, the second person signs and
   the plan is done (kept_as_is).
4. pezate resume, then lib/guest.sh run: round 2 ends needs_attention.
5. Run test_2 (-k test_2) with PEZATE_SIGNED_ROLLBACK_PLAN. The case
   holds a lock on /var/lib/dpkg/lock-frontend for PEZATE_SIGNED_HOLD
   seconds (default 20) from just before the yes, so that the executor
   waits for the package manager and the wait screen can be closed
   while the rollback goes on. The requests go through a relay that
   closes its connection to the executor as soon as the client is gone,
   as a direct connection would be closed.
6. On the host: PEZATE_SIGNED_COMPARE=<menu out>:<cli out> runs Compare.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_signed.py
"""

import base64
import json
import os
import pwd
import re
import select
import socket
import struct
import subprocess
import tempfile
import time
import unittest

import test_dashboard as td
import test_dashboard_menu as tm
import tui_drive as d

PEZATE = td.PEZATE
WAY = os.environ.get("PEZATE_SIGNED_WAY", "")
KEEP_PLAN = os.environ.get("PEZATE_SIGNED_KEEP_PLAN", "")
ROLLBACK_PLAN = os.environ.get("PEZATE_SIGNED_ROLLBACK_PLAN", "")
FIRST = os.environ.get("PEZATE_SIGNED_FIRST", "")
FIRST_PASS = os.environ.get("PEZATE_SIGNED_FIRST_PASS", "")
SECOND = os.environ.get("PEZATE_SIGNED_SECOND", "")
SECOND_PASS = os.environ.get("PEZATE_SIGNED_SECOND_PASS", "")
OUT = os.environ.get("PEZATE_SIGNED_OUT", "")
HOLD = float(os.environ.get("PEZATE_SIGNED_HOLD", "20") or "20")
COMPARE = os.environ.get("PEZATE_SIGNED_COMPARE", "")
LOCK_FRONTEND = "/var/lib/dpkg/lock-frontend"

# The texts of the flow (dashboard_signed.rs, dashboard_menu.rs,
# screen.rs, main.rs and pezate-render heading.rs), in English.
M_ROLLBACK = "Roll back this plan"
M_KEEP = "Keep it as it is"
READ_TO_END = "Read to the end to go on. Line {n} of {m}"
KEYS_ROLLBACK = "a Roll back...  q Back"
KEYS_KEEP = "a Keep...  q Back"
ROLLBACK_TAKES = "It can take up to 28 minutes."
KEEP_OLDER = "After this, older plans can no longer be rolled back by hand."
PASSPHRASE = "ssh-keygen now asks for your passphrase. Nothing appears while you type."
BACK = "Press Enter to go back to the dashboard."
WAIT_TITLE = "Rolling back {plan}"
ELAPSED = "Elapsed: {time} (up to 28 minutes)"
ROLLBACK_FIRST = "pezate first waits for the package manager, then switches the restore point."
ROLLBACK_CLOSE = "You can close this screen. The rollback goes on; do not start it again."
STATE_NOW = "State now: {state} ({reason})."
KEYS_WAIT = "q Close"
KEYS_END = "Enter Back"
KEEP_CHOOSE = "Keep it as it is: choose the reason"
GO_BACK = "Go back"
FIXED_BY_HAND = "I repaired the server by hand (fixed_by_hand)"
KEYS_CHOOSE = "Up/Down Choose  Enter Go on  q Back"
KEEP_SIGNED_FIRST = ("Signed (1 of 2). A second person must sign before the time below: "
                     "they open pezate on their own account, choose this plan, Keep it as "
                     "it is, and the same reason.")
KEEP_TIME_LEFT = "Time left: {min} min (until {time})."
KEEP_SAME_KEY = ("This key already made the first signature. A second person must sign "
                 "with their own key. Nothing was changed.")
EV_ROLLBACK = "rollback signed on this screen"
EV_KEPT = "keep signed on this screen"
ROLLBACK_ASK = "Roll back this procedure? [y/N] "
KEEP_ASK = "Keep this procedure as it is? [y/N] "
KEPT = "Kept as it is. The procedure is done, kept by a person; nothing on the host was changed."
KEEP_SECOND_NEEDED = "Signed (1 of 2). The procedure stays as it was until a second person"
SECOND_MUST_DIFFER = "second_signer_must_differ"
# The lines to confirm on, in order (screen.rs signed_confirm_lines).
CONFIRM_LABELS = (b"Plan: ", b"plan_hash ", b" approval_id ", b"Signature: ",
                  b"Signing key: ", b"Key fingerprint: SHA256:")
CONFIRM_ROLLBACK = b"Signature: manual rollback (namespace pezate-rollback/1)"
CONFIRM_KEEP = b"Signature: keep as it is, reason fixed_by_hand (namespace pezate-keep/1)"
NAMESPACES = {"rollback": "pezate-rollback/1", "keep": "pezate-keep/1"}
REASON = "fixed_by_hand"
PASS_ASK = re.compile(rb"(?i)passphrase[^\r\n]*: ?\Z")
ELAPSED_RE = re.compile(r"Elapsed: (\d+):(\d\d) \(up to 28 minutes\)")
TIME_LEFT_RE = re.compile(rb"Time left: (\d+) min \(until [0-9TZ:-]+\)\.")
# Audit values compared between the Menu and the command (times, ids,
# hashes and sequence numbers differ between two runs).
SAME_VALUES = ("event", "op", "code", "uid", "from", "to", "reason", "person_reason",
               "state", "namespace", "second_needed", "cancel")


def passphrase(path):
    with open(path, "rb") as f:
        return f.readline().rstrip(b"\r\n")


def status_json(plan_id=None):
    args = [PEZATE, "status", "--json"] + ([plan_id] if plan_id else [])
    out, _, _ = tm.run(args)
    return json.loads(out)


def plan_of(plan_id):
    for p in status_json().get("plans") or []:
        if p.get("plan_id") == plan_id:
            return p
    return {}


def user_env(user):
    """The environment of <user>, with English chosen explicitly: LC_ALL=C
    comes before the person's language file (language.rs), so the texts
    checked here are the same whatever language the person chose."""
    return {"HOME": pwd.getpwnam(user).pw_dir, "LC_ALL": "C"}


def sshsig_form(armoured):
    """The form of an armoured sshsig (PROTOCOL.sshsig): the armour's
    lines and widths, and the fields of the blob but the key and the
    signature bytes."""
    lines = armoured.strip("\n").split("\n")
    blob = base64.b64decode("".join(lines[1:-1]))
    at = [0]

    def take(n):
        v = blob[at[0]:at[0] + n]
        at[0] += n
        return v

    def string():
        (n,) = struct.unpack(">I", take(4))
        return take(n)

    def inner(b):
        (n,) = struct.unpack(">I", b[:4])
        return b[4:4 + n].decode()

    magic = take(6)
    (version,) = struct.unpack(">I", take(4))
    key = string()
    namespace = string().decode()
    reserved = string()
    hash_alg = string().decode()
    sig = string()
    return {
        "armour_first": lines[0], "armour_last": lines[-1],
        "widths": sorted(set(len(l) for l in lines[1:-2])),
        "magic": magic.decode(), "version": version, "key_type": inner(key),
        "namespace": namespace, "reserved": reserved.decode(), "hash": hash_alg,
        "sig_type": inner(sig), "trailing": len(blob) - at[0],
        "ends_with_newline": armoured.endswith("\n"),
    }


def request_form(raw):
    """A request as compared: its bytes with the signature's JSON string
    cut out, and the form of the signature."""
    obj = json.loads(raw.decode("utf-8"))
    sig = (obj.get("args") or {}).get("signature")
    if not isinstance(sig, str):
        return {"bytes": raw.decode("utf-8"), "signature": None}
    cut = json.dumps(sig)
    text = raw.decode("utf-8")
    if text.count(cut) != 1:
        return {"bytes": text, "signature": "not found once"}
    return {"bytes": text.replace(cut, '"<signature>"'), "signature": sshsig_form(sig)}


def audit_shape(obj):
    names, values = [], []
    for k, v in sorted(obj.items()):
        if isinstance(v, dict):
            for k2, v2 in sorted(v.items()):
                names.append(k + "." + k2)
                if k2 in SAME_VALUES:
                    values.append([k2, json.dumps(v2, sort_keys=True)])
        else:
            names.append(k)
            if k in SAME_VALUES:
                values.append([k, json.dumps(v, sort_keys=True)])
    return [names, values]


class HupRelay(td.Relay):
    """The relay of test_dashboard.py that also keeps each request's
    bytes and answer, and closes its connection to the executor as soon
    as the client is gone before the answer (as the client's own
    connection would be closed)."""

    def __init__(self, upstream):
        self.raw = []
        super().__init__(upstream)

    def _one(self, c):
        entry = {"op": None, "raw": b"", "answer": b"", "client_gone_first": False,
                 "answered": False, "sent_at": None, "gone_at": None, "answer_at": None}
        try:
            c.settimeout(60)
            req = self._read_all(c)
            try:
                entry["op"] = json.loads(req.decode("utf-8")).get("op")
                args = json.loads(req.decode("utf-8")).get("args")
            except (ValueError, AttributeError):
                entry["op"], args = "(unreadable)", None
            entry["raw"] = req
            with self.lock:
                self.requests.append((entry["op"], args))
                self.raw.append(entry)
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                u.connect(self.upstream)
                u.sendall(req)
                u.shutdown(socket.SHUT_WR)
                entry["sent_at"] = time.monotonic()
                poll = select.poll()
                poll.register(u, select.POLLIN)
                poll.register(c, 0)
                answer = b""
                end = time.monotonic() + 1800
                while time.monotonic() < end:
                    ev = dict(poll.poll(500))
                    if ev.get(c.fileno(), 0) & (select.POLLHUP | select.POLLERR):
                        entry["client_gone_first"] = True
                        entry["gone_at"] = time.monotonic()
                        break
                    if ev.get(u.fileno(), 0):
                        chunk = u.recv(65536)
                        if not chunk:
                            entry["answered"] = True
                            entry["answer_at"] = time.monotonic()
                            break
                        answer += chunk
                entry["answer"] = answer
            finally:
                u.close()
            if entry["answered"]:
                c.sendall(answer)
        except OSError:
            pass
        finally:
            c.close()

    def of(self, op):
        with self.lock:
            return [e for e in self.raw if e["op"] == op]


class PackageLock:
    """A POSIX lock on dpkg's front-end lock file for <secs> seconds, as a
    running apt holds it, in a child process."""

    def __init__(self, secs):
        self.proc = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-c",
             "import fcntl,sys,time\n"
             "f=open(sys.argv[1],'r+')\n"
             "fcntl.lockf(f,fcntl.LOCK_EX)\n"
             "print('held',flush=True)\n"
             "time.sleep(float(sys.argv[2]))\n",
             LOCK_FRONTEND, str(secs)], stdout=subprocess.PIPE)
        self.proc.stdout.readline()

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()


def write_out(name, obj):
    if not OUT:
        return
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True)


def sig_checks(entries_show, entry_sent, kind):
    """ssh-keygen -Y check-novalidate of the sent signature over the
    record the show answer gave: whether the signature is over exactly
    those bytes in the namespace of <kind>."""
    rec = json.loads(entries_show["answer"].decode("utf-8"))["result"]["record"]
    sig = json.loads(entry_sent["raw"].decode("utf-8"))["args"]["signature"]
    with tempfile.TemporaryDirectory() as tmp:
        sp = os.path.join(tmp, "sig")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(sig)
        r = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "check-novalidate", "-n",
                            NAMESPACES[kind], "-s", sp], input=rec.encode("utf-8"),
                           capture_output=True, timeout=30)
    return r.returncode


def saved(entries):
    return [{"op": e["op"], "form": request_form(e["raw"]),
             "client_gone_first": e["client_gone_first"], "answered": e["answered"],
             "answer": e["answer"].decode("utf-8", "replace")[:4000]}
            for e in entries if e["op"] not in td.READ_ONLY]


def can_run():
    return td.can_run() and WAY in ("menu", "cli") and bool(FIRST and FIRST_PASS)


class Base(unittest.TestCase):

    def setUp(self):
        self.relay = HupRelay(td.ADMIN)
        self.addCleanup(self.relay.close)
        self.sent_before = {}

    def dash(self, user, limit=600.0):
        argv = tm.user_argv(user, PEZATE, "dashboard", "--socket", self.relay.path,
                            "--interval", "2")
        p = d.Pty(argv, 80, 24, env=user_env(user), limit=limit)
        p.start()
        self.addCleanup(p.close)
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 1.0)
        return p

    def command(self, user, *args, limit=600.0):
        argv = tm.user_argv(user, PEZATE, *args, "--socket", self.relay.path)
        p = d.Pty(argv, 200, 50, env=user_env(user), limit=limit)
        p.start()
        self.addCleanup(p.close)
        return p

    def bottom(self, p):
        return p.screen().lines()[-1]

    def quiet(self, p, secs=tm.WAIT_QUIET):
        mark = len(p.out)
        td.settle(p, secs)
        return p.out[mark:]

    def wait_re(self, p, pattern, start):
        while not pattern.search(p.out[start:]):
            p._pump(0.02)
            p._check_time("%r in the output" % pattern.pattern)

    def choose_in_apply(self, p, plan_id):
        """Tab to the Apply and rollback pane, then Down until <plan_id>
        has the mark."""
        for _ in range(6):
            ps, _ = td.panes(p.screen().lines())
            title = [l for l in p.screen().lines() if "Apply and rollback" in l]
            if title and "> Apply and rollback" in title[0]:
                break
            td.key(p, td.KEY_TAB)
            td.settle(p, 0.5)
        else:
            self.fail("the Apply and rollback pane never had the focus:\n" + p.screen().text())
        for _ in range(12):
            ps, _ = td.panes(p.screen().lines())
            _, rows = td.pane(ps, "Apply and rollback")
            if any(r.startswith("> ") and plan_id in r for r in rows):
                return
            td.key(p, b"j")
            td.settle(p, 0.3)
        self.fail("%s is not in the Apply and rollback pane:\n%s" % (plan_id, p.screen().text()))

    def menu_for(self, p, plan_id):
        self.choose_in_apply(p, plan_id)
        rows = self.open_menu(p)
        self.assertTrue(rows and rows[0].startswith("Plan " + plan_id), rows)
        return rows

    def open_menu(self, p):
        td.key(p, b"m")
        p.wait_screen(tm.KEYS_MENU)
        td.settle(p, 0.5)
        return tm.inner_rows(p.screen())

    def choose(self, p, entry):
        td.key(p, b"g")
        for _ in range(16):
            td.settle(p, 0.3)
            if ("> " + entry) in tm.inner_rows(p.screen()):
                return
            p.write(b"j")
        self.fail("%r is not in the Menu:\n%s" % (entry, p.screen().text()))

    def leave(self, p):
        while td.KEYS_MAIN not in p.screen().text():
            td.key(p, b"q")
            td.settle(p, 0.5)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def nothing_signed(self, out, op):
        self.assertEqual(self.relay.ops().count(op), self.sent_before.get(op, 0))
        self.assertIsNone(PASS_ASK.search(out))

    def read_before_end(self, p, op, keys):
        """In a signed screen before its end: a, Enter and a burst with
        G then a. Returns whether the screen was longer than one window."""
        td.settle(p, 0.5)
        if READ_TO_END.split("{")[0].rstrip() not in self.bottom(p):
            self.assertIn(keys, self.bottom(p))
            return False
        mark = len(p.out)
        for k in (b"a", td.KEY_ENTER, b"a"):
            td.key(p, k)
        self.quiet(p)
        self.assertIn(READ_TO_END.split("{")[0].rstrip(), self.bottom(p))
        self.nothing_signed(p.out[mark:], op)
        # One write: G and a arrive together, before the end is drawn.
        p.write(b"Ga")
        out = self.quiet(p)
        self.assertIn(keys, self.bottom(p))
        self.nothing_signed(out, op)
        self.assertNotIn(ROLLBACK_ASK.encode(), out)
        self.assertNotIn(KEEP_ASK.encode(), out)
        return True

    def confirm_then_y(self, p, op, ask, what, passfile):
        """At the end: a, y typed ahead (dropped), the lines to confirm on
        in order, the question, y, the line before ssh-keygen, the
        passphrase. Returns where the output after a starts."""
        mark = len(p.out)
        td.settle(p, 0.5)
        p.write(b"a")
        time.sleep(0.05)
        p.write(b"y\r")
        p.wait_output(ask.encode(), p.out[:mark].count(ask.encode()) + 1)
        self.quiet(p)
        shown = p.out[mark:]
        self.nothing_signed(shown, op)
        at = [shown.find(label) for label in CONFIRM_LABELS]
        self.assertNotIn(-1, at, shown)
        self.assertEqual(at, sorted(at), shown)
        self.assertIn(what, shown)
        self.assertLess(shown.rfind(b"Key fingerprint: SHA256:"), shown.find(ask.encode()))
        return mark

    def sign(self, p, mark, passfile):
        p.write(b"y\r")
        self.wait_re(p, PASS_ASK, mark)
        self.assertIn(PASSPHRASE.encode(), p.out[mark:])
        self.assertLess(p.out[mark:].find(PASSPHRASE.encode()),
                        PASS_ASK.search(p.out[mark:]).start())
        td.settle(p, 0.3)
        p.write(passphrase(passfile) + td.KEY_ENTER)

    # -- keep ----------------------------------------------------------

    def keep_menu(self, user, passfile, expect):
        """One keep from the Menu as <user>: expect is first, same_key or
        kept."""
        shows0 = self.relay.ops().count("show_keep")
        keeps0 = self.relay.ops().count("keep")
        self.sent_before = {"keep": keeps0}
        p = self.dash(user)
        rows = self.menu_for(p, KEEP_PLAN)
        self.assertIn("  " + M_KEEP, [r.replace("> ", "  ") for r in rows])
        self.choose(p, M_KEEP)
        td.key(p, td.KEY_ENTER)
        p.wait_screen(KEEP_CHOOSE)
        td.settle(p, 0.5)
        inner = tm.inner_rows(p.screen())
        self.assertIn("(*) " + GO_BACK, inner)
        self.assertIn("( ) " + FIXED_BY_HAND, inner)
        self.assertIn(KEYS_CHOOSE, self.bottom(p))
        self.assertEqual(self.relay.ops().count("show_keep"), shows0)
        td.key(p, b"j")
        td.settle(p, 0.3)
        td.key(p, td.KEY_ENTER)
        p.wait_screen("Keep as it is (pezate keep)")
        self.assertEqual(self.relay.ops().count("show_keep"), shows0 + 1)
        longer = self.read_before_end(p, "keep", KEYS_KEEP)
        if not longer:
            td.key(p, b"G")
        p.wait_screen(KEYS_KEEP)
        self.assertIn(" ".join(KEEP_OLDER.split()),
                      " ".join(" ".join(tm.inner_rows(p.screen())).split()))
        if expect == "same_key":
            mark = len(p.out)
            td.settle(p, 0.5)
            p.write(b"a")
            p.wait_output(KEEP_SAME_KEY.encode())
            p.wait_output(BACK.encode())
            shown = p.out[mark:]
            self.assertNotIn(KEEP_ASK.encode(), shown)
            self.assertEqual(self.relay.ops().count("keep"), keeps0)
            self.assertIsNone(PASS_ASK.search(shown))
            td.settle(p, 0.5)
            p.write(td.KEY_ENTER)
            p.wait_screen(td.KEYS_MAIN)
            self.leave(p)
            return {"longer": longer, "same_key_text": True}
        mark = self.confirm_then_y(p, "keep", KEEP_ASK, CONFIRM_KEEP, passfile)
        self.sign(p, mark, passfile)
        res = {"longer": longer}
        if expect == "first":
            p.wait_output(KEEP_SIGNED_FIRST.encode())
            self.wait_re(p, TIME_LEFT_RE, mark)
            m = TIME_LEFT_RE.search(p.out[mark:])
            res["time_left_min"] = int(m.group(1))
            self.assertIn(res["time_left_min"], range(0, 11))
        else:
            p.wait_output(KEPT.encode())
        p.wait_output(BACK.encode())
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(td.KEYS_MAIN)
        p.wait_screen(EV_KEPT)
        self.leave(p)
        ops = self.relay.ops()
        self.assertEqual(ops.count("keep"), keeps0 + 1, ops)
        return res

    def keep_cli(self, user, passfile, expect):
        p = self.command(user, "keep", KEEP_PLAN, "--reason", REASON)
        mark = 0
        p.wait_output(KEEP_ASK.encode())
        td.settle(p, 0.5)
        p.write(b"y\r")
        self.wait_re(p, PASS_ASK, mark)
        td.settle(p, 0.3)
        p.write(passphrase(passfile) + td.KEY_ENTER)
        code = p.wait_exit()
        out = p.out.decode("utf-8", "replace")
        res = {"exit": code}
        if expect == "first":
            self.assertIn(KEEP_SECOND_NEEDED, out)
            self.assertEqual(code, 0, out)
        elif expect == "same_key":
            self.assertIn(SECOND_MUST_DIFFER, out)
            self.assertNotEqual(code, 0, out)
            res["refusal"] = [l for l in out.splitlines() if SECOND_MUST_DIFFER in l][:2]
        else:
            self.assertIn(KEPT, out)
            self.assertEqual(code, 0, out)
        return res

    # -- rollback -----------------------------------------------------

    def rollback_menu(self):
        p = self.dash(FIRST, limit=2400.0)
        rows = self.menu_for(p, ROLLBACK_PLAN)
        self.assertIn("  " + M_ROLLBACK, [r.replace("> ", "  ") for r in rows])
        self.choose(p, M_ROLLBACK)
        td.key(p, td.KEY_ENTER)
        p.wait_screen("Manual rollback (pezate rollback)")
        self.assertEqual(self.relay.ops().count("show_rollback"), 1)
        text = p.screen().text()
        self.assertIn("WARNING: read before you roll back", text)
        longer = self.read_before_end(p, "rollback", KEYS_ROLLBACK)
        if not longer:
            td.key(p, b"G")
        p.wait_screen(KEYS_ROLLBACK)
        mark = self.confirm_then_y(p, "rollback", ROLLBACK_ASK, CONFIRM_ROLLBACK, FIRST_PASS)
        # For a plan in needs_attention, its state and reason before the
        # question (the reason from the last status).
        now = plan_of(ROLLBACK_PLAN)
        if now.get("state") == "needs_attention":
            line = STATE_NOW.format(state="needs_attention", reason=now.get("reason") or "-")
            self.assertIn(line.encode(), p.out[mark:])
            self.assertLess(p.out[mark:].find(line.encode()),
                            p.out[mark:].find(ROLLBACK_ASK.encode()))
        lock = PackageLock(HOLD)
        self.addCleanup(lock.close)
        self.sign(p, mark, FIRST_PASS)
        # The wait: the elapsed time only, then q while no answer came.
        p.wait_screen(WAIT_TITLE.format(plan=ROLLBACK_PLAN))
        seen = set()
        rows_seen = []
        end = time.monotonic() + 8
        while time.monotonic() < end and len(seen) < 3:
            td.settle(p, 0.5)
            rows = [r.strip() for r in tm.inner_rows(p.screen()) if r.strip()]
            for r in rows:
                m = ELAPSED_RE.search(r)
                if m:
                    seen.add(int(m.group(1)) * 60 + int(m.group(2)))
            rows_seen = rows
        self.assertGreaterEqual(len(seen), 2, "the elapsed time did not move: %r" % rows_seen)
        self.assertEqual(self.bottom(p).strip(), KEYS_WAIT)
        page = " ".join(rows_seen)
        rest = page
        for t in (WAIT_TITLE.format(plan=ROLLBACK_PLAN), ROLLBACK_FIRST, ROLLBACK_CLOSE):
            self.assertIn(" ".join(t.split()), " ".join(page.split()))
            rest = " ".join(rest.split()).replace(" ".join(t.split()), "")
        rest = ELAPSED_RE.sub("", rest).strip()
        self.assertEqual(rest, "", "more than the elapsed time on the wait: %r" % rows_seen)
        self.assertNotIn("%", page)
        sent = self.relay.of("rollback")
        self.assertEqual(len(sent), 1)
        self.assertFalse(sent[0]["answered"], "the rollback was answered before q")
        td.key(p, b"q")
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 1.0)
        self.assertNotIn(KEYS_WAIT, self.bottom(p))
        self.leave(p)
        td.settle(p, 1.0)
        return {"longer": longer, "elapsed_seen": sorted(seen)}

    def rollback_cli(self):
        p = self.command(FIRST, "rollback", ROLLBACK_PLAN, limit=2400.0)
        p.wait_output(ROLLBACK_ASK.encode())
        lock = PackageLock(HOLD)
        self.addCleanup(lock.close)
        td.settle(p, 0.5)
        p.write(b"y\r")
        self.wait_re(p, PASS_ASK, 0)
        td.settle(p, 0.3)
        p.write(passphrase(FIRST_PASS) + td.KEY_ENTER)
        code = p.wait_exit()
        out = p.out.decode("utf-8", "replace")
        return {"exit": code, "state_line": [l for l in out.splitlines() if l.startswith("State: ")]}


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD or PEZATE_SIGNED_WAY not set")
class Signed(Base):

    def test_1_keep_needs_a_second_person_with_another_key(self):
        if not KEEP_PLAN or not SECOND or not SECOND_PASS:
            self.skipTest("PEZATE_SIGNED_KEEP_PLAN or the second person not set")
        p0 = plan_of(KEEP_PLAN)
        self.assertEqual(p0.get("state"), "needs_attention", p0)
        mark = tm.AuditMark()
        res = {"way": WAY, "reason_before": p0.get("reason")}
        if WAY == "menu":
            res["first"] = self.keep_menu(FIRST, FIRST_PASS, "first")
            self.assertEqual(plan_of(KEEP_PLAN).get("state"), "needs_attention")
            before = len(self.relay.of("keep"))
            res["same_key"] = self.keep_menu(FIRST, FIRST_PASS, "same_key")
            self.assertEqual(len(self.relay.of("keep")), before)
            res["second"] = self.keep_menu(SECOND, SECOND_PASS, "kept")
        else:
            res["first"] = self.keep_cli(FIRST, FIRST_PASS, "first")
            self.assertEqual(plan_of(KEEP_PLAN).get("state"), "needs_attention")
            res["same_key"] = self.keep_cli(FIRST, FIRST_PASS, "same_key")
            res["second"] = self.keep_cli(SECOND, SECOND_PASS, "kept")
        lines = mark.new_lines()
        p1 = plan_of(KEEP_PLAN)
        full = status_json(KEEP_PLAN)
        kept = full.get("kept_as_is") or {}
        res["after"] = {"state": p1.get("state"), "reason": p1.get("reason"),
                        "person_reason": kept.get("person_reason"),
                        "two_signers_differ": bool(kept.get("signer_fingerprint")) and
                        bool(kept.get("second_signer_fingerprint")) and
                        kept.get("signer_fingerprint") != kept.get("second_signer_fingerprint")}
        shows = self.relay.of("show_keep")
        keeps = self.relay.of("keep")
        res["sig_check"] = [sig_checks(shows[-1], k, "keep") for k in keeps]
        res["ops"] = self.relay.ops()
        write_out("keep-%s.json" % WAY, {"result": res, "requests": saved(self.relay.raw),
                                         "audit": lines,
                                         "audit_shapes": [audit_shape(o) for o in lines]})
        self.assertEqual(p1.get("state"), "done", p1)
        self.assertEqual(p1.get("reason"), "kept_as_is", p1)
        self.assertEqual(kept.get("person_reason"), REASON, full)
        self.assertTrue(res["after"]["two_signers_differ"], full)
        self.assertTrue(all(c == 0 for c in res["sig_check"]), res["sig_check"])

    def test_2_rollback_goes_on_after_the_wait_is_closed(self):
        if not ROLLBACK_PLAN:
            self.skipTest("PEZATE_SIGNED_ROLLBACK_PLAN not set")
        p0 = plan_of(ROLLBACK_PLAN)
        self.assertIn(p0.get("state"), ("verifying", "done", "needs_attention"), p0)
        mark = tm.AuditMark()
        res = {"way": WAY, "state_before": p0.get("state"), "reason_before": p0.get("reason")}
        if WAY == "menu":
            res["menu"] = self.rollback_menu()
        else:
            res["cli"] = self.rollback_cli()
        # The rollback goes on without the client: wait for its end.
        end = time.monotonic() + 900
        states = []
        while time.monotonic() < end:
            s = plan_of(ROLLBACK_PLAN).get("state")
            if not states or states[-1] != s:
                states.append(s)
            if s != "rolling_back" and (s != p0.get("state") or "rolling_back" in states):
                break
            time.sleep(3)
        res["states_seen"] = states
        time.sleep(5)
        p1 = plan_of(ROLLBACK_PLAN)
        lines = mark.new_lines()
        sent = self.relay.of("rollback")
        res["after"] = {"state": p1.get("state"), "reason": p1.get("reason")}
        res["client_gone_first"] = [e["client_gone_first"] for e in sent]
        res["sig_check"] = [sig_checks(self.relay.of("show_rollback")[-1], e, "rollback")
                            for e in sent]
        res["events"] = [o.get("event") for o in lines]
        res["ops"] = self.relay.ops()
        if WAY == "menu":
            # Opened again: the plan is no longer offered a rollback.
            p = self.dash(FIRST)
            try:
                rows = self.menu_for(p, ROLLBACK_PLAN)
                res["menu_again"] = rows
            except AssertionError as e:
                res["menu_again"] = ["(not in the pane) " + str(e)[:200]]
                rows = []
            self.assertNotIn("  " + M_ROLLBACK, [r.replace("> ", "  ") for r in rows])
            self.leave(p)
        write_out("rollback-%s.json" % WAY, {"result": res, "requests": saved(self.relay.raw),
                                             "audit": lines,
                                             "audit_shapes": [audit_shape(o) for o in lines]})
        self.assertEqual(len(sent), 1, res["ops"])
        self.assertIn(p1.get("state"), ("awaiting_reboot", "rolled_back"), p1)
        self.assertTrue(all(c == 0 for c in res["sig_check"]), res["sig_check"])
        self.assertTrue(any(o.get("event") == "rollback_result" for o in lines) or
                        p1.get("state") == "awaiting_reboot", res["events"])
        if WAY == "menu":
            self.assertEqual(res["client_gone_first"], [True])


def squeeze(events):
    out = []
    for e in events:
        if not out or out[-1] != e:
            out.append(e)
    return out


@unittest.skipUnless(len(COMPARE.split(":")) == 2, "PEZATE_SIGNED_COMPARE not set")
class Compare(unittest.TestCase):
    """On the host: a menu run and a cli run, from the same state."""

    def load(self, which, name):
        menu, cli = COMPARE.split(":")
        path = os.path.join(menu if which == "menu" else cli, name % which)
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def sent(self, obj, op):
        return [r["form"] for r in obj["requests"] if r["op"] == op]

    def test_keep_requests_and_audit(self):
        m, c = self.load("menu", "keep-%s.json"), self.load("cli", "keep-%s.json")
        # The Menu refuses the same key before the question; the command
        # sends it and the executor refuses it.
        mk, ck = self.sent(m, "keep"), self.sent(c, "keep")
        self.assertEqual(len(mk), 2)
        self.assertEqual(len(ck), 3)
        self.assertEqual([k["bytes"] for k in mk], [ck[0]["bytes"], ck[2]["bytes"]])
        self.assertEqual([k["signature"] for k in mk], [ck[0]["signature"], ck[2]["signature"]])
        self.assertEqual(self.sent(m, "show_keep"), self.sent(c, "show_keep"))
        # The same audit lines, but the command's refusal of the same key.
        refused = [o.get("event") == "keep_refused" for o in c["audit"]]
        self.assertEqual(refused.count(True), 1)
        self.assertEqual(m["audit_shapes"],
                         [s for s, r in zip(c["audit_shapes"], refused) if not r])

    def test_rollback_requests_and_audit(self):
        m, c = self.load("menu", "rollback-%s.json"), self.load("cli", "rollback-%s.json")
        self.assertEqual(self.sent(m, "rollback"), self.sent(c, "rollback"))
        self.assertEqual(self.sent(m, "show_rollback"), self.sent(c, "show_rollback"))
        self.assertEqual(m["result"]["after"], c["result"]["after"])
        self.assertEqual(squeeze(m["result"]["events"]), squeeze(c["result"]["events"]))
        self.assertEqual(squeeze([json.dumps(s) for s in m["audit_shapes"]]),
                         squeeze([json.dumps(s) for s in c["audit_shapes"]]))


# The source of the texts, in a checkout (not in the VM's copy of ci/).
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):

    def source(self, *path):
        with open(os.path.join(SOURCE, *path), encoding="utf-8") as f:
            return re.sub(r'"\s*\n\s*"', "", f.read())

    def test_the_texts_are_those_of_the_source(self):
        src = self.source("pezate-cli", "src", "dashboard_signed.rs")
        for text in (READ_TO_END, KEYS_ROLLBACK, KEYS_KEEP, ROLLBACK_TAKES, KEEP_OLDER,
                     PASSPHRASE, WAIT_TITLE, STATE_NOW, ELAPSED, ROLLBACK_FIRST, ROLLBACK_CLOSE,
                     KEYS_WAIT, KEYS_END, KEEP_CHOOSE, GO_BACK, FIXED_BY_HAND, KEYS_CHOOSE,
                     KEEP_SIGNED_FIRST, KEEP_TIME_LEFT, KEEP_SAME_KEY, EV_ROLLBACK, EV_KEPT,
                     ROLLBACK_ASK.replace(" [y/N] ", ""), KEEP_ASK.replace(" [y/N] ", "")):
            self.assertIn('"' + text + '"', src)
        approve = self.source("pezate-cli", "src", "dashboard_approve.rs")
        self.assertIn('"' + BACK + '"', approve)
        menu = self.source("pezate-cli", "src", "dashboard_menu.rs")
        for text in (M_ROLLBACK, M_KEEP):
            self.assertIn('"' + text + '"', menu)
        heading = self.source("pezate-render", "src", "heading.rs")
        self.assertIn('"' + KEPT + '"', heading)
        self.assertIn('"' + KEEP_SECOND_NEEDED, heading)

    def test_the_signature_form(self):
        # A made-up blob in the layout of PROTOCOL.sshsig.
        def s(b):
            return struct.pack(">I", len(b)) + b
        blob = (b"SSHSIG" + struct.pack(">I", 1) + s(s(b"ssh-ed25519") + s(b"k" * 32)) +
                s(b"pezate-keep/1") + s(b"") + s(b"sha512") + s(s(b"ssh-ed25519") + s(b"x" * 64)))
        b64 = base64.b64encode(blob).decode()
        arm = ("-----BEGIN SSH SIGNATURE-----\n" +
               "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) +
               "\n-----END SSH SIGNATURE-----\n")
        f = sshsig_form(arm)
        self.assertEqual((f["magic"], f["version"], f["key_type"], f["namespace"], f["hash"],
                          f["sig_type"], f["trailing"]),
                         ("SSHSIG", 1, "ssh-ed25519", "pezate-keep/1", "sha512", "ssh-ed25519", 0))
        raw = json.dumps({"op": "keep", "args": {"plan_id": "pp-1", "signature": arm}}).encode()
        got = request_form(raw)
        self.assertEqual(got["bytes"],
                         '{"op": "keep", "args": {"plan_id": "pp-1", "signature": "<signature>"}}')

    def test_squeeze(self):
        self.assertEqual(squeeze(["a", "a", "b", "a"]), ["a", "b", "a"])


if __name__ == "__main__":
    unittest.main()
