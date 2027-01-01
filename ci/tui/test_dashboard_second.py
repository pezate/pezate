# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the second approval of a plan from the Menu of
`pezate dashboard` (crate pezate-cli, dashboard_second.rs and
dashboard_decider.rs), and of the same approval with `pezate approve
--dangerous`, on a pseudo-terminal (tui_drive.py).

The Menu calls the functions of the command line, so each run does the
approval one way (PEZATE_SECOND_WAY=menu, cli or cli-no) and writes
what it sent and what the executor's audit log got to PEZATE_SIGNED_OUT.
The class Compare then compares a menu run with a cli run made from the
same state in another disposable VM: the request bytes with the
signature cut out and the plan's hash replaced (the plan of each VM is
made at its own time), the form of the signature, and the audit lines.

These cases sign and send a second approval. They run only inside a
disposable test VM, as root, never on a real server or a workstation.
Without PEZATE_DASHBOARD and PEZATE_SECOND_WAY every case but those of
Texts and Compare is skipped.

What the runner does before the run, inside the VM, as root:
1. Install the pezate package under test and finish the first-time
   setup (lib/guest.sh prepare) with [approval] second_signer = "other"
   and a synthetic update whose package the executor marks for the
   second stage, then lib/guest.sh plan and approve (the first stage
   only, signed with the scenario's key): the plan (PEZATE_SECOND_PLAN)
   waits in awaiting_second.
2. Make two members of pezate-admin. PEZATE_SIGNED_FIRST gets the
   scenario's key as its default approval key, so it holds the key of
   the first approval; PEZATE_SIGNED_SECOND gets its own key, made
   inside the VM, its .pub in /etc/pezate/signers.d. Each passphrase is
   on the first line of a file only root reads (PEZATE_SIGNED_FIRST_PASS,
   PEZATE_SIGNED_SECOND_PASS).
3. Run this file. With PEZATE_SECOND_WAY=menu: test_1 (the same key,
   refused by the executor), test_2 (no only goes back), test_3 (the
   other key, approved). With cli: test_1 and test_3 with the command.
   With cli-no (another VM from the same state): test_2 with the
   command, whose no rejects the whole plan. With
   PEZATE_SECOND_SIGNER=same (a configuration without
   [approval] second_signer, so "same"): test_1 only, where the key of
   the first approval gives the second one too. The runner may also
   make /etc/pezate/pezate.toml unreadable for the people: the screen
   then does not refuse the key itself, and the executor decides.
   PEZATE_SECOND_JA_TABLE (a copy of crates/pezate-i18n/ja.txt made for
   the run; no translated text is written in ci/): the people chose
   Japanese, and the Menu way checks the dashboard's texts in Japanese.
4. On the host: PEZATE_SECOND_COMPARE=<menu out>:<cli out> runs Compare.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_second.py
"""

import json
import os
import re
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
WAY = os.environ.get("PEZATE_SECOND_WAY", "")
PLAN = os.environ.get("PEZATE_SECOND_PLAN", "")
FIRST = os.environ.get("PEZATE_SIGNED_FIRST", "")
FIRST_PASS = os.environ.get("PEZATE_SIGNED_FIRST_PASS", "")
SECOND = os.environ.get("PEZATE_SIGNED_SECOND", "")
SECOND_PASS = os.environ.get("PEZATE_SIGNED_SECOND_PASS", "")
OUT = os.environ.get("PEZATE_SIGNED_OUT", "")
JA_TABLE = os.environ.get("PEZATE_SECOND_JA_TABLE", "")
COMPARE = os.environ.get("PEZATE_SECOND_COMPARE", "")
PACKAGE = os.environ.get("PEZATE_SECOND_PACKAGE", "scenario-synth-a")
# approval.second_signer of the run: "other" (the default of these
# runs) or "same" (pezate's default, one person may give both).
SIGNER = os.environ.get("PEZATE_SECOND_SIGNER", "other") or "other"

# The texts of the flow, in English (dashboard_second.rs, dashboard.rs,
# dashboard_menu.rs, dashboard_signed.rs, dashboard_approve.rs), with
# the key of each in the language tables.
TEXTS = {
    "waiting": ("Waiting for approval", "dash.t_waiting"),
    "keys_main": (td.KEYS_MAIN, "dash.keys_main"),
    "keys_menu": (tm.KEYS_MENU, "dash.keys_menu"),
    "menu_second": ("Second approval", "dash.menu_second"),
    "menu_reject": ("Reject", "dash.menu_reject"),
    "title": ("Plan {plan_id}", "dash.t_plan"),
    "read_to_end": ("Read to the end to go on. Line {n} of {m}", "dash.read_to_end"),
    "keys_second": ("a Second approval...  q Back", "dash.keys_second"),
    "shows_only": ("Second approval. This shows only the {k} marked steps, not the whole plan.",
                   "dash.second_shows_only"),
    "step_of": ("Step {i} ({n} of {k})", "dash.second_step_of"),
    "step_ask": ("Approve this step?", "dash.second_step_ask"),
    "whole_ask": ("Approve this procedure although the auditor did not review it?",
                  "dash.second_whole_ask"),
    "not_decided": ("Not approved and not rejected. The plan still waits for its second "
                    "approval until {time}. Next time, every step is asked again.",
                    "dash.second_not_decided"),
    "same_key": ("This key made the first approval. The second approval needs another "
                 "person's key. Nothing was signed.", "dash.second_same_key"),
    "ev_second": ("second approval signed on this screen", "dash.ev_second"),
    "passphrase": (ts.PASSPHRASE, "dash.passphrase"),
    "back": (ts.BACK, "dash.back"),
    "keys_back": (tm.KEYS_BACK, "dash.keys_back"),
}
# The texts of the command line (main.rs, screen.rs, pezate-ipc): the
# same in every language of the screen.
CLI_STEP_ASK = re.compile(rb"Approve step (\d+)\? \[y/N\] ")
CLI_WHOLE_ASK = b"Approve this procedure although the auditor did not review it? [y/N] "
APPROVED_STAGE2 = "Approved (stage 2)."
DECLINED = "declined; the procedure was rejected"
DECLINED_REASON = "second stage declined"
REFUSED_SAME = "executor refused: second_signer_must_differ (refused by the executor)"
CONFIRM_LABELS = (b"Plan: ", b"plan_hash ", b" approval_id ", b"Signature: ",
                  b"Signing key: ", b"Key fingerprint: SHA256:")
# Between the signature's line and the key that signs, when it is shown.
CONFIRM_FIRST = b"First approval signed by: "
CONFIRM_SECOND = re.compile(
    rb"Signature: second approval of (\d+) marked steps \(namespace pezate-approval/1\)")
NAMESPACE = "pezate-approval/1"
YN = b" [y/N] "
HASH = re.compile(r"sha256:[0-9a-f]{64}")


def text(name):
    """The text <name> in the language of the run (the part before its
    first {name} for a text with values)."""
    english, key = TEXTS[name]
    if not JA_TABLE:
        return ta.fixed_part(english)
    return TEXTS_JA[key]


def full(name, **values):
    """The text <name> with its values, in the language of the run."""
    english, key = TEXTS[name]
    t = TABLE[key] if JA_TABLE else english
    for k, v in values.items():
        t = t.replace("{" + k + "}", str(v))
    return t


TABLE = ta.read_table(JA_TABLE) if JA_TABLE else {}
TEXTS_JA = {k: ta.fixed_part(v) for k, v in TABLE.items()}


def squash(t):
    """<t> without its white space: a line broken to fit may lose the
    space where it broke, and Japanese lines break without spaces."""
    return "".join(t.split())


def has_text(out, name, **values):
    """Whether <out> (bytes) has the text <name>: every part of it
    around its values."""
    english, key = TEXTS[name]
    t = TABLE[key] if JA_TABLE else english
    parts = [x for x in re.split(r"\{[a-z_]+\}", t) if x.strip()]
    o = squash(out.decode("utf-8", "replace"))
    return all(squash(x) in o for x in parts)


def env_of(user):
    return ta.user_env(user, english=not JA_TABLE)


def pkg_version():
    r = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f", "${Version}", PACKAGE],
                       capture_output=True, text=True, timeout=30)
    return r.stdout.strip() if r.returncode == 0 else None


def can_run():
    return (td.can_run() and WAY in ("menu", "cli", "cli-no") and bool(PLAN) and
            bool(FIRST and FIRST_PASS and SECOND and SECOND_PASS))


def request_form(raw):
    """ts.request_form with the plan's hash replaced."""
    f = ts.request_form(raw)
    f["bytes"] = HASH.sub("<hash>", f["bytes"])
    return f


def saved(entries):
    return [{"op": e["op"], "form": request_form(e["raw"]),
             "answered": e["answered"],
             "answer": e["answer"].decode("utf-8", "replace")[:4000]}
            for e in entries if e["op"] not in td.READ_ONLY]


def sig_check(show, sent):
    """ssh-keygen -Y check-novalidate of the sent signature over the
    stage-2 record bytes of the show_second answer, in the approval
    namespace."""
    rec = json.loads(show["answer"].decode("utf-8"))["result"]["stage2"]
    sig = json.loads(sent["raw"].decode("utf-8"))["args"]["signature"]
    with tempfile.TemporaryDirectory() as tmp:
        sp = os.path.join(tmp, "sig")
        with open(sp, "w", encoding="utf-8") as f:
            f.write(sig)
        r = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "check-novalidate", "-n", NAMESPACE,
                            "-s", sp], input=rec.encode("utf-8"), capture_output=True,
                           timeout=30)
    return r.returncode


def page_of(s):
    """The inside of a full-screen page as its lines: a row that starts
    with "~ " goes on the row before it (a line broken to fit)."""
    out = []
    for r in tm.inner_rows(s):
        if r.startswith("~ ") and out:
            out[-1] += r[2:]
        else:
            out.append(r)
    return out


class Base(ts.Base):

    def dash(self, user, limit=600.0):
        argv = tm.user_argv(user, PEZATE, "dashboard", "--socket", self.relay.path,
                            "--interval", "2")
        p = d.Pty(argv, 80, 24, env=env_of(user), limit=limit)
        p.start()
        self.addCleanup(p.close)
        p.wait_screen(text("keys_main"))
        td.settle(p, 1.0)
        return p

    def command(self, user, *args, limit=600.0):
        argv = tm.user_argv(user, PEZATE, *args, "--socket", self.relay.path)
        p = d.Pty(argv, 200, 50, env=env_of(user), limit=limit)
        p.start()
        self.addCleanup(p.close)
        return p

    def leave(self, p):
        while text("keys_main") not in p.screen().text():
            td.key(p, b"q")
            td.settle(p, 0.5)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def choose_in_waiting(self, p, plan_id):
        for _ in range(6):
            title = [l for l in p.screen().lines() if text("waiting") in l]
            if title and ("> " + text("waiting")) in title[0]:
                break
            td.key(p, td.KEY_TAB)
            td.settle(p, 0.5)
        else:
            self.fail("the waiting pane never had the focus:\n" + p.screen().text())
        for _ in range(12):
            ps, _ = td.panes(p.screen().lines())
            _, rows = td.pane(ps, text("waiting"))
            if any(r.startswith("> ") and plan_id in r for r in rows):
                return
            td.key(p, b"j")
            td.settle(p, 0.3)
        self.fail("%s is not in the waiting pane:\n%s" % (plan_id, p.screen().text()))

    def open_second(self, p):
        """The Menu of PLAN, its entries, then Second approval and its
        screen read; the Menu's rows."""
        self.choose_in_waiting(p, PLAN)
        td.key(p, b"m")
        p.wait_screen(text("keys_menu"))
        td.settle(p, 0.5)
        rows = tm.inner_rows(p.screen())
        self.assertTrue(rows and PLAN in rows[0], rows)
        self.assertIn("awaiting_second", rows[0])
        plain = [r.replace("> ", "  ") for r in rows]
        self.assertIn("  " + text("menu_second"), plain)
        self.assertIn("  " + text("menu_reject"), plain)
        shows = self.relay.ops().count("show_second")
        td.key(p, b"g")
        for _ in range(16):
            td.settle(p, 0.3)
            if ("> " + text("menu_second")) in tm.inner_rows(p.screen()):
                break
            p.write(b"j")
        else:
            self.fail("no Second approval in the Menu:\n" + p.screen().text())
        # Choosing it sends nothing.
        self.assertEqual(self.relay.ops().count("show_second"), shows)
        td.key(p, td.KEY_ENTER)
        # The Menu's first row names the plan too: wait for the screen
        # read, whose first line is the count of marked steps.
        while squash(text("shows_only")) not in squash(" ".join(page_of(p.screen()))):
            p._pump(0.02)
            p._check_time("the screen of the second approval")
        self.assertIn(full("title", plan_id=PLAN), p.screen().text())
        self.assertEqual(self.relay.ops().count("show_second"), shows + 1)
        td.settle(p, 0.5)
        return rows

    def read_to_end(self, p):
        """Before the end: a, Enter, then G and a in one write do not go
        on; then the end. Returns whether the screen was longer than one
        window and the screen's text."""
        td.settle(p, 0.5)
        page = " ".join(page_of(p.screen()))
        self.assertIn(squash(text("shows_only")), squash(page))
        longer = text("read_to_end") in self.bottom(p)
        if longer:
            mark = len(p.out)
            for k in (b"a", td.KEY_ENTER, b"a"):
                td.key(p, k)
            self.quiet(p)
            self.assertIn(text("read_to_end"), self.bottom(p))
            self.nothing_signed(p.out[mark:])
            p.write(b"Ga")
            out = self.quiet(p)
            self.assertIn(text("keys_second"), self.bottom(p))
            self.nothing_signed(out)
            self.assertNotIn(YN, out)
        else:
            self.assertIn(text("keys_second"), self.bottom(p))
        p.wait_screen(text("keys_second"))
        rows = page_of(p.screen())
        self.assertTrue(any(re.search(r"plan_hash sha256:[0-9a-f]{64} ?approval_id [0-9a-f]+", r)
                            for r in rows), rows)
        return longer

    def nothing_signed(self, out):
        self.assertEqual(self.relay.ops().count("approve_dangerous"),
                         self.sent_before.get("approve_dangerous", 0))
        self.assertEqual(self.relay.ops().count("reject"), self.sent_before.get("reject", 0))
        self.assertIsNone(ts.PASS_ASK.search(out))

    def wait_more(self, p, start, asked):
        """Until one more question, the passphrase's prompt, or the line
        to go back: which came."""
        while True:
            out = p.out[start:]
            if out.count(YN) > asked:
                return "ask"
            if ts.PASS_ASK.search(out):
                return "pass"
            if text("back").encode() in out:
                return "back"
            p._pump(0.02)
            p._check_time("a question, the passphrase or the end")

    def a_then_confirm(self, p):
        """a, then y typed ahead (dropped), the lines to confirm on in
        order, and the first question alone. Returns where the output
        after a starts."""
        mark = len(p.out)
        td.settle(p, 0.5)
        p.write(b"a")
        time.sleep(0.05)
        p.write(b"y\r")
        self.assertEqual(self.wait_more(p, mark, 0), "ask", p.out[mark:])
        self.quiet(p)
        shown = p.out[mark:]
        # The y typed ahead answered nothing: one question, nothing sent.
        self.assertEqual(shown.count(YN), 1, shown)
        self.nothing_signed(shown)
        at = [shown.find(label) for label in CONFIRM_LABELS]
        self.assertNotIn(-1, at, shown)
        self.assertEqual(at, sorted(at), shown)
        self.assertTrue(CONFIRM_SECOND.search(shown), shown)
        self.assertLess(shown.rfind(b"Key fingerprint: SHA256:"), shown.find(YN))
        if CONFIRM_FIRST in shown:
            self.assertLess(shown.find(b"Signature: "), shown.find(CONFIRM_FIRST))
            self.assertLess(shown.find(CONFIRM_FIRST), shown.find(b"Signing key: "))
        self.first_line = [l for l in shown.decode("utf-8", "replace").splitlines()
                           if l.startswith(CONFIRM_FIRST.decode())]
        return mark

    def questions(self, p, mark, answers):
        """Answer the questions in turn with <answers> (the last one is
        used for the rest). Returns the questions seen and what came
        after the last answer ("pass" or "back")."""
        seen = []
        while True:
            q_end = p.out.rfind(YN, mark) + len(YN)
            line_start = p.out.rfind(b"\n", mark, q_end) + 1
            seen.append(p.out[line_start:q_end].decode("utf-8", "replace"))
            a = answers[min(len(seen) - 1, len(answers) - 1)]
            td.settle(p, 0.3)
            p.write(a + b"\r")
            got = self.wait_more(p, mark, len(seen))
            if got != "ask":
                return seen, got

    # -- the Menu -------------------------------------------------------

    def menu_way(self, user, passfile, expect):
        """One second approval from the Menu as <user>: expect is
        same_key, no or approved."""
        self.sent_before = {"approve_dangerous": self.relay.ops().count("approve_dangerous"),
                            "reject": self.relay.ops().count("reject")}
        p = self.dash(user)
        rows = self.open_second(p)
        longer = self.read_to_end(p)
        mark = self.a_then_confirm(p)
        res = {"menu_rows": rows, "longer": longer}
        if expect == "no":
            seen, got = self.questions(p, mark, [b"n"])
            self.assertEqual(got, "back")
            res["questions"] = seen
            p.wait_output(text("back").encode(), p.out[:mark].count(text("back").encode()) + 1)
            out = p.out[mark:]
            self.assertTrue(has_text(out, "not_decided"), out)
            res["not_decided"] = [l.strip() for l in out.decode("utf-8", "replace").splitlines()
                                  if squash(text("not_decided"))[:12] in squash(l)]
            res["first_line"] = self.first_line
            self.nothing_signed(out)
            td.settle(p, 0.5)
            p.write(td.KEY_ENTER)
            res["notice_page"] = self.notice_then_back(p)
            td.settle(p, 1.0)
            self.assertNotIn(text("ev_second"), p.screen().text())
            # Next time every step is asked again, from the first.
            self.open_second(p)
            self.read_to_end(p)
            mark2 = self.a_then_confirm(p)
            seen2, got2 = self.questions(p, mark2, [b"n"])
            self.assertEqual(got2, "back")
            self.assertEqual(seen2, seen)
            res["questions_again"] = seen2
            td.settle(p, 0.5)
            p.write(td.KEY_ENTER)
            self.notice_then_back(p)
            self.leave(p)
            self.assertEqual(self.relay.ops().count("approve_dangerous"),
                             self.sent_before["approve_dangerous"])
            self.assertEqual(self.relay.ops().count("reject"), 0)
            return res
        seen, got = self.questions(p, mark, [b"y"])
        res["questions"] = seen
        self.assertEqual(got, "pass", p.out[mark:])
        out = p.out[mark:]
        self.assertIn(text("passphrase").encode(), out)
        self.assertLess(out.find(text("passphrase").encode()), ts.PASS_ASK.search(out).start())
        td.settle(p, 0.3)
        p.write(ts.passphrase(passfile) + td.KEY_ENTER)
        p.wait_output(text("back").encode(), p.out[:mark].count(text("back").encode()) + 1)
        out = p.out[mark:].decode("utf-8", "replace")
        res["after_lines"] = [l.strip() for l in out.splitlines()[-8:]]
        res["first_line"] = self.first_line
        if expect == "same_key":
            self.assertTrue(has_text(out.encode(), "same_key"), out)
            self.assertIn(REFUSED_SAME, out)
            self.assertLess(squash(out).find(squash(text("same_key"))),
                            squash(out).find(squash(REFUSED_SAME)))
            self.assertNotIn(APPROVED_STAGE2, out)
        else:
            self.assertIn(APPROVED_STAGE2, out)
            self.assertFalse(has_text(out.encode(), "same_key"), out)
        td.settle(p, 0.5)
        p.write(td.KEY_ENTER)
        p.wait_screen(text("keys_main"))
        if expect == "approved":
            p.wait_screen(text("ev_second"))
        else:
            td.settle(p, 1.0)
            self.assertNotIn(text("ev_second"), p.screen().text())
        self.leave(p)
        self.assertEqual(self.relay.ops().count("approve_dangerous"),
                         self.sent_before["approve_dangerous"] + 1)
        self.assertEqual(self.relay.ops().count("reject"), 0)
        return res

    def notice_then_back(self, p):
        """After the Enter of a no: the page that says the plan was not
        decided, then q back to the panes. Returns the page's rows."""
        while True:
            t = p.screen().text()
            if text("keys_main") in t or text("keys_back") in t:
                break
            p._pump(0.02)
            p._check_time("the panes or the page after the answer")
        if text("keys_main") in p.screen().text():
            return []
        rows = page_of(p.screen())
        self.assertTrue(has_text(" ".join(rows).encode(), "not_decided"), rows)
        td.key(p, b"q")
        p.wait_screen(text("keys_main"))
        return rows

    # -- the command ----------------------------------------------------

    def cli_way(self, user, passfile, expect):
        p = self.command(user, "approve", "--dangerous", PLAN)
        seen = []
        answer = b"n" if expect == "no" else b"y"
        while True:
            got = None
            while got is None:
                out = p.out
                if out.count(YN) > len(seen):
                    got = "ask"
                elif ts.PASS_ASK.search(out):
                    got = "pass"
                else:
                    p._pump(0.02)
                    p._reap()
                    if p.status is not None:
                        got = "exit"
                    else:
                        p._check_time("a question or the passphrase")
            if got != "ask":
                break
            q_end = p.out.rfind(YN) + len(YN)
            seen.append(p.out[p.out.rfind(b"\n", 0, q_end) + 1:q_end].decode())
            td.settle(p, 0.5)
            p.write(answer + b"\r")
        if got == "pass":
            td.settle(p, 0.3)
            p.write(ts.passphrase(passfile) + td.KEY_ENTER)
        code = p.wait_exit()
        out = p.out.decode("utf-8", "replace")
        res = {"exit": code, "questions": seen}
        if expect == "no":
            self.assertEqual(got, "exit")
            self.assertIn(DECLINED, out)
            self.assertNotEqual(code, 0, out)
        elif expect == "same_key":
            self.assertIn(REFUSED_SAME, out)
            self.assertNotEqual(code, 0, out)
            res["refusal"] = [l for l in out.splitlines() if "second_signer_must_differ" in l][:2]
        else:
            self.assertIn(APPROVED_STAGE2, out)
            self.assertEqual(code, 0, out)
        return res

    def record(self, name, res, mark):
        lines = mark.new_lines()
        shows = self.relay.of("show_second")
        sent = self.relay.of("approve_dangerous")
        res["sig_check"] = [sig_check(shows[-1], e) for e in sent] if shows else []
        res["ops"] = self.relay.ops()
        res["state_after"] = status_of(PLAN).get("state")
        res["package_after"] = pkg_version()
        ts.write_out("%s-%s.json" % (name, WAY), {
            "result": res, "requests": saved(self.relay.raw), "audit": lines,
            "audit_shapes": [ts.audit_shape(o) for o in lines]})
        return lines


def status_of(plan_id):
    """The plan's fields from `pezate status <plan_id> --json` (state,
    not_after when it says it)."""
    try:
        full_st = ts.status_json(plan_id)
    except ValueError:
        return {}
    out = {"state": full_st.get("state")}
    for k in ("not_after", "second_not_after", "approval_not_after"):
        if full_st.get(k):
            out["not_after"] = full_st.get(k)
            break
    return out


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD, PEZATE_SECOND_WAY or the people not set")
class Second(Base):

    def setUp(self):
        super().setUp()
        self.p0 = status_of(PLAN)
        self.pkg0 = pkg_version()

    def test_1_the_key_of_the_first_approval_is_refused_by_the_executor(self):
        if WAY == "cli-no":
            self.skipTest("the cli-no run checks only the answer no")
        self.assertEqual(self.p0.get("state"), "awaiting_second", self.p0)
        mark = tm.AuditMark()
        res = {"way": WAY, "package_before": self.pkg0, "signer": SIGNER}
        expect = "approved" if SIGNER == "same" else "same_key"
        if WAY == "menu":
            res["menu"] = self.menu_way(FIRST, FIRST_PASS, expect)
        else:
            res["cli"] = self.cli_way(FIRST, FIRST_PASS, expect)
        time.sleep(2)
        self.record("same", res, mark)
        if SIGNER == "same":
            # One person may give both approvals: nothing refuses it.
            self.assertEqual(res["state_after"], "approved", res)
            self.assertEqual(len(self.relay.of("approve_dangerous")), 1, res["ops"])
            self.assertEqual(res["sig_check"], [0])
            return
        self.assertEqual(res["state_after"], "awaiting_second", res)
        self.assertEqual(res["package_after"], self.pkg0)
        self.assertEqual(len(self.relay.of("approve_dangerous")), 1, res["ops"])
        self.assertEqual(res["sig_check"], [0])
        answer = self.relay.of("approve_dangerous")[0]["answer"].decode("utf-8", "replace")
        self.assertIn("second_signer_must_differ", answer)

    def test_2_no_only_goes_back_from_the_menu_and_rejects_from_the_command(self):
        if WAY == "cli" or SIGNER == "same":
            self.skipTest("this run does not answer no")
        self.assertEqual(self.p0.get("state"), "awaiting_second", self.p0)
        mark = tm.AuditMark()
        res = {"way": WAY, "package_before": self.pkg0}
        if WAY == "menu":
            res["menu"] = self.menu_way(SECOND, SECOND_PASS, "no")
        else:
            res["cli"] = self.cli_way(SECOND, SECOND_PASS, "no")
        time.sleep(2)
        self.record("no", res, mark)
        self.assertEqual(self.relay.of("approve_dangerous"), [])
        self.assertEqual(res["package_after"], self.pkg0)
        if WAY == "menu":
            self.assertEqual(res["state_after"], "awaiting_second", res)
            self.assertEqual(self.relay.of("reject"), [])
        else:
            self.assertEqual(res["state_after"], "rejected", res)
            rejects = self.relay.of("reject")
            self.assertEqual(len(rejects), 1, res["ops"])
            args = json.loads(rejects[0]["raw"].decode("utf-8"))["args"]
            self.assertEqual(args.get("reason"), DECLINED_REASON, args)

    def test_3_another_persons_key_is_accepted(self):
        if SIGNER == "same":
            self.skipTest("the same-signer run checks only test_1")
        if WAY == "cli-no":
            self.skipTest("the cli-no run checks only the answer no")
        self.assertEqual(self.p0.get("state"), "awaiting_second", self.p0)
        mark = tm.AuditMark()
        res = {"way": WAY, "package_before": self.pkg0}
        if WAY == "menu":
            res["menu"] = self.menu_way(SECOND, SECOND_PASS, "approved")
        else:
            res["cli"] = self.cli_way(SECOND, SECOND_PASS, "approved")
        time.sleep(2)
        self.record("other", res, mark)
        self.assertEqual(len(self.relay.of("approve_dangerous")), 1, res["ops"])
        self.assertEqual(res["sig_check"], [0])
        self.assertEqual(self.relay.of("reject"), [])
        self.assertIn(res["state_after"], ("approved", "running", "verifying", "done",
                                           "needs_attention"), res)


def cut(obj):
    """The audit shapes up to the line of the approve_dangerous request
    (what the executor wrote later, after the plan was approved, depends
    on time)."""
    shapes = obj["audit_shapes"]
    for i, line in enumerate(obj["audit"]):
        if (line.get("data") or {}).get("op") == "approve_dangerous":
            return shapes[:i + 1]
    return shapes


@unittest.skipUnless(len(COMPARE.split(":")) == 2, "PEZATE_SECOND_COMPARE not set")
class Compare(unittest.TestCase):
    """On the host: a menu run and a cli run, from the same state."""

    def load(self, which, name):
        menu, cli = COMPARE.split(":")
        way = "menu" if which == "menu" else "cli"
        with open(os.path.join(menu if which == "menu" else cli, "%s-%s.json" % (name, way)),
                  encoding="utf-8") as f:
            return json.load(f)

    def sent(self, obj, op):
        return [r["form"] for r in obj["requests"] if r["op"] == op]

    def both(self, name):
        m, c = self.load("menu", name), self.load("cli", name)
        for op in ("show_second", "approve_dangerous", "reject"):
            self.assertEqual(self.sent(m, op), self.sent(c, op), op)
        self.assertEqual(cut(m), cut(c))
        self.assertEqual(m["result"]["state_after"], c["result"]["state_after"])
        return m, c

    def test_same_key_requests_and_audit(self):
        m, c = self.both("same")
        self.assertEqual(len(self.sent(m, "approve_dangerous")), 1)

    def test_other_key_requests_and_audit(self):
        m, c = self.both("other")
        self.assertEqual(len(self.sent(m, "approve_dangerous")), 1)
        self.assertEqual(m["result"]["state_after"], "approved")


SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):

    def source(self, *path):
        with open(os.path.join(SOURCE, *path), encoding="utf-8") as f:
            return re.sub(r'"\s*\n\s*"', "", f.read())

    def test_the_texts_are_those_of_the_source(self):
        src = "".join(self.source("pezate-cli", "src", n) for n in (
            "dashboard_second.rs", "dashboard.rs", "dashboard_menu.rs", "dashboard_signed.rs",
            "dashboard_approve.rs"))
        for name, (english, _) in TEXTS.items():
            if english in (td.KEYS_MAIN, tm.KEYS_MENU):
                continue
            self.assertIn('"' + english + '"', src, name)
        main = self.source("pezate-cli", "src", "main.rs")
        for t in (APPROVED_STAGE2, DECLINED, DECLINED_REASON,
                  CLI_WHOLE_ASK.decode().replace(" [y/N] ", "")):
            self.assertIn('"' + t + '"', main)
        self.assertIn('"Approve step {i}?"', main)
        screen = self.source("pezate-cli", "src", "screen.rs")
        self.assertIn('"second approval of {k} marked steps (namespace {namespace})"', screen)
        self.assertIn('"First approval signed by: ', screen)
        ipc = self.source("pezate-ipc", "src", "lib.rs")
        self.assertIn('"refused by the executor"', ipc)
        exe = self.source("pezate-exec", "src", "lib.rs")
        self.assertIn('no("second_signer_must_differ")', exe)

    def test_the_keys_are_in_the_tables(self):
        table = ta.read_table(os.path.join(SOURCE, "pezate-i18n", "ja.txt"))
        for name, (_, key) in TEXTS.items():
            self.assertIn(key, table, name)

    def test_request_form_replaces_the_hash(self):
        raw = json.dumps({"op": "approve_dangerous", "args": {
            "plan_id": "pp-1", "plan_hash": "sha256:" + "a" * 64, "signature": None}}).encode()
        self.assertEqual(request_form(raw)["bytes"],
                         '{"op": "approve_dangerous", "args": {"plan_id": "pp-1", '
                         '"plan_hash": "<hash>", "signature": null}}')


if __name__ == "__main__":
    unittest.main()
