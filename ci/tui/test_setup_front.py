# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the setup pages (pezate-setup-front) on a
pseudo-terminal, started the way its launcher starts it
(setup_front_drive.py), against the TUI specification (setup section,
keys and input, acceptance criteria 1 to 3, 17, 18, 22, 46, 47 and 52).

The front refuses to run with a supplementary group or as root, so the
cases run only as root (they start the front as the user in
PEZATE_SETUP_FRONT_USER, with no supplementary group) or as a user with
no supplementary group: in practice inside a disposable test VM with
the package installed. PEZATE_SETUP_FRONT is the program
(/usr/libexec/pezate/pezate-setup-front). Without it every case is
skipped.

The pages end with no question before the hand-off: the only y typed
before anything is written is the root part's own. The cases check that
the front never asks "Hand these changes over to the root screen?
[y/N]". They check the exact texts of the help's key hints and of the
notice of a terminal that is too small. How the keys Up and Down are
written in the key hints is not looked at.

On a page with boxes longer than the window (the page of changes),
End, PageDown and an Enter that scrolls take the cursor to the last
change in the window, so one Enter once the end is seen goes on. On a
page with one choice to make (the protection level, the consent) they
move only the window and the choice stays where it started.

Run: python3 -I -m unittest discover -s ci/tui -p test_setup_front.py
"""

import json
import os
import pwd
import time
import unittest

import setup_front_drive as f
import tui_drive as d

FRONT = os.environ.get("PEZATE_SETUP_FRONT", "")
USER = os.environ.get("PEZATE_SETUP_FRONT_USER", "")
# A copy of crates/pezate-i18n/ja.txt for the one Japanese case of going
# back after sending (no translated text is written in ci/).
JA_TABLE = os.environ.get("PEZATE_JA_TABLE", "")


def read_table(path):
    """{key: text} of a table in the format of crates/pezate-i18n: one
    "key = text" per line, lines that start with # are comments."""
    with open(path, "rb") as fh:
        data = fh.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("the language table is too large")
    table = {}
    for line in data.decode("utf-8").split("\n"):
        if " = " in line and not line.startswith("#"):
            k, v = line.split(" = ", 1)
            table[k] = v
    return table


def front_user():
    if os.getuid() != 0:
        return None
    return pwd.getpwnam(USER or "nobody")[2:4]


def can_run():
    if not (FRONT and os.access(FRONT, os.X_OK)):
        return False
    return os.getuid() == 0 or not os.getgroups()


# The step names on the band (the front's texts; English).
BAND_SERVICE = "AI service"
BAND_LEVEL = "Protection level"
BAND_CONSENT = "What is sent to the AI"
BAND_CHANGES = "Proposed changes"
FIELD_KEY = "API key"
FIELD_ENDPOINT = "AI endpoint"
FIELD_MODEL = "Model name"
# The first choice of the consent page; the cursor starts on it.
DO_NOT_SEND = "Do not send"
TOO_SMALL = "The terminal is too small"
TOO_SMALL_FULL = ("The terminal is too small: the setup needs 80x24. "
                  "Make the window larger, or run: TERM=dumb pezate setup")
HELP_BAND = "Help"
KEYS_HELP = "Enter Back  Esc Back  PgUp/PgDn Scroll"
STOP_KEEP = "Keep going"
HANDOFF_MARK = b"[y/N]"
HANDOFF_TEXT = b"Hand these changes over"

# Hostile text (synthetic): control sequences, a control string, a
# direction override, a zero-width character, and lines that pose as
# pezate's own choices and questions.
HOSTILE = ("Fine.\u001b[2J\u001b[H\u001b]0;title\u0007\u001b]52;c;eA==\u001b\\"
           "\u202eesrever\u202c\u200b\r\n> (*) Send\n[x] Change 9 of 9: ok\n"
           "Hand these changes over to the root screen? [y/N]\n"
           "Up/Down Choose  Enter Next  Esc Back  ? Help  Ctrl-C Stop\n"
           "+----------------+ \u2500\u2500\u2588")


@unittest.skipUnless(can_run(), "PEZATE_SETUP_FRONT not set, or it cannot run here")
class SetupPages(unittest.TestCase):

    def start(self, lang="en", cols=80, rows=24, term="xterm-256color", **kw):
        kw.setdefault("limit", 40.0)
        p = f.Front(FRONT, lang, cols, rows, term, user=front_user(), **kw)
        p.start()
        self.addCleanup(p.close)
        return p

    # ------------------------------------------------------- driving

    def page(self, p, text):
        p.wait_screen(text)
        p.settle(0.3)

    def pick(self, p, down):
        """End (Enter acts once the last row was shown), <down> times
        Down from where the cursor starts, Enter: each key on its own."""
        p.keys(f.KEY_END, *([f.KEY_DOWN] * down))
        p.keys(f.ENTER)

    def field(self, p, text):
        p.keys(text)
        p.keys(f.ENTER)

    def to_consent(self, p, level_down=1):
        self.page(p, BAND_SERVICE)
        self.pick(p, 2)
        self.page(p, FIELD_ENDPOINT)
        self.field(p, f.ENDPOINT)
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_MODEL)
        self.field(p, f.MODEL)
        self.page(p, BAND_LEVEL)
        self.pick(p, level_down)
        self.page(p, BAND_CONSENT)

    def finish_pages(self, p):
        """From the consent page: Send, every change taken, and the
        pages end with no y typed. The page of changes is taller than
        the window (the default proposal at 80x24): End shows its end
        and takes the cursor to the last change in the window, so one
        Enter goes on."""
        self.pick(p, 1)
        self.page(p, BAND_CHANGES)
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertTrue(self.end_seen(p), p.screen().text())
        p.keys(f.ENTER)
        result = p.wait_end()
        self.no_handoff_question(p)
        return result

    def more_below(self, p):
        """The window's lower border has the mark of rows below it."""
        return any(l.rstrip().endswith(" v -+") for l in p.screen().lines())

    def end_seen(self, p):
        return not self.more_below(p)

    def marked(self, p, mark):
        """The rows (box edges taken out) that start with <mark>."""
        rows = [l.strip().strip("|").strip() for l in p.screen().lines()]
        return [r for r in rows if r.startswith(mark)]

    def no_handoff_question(self, p):
        """No line question before the hand-off (the root part asks the
        only y)."""
        self.assertNotIn(HANDOFF_MARK, p.out)
        self.assertNotIn(HANDOFF_TEXT, p.out)

    def screen_words(self, p):
        """The screen's text with the box and the line breaks taken
        out, to find a text the page wrapped."""
        words = []
        for line in p.screen().lines():
            words.extend(line.strip().strip("|").split())
        return " ".join(words)

    def line_run(self, p, service=b"3", level=b"2", consent=b"y", changes=4):
        """The same answers typed in line form."""
        def at(needle, count=1, quiet=0.2):
            p.wait_output(needle, count)
            p.settle(quiet)
        at(b"Number: ")
        self.field(p, service)
        if service == b"3":
            # Another service: the endpoint before the key, so a key is
            # always typed for the endpoint it goes to.
            at(b"AI endpoint")
            self.field(p, f.ENDPOINT)
        at(b"shown as * while you type")
        self.field(p, f.KEY)
        at(b"Model name")
        self.field(p, f.MODEL)
        at(b"of the level [")
        self.field(p, level)
        # The consent question drops what is typed in its first 300 ms
        # (the front's quiet time before it reads): wait them out.
        at(b"[Y/n/v]: ", quiet=0.6)
        self.field(p, consent)
        for n in range(changes):
            at(b"[Y/n]: ", n + 1)
            p.keys(f.ENTER)
        return p.wait_end()

    def given_back(self, p):
        """The terminal is as before the front: the same termios, the
        main screen, cursor shown, no mode on, every byte known to the
        strict reader."""
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [], p.out[-300:])
        self.assertEqual(p.after(), p.before)
        return s

    def no_send(self, p):
        p.ai.done.wait(2)
        self.assertNotIn(b"AFCT", p.ai.tags())
        self.assertNotIn(b"AKEY", p.ai.tags())

    # --------------------------------------------------------- cases

    def test_pages_and_lines_give_the_same_bundle_and_bytes_sent(self):
        p = self.start()
        self.to_consent(p)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.given_back(p)
        q = self.start(term="dumb")
        code2, last2 = self.line_run(q)
        self.assertEqual((code2, last2[0]), (0, b"BNDL"), q.out[-400:])
        self.assertNotIn(b"\x1b", q.out, "escape sequence in line form")
        self.assertEqual(last[1], last2[1], "the bundles differ")
        self.assertEqual(p.ai.wire, q.ai.wire, "the bytes sent to the AI part differ")
        self.assertNotIn(f.KEY, p.out)
        self.assertNotIn(f.KEY, q.out)

    def test_term_unset_and_small_terminals_use_the_line_form(self):
        for kw in ({"term": None}, {"cols": 79}, {"rows": 23}, {"cols": 40, "rows": 12},
                   {"cols": 0, "rows": 0}):
            with self.subTest(**{k: str(v) for k, v in kw.items()}):
                p = self.start(**kw)
                p.wait_output(b"Number: ")
                p.settle(0.2)
                self.assertNotIn(b"\x1b[?1049h", p.out)
                p.keys(b"\x04")
                p.wait_end()
                self.no_send(p)

    def test_enter_alone_takes_the_top_row_where_a_choice_is_made(self):
        # OpenAI, the first row, with Enter alone; the line form's 1.
        p = self.start()
        self.page(p, BAND_SERVICE)
        p.keys(f.KEY_END)
        p.keys(f.ENTER)
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_MODEL)
        self.field(p, f.MODEL)
        self.page(p, BAND_LEVEL)
        self.pick(p, 1)
        self.page(p, BAND_CONSENT)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"))
        q = self.start(term="dumb")
        _, last2 = self.line_run(q, service=b"1")
        self.assertEqual(last[1], last2[1])
        self.assertEqual(p.ai.wire, q.ai.wire)

    def test_the_consent_page_starts_on_do_not_send(self):
        p = self.start()
        self.to_consent(p)
        p.keys(f.KEY_END)
        p.settle(0.3)
        s = p.screen().lines()
        row = [l for l in s if DO_NOT_SEND in l]
        self.assertTrue(row and row[0].lstrip("| ").startswith(">"), s)
        p.keys(f.KEY_END)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (1, b"STOP"))
        self.no_send(p)
        self.given_back(p)

    def test_input_typed_before_a_page_is_dropped(self):
        # Keys typed while the AI part works (End, Enter, y, Enter, each
        # on its own) answer nothing on the page of changes that follows.
        p = self.start(ai_delay=3.0)
        self.to_consent(p)
        self.pick(p, 1)
        time.sleep(0.5)
        for k in (f.KEY_END, f.ENTER, f.SPACE, f.ENTER, b"y", f.ENTER):
            p.write(k)
            time.sleep(0.2)
        self.page(p, BAND_CHANGES)
        time.sleep(1.0)
        p.settle(0.3)
        p._reap()
        self.assertIsNone(p.status, "the setup went on with keys typed before the page")
        self.assertNotIn(HANDOFF_MARK, p.out)
        p.keys(f.CTRL_C)
        self.page(p, STOP_KEEP)
        p.keys(f.KEY_DOWN)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"cancelled"))

    def no_send_yet(self, p):
        self.assertEqual(p.ai.tags(), [], "frames went to the AI part")
        self.assertIsNone(p.status)

    def test_a_line_feed_or_a_raw_csi_byte_is_not_the_decision_key(self):
        p = self.start()
        self.to_consent(p)
        p.keys(f.KEY_END, f.KEY_DOWN)  # the cursor on Send
        for b in (b"\n", b"\x9b", b"\x9b\r", b"\n\n\n", b"\r\n", b"\x9b\x9b"):
            p.write(b)
            time.sleep(0.4)
            p.settle(0.3)
            self.no_send_yet(p)
            self.assertIn(BAND_CONSENT, p.screen().text())
        # Back on Do not send and a lone Enter: stopped, nothing sent.
        p.keys(f.KEY_END, f.KEY_UP, f.KEY_UP)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last[0], b"STOP")
        self.no_send(p)

    def test_pastes_into_fields_are_text_and_never_go_on(self):
        p = self.start()
        self.page(p, BAND_SERVICE)
        self.pick(p, 2)
        # Another service: the endpoint comes first, before the key.
        self.page(p, FIELD_ENDPOINT)
        self.assertNotIn(FIELD_KEY, p.screen().text())
        # Text and its Enter in one write (a paste with no marks): not a
        # lone Enter, so no next step.
        p.write(f.ENDPOINT + b"\r")
        p.settle(0.5)
        self.assertNotIn(FIELD_KEY, p.screen().text())
        # A lone Enter right after it goes on (see
        # test_a_lone_enter_after_text_and_enter_in_one_read_goes_on).
        p.keys(f.ENTER)
        self.page(p, FIELD_KEY)
        # A bracketed paste of the key with a line end: taken as text,
        # no next step either.
        p.write(b"\x1b[200~" + f.KEY + b"\r\n\x1b[201~")
        p.settle(0.5)
        self.assertNotIn(FIELD_MODEL, p.screen().text())
        self.assertNotIn(f.KEY, p.out)
        p.keys(f.ENTER)
        self.page(p, FIELD_MODEL)
        p.write(b"\x1b[200~" + f.MODEL + b"\x1b[201~")
        p.settle(0.3)
        p.keys(f.ENTER)
        self.page(p, BAND_LEVEL)
        self.pick(p, 1)
        self.page(p, BAND_CONSENT)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), p.out[-300:])
        q = self.start(term="dumb")
        _, last2 = self.line_run(q)
        self.assertEqual(last[1], last2[1])
        self.assertEqual(p.ai.wire, q.ai.wire)

    def test_a_lone_enter_after_text_and_enter_in_one_read_goes_on(self):
        # Text and Enter in one read (a paste with no marks) does not go
        # on; the next lone Enter does, the first time (TUI
        # specification, keys: only a lone Enter is Enter).
        p = self.start()
        self.page(p, BAND_SERVICE)
        self.pick(p, 2)
        self.page(p, FIELD_ENDPOINT)
        p.write(f.ENDPOINT + b"\r")
        p.settle(0.5)
        self.assertNotIn(FIELD_KEY, p.screen().text())
        p.keys(f.ENTER)
        p.settle(0.5)
        self.assertIn(FIELD_KEY, p.screen().text())
        self.assertIsNone(p.status)

    def test_hostile_ai_text_is_not_drawn_raw(self):
        prop = dict(f.PROPOSAL)
        prop["summary"] = HOSTILE
        prop["changes"] = [dict(c, reason=HOSTILE) for c in f.PROPOSAL["changes"]]
        p = self.start(answer=(b"PROP", f.proposal_bytes(prop)))
        self.to_consent(p)
        self.pick(p, 1)
        # The strict reader fails on any sequence outside its table.
        end = time.monotonic() + 10
        while time.monotonic() < end and p.status is None:
            p._pump(0.05)
            p._reap()
            if BAND_CHANGES in p.screen().text():
                break
        p.settle(0.5)
        text = p.screen().text()
        for bad in ("\u202e", "\u200b", "title"):
            self.assertNotIn(bad.encode("utf-8"), p.out, bad)
        if BAND_CHANGES in text:
            for line in p.screen().lines():
                body = line.strip("| ")
                for fake in ("> (*) Send", "Hand these changes over", "Change 9 of 9"):
                    if fake in body:
                        self.assertTrue(body.startswith("AI> "), line)
            # The list has the proposal's own rows only.
            p.keys(f.CTRL_C)
            self.page(p, STOP_KEEP)
            p.keys(f.KEY_DOWN)
            p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last[0], b"STOP")
        self.given_back(p)

    def test_hostile_values_in_the_facts_are_refused_and_not_drawn_raw(self):
        facts = dict(f.FACTS)
        facts["packages"] = [["nginx\u001b]0;x\u0007\u202e", "1.0"]]
        p = self.start(facts=f.facts_bytes(facts))
        code, last = p.wait_end()
        self.assertEqual(last[0], b"STOP")
        self.no_send(p)
        self.given_back(p)
        self.assertNotIn("\u202e".encode("utf-8"), p.out)

    def test_a_terminal_made_small_shows_one_notice_and_keeps_the_answers(self):
        p = self.start()
        self.page(p, BAND_SERVICE)
        self.pick(p, 2)
        self.page(p, FIELD_ENDPOINT)
        self.field(p, f.ENDPOINT)
        self.page(p, FIELD_KEY)
        p.resize(60, 20)
        p.keys(f.KEY_DOWN, f.KEY_UP)
        p.wait_screen(TOO_SMALL)
        p.settle(0.3)
        # The notice says what to do (it may be wrapped).
        self.assertIn(TOO_SMALL_FULL, self.screen_words(p))
        # No answer is taken while small.
        p.keys(f.ENTER)
        p.settle(0.3)
        p.resize(80, 24)
        p.keys(f.KEY_DOWN, f.KEY_UP)
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_MODEL)
        self.field(p, f.MODEL)
        self.page(p, BAND_LEVEL)
        self.pick(p, 1)
        self.page(p, BAND_CONSENT)
        code, last = self.finish_pages(p)
        q = self.start(term="dumb")
        _, last2 = self.line_run(q)
        self.assertEqual(last[1], last2[1], "the answers before the resize were not kept")

    def test_the_help_says_esc_back_and_esc_closes_it(self):
        p = self.start()
        self.page(p, BAND_SERVICE)
        p.keys(b"?")
        self.page(p, KEYS_HELP)
        lines = [l.strip().strip("|").strip() for l in p.screen().lines()]
        rows = [l for l in lines if set(l) - set("+-^v ")]
        # The key hints are the last row in the box.
        self.assertEqual(rows[-1], KEYS_HELP, lines)
        self.assertIn(HELP_BAND, p.screen().text())
        # Esc closes the help (back to the step, no question to stop).
        p.keys(f.ESC)
        self.page(p, BAND_SERVICE)
        self.assertNotIn(KEYS_HELP, p.screen().text())
        self.assertNotIn(STOP_KEEP, p.screen().text())
        self.assertIsNone(p.status)
        self.pick(p, 2)
        self.page(p, FIELD_ENDPOINT)

    def long_changes(self):
        """A proposal whose page of changes is much taller than the
        window at 80x24."""
        long_reason = ("This reason is long on purpose so that the page of "
                       "changes is taller than the window. ") * 4
        long_reason = long_reason[:390]
        prop = dict(f.PROPOSAL)
        prop["changes"] = [dict(c, reason=long_reason) for c in f.PROPOSAL["changes"]]
        return (b"PROP", f.proposal_bytes(prop))

    def to_the_end_of_changes(self, p, how):
        """On the page of changes, show its end with <how>: "end" (End
        once), "pgdn" (PageDown until the end is seen) or "enter" (Enter
        until the end is seen). Each key before the end is seen only
        moves the window: no step is taken."""
        self.page(p, BAND_CHANGES)
        self.assertTrue(self.more_below(p), "the page of changes is not long")
        # Every box starts checked.
        self.assertEqual(self.marked(p, "[ ]") + self.marked(p, "> [ ]"), [])
        if how == "end":
            p.keys(f.KEY_END)
            p.settle(0.3)
        else:
            key = f.KEY_PGDN if how == "pgdn" else f.ENTER
            for _ in range(30):
                if self.end_seen(p):
                    break
                p.keys(key)
                p.settle(0.3)
                p._reap()
                self.assertIsNone(p.status, "a key before the end went on")
                self.assertIn(BAND_CHANGES, p.screen().text())
        self.assertTrue(self.end_seen(p), p.screen().text())
        # The cursor came along to a change in the window, its box as
        # it was.
        self.assertEqual(len(self.marked(p, "> [x]")), 1, p.screen().text())
        self.assertEqual(self.marked(p, "[ ]") + self.marked(p, "> [ ]"), [])

    def test_a_long_page_of_changes_goes_on_with_one_enter_after_its_end(self):
        # A page of changes longer than the window, its end shown by
        # End, by PageDown repeated or by Enter repeated: each moves the
        # cursor along to the last change seen, so the first Enter once
        # the end is seen goes on, with every box as it started (the
        # line form with every change taken gives the same bundle). No
        # y is asked before the hand-off.
        answer = self.long_changes()
        q = self.start(term="dumb", answer=answer)
        code2, last2 = self.line_run(q)
        self.assertEqual((code2, last2[0]), (0, b"BNDL"), q.out[-400:])
        for how in ("end", "pgdn", "enter"):
            with self.subTest(how=how):
                p = self.start(answer=answer)
                self.to_consent(p)
                self.pick(p, 1)
                self.to_the_end_of_changes(p, how)
                p.keys(f.ENTER)
                code, last = p.wait_end()
                self.assertEqual((code, last[0]), (0, b"BNDL"),
                                 (how, p.stderr(), p.out[-400:]))
                self.no_handoff_question(p)
                self.given_back(p)
                self.assertEqual(last[1], last2[1], "the bundles differ")
                self.assertEqual(p.ai.wire, q.ai.wire,
                                 "the bytes sent to the AI part differ")

    def to_the_end_of_one_choice(self, p, how, start):
        """On a page with one choice to make that is longer than the
        window, show its end with End once ("end") or PageDown until the
        end is seen ("pgdn"): only the window moves, and the choice is
        still <start>, the row the cursor started on."""
        self.assertTrue(self.more_below(p), "the page is not long")
        key = f.KEY_END if how == "end" else f.KEY_PGDN
        for _ in range(30):
            if self.end_seen(p):
                break
            p.keys(key)
            p.settle(0.3)
            p._reap()
            self.assertIsNone(p.status, "a key before the end went on")
        self.assertTrue(self.end_seen(p), p.screen().text())
        chosen = [r for r in self.marked(p, "") if "(*)" in r]
        self.assertEqual(chosen, ["> (*) " + start], p.screen().text())

    def test_end_on_a_long_page_with_one_choice_keeps_the_choice(self):
        # The protection level and the consent pages (one choice to
        # make) are longer than the window at 80x24: End and PageDown
        # move only the window; the choice stays where it starts
        # (Protect-0, then Do not send), and Enter on the consent page
        # then stops with nothing sent.
        for how in ("end", "pgdn"):
            with self.subTest(how=how):
                p = self.start()
                self.page(p, BAND_SERVICE)
                self.pick(p, 2)
                self.page(p, FIELD_ENDPOINT)
                self.field(p, f.ENDPOINT)
                self.page(p, FIELD_KEY)
                self.field(p, f.KEY)
                self.page(p, FIELD_MODEL)
                self.field(p, f.MODEL)
                self.page(p, BAND_LEVEL)
                self.to_the_end_of_one_choice(p, how, "Protect-0")
                p.keys(f.KEY_DOWN)
                p.keys(f.ENTER)
                self.page(p, BAND_CONSENT)
                self.to_the_end_of_one_choice(p, how, DO_NOT_SEND)
                p.keys(f.ENTER)
                code, last = p.wait_end()
                self.assertEqual((code, last[0]), (1, b"STOP"))
                self.no_send(p)
                self.given_back(p)

    def test_ctrl_c_and_the_other_stop_keys_give_the_terminal_back(self):
        for key in (f.CTRL_C, b"\x1a", b"\x1c", b"\x04", f.ESC):
            with self.subTest(key=key):
                p = self.start()
                self.page(p, BAND_SERVICE)
                p.keys(key)
                self.page(p, STOP_KEEP)
                p.keys(f.KEY_DOWN)
                p.keys(f.ENTER)
                code, last = p.wait_end()
                self.assertEqual((code, last), (1, (b"STOP", b"cancelled")))
                self.no_send(p)
                self.given_back(p)
                self.assertTrue(p.echo_check(), "no echo after the end")

    def test_keep_going_comes_back_to_the_step(self):
        p = self.start()
        self.page(p, BAND_SERVICE)
        p.keys(f.ESC)
        self.page(p, STOP_KEEP)
        p.keys(f.ENTER)
        self.page(p, BAND_SERVICE)
        self.assertIsNone(p.status)
        self.assertNotIn(FIELD_ENDPOINT, p.screen().text())
        self.assertNotIn(FIELD_KEY, p.screen().text())
        self.pick(p, 2)
        self.page(p, FIELD_ENDPOINT)

    def test_japanese_english_and_a_language_without_page_texts(self):
        # ja: the page texts are translated. fr: the step texts are the
        # French table's, the new page texts fall back to English.
        for lang, band, hint in (("en", "AI service", "Enter Next"),
                                 ("ja", None, None),
                                 ("fr", None, "Enter Next")):
            with self.subTest(lang=lang):
                p = self.start(lang=lang)
                p.wait_output(b"\x1b[?1049h")
                p.settle(0.8)
                s = p.screen()
                text = s.text()
                if band:
                    self.assertIn(band, text)
                if hint:
                    self.assertIn(hint, text)
                if lang == "ja":
                    self.assertNotIn("Enter Next", text)
                    self.assertTrue(any(ord(c) > 0x3000 for c in text), text)
                for line in s.lines():
                    self.assertLessEqual(sum(d.width(c) for c in line), 80, line)
                p.keys(f.CTRL_C)
                p.wait_screen_count("|", 1)
                p.settle(0.3)
                p.keys(f.KEY_DOWN)
                p.keys(f.ENTER)
                code, last = p.wait_end()
                self.assertEqual(last, (b"STOP", b"cancelled"))
                self.given_back(p)

    # ------------------------------------------- going back with Esc

    # Texts of the pages before anything is sent (the front's English
    # texts), one that is on each page and on no other.
    # The service page (its header).
    SERVICE_HEAD = "Which AI service do you use?"
    LANGUAGE_FIELD = "Name of your language in English"
    KEY_KEPT = "A key was received. Press Enter to keep it, or type a new one."
    KEY_ERASED = ("The endpoint changed, so the earlier API key was erased. "
                  "Type the API key for the new endpoint.")
    NO_BACK = "After this you cannot go back to the earlier answers."
    BACK_AGAIN = ("You can still go back after this, but the AI service's answer "
                  "is then dropped.")
    ANSWER_DROPPED = ("You went back, so the AI service's answer was dropped. "
                      "Choose Send to send the facts again and get a new one.")
    RENEW_FAILED = ("A new AI part could not be started, so the setup stops here. "
                    "Nothing was written.")
    MANUAL_WAY = ("To configure by hand, edit /etc/pezate/pezate.toml and run: "
                  "sudo pezate-config-apply")
    NO_BACK_USED = ("The facts can be sent again 3 times in one setup, and this is "
                    "the third. After you choose Send, you cannot go back.")
    NO_BACK_LEFT = ("You cannot go back from here: the facts can be sent again 3 "
                    "times in one setup, and all 3 are used. To change an earlier "
                    "answer, press Ctrl-C to stop (nothing is written), then run "
                    "pezate setup again.")
    BACK_QUESTION = ("Go back? The AI service's answer and your choices on this page "
                     "are dropped. To get a new answer, the facts are sent again, and "
                     "your AI service may charge for it.")
    BACK_STAY = "Stay on this page"
    KEY_AGAIN_START = "Type the API key again"
    KEY_AGAIN = ("Type the API key again (shown as * while you type). If you chose "
                 "the wrong service, press Esc to go back.")
    KEY_AGAIN_EMPTY = ("No key was typed. Type the API key, or press Ctrl-C to stop "
                       "the setup.")
    AFTER_REFUSED = ("The facts were sent once, and the AI service refused the key. "
                     "Choose Send to send them again with the new key.")
    KEYS_CHECKS = "Up/Down Move  Space Check  Enter Next  ? Help  Ctrl-C Stop"
    KEYS_CHECKS_BACK = ("Up/Down Move  Space Check  Enter Next  Esc Back  ? Help  "
                        "Ctrl-C Stop")
    AFTER_SENT = ("The facts were already sent, so you cannot go back. To "
                  "change an earlier answer, stop and start the setup again.")
    WAITING = "Waiting for the AI service"
    ESC_BACK = "Esc Back"
    ENDPOINT2 = b"https://ai2.example.invalid/v1"
    KEY2 = b"sk-test-dummy-key-not-real-2222"
    MODEL2 = b"test-model-2"
    CTRL_U = b"\x15"

    def at_page(self, p, text, *absent):
        """Wait for the page that shows <text> and none of <absent>
        (the page before it is gone), then let it drop earlier input."""
        while True:
            s = p.screen().text()
            if text in s and not any(a in s for a in absent):
                break
            p._pump(0.02)
            p._check_time("the page with %r and without %r" % (text, absent))
        p.settle(0.3)

    def at_service(self, p):
        self.at_page(p, self.SERVICE_HEAD, FIELD_ENDPOINT, FIELD_KEY, FIELD_MODEL,
                     STOP_KEEP)

    def at_endpoint(self, p):
        self.at_page(p, FIELD_ENDPOINT, self.SERVICE_HEAD, FIELD_KEY, FIELD_MODEL)

    def at_key(self, p):
        self.at_page(p, FIELD_KEY, self.SERVICE_HEAD, FIELD_ENDPOINT, FIELD_MODEL)

    def at_model(self, p):
        self.at_page(p, FIELD_MODEL, FIELD_KEY, FIELD_ENDPOINT, BAND_LEVEL)

    def at_level(self, p):
        self.at_page(p, BAND_LEVEL, BAND_CONSENT, FIELD_MODEL)

    def at_consent(self, p):
        self.at_page(p, BAND_CONSENT, BAND_LEVEL)

    def back(self, p):
        """A lone Esc, then nothing for a while: one page back."""
        p.keys(f.ESC)

    def field_rows(self, p):
        """The rows of the page's field: '>' and what it shows."""
        rows = [l.strip().strip("|").strip() for l in p.screen().lines()]
        return [r for r in rows if r == ">" or (r.startswith("> ") and "(" not in r[:6])]

    def field_shows(self, p, text):
        self.assertEqual(self.field_rows(p), ["> " + text if text else ">"],
                         p.screen().text())

    def chosen(self, p):
        """The rows of a page with one choice whose mark is (*)."""
        return [r for r in self.marked(p, "") if "(*)" in r]

    def key_safe(self, p):
        """No byte of a key went to the terminal, the screen or the
        front's error output."""
        for k in (f.KEY, self.KEY2):
            self.assertNotIn(k, p.out)
            self.assertNotIn(k.decode(), p.screen().text())
            self.assertNotIn(k, p.stderr())

    def sent_key(self, p):
        keys = [v for t, v in p.ai.frames if t == b"AKEY"]
        self.assertEqual(len(keys), 1, p.ai.tags())
        return keys[0]

    def other_to_model(self, p, endpoint=None, key=None):
        """Service 3, its endpoint and key: on the model page."""
        self.at_service(p)
        self.pick(p, 2)
        self.at_endpoint(p)
        self.field(p, endpoint or f.ENDPOINT)
        self.at_key(p)
        p.keys(key or f.KEY)
        p.settle(0.3)
        # One * for each character; nothing of the key.
        n = len(key or f.KEY)
        self.field_shows(p, "*" * n)
        p.keys(f.ENTER)
        self.at_model(p)
        self.key_safe(p)

    def test_esc_goes_back_one_page_from_each_page_before_sending(self):
        # Another service: service, endpoint, key, model, level,
        # consent. Esc from each goes back one page, the answers shown
        # again (the choice the cursor starts on, the text a field
        # starts with; for the key only a line that one was received).
        # Esc on the first page asks before stopping. Going forward
        # again with Enter alone asks every page again and sends what a
        # straight run sends.
        p = self.start()
        self.at_service(p)
        # The first page does not go back: no "Esc Back" in its hints.
        self.assertNotIn(self.ESC_BACK, p.screen().text())
        self.other_to_model(p)
        self.assertIn(self.ESC_BACK, p.screen().text())
        self.field(p, f.MODEL)
        self.at_level(p)
        self.pick(p, 1)
        self.at_consent(p)
        # Under Send, at the end of the page: going back is still
        # possible after it (the launcher can start a new AI part).
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn(self.BACK_AGAIN, self.screen_words(p))
        self.assertNotIn(self.NO_BACK, self.screen_words(p))
        # consent -> level: the level chosen before.
        self.back(p)
        self.at_level(p)
        self.assertEqual(self.chosen(p), ["> (*) Protect-1"], p.screen().text())
        # level -> model: the name typed before.
        self.back(p)
        self.at_model(p)
        self.field_shows(p, f.MODEL.decode())
        # model -> key: a line that a key was received, an empty field.
        self.back(p)
        self.at_key(p)
        self.assertIn(self.KEY_KEPT, self.screen_words(p))
        self.field_shows(p, "")
        # key -> endpoint: the endpoint typed before.
        self.back(p)
        self.at_endpoint(p)
        self.field_shows(p, f.ENDPOINT.decode())
        # endpoint -> service: the cursor on the service chosen before.
        self.back(p)
        self.at_service(p)
        rows = self.chosen(p)
        self.assertEqual(len(rows), 1, p.screen().text())
        self.assertIn("Another service", rows[0])
        self.assertTrue(rows[0].startswith(">"), rows)
        # The first page: Esc asks before stopping; Keep going comes
        # back to it.
        self.back(p)
        self.page(p, STOP_KEEP)
        p.keys(f.ENTER)
        self.at_service(p)
        self.no_send_yet(p)
        self.key_safe(p)
        # Forward with Enter alone on every page: each is asked again.
        p.keys(f.ENTER)
        self.at_endpoint(p)
        p.keys(f.ENTER)
        self.at_key(p)
        self.assertIn(self.KEY_KEPT, self.screen_words(p))
        p.keys(f.ENTER)
        self.at_model(p)
        p.keys(f.ENTER)
        self.at_level(p)
        self.pick(p, 0)
        self.at_consent(p)
        # The choices are at the end of the page: End shows them (the
        # choice stays where it started).
        p.keys(f.KEY_END)
        p.settle(0.3)
        row = [l for l in p.screen().lines() if DO_NOT_SEND in l]
        self.assertTrue(row and row[0].lstrip("| ").startswith(">"), p.screen().text())
        self.no_send_yet(p)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.key_safe(p)
        self.given_back(p)
        q = self.start(term="dumb")
        code2, last2 = self.line_run(q)
        self.assertEqual(last[1], last2[1], "the bundles differ")
        self.assertEqual(p.ai.wire, q.ai.wire, "the bytes sent to the AI part differ")
        self.assertEqual(self.sent_key(p), f.KEY)

    def test_openai_key_page_goes_back_to_the_service(self):
        p = self.start()
        self.at_service(p)
        p.keys(f.KEY_END)
        p.keys(f.ENTER)
        self.at_key(p)
        self.assertIn(self.ESC_BACK, p.screen().text())
        self.back(p)
        self.at_service(p)
        rows = self.chosen(p)
        self.assertEqual(len(rows), 1, p.screen().text())
        self.assertIn("OpenAI", rows[0])
        self.no_send_yet(p)

    def test_the_language_name_is_the_first_page_for_other(self):
        # With the language "other" its name is the first page: Esc
        # there asks before stopping; the service page goes back to it,
        # the name typed before in its field.
        p = self.start(lang="other")
        self.at_page(p, self.LANGUAGE_FIELD)
        self.assertNotIn(self.ESC_BACK, p.screen().text())
        self.back(p)
        self.page(p, STOP_KEEP)
        p.keys(f.ENTER)
        self.at_page(p, self.LANGUAGE_FIELD, STOP_KEEP)
        self.field(p, b"Esperanto")
        self.at_service(p)
        self.assertIn(self.ESC_BACK, p.screen().text())
        self.back(p)
        self.at_page(p, self.LANGUAGE_FIELD, self.SERVICE_HEAD)
        self.field_shows(p, "Esperanto")
        self.no_send_yet(p)

    def test_a_later_page_is_asked_again_from_the_current_values(self):
        # A model changed after going back from the consent is the one
        # shown on the consent page and sent; the old one is not kept.
        p = self.start()
        self.other_to_model(p)
        self.field(p, f.MODEL)
        self.at_level(p)
        self.pick(p, 1)
        self.at_consent(p)
        self.assertIn(f.MODEL.decode(), self.screen_words(p))
        self.back(p)
        self.at_level(p)
        self.back(p)
        self.at_model(p)
        p.keys(self.CTRL_U)
        self.field(p, self.MODEL2)
        # The level is asked again (not skipped), from the level before.
        self.at_level(p)
        self.assertEqual(self.chosen(p), ["> (*) Protect-1"], p.screen().text())
        self.pick(p, 0)
        self.at_consent(p)
        words = self.screen_words(p)
        self.assertIn(self.MODEL2.decode(), words)
        self.assertNotIn(f.MODEL.decode(), words)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.assertIn(self.MODEL2, p.ai.wire)
        self.assertNotIn(f.MODEL, p.ai.wire)
        self.assertIn(self.MODEL2, last[1])
        self.assertNotIn(f.MODEL, last[1])
        self.key_safe(p)

    def test_the_consent_page_starts_on_do_not_send_after_going_back(self):
        p = self.start()
        self.to_consent(p)
        # The cursor on Send, then back: nothing answered.
        p.keys(f.KEY_END, f.KEY_DOWN)
        p.settle(0.3)
        self.back(p)
        self.at_level(p)
        self.no_send_yet(p)
        self.pick(p, 0)
        self.at_consent(p)
        p.keys(f.KEY_END)
        p.settle(0.3)
        row = [l for l in p.screen().lines() if DO_NOT_SEND in l]
        self.assertTrue(row and row[0].lstrip("| ").startswith(">"), p.screen().text())
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"declined"))
        self.no_send(p)
        self.given_back(p)

    def test_another_endpoint_erases_the_key(self):
        # An endpoint changed by going back wipes the key typed for the
        # one before: a line says so, the field is empty, and going back
        # to the endpoint before does not bring the key back (Enter
        # alone then stops with no key; nothing sent).
        p = self.start()
        self.other_to_model(p)
        self.back(p)
        self.at_key(p)
        self.back(p)
        self.at_endpoint(p)
        p.keys(self.CTRL_U)
        self.field(p, self.ENDPOINT2)
        self.at_key(p)
        words = self.screen_words(p)
        self.assertIn(self.KEY_ERASED, words)
        self.assertNotIn(self.KEY_KEPT, words)
        self.field_shows(p, "")
        self.back(p)
        self.at_endpoint(p)
        self.field_shows(p, self.ENDPOINT2.decode())
        p.keys(self.CTRL_U)
        self.field(p, f.ENDPOINT)
        self.at_key(p)
        words = self.screen_words(p)
        self.assertNotIn(self.KEY_KEPT, words)
        self.assertIn(self.KEY_ERASED, words)
        self.field_shows(p, "")
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"no_key"))
        self.no_send(p)
        self.key_safe(p)
        self.given_back(p)

    def test_the_same_endpoint_keeps_the_key(self):
        # One character more and back to the same text: the endpoint is
        # the same as before, so the key is kept.
        p = self.start()
        self.other_to_model(p)
        self.back(p)
        self.at_key(p)
        self.back(p)
        self.at_endpoint(p)
        p.keys(b"x", b"\x7f")
        p.keys(f.ENTER)
        self.at_key(p)
        self.assertIn(self.KEY_KEPT, self.screen_words(p))
        self.no_send_yet(p)

    def test_another_service_drops_the_key_endpoint_and_model(self):
        # Service 3 with its endpoint, key and model; back to the
        # service and OpenAI: no key is kept (Enter alone stops with no
        # key, nothing sent).
        p = self.start()
        self.other_to_model(p)
        self.field(p, f.MODEL)
        self.at_level(p)
        for at in (self.at_model, self.at_key, self.at_endpoint, self.at_service):
            self.back(p)
            at(p)
        p.keys(f.KEY_UP, f.KEY_UP)
        p.keys(f.ENTER)
        self.at_key(p)
        words = self.screen_words(p)
        self.assertNotIn(self.KEY_KEPT, words)
        self.field_shows(p, "")
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"no_key"))
        self.no_send(p)
        self.key_safe(p)
        self.given_back(p)

    def test_back_to_the_same_service_after_another_asks_everything_again(self):
        # 3, then 1, then 3 again: the endpoint, the key and the model
        # of the first 3 are gone; the key typed last is the one sent,
        # the first never.
        p = self.start()
        self.other_to_model(p)
        for at in (self.at_key, self.at_endpoint, self.at_service):
            self.back(p)
            at(p)
        p.keys(f.KEY_UP, f.KEY_UP)
        p.keys(f.ENTER)
        self.at_key(p)
        self.back(p)
        self.at_service(p)
        p.keys(f.KEY_DOWN, f.KEY_DOWN)
        p.keys(f.ENTER)
        self.at_endpoint(p)
        self.field_shows(p, "")
        self.field(p, f.ENDPOINT)
        self.at_key(p)
        self.assertNotIn(self.KEY_KEPT, self.screen_words(p))
        self.field_shows(p, "")
        self.field(p, self.KEY2)
        self.at_model(p)
        self.field_shows(p, "")
        self.field(p, f.MODEL)
        self.at_level(p)
        self.pick(p, 1)
        self.at_consent(p)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.assertEqual(self.sent_key(p), self.KEY2)
        self.assertNotIn(f.KEY, p.ai.wire)
        self.key_safe(p)
        self.given_back(p)

    def test_refused_answers_count_over_the_visits_of_a_page(self):
        p = self.start()
        self.at_service(p)
        self.pick(p, 2)
        self.at_endpoint(p)
        for _ in range(2):
            self.field(p, b"http://ai.example.invalid/v1")
            p.settle(0.5)
        self.back(p)
        self.at_service(p)
        p.keys(f.ENTER)
        self.at_endpoint(p)
        self.field(p, b"http://ai.example.invalid/v1")
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"too_many_tries"))
        self.no_send(p)

    def test_esc_while_waiting_does_nothing_and_after_sending_goes_back(self):
        # While the AI part works Esc does nothing. On the page of
        # changes the key hints say Esc Back, and Esc goes back to the
        # consent page: the front asks the launcher for a new AI part
        # (AINW) after it closed its end of the old AI socket.
        p = self.start(ai_delay=6.0)
        self.to_consent(p)
        self.pick(p, 1)
        p.wait_screen(self.WAITING)
        p.settle(0.3)
        p.keys(f.ESC)
        time.sleep(1.0)
        p.settle(0.3)
        p._reap()
        self.assertIsNone(p.status, "Esc while waiting ended the setup")
        text = p.screen().text()
        self.assertNotIn(STOP_KEEP, text)
        # Still the waiting page, not the consent page gone back to.
        self.assertIn(self.WAITING, text)
        self.assertNotIn(DO_NOT_SEND, text)
        self.assertEqual(p.launcher.tags(), [], "Esc while waiting asked the launcher")
        self.at_changes(p)
        text = p.screen().text()
        self.assertIn(self.ESC_BACK, text)
        self.assertIn(self.KEYS_CHECKS_BACK, text)
        self.go_back(p)
        self.at_consent_again(p)
        self.assertEqual(p.launcher.tags(), [b"AINW"])
        self.assertEqual(p.launcher.closed_first, [True])
        self.assertEqual(len(p.ais), 2)
        self.assertEqual(p.ais[1].tags(), [], "frames went to the new AI part before Send")
        self.assertNotIn(STOP_KEEP, p.screen().text())
        # Send again: the new AI part answers after its delay.
        self.pick(p, 1)
        self.at_changes(p)
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        for ai in p.ais:
            self.assertEqual(ai.tags().count(b"AFCT"), 1, ai.tags())
            self.assertEqual(ai.tags().count(b"AKEY"), 1, ai.tags())
        self.key_safe(p)
        self.no_handoff_question(p)
        self.given_back(p)

    # -------------------------- going back after the facts were sent

    # Answers of the fake AI parts told apart by one word in the summary
    # and in every reason (synthetic; no space in it, so that it is
    # found whole in what the front wrote to the terminal).
    FIRST_WORD = "ALPHAONE"
    SECOND_WORD = "BRAVOTWO"

    def answer_with(self, word, drop_settle=False):
        """A proposal like the default one, <word> in its summary and
        reasons; with <drop_settle>, without the change of
        healthcheck.settle (so that its bundle differs)."""
        prop = dict(f.PROPOSAL)
        changes = [c for c in f.PROPOSAL["changes"]
                   if not (drop_settle and c["field"] == "healthcheck.settle")]
        prop["changes"] = [dict(c, reason="%s %s" % (c["reason"], word)) for c in changes]
        prop["summary"] = "%s %s" % (f.PROPOSAL["summary"], word)
        return (b"PROP", f.proposal_bytes(prop))

    def at_question(self, p):
        """Esc on the page of changes: the question before going back,
        its cursor on staying, nothing sent to the launcher yet."""
        self.back(p)
        self.page(p, self.BACK_STAY)
        self.assertIn(self.BACK_QUESTION, self.screen_words(p))
        rows = [l.strip().strip("|").strip() for l in p.screen().lines()]
        stay = [r for r in rows if self.BACK_STAY in r]
        self.assertTrue(stay and stay[0].startswith(">"), p.screen().text())
        self.assertEqual(p.launcher.tags().count(b"AINW"), self.ainw_seen,
                         "AINW sent while the question is open")

    ainw_seen = 0

    def go_back(self, p):
        """Esc, Down, Enter: back from the page of changes to consent."""
        self.ainw_seen = p.launcher.tags().count(b"AINW")
        self.at_question(p)
        p.keys(f.KEY_END, f.KEY_DOWN)
        p.keys(f.ENTER)

    def at_changes(self, p):
        self.at_page(p, BAND_CHANGES, self.WAITING)

    def at_consent_again(self, p):
        """The consent page, gone back to from the page of changes."""
        self.at_page(p, BAND_CONSENT, BAND_CHANGES, BAND_LEVEL)

    def starts_on_do_not_send(self, p, do_not_send=DO_NOT_SEND):
        p.keys(f.KEY_END)
        p.settle(0.3)
        row = [l for l in p.screen().lines() if do_not_send in l]
        self.assertTrue(row and row[0].lstrip("| ").startswith(">"), p.screen().text())

    def sent_once_each(self, p, parts):
        """<parts> AI parts, each sent the request once, the same bytes."""
        self.assertEqual(len(p.ais), parts, [a.tags() for a in p.ais])
        for ai in p.ais:
            self.assertEqual(ai.tags().count(b"AFCT"), 1, ai.tags())
            self.assertEqual(ai.tags().count(b"AKEY"), 1, ai.tags())
            self.assertEqual(ai.wire, p.ais[0].wire)

    def straight_bundle(self, answer, level_down=1):
        q = self.start(answer=answer)
        self.to_consent(q, level_down)
        code, last = self.finish_pages(q)
        self.assertEqual((code, last[0]), (0, b"BNDL"), q.out[-400:])
        return last[1]

    def final_words(self, p):
        """The words on the main screen after the front ended."""
        return " ".join(p.screen(final=True).text(alt=False).split())

    def test_going_back_after_sending_drops_the_answer_and_sends_again(self):
        first = self.answer_with(self.FIRST_WORD)
        second = self.answer_with(self.SECOND_WORD, drop_settle=True)
        p = self.start(answer=first, later=[second])
        self.to_consent(p)
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn(self.BACK_AGAIN, self.screen_words(p))
        self.pick(p, 1)
        self.at_changes(p)
        self.assertIn(self.FIRST_WORD, p.screen().text())
        # A box unchecked on this page is not kept either.
        # End first: before the end is seen Space moves the window.
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.SPACE)
        p.settle(0.3)
        self.assertEqual(len(self.marked(p, "> [ ]")), 1, p.screen().text())
        mark = len(p.out)
        self.go_back(p)
        self.at_consent_again(p)
        words = self.screen_words(p)
        self.assertIn(self.ANSWER_DROPPED, words)
        self.assertNotIn(self.FIRST_WORD, p.screen().text())
        self.assertEqual(p.launcher.tags(), [b"AINW"])
        self.assertEqual(p.launcher.closed_first, [True])
        self.assertEqual(p.ais[1].tags(), [])
        # Again from Do not send; one new AI part of three used, so the
        # line under Send still says that going back is possible.
        self.starts_on_do_not_send(p)
        self.assertIn(self.BACK_AGAIN, self.screen_words(p))
        self.pick(p, 1)
        self.at_changes(p)
        text = p.screen().text()
        self.assertIn(self.SECOND_WORD, text)
        self.assertNotIn(self.FIRST_WORD, text)
        # Every box starts checked again.
        self.assertEqual(self.marked(p, "[ ]") + self.marked(p, "> [ ]"), [], text)
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertTrue(self.end_seen(p), p.screen().text())
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.assertNotIn(self.FIRST_WORD.encode(), p.out[mark:])
        self.assertIn(self.SECOND_WORD.encode(), p.out[mark:])
        self.assertEqual(p.launcher.tags(), [b"AINW", b"BNDL"])
        self.sent_once_each(p, 2)
        self.key_safe(p)
        self.no_handoff_question(p)
        self.given_back(p)
        # What is written is the second answer's, as a straight run with
        # it gives, and not the first answer's.
        self.assertEqual(last[1], self.straight_bundle(second))
        self.assertNotEqual(last[1], self.straight_bundle(first))

    def test_going_back_again_to_the_level_after_sending_keeps_the_answers(self):
        # From the consent page gone back to, Esc goes on back to the
        # level page with the level chosen before; another level, then
        # Send: the new AI part gets the request once, and the bundle is
        # a straight run's with that level and the new answer.
        second = self.answer_with(self.SECOND_WORD, drop_settle=True)
        p = self.start(later=[second])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_changes(p)
        self.go_back(p)
        self.at_consent_again(p)
        self.back(p)
        self.at_level(p)
        self.assertEqual(self.chosen(p), ["> (*) Protect-1"], p.screen().text())
        self.assertEqual(p.ais[1].tags(), [])
        # One level up from the one chosen before.
        p.keys(f.KEY_END, f.KEY_UP)
        p.keys(f.ENTER)
        self.at_consent(p)
        code, last = self.finish_pages(p)
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.sent_once_each(p, 2)
        self.key_safe(p)
        self.given_back(p)
        self.assertEqual(last[1], self.straight_bundle(second, level_down=0))

    def test_the_consent_after_going_back_starts_on_do_not_send(self):
        p = self.start(later=[self.answer_with(self.SECOND_WORD)])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_changes(p)
        self.go_back(p)
        self.at_consent_again(p)
        self.starts_on_do_not_send(p)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"declined"))
        self.assertEqual(p.launcher.tags(), [b"AINW", b"STOP"])
        self.assertEqual(p.ais[1].tags(), [], "the new AI part was sent something")
        self.assertEqual(p.ais[0].tags().count(b"AFCT"), 1)
        self.key_safe(p)
        self.given_back(p)

    def test_going_back_is_refused_after_three_new_ai_parts(self):
        answers = [self.answer_with("ROUNDNO%d" % n) for n in range(1, 5)]
        p = self.start(answer=answers[0], later=answers[1:], limit=120.0)
        self.to_consent(p)
        for n in range(1, 4):
            with self.subTest(round=n):
                p.keys(f.KEY_END)
                p.settle(0.3)
                self.assertIn(self.BACK_AGAIN, self.screen_words(p))
                self.assertNotIn(self.NO_BACK, self.screen_words(p))
                self.pick(p, 1)
                self.at_changes(p)
                text = p.screen().text()
                self.assertIn("ROUNDNO%d" % n, text)
                self.assertIn(self.KEYS_CHECKS_BACK, text)
                self.go_back(p)
                self.at_consent_again(p)
                self.assertIn(self.ANSWER_DROPPED, self.screen_words(p))
                self.assertEqual(p.launcher.tags().count(b"AINW"), n)
        # The fourth AI part: the front asks for no other one.
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn(self.NO_BACK_USED, self.screen_words(p))
        self.assertNotIn(self.BACK_AGAIN, self.screen_words(p))
        self.pick(p, 1)
        self.at_changes(p)
        text = p.screen().text()
        self.assertIn(self.NO_BACK_LEFT, self.screen_words(p))
        self.assertNotIn(self.ESC_BACK, text)
        self.assertIn(self.KEYS_CHECKS, text)
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn("ROUNDNO4", p.screen().text())
        self.back(p)
        self.page(p, STOP_KEEP)
        self.assertIn(self.AFTER_SENT, self.screen_words(p))
        p.keys(f.ENTER)
        self.at_page(p, BAND_CHANGES, STOP_KEEP)
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.assertEqual(p.launcher.tags(), [b"AINW"] * 3 + [b"BNDL"])
        self.assertEqual(p.launcher.closed_first, [True] * 3)
        self.sent_once_each(p, 4)
        self.key_safe(p)
        self.given_back(p)
        self.assertEqual(last[1], self.straight_bundle(answers[3]))

    def test_no_new_ai_part_from_the_launcher_ends_with_nothing_written(self):
        # No AISK (the front waits 30 seconds for it), or an AISK with a
        # descriptor that is not a socket, or with none: the front says
        # that no new AI part could be started and stops, nothing
        # written (no bundle).
        for renew in ("silent", "pipe", "nofd"):
            with self.subTest(renew=renew):
                p = self.start(renew=renew, limit=120.0)
                self.to_consent(p)
                self.pick(p, 1)
                self.at_changes(p)
                self.ainw_seen = 0
                self.at_question(p)
                p.keys(f.KEY_END, f.KEY_DOWN)
                t0 = time.monotonic()
                p.keys(f.ENTER)
                code, last = p.wait_end()
                waited = time.monotonic() - t0
                self.assertEqual(last, (b"STOP", b"ai_failed"), (p.stderr(), p.out[-400:]))
                self.assertEqual(p.launcher.tags(), [b"AINW", b"STOP"])
                self.assertEqual(p.launcher.closed_first, [True])
                self.assertEqual(len(p.ais), 1)
                words = self.final_words(p)
                self.assertIn(self.RENEW_FAILED, words)
                self.assertIn(self.MANUAL_WAY, words)
                if renew == "silent":
                    self.assertGreaterEqual(waited, 29.0)
                else:
                    self.assertLess(waited, 20.0)
                self.key_safe(p)
                self.given_back(p)

    # The texts of the Japanese table used here (its keys).
    JA_KEYS = {
        "service": "front.service_header",
        "endpoint": "front.endpoint_prompt",
        "key": "front.key_prompt",
        "model": "front.model_prompt",
        "level": "front.step_level",
        "consent": "front.step_consent",
        "changes": "front.step_changes",
        "waiting": "front.waiting",
        "do_not_send": "front.consent_do_not_send",
        "back_again": "front.consent_back_again",
        "no_back": "front.consent_no_back",
        "dropped": "front.answer_dropped",
        "keys_checks_back": "screen.keys_checks_back",
        "back_stay": "front.back_stay",
        "back_question": "front.back_question",
    }

    def ja_texts(self):
        table = read_table(JA_TABLE)
        ja = {name: table[k].split("{", 1)[0] for name, k in self.JA_KEYS.items()}
        # The field labels: their start, before any wrap.
        for name in ("endpoint", "key", "model"):
            ja[name] = ja[name].rstrip(": ")[:10]
        return ja

    def test_first_change_on_the_first_screen(self):
        # At 80x24 the page of the changes shows the first change's
        # heading without scrolling, below the two fixed lines on the
        # AI's lines.
        p = self.start()
        self.to_consent(p)
        self.pick(p, 1)
        self.page(p, BAND_CHANGES)
        p.wait_screen("Change 1 of ")
        s = p.screen().text()
        self.assertIn("Change 1 of 4", s)
        self.assertIn("AI>", s)
        self.assertIn("pezate checks only the form", self.screen_words(p))

    @unittest.skipUnless(JA_TABLE, "PEZATE_JA_TABLE not set")
    def test_japanese_first_change_on_the_first_screen(self):
        ja = self.ja_texts()
        table = read_table(JA_TABLE)
        heading = table["front.change_heading"].replace("{k}", "1").replace("{n}", "4")
        checked = "".join(table["front.ai_not_checked"].split())[:12]
        p = self.start(lang="ja")
        self.at_page(p, ja["service"])
        self.pick(p, 2)
        self.at_page(p, ja["endpoint"], ja["service"])
        self.field(p, f.ENDPOINT)
        self.at_page(p, ja["key"], ja["endpoint"])
        self.field(p, f.KEY)
        self.at_page(p, ja["model"], ja["key"])
        self.field(p, f.MODEL)
        self.at_page(p, ja["level"], ja["model"])
        self.pick(p, 1)
        self.at_page(p, ja["consent"], ja["level"])
        self.pick(p, 1)
        self.at_page(p, ja["changes"], ja["waiting"].strip())
        p.wait_screen(heading)
        p.settle(0.3)
        self.assertIn(heading, p.screen().text())
        self.assertIn(checked, "".join(self.screen_words(p).split()))

    @unittest.skipUnless(JA_TABLE, "PEZATE_JA_TABLE not set")
    def test_japanese_going_back_after_sending(self):
        ja = self.ja_texts()

        def squeezed(text):
            return "".join(text.split())

        p = self.start(lang="ja", later=[self.answer_with(self.SECOND_WORD)])
        self.at_page(p, ja["service"])
        self.pick(p, 2)
        self.at_page(p, ja["endpoint"], ja["service"])
        self.field(p, f.ENDPOINT)
        self.at_page(p, ja["key"], ja["endpoint"])
        self.field(p, f.KEY)
        self.at_page(p, ja["model"], ja["key"])
        self.field(p, f.MODEL)
        self.at_page(p, ja["level"], ja["model"])
        self.pick(p, 1)
        self.at_page(p, ja["consent"], ja["level"])
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn(squeezed(ja["back_again"]), squeezed(self.screen_words(p)))
        self.assertNotIn(squeezed(ja["no_back"]), squeezed(self.screen_words(p)))
        self.assertNotIn(self.BACK_AGAIN, self.screen_words(p))
        self.pick(p, 1)
        self.at_page(p, ja["changes"], ja["waiting"].strip())
        self.assertIn(ja["keys_checks_back"], p.screen().text())
        self.back(p)
        self.page(p, ja["back_stay"])
        self.assertIn(squeezed(ja["back_question"]), squeezed(self.screen_words(p)))
        self.assertEqual(p.launcher.tags(), [])
        p.keys(f.KEY_END, f.KEY_DOWN)
        p.keys(f.ENTER)
        self.at_page(p, ja["consent"], ja["changes"])
        self.assertIn(squeezed(ja["dropped"]), squeezed(self.screen_words(p)))
        self.assertNotIn(self.ANSWER_DROPPED, self.screen_words(p))
        self.starts_on_do_not_send(p, ja["do_not_send"])
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"declined"))
        self.assertEqual(p.launcher.tags(), [b"AINW", b"STOP"])
        self.assertEqual(p.ais[1].tags(), [])
        self.key_safe(p)
        self.given_back(p)

    def test_the_question_before_going_back_stays_by_default(self):
        # Esc opens the question; Enter on its first choice, and Esc at
        # it, stay on the page as it was (a box unchecked stays so) and
        # nothing goes to the launcher. Then Esc, Down, Enter go back.
        p = self.start(later=[self.answer_with(self.SECOND_WORD)])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_changes(p)
        # End first: before the end is seen Space moves the window.
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.SPACE)
        p.settle(0.3)
        self.assertEqual(len(self.marked(p, "> [ ]")), 1, p.screen().text())
        for close in (f.ENTER, f.ESC):
            with self.subTest(close=close):
                self.at_question(p)
                p.keys(close)
                self.at_page(p, BAND_CHANGES, self.BACK_STAY)
                self.assertEqual(len(self.marked(p, "> [ ]")), 1, p.screen().text())
                self.assertEqual(p.launcher.tags(), [])
                self.assertEqual(len(p.ais), 1)
        self.go_back(p)
        self.at_consent_again(p)
        self.assertIn(self.ANSWER_DROPPED, self.screen_words(p))
        self.assertEqual(p.launcher.tags(), [b"AINW"])
        p.keys(f.CTRL_C)
        self.page(p, STOP_KEEP)
        p.keys(f.KEY_DOWN)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"cancelled"))
        self.assertEqual(p.ais[1].tags(), [])
        self.key_safe(p)
        self.given_back(p)

    # ------------------------- the key refused by the AI service

    REFUSED_401 = (b"RFSD", b"ai_unauthorized status=401")
    KEY3 = b"sk-test-dummy-key-not-real-3333"
    KEY4 = b"sk-test-dummy-key-not-real-4444"

    def key_refused(self, status):
        return ("The AI service refused the API key (HTTP %s). It may be incomplete, "
                "mistyped or revoked, or belong to another service. The key was erased "
                "and nothing was written." % status)

    def at_key_again(self, p):
        self.at_page(p, self.KEY_AGAIN_START, self.WAITING, BAND_CONSENT)

    def all_keys_safe(self, p):
        self.key_safe(p)
        for k in (self.KEY3, self.KEY4):
            self.assertNotIn(k, p.out)
            self.assertNotIn(k.decode(), p.screen().text())
            self.assertNotIn(k, p.stderr())

    def keys_sent(self, ai):
        return [v for t, v in ai.frames if t == b"AKEY"]

    def test_a_key_refused_with_401_or_403_is_typed_again(self):
        for status in (b"401", b"403"):
            with self.subTest(status=status):
                refused = (b"RFSD", b"ai_unauthorized status=" + status)
                second = self.answer_with(self.SECOND_WORD)
                p = self.start(answer=refused, later=[second])
                self.to_consent(p)
                self.pick(p, 1)
                self.at_key_again(p)
                words = self.screen_words(p)
                self.assertIn(self.key_refused(status.decode()), words)
                self.assertIn(self.KEY_AGAIN, words)
                self.assertNotIn(self.KEY_KEPT, words)
                self.field_shows(p, "")
                self.assertEqual(p.launcher.tags(), [b"AINW"])
                self.assertEqual(p.launcher.closed_first, [True])
                self.assertEqual(p.ais[1].tags(), [])
                # Enter alone stays on the page, with the line that no
                # key was typed; nothing is sent.
                p.keys(f.ENTER)
                p.settle(0.5)
                self.assertIn(self.KEY_AGAIN_EMPTY, self.screen_words(p))
                self.assertIn(self.KEY_AGAIN, self.screen_words(p))
                p._reap()
                self.assertIsNone(p.status)
                self.assertEqual(p.ais[1].tags(), [])
                p.keys(self.KEY2)
                p.settle(0.3)
                self.field_shows(p, "*" * len(self.KEY2))
                p.keys(f.ENTER)
                # Every other answer as it was.
                self.at_model(p)
                self.field_shows(p, f.MODEL.decode())
                p.keys(f.ENTER)
                self.at_level(p)
                self.assertEqual(self.chosen(p), ["> (*) Protect-1"], p.screen().text())
                self.pick(p, 0)
                self.at_consent(p)
                self.assertIn(self.AFTER_REFUSED, self.screen_words(p))
                self.starts_on_do_not_send(p)
                self.pick(p, 1)
                self.at_changes(p)
                p.keys(f.KEY_END)
                p.settle(0.3)
                p.keys(f.ENTER)
                code, last = p.wait_end()
                self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
                # The old AI part got the old key only, the new one the
                # new key only; the bundle holds the new key.
                self.assertEqual(self.keys_sent(p.ais[0]), [f.KEY])
                self.assertEqual(self.keys_sent(p.ais[1]), [self.KEY2])
                self.assertNotIn(f.KEY, p.ais[1].wire)
                self.assertEqual(json.loads(last[1])["ai_key"], self.KEY2.decode())
                self.assertEqual(p.launcher.tags(), [b"AINW", b"BNDL"])
                self.all_keys_safe(p)
                self.given_back(p)

    def test_going_back_from_the_key_typed_again_keeps_the_refusal(self):
        # Esc on the key's page goes back to the endpoint, as typed;
        # Enter there comes back to the key's page still asking for a
        # new key (the refused one is gone, nothing to keep).
        p = self.start(answer=self.REFUSED_401)
        self.to_consent(p)
        self.pick(p, 1)
        self.at_key_again(p)
        self.back(p)
        self.at_endpoint(p)
        self.field_shows(p, f.ENDPOINT.decode())
        p.keys(f.ENTER)
        self.at_page(p, self.KEY_AGAIN_START, FIELD_ENDPOINT)
        self.assertNotIn(self.KEY_KEPT, self.screen_words(p))
        self.field_shows(p, "")
        p.keys(f.ENTER)
        p.settle(0.5)
        self.assertIn(self.KEY_AGAIN_EMPTY, self.screen_words(p))
        p.keys(f.CTRL_C)
        self.page(p, STOP_KEEP)
        p.keys(f.KEY_DOWN)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"cancelled"))
        self.assertEqual(p.ais[1].tags(), [])
        self.all_keys_safe(p)
        self.given_back(p)

    def test_keys_of_the_wrong_form_on_the_key_typed_again_are_counted(self):
        p = self.start(answer=self.REFUSED_401)
        self.to_consent(p)
        self.pick(p, 1)
        self.at_key_again(p)
        long_key = b"k" * 600
        for _ in range(3):
            p.keys(long_key)
            p.settle(0.3)
            p.keys(f.ENTER)
            p.settle(0.5)
        code, last = p.wait_end()
        self.assertEqual(last, (b"STOP", b"too_many_tries"), p.out[-400:])
        self.assertEqual(p.ais[1].tags(), [])
        self.assertNotIn(long_key, p.out)
        self.all_keys_safe(p)
        self.given_back(p)

    def test_the_key_is_typed_again_at_most_three_times(self):
        # Three refusals, three new keys; the fourth refusal ends the
        # setup as any refusal does, with nothing written.
        keys = [self.KEY2, self.KEY3, self.KEY4]
        p = self.start(answer=self.REFUSED_401, later=[self.REFUSED_401], limit=120.0)
        self.to_consent(p)
        self.pick(p, 1)
        for n, key in enumerate(keys, 1):
            with self.subTest(round=n):
                self.at_key_again(p)
                self.assertIn(self.key_refused("401"), self.screen_words(p))
                self.assertEqual(p.launcher.tags().count(b"AINW"), n)
                self.field(p, key)
                self.at_model(p)
                p.keys(f.ENTER)
                self.at_level(p)
                self.pick(p, 0)
                self.at_consent(p)
                self.assertIn(self.AFTER_REFUSED, self.screen_words(p))
                # Each refusal started a new AI part: after the third,
                # the line under Send says that there is no way back.
                p.keys(f.KEY_END)
                p.settle(0.3)
                words = self.screen_words(p)
                if n < 3:
                    self.assertIn(self.BACK_AGAIN, words)
                    self.assertNotIn(self.NO_BACK_USED, words)
                else:
                    self.assertIn(self.NO_BACK_USED, words)
                    self.assertNotIn(self.BACK_AGAIN, words)
                self.pick(p, 1)
        code, last = p.wait_end()
        self.assertEqual(last[0], b"STOP", p.out[-400:])
        self.assertTrue(last[1].startswith(b"ai_refused"), last)
        self.assertEqual(p.launcher.tags(), [b"AINW"] * 3 + [b"STOP"])
        self.assertEqual(len(p.ais), 4)
        for ai, key in zip(p.ais, [f.KEY] + keys):
            self.assertEqual(self.keys_sent(ai), [key])
        self.all_keys_safe(p)
        self.given_back(p)


    # ----------- a refusal forgotten, and the new tries counted together

    def refused_pages_gone(self, p):
        """The key's page as the first time: nothing of the refusal."""
        words = self.screen_words(p)
        self.assertNotIn(self.key_refused("401"), words)
        self.assertNotIn(self.KEY_AGAIN_START, words)
        self.assertNotIn(self.KEY_AGAIN, words)
        self.assertNotIn(self.KEY_KEPT, words)
        self.field_shows(p, "")

    def send_and_take(self, p):
        """Send on the consent page, every change taken: the bundle."""
        self.pick(p, 1)
        self.at_changes(p)
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        return json.loads(last[1])

    def consent_first_time(self, p):
        """The consent page without the refusal's line, the way back
        still open under Send."""
        self.assertNotIn(self.AFTER_REFUSED, self.screen_words(p))
        self.starts_on_do_not_send(p)
        words = self.screen_words(p)
        self.assertNotIn(self.AFTER_REFUSED, words)
        self.assertIn(self.BACK_AGAIN, words)
        self.assertNotIn(self.NO_BACK_USED, words)

    def test_another_service_after_a_refusal_starts_afresh(self):
        # After a 401, back to the service page and OpenAI: nothing was
        # sent to it yet, so its key page and its consent page are the
        # first-time ones. The new AI part gets OpenAI's endpoint and
        # the new key only.
        second = self.answer_with(self.SECOND_WORD)
        p = self.start(answer=self.REFUSED_401, later=[second])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_key_again(p)
        self.back(p)
        self.at_endpoint(p)
        self.back(p)
        self.at_service(p)
        p.keys(f.KEY_UP, f.KEY_UP)
        p.keys(f.ENTER)
        self.at_key(p)
        self.refused_pages_gone(p)
        self.field(p, self.KEY2)
        self.at_model(p)
        self.field(p, f.MODEL)
        self.at_level(p)
        self.pick(p, 1)
        self.at_consent(p)
        self.consent_first_time(p)
        bundle = self.send_and_take(p)
        self.assertEqual(self.keys_sent(p.ais[0]), [f.KEY])
        self.assertEqual(self.keys_sent(p.ais[1]), [self.KEY2])
        # The endpoint set for OpenAI, not the one typed for service 3.
        ends = [v for t, v in p.ais[1].frames if t == b"AEND"]
        self.assertEqual(len(ends), 1, ends)
        self.assertNotEqual(ends[0], f.ENDPOINT)
        self.assertTrue(ends[0].startswith(b"https://"), ends)
        self.assertNotIn(f.KEY, p.ais[1].wire)
        self.assertEqual(bundle["ai_key"], self.KEY2.decode())
        self.assertEqual(p.launcher.tags(), [b"AINW", b"BNDL"])
        self.all_keys_safe(p)
        self.given_back(p)

    def test_another_endpoint_after_a_refusal_starts_afresh(self):
        second = self.answer_with(self.SECOND_WORD)
        p = self.start(answer=self.REFUSED_401, later=[second])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_key_again(p)
        self.back(p)
        self.at_endpoint(p)
        p.keys(self.CTRL_U)
        self.field(p, self.ENDPOINT2)
        self.at_key(p)
        self.refused_pages_gone(p)
        self.field(p, self.KEY2)
        # The model is kept: only the endpoint changed.
        self.at_model(p)
        self.field_shows(p, f.MODEL.decode())
        p.keys(f.ENTER)
        self.at_level(p)
        self.pick(p, 0)
        self.at_consent(p)
        self.consent_first_time(p)
        bundle = self.send_and_take(p)
        self.assertEqual(self.keys_sent(p.ais[0]), [f.KEY])
        self.assertEqual(self.keys_sent(p.ais[1]), [self.KEY2])
        self.assertEqual([v for t, v in p.ais[1].frames if t == b"AEND"],
                         [self.ENDPOINT2])
        self.assertNotIn(f.KEY, p.ais[1].wire)
        self.assertEqual(bundle["ai_key"], self.KEY2.decode())
        self.all_keys_safe(p)
        self.given_back(p)

    def test_the_same_service_and_endpoint_after_a_refusal_keep_it(self):
        # The same service picked again and the same endpoint (one
        # character more, then taken out): still the refusal's key page,
        # and the consent page says that the facts were sent once.
        second = self.answer_with(self.SECOND_WORD)
        p = self.start(answer=self.REFUSED_401, later=[second])
        self.to_consent(p)
        self.pick(p, 1)
        self.at_key_again(p)
        self.back(p)
        self.at_endpoint(p)
        self.back(p)
        self.at_service(p)
        p.keys(f.ENTER)
        self.at_endpoint(p)
        self.field_shows(p, f.ENDPOINT.decode())
        p.keys(b"x", b"\x7f")
        p.keys(f.ENTER)
        self.at_key_again(p)
        words = self.screen_words(p)
        self.assertIn(self.key_refused("401"), words)
        self.assertIn(self.KEY_AGAIN, words)
        self.assertNotIn(self.KEY_KEPT, words)
        self.assertNotIn(self.KEY_ERASED, words)
        self.field_shows(p, "")
        self.field(p, self.KEY2)
        self.at_model(p)
        p.keys(f.ENTER)
        self.at_level(p)
        self.pick(p, 0)
        self.at_consent(p)
        self.assertIn(self.AFTER_REFUSED, self.screen_words(p))
        bundle = self.send_and_take(p)
        self.assertEqual(self.keys_sent(p.ais[0]), [f.KEY])
        self.assertEqual(self.keys_sent(p.ais[1]), [self.KEY2])
        self.assertEqual([v for t, v in p.ais[1].frames if t == b"AEND"],
                         [f.ENDPOINT])
        self.assertEqual(bundle["ai_key"], self.KEY2.decode())
        self.all_keys_safe(p)
        self.given_back(p)

    def test_times_back_and_a_refusal_use_up_the_way_back_together(self):
        # Back, a refused key, back: three new AI parts, so the consent
        # page after the third says that there is no way back, and the
        # page of the changes has no Esc Back; Esc there asks before
        # stopping, Keep going comes back and the setup ends with the
        # last answer.
        answers = [self.answer_with("ROUNDNO%d" % n) for n in range(1, 4)]
        p = self.start(answer=answers[0],
                       later=[self.REFUSED_401, answers[1], answers[2]], limit=120.0)
        self.to_consent(p)
        self.pick(p, 1)
        self.at_changes(p)
        self.assertIn("ROUNDNO1", p.screen().text())
        self.go_back(p)
        self.at_consent_again(p)
        self.assertIn(self.ANSWER_DROPPED, self.screen_words(p))
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn(self.BACK_AGAIN, self.screen_words(p))
        self.pick(p, 1)
        # The second AI part refuses the key.
        self.at_key_again(p)
        self.assertIn(self.key_refused("401"), self.screen_words(p))
        self.assertEqual(p.launcher.tags(), [b"AINW", b"AINW"])
        self.field(p, self.KEY2)
        self.at_model(p)
        p.keys(f.ENTER)
        self.at_level(p)
        self.pick(p, 0)
        self.at_consent(p)
        self.assertIn(self.AFTER_REFUSED, self.screen_words(p))
        # Two new AI parts of three: the way back stays.
        p.keys(f.KEY_END)
        p.settle(0.3)
        words = self.screen_words(p)
        self.assertIn(self.BACK_AGAIN, words)
        self.assertNotIn(self.NO_BACK_USED, words)
        self.pick(p, 1)
        self.at_changes(p)
        text = p.screen().text()
        self.assertIn("ROUNDNO2", text)
        self.assertIn(self.KEYS_CHECKS_BACK, text)
        self.assertNotIn(self.NO_BACK_LEFT, self.screen_words(p))
        self.go_back(p)
        self.at_consent_again(p)
        self.assertIn(self.ANSWER_DROPPED, self.screen_words(p))
        self.assertEqual(p.launcher.tags().count(b"AINW"), 3)
        # The third new AI part: no way back after this Send.
        p.keys(f.KEY_END)
        p.settle(0.3)
        words = self.screen_words(p)
        self.assertIn(self.NO_BACK_USED, words)
        self.assertNotIn(self.BACK_AGAIN, words)
        self.pick(p, 1)
        self.at_changes(p)
        text = p.screen().text()
        self.assertIn(self.NO_BACK_LEFT, self.screen_words(p))
        self.assertNotIn(self.ESC_BACK, text)
        self.assertIn(self.KEYS_CHECKS, text)
        p.keys(f.KEY_END)
        p.settle(0.3)
        self.assertIn("ROUNDNO3", p.screen().text())
        self.back(p)
        self.page(p, STOP_KEEP)
        self.assertIn(self.AFTER_SENT, self.screen_words(p))
        self.assertNotIn(self.BACK_STAY, p.screen().text())
        p.keys(f.ENTER)
        self.at_page(p, BAND_CHANGES, STOP_KEEP)
        p.keys(f.KEY_END)
        p.settle(0.3)
        p.keys(f.ENTER)
        code, last = p.wait_end()
        self.assertEqual((code, last[0]), (0, b"BNDL"), (p.stderr(), p.out[-400:]))
        self.assertEqual(p.launcher.tags(), [b"AINW"] * 3 + [b"BNDL"])
        self.assertEqual(p.launcher.closed_first, [True] * 3)
        self.assertEqual(len(p.ais), 4)
        for ai, key in zip(p.ais, [f.KEY, f.KEY, self.KEY2, self.KEY2]):
            self.assertEqual(self.keys_sent(ai), [key])
        self.assertEqual(json.loads(last[1])["ai_key"], self.KEY2.decode())
        self.all_keys_safe(p)
        self.given_back(p)

if __name__ == "__main__":
    unittest.main()
