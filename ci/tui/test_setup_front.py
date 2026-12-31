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

import os
import pwd
import time
import unittest

import setup_front_drive as f
import tui_drive as d

FRONT = os.environ.get("PEZATE_SETUP_FRONT", "")
USER = os.environ.get("PEZATE_SETUP_FRONT_USER", "")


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
           "Up/Down Choose  Enter Next  ? Help  Esc Cancel\n"
           "+----------------+ \u2500\u2500\u2588")


@unittest.skipUnless(can_run(), "PEZATE_SETUP_FRONT not set, or it cannot run here")
class SetupPages(unittest.TestCase):

    def start(self, lang="en", cols=80, rows=24, term="xterm-256color", **kw):
        p = f.Front(FRONT, lang, cols, rows, term, user=front_user(), limit=40.0, **kw)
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
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_ENDPOINT)
        self.field(p, f.ENDPOINT)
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
        at(b"API key")
        self.field(p, f.KEY)
        if service == b"3":
            at(b"AI endpoint")
            self.field(p, f.ENDPOINT)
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
        self.page(p, FIELD_KEY)
        # A bracketed paste of the key with a line end: taken as text,
        # no next step.
        p.write(b"\x1b[200~" + f.KEY + b"\r\n\x1b[201~")
        p.settle(0.5)
        self.assertNotIn(FIELD_ENDPOINT, p.screen().text())
        self.assertNotIn(f.KEY, p.out)
        p.keys(f.ENTER)
        self.page(p, FIELD_ENDPOINT)
        # Text and its Enter in one write (a paste with no marks): not a
        # lone Enter, so no next step either.
        p.write(f.ENDPOINT + b"\r")
        p.settle(0.5)
        self.assertNotIn(FIELD_MODEL, p.screen().text())
        # A lone Enter right after it goes on (see
        # test_a_lone_enter_after_text_and_enter_in_one_read_goes_on).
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
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_ENDPOINT)
        p.write(f.ENDPOINT + b"\r")
        p.settle(0.5)
        self.assertNotIn(FIELD_MODEL, p.screen().text())
        p.keys(f.ENTER)
        p.settle(0.5)
        self.assertIn(FIELD_MODEL, p.screen().text())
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
        self.page(p, FIELD_KEY)
        self.field(p, f.KEY)
        self.page(p, FIELD_ENDPOINT)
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
        self.page(p, FIELD_ENDPOINT)
        self.field(p, f.ENDPOINT)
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
        self.page(p, FIELD_KEY)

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
                self.page(p, FIELD_KEY)
                self.field(p, f.KEY)
                self.page(p, FIELD_ENDPOINT)
                self.field(p, f.ENDPOINT)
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
        self.assertNotIn(FIELD_KEY, p.screen().text())
        self.pick(p, 2)
        self.page(p, FIELD_KEY)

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


if __name__ == "__main__":
    unittest.main()
