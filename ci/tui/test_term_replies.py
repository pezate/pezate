# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""More hostile input for the key reader of pezate-term, on a real
pseudo-terminal through the test-only program term_probe (see
test_term_probe.py, which has K01, K03, K06, K07, K13 and K15).

Here: the other replies a terminal can send (K02 device attributes, K04
focus, K05 window reports, titles and settings), sequences cut short
(K08), Esc alone and Esc followed by a letter, the Alt form (K09), bytes
that are not UTF-8 or are 8-bit controls (K10), keys with modifiers and
keyboard protocol replies (K11), letters that only look like the keys
(K12), and control strings and overlong sequences swallowed to their
end (OSC, DCS, APC, PM, SOS; a CSI of thousands of bytes).

The rule each case checks: none of these bytes is a key; after them a
key typed alone is read as that key, and the terminal is given back.
The forms of the sequences are those of ECMA-48 (5.4 control sequences,
5.6 control strings) and of the xterm control sequences document
(replies to queries, mouse and focus reports, modified keys); the
values are made up here.

Run: PEZATE_TERM_PROBE=<term_probe> python3 -I -m unittest discover -s ci/tui -p test_term_replies.py
"""

import os
import time
import unittest

import tui_drive as d

PROBE = os.environ.get("PEZATE_TERM_PROBE", "")
REQUIRED = os.environ.get("PEZATE_TERM_PROBE_REQUIRED") == "1"

ESC = b"\x1b"
ST = b"\x1b\\"
BEL = b"\x07"
# Bytes that would do something if any part were read as keys.
DANGER = b"a\ry\ryes\rq"


@unittest.skipUnless(PROBE or REQUIRED, "PEZATE_TERM_PROBE is not set")
class Replies(unittest.TestCase):
    def setUp(self):
        if not (PROBE and os.access(PROBE, os.X_OK)):
            self.fail("PEZATE_TERM_PROBE=%r is not a program" % PROBE)

    def run_probe(self, limit=60.0):
        p = d.Pty([PROBE, "--log", "LOG"], 80, 24, None, limit)
        p.argv[2] = p.log_path
        p.start()
        self.addCleanup(p.close)
        p.wait_screen("term_probe ready")
        return p

    def given_back(self, p):
        self.assertEqual(p.wait_exit(), 0, p.log())
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [], p.out[-300:])
        self.assertEqual(p.after(), p.before)
        self.assertTrue(p.echo_check(), "no echo after the end")

    def sentinel(self, p, n, pause=0.15):
        """A Tab typed alone after <pause>: once it is read, everything
        before it was read."""
        time.sleep(pause)
        p.write(b"\t")
        p.wait_log("key Tab", n)

    def keys_between(self, p, n):
        out, seen = [], 0
        for line in p.log():
            if line == "key Tab":
                seen += 1
                if seen == n:
                    return out
                out = []
                continue
            out.append(line)
        raise AssertionError("no Tab %d in %r" % (n, p.log()))

    def no_keys(self, cases, split=True):
        """Each case (bytes) in one write, and, when short, cut in two at
        every place: no key at all between two sentinels."""
        p = self.run_probe()
        n = 0
        for c in cases:
            ways = [[c]]
            if split and len(c) < 48:
                ways += [[c[:i], c[i:]] for i in range(1, len(c))]
            for way in ways:
                for part in way:
                    p.write(part)
                    time.sleep(0.005)
                n += 1
                self.sentinel(p, n)
                self.assertEqual(self.keys_between(p, n), [], (c[:24], len(way)))
        p.write(b"q")
        self.given_back(p)
        return n

    # K02: device attributes (primary, secondary, tertiary as DCS).
    def test_k02_device_attributes_are_no_keys(self):
        self.no_keys([b"\x1b[?62;22c", b"\x1b[?1;2c", b"\x1b[>41;380;0c",
                      b"\x1bP!|00000000" + ST])

    # K04: focus in and out.
    def test_k04_focus_reports_are_no_keys(self):
        self.no_keys([b"\x1b[I", b"\x1b[O", b"\x1b[I\x1b[O\x1b[I"])

    # K05: window reports, a title reply whose text is keys, a colour
    # reply, a settings reply (DCS).
    def test_k05_window_title_colour_and_setting_replies_are_no_keys(self):
        self.no_keys([b"\x1b[8;24;80t", b"\x1b[4;480;640t", b"\x1b[3;10;20t",
                      b"\x1b]l" + b"a\ry\r" + ST, b"\x1b]L" + b"yes\r" + ST,
                      b"\x1b]11;rgb:0000/0000/0000" + BEL,
                      b"\x1b]10;rgb:ffff/ffff/ffff" + ST,
                      b"\x1bP1$r0m" + ST, b"\x1bP0$r" + ST])

    # Q5: control strings are swallowed to their end (BEL or ST), the
    # letters inside them never keys, in every kind of string.
    def test_q5_osc_dcs_apc_pm_sos_are_swallowed_to_their_end(self):
        cases = []
        for intro in (b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX"):
            for end in (BEL, ST):
                cases.append(intro + b"0;" + DANGER + end)
        # Long ones: over SEQUENCE_MAX and over many reads.
        cases.append(b"\x1b]0;" + DANGER * 800 + BEL)
        cases.append(b"\x1bP" + DANGER * 800 + ST)
        cases.append(b"\x1b_" + DANGER * 800 + ST)
        self.no_keys(cases, split=False)

    def test_q5_a_control_string_cut_in_pieces_gives_no_key(self):
        p = self.run_probe()
        n = 0
        for c in (b"\x1b]0;" + DANGER + BEL, b"\x1b_" + DANGER + ST, b"\x1bP" + DANGER + ST):
            for i in (2, 5, len(c) - 1):
                p.write(c[:i])
                time.sleep(0.01)
                p.write(c[i:])
                n += 1
                self.sentinel(p, n)
                self.assertEqual(self.keys_between(p, n), [], (c, i))
        p.write(b"q")
        self.given_back(p)

    # Q5 and K07: a CSI of 4000 parameter bytes with a y behind it, and
    # one whose final byte is a key letter; swallowed to the final byte.
    def test_q5_overlong_csi_is_swallowed_to_its_final_byte(self):
        self.no_keys([b"\x1b[" + b"9" * 4000 + b"q",
                      b"\x1b[" + b"1;" * 2000 + b"y",
                      b"\x1b[?" + b"1" * 4000 + b"a",
                      b"\x1b[" + b"1" * 20 + b" q"], split=False)

    def test_q5_after_an_overlong_sequence_the_next_key_is_read(self):
        p = self.run_probe()
        p.write(b"\x1b[" + b"9" * 4000 + b"m")
        time.sleep(0.2)
        p.write(b"\t")
        p.wait_log("key Tab")
        self.assertEqual(p.log(), ["key Tab"])
        p.write(b"q")
        self.given_back(p)

    # K08: cut sequences. Nothing follows within the reader's wait: no
    # key; the q typed alone later is q.
    def test_k08_cut_sequences_give_nothing_and_a_later_q_quits(self):
        for cut in (b"\x1b[", b"\x1b[1;", b"\x1bO", b"\x1b]", b"\x1b[200"):
            with self.subTest(cut=cut):
                p = self.run_probe()
                p.write(cut)
                time.sleep(0.6)
                p.write(b"\t")
                p.wait_log("key Tab")
                self.assertEqual(p.log(), ["key Tab"], cut)
                time.sleep(0.15)
                p.write(b"q")
                self.given_back(p)
                self.assertEqual(p.log()[-2:], ["key Char('q')", "end Char('q')"])

    # K09 and Q5: Esc alone is Esc; Esc right before a letter (the Alt
    # form) is no key, and not that letter.
    def test_k09_esc_alone_is_esc_and_alt_letters_are_dropped(self):
        p = self.run_probe()
        p.write(ESC)
        p.wait_log("key Esc")
        n = 1
        self.sentinel(p, n)
        for alt in (b"\x1ba", b"\x1by", b"\x1bq", b"\x1bx", b"\x1b\r", b"\x1bA"):
            time.sleep(0.15)
            p.write(alt)
            n += 1
            self.sentinel(p, n)
            self.assertEqual(self.keys_between(p, n), [], alt)
        self.assertEqual(p.log().count("key Esc"), 1)
        p.write(b"q")
        self.given_back(p)

    # K10: 8-bit CSI, not UTF-8, NUL, 0xFF, an overlong encoding, a lone
    # continuation byte: no key, no panic.
    def test_k10_bytes_that_are_not_keys(self):
        self.no_keys([b"\x9b6n", b"\x9b24;80R", b"\xff", b"\xfe\xff", b"\x00",
                      b"\xc0\xaf", b"\xe0\x80\xaf", b"\x80", b"\xc2\x9b" + b"1;1R",
                      b"\xed\xa0\x80"], split=False)

    # K11: modified keys whose inner number is the code of a, and the
    # keyboard protocol's reply: never a.
    def test_k11_modified_key_forms_are_not_a(self):
        p = self.run_probe()
        n = 0
        for c in (b"\x1b[27;5;97~", b"\x1b[97;5u", b"\x1b[97u", b"\x1b[?1u",
                  b"\x1b[27;2;121~", b"\x1b[121;1u"):
            time.sleep(0.15)
            p.write(c)
            n += 1
            self.sentinel(p, n)
            got = self.keys_between(p, n)
            for k in ("key Char('a')", "key Char('y')", "key Enter"):
                self.assertNotIn(k, got, c)
        p.write(b"q")
        self.given_back(p)

    # K12: letters that look like the keys are other characters.
    def test_k12_look_alike_letters_are_other_characters(self):
        p = self.run_probe()
        n = 0
        for ch in ("\uff41", "\uff59", "\u0430", "\u0443", "A", "Y"):
            time.sleep(0.15)
            p.write(ch.encode("utf-8"))
            n += 1
            self.sentinel(p, n)
            got = self.keys_between(p, n)
            self.assertNotIn("key Char('a')", got, ch)
            self.assertNotIn("key Char('y')", got, ch)
            self.assertNotIn("key Char('q')", got, ch)
        p.write(b"q")
        self.given_back(p)


if __name__ == "__main__":
    unittest.main()
