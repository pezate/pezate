# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of pezate-term on a pseudo-terminal (tui_drive.py).

ScreenReader: the strict screen reader itself, on synthetic bytes (no
program is started). Probe: the test-only program term_probe (an example
of pezate-term, never packaged) at the path in PEZATE_TERM_PROBE: the
ways out of the full-screen mode and the terminal given back (R01 to
R07), the full-screen check (no full screen for TERM=dumb or under
80x24), a change of size, and hostile input on a real terminal (K01,
K03, K06, K07, K13, K15). Without PEZATE_TERM_PROBE the Probe cases are
skipped, unless PEZATE_TERM_PROBE_REQUIRED=1 (ci/check.sh sets both).

Run: python3 -I -m unittest discover -s ci/tui
"""

import os
import time
import unittest

import tui_drive as d

PROBE = os.environ.get("PEZATE_TERM_PROBE", "")
REQUIRED = os.environ.get("PEZATE_TERM_PROBE_REQUIRED") == "1"


class ScreenReader(unittest.TestCase):
    def test_allowed_sequences_draw_and_track_modes(self):
        s = d.Screen(20, 5)
        s.feed(b"\x1b[?1049h\x1b[?1l\x1b>\x1b[?2004h\x1b[?25l\x1b[H\x1b[2J"
               b"\x1b[2;1H\x1b[Khello\x1b[3;1H\x1b[K\xe6\x89\xbf\xe8\xaa\x8d")
        self.assertTrue(s.in_alt)
        self.assertEqual(s.lines()[1], "hello")
        self.assertEqual(s.lines()[2], "\u627f\u8a8d")
        self.assertIn(2004, s.modes)
        self.assertFalse(s.cursor_visible)
        self.assertIn("alternate screen", s.restored())
        s.feed(b"\x1b[?1049l\x1b[?2004l\x1b[?25h")
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def test_queries_and_control_strings_fail(self):
        for bad in (b"\x1b[6n", b"\x1b[c", b"\x1b[>c", b"\x1b[5n", b"\x1b[18t",
                    b"\x1b]0;title\x07", b"\x1b]52;c;eA==\x1b\\", b"\x1bP$qm\x1b\\",
                    b"\x1b_x\x1b\\", b"\x1b^x\x1b\\", b"\x1bXx\x1b\\", b"\x1b[?1000h",
                    b"\x1b[38;5;1m", b"\x1b[38;2;1;2;3m", b"\x1b[3J", b"\x1b[1K",
                    b"\x1bc", b"\x1b7", b"\x1b", b"a\x07", b"\x08", b"\t",
                    b"\xc2\x9b6n", b"\xe2\x80\xae", b"\xe2\x80\x8b", b"\xff"):
            with self.assertRaises(d.ScreenError, msg=repr(bad)):
                d.Screen(80, 24).feed(bad)

    def test_a_cut_sequence_waits_unless_final(self):
        s = d.Screen(80, 24)
        self.assertEqual(s.feed(b"ab\x1b[1;", final=False), 2)
        self.assertEqual(s.feed(b"ab\xe6\x89", final=False), 2)
        with self.assertRaises(d.ScreenError):
            d.Screen(80, 24).feed(b"ab\x1b[1;")

    def test_the_r5_table_is_whole(self):
        # Every mode that may be turned on has its way back in the
        # table, and every allowed sequence is either such a mode, its
        # way back, or sets no mode.
        firsts = {a for a, _ in d.RESTORED_BY_RESET}
        seconds = {b for _, b in d.RESTORED_BY_RESET}
        for name in d.ALLOWED_SEQUENCES:
            if name.startswith("CSI ?") and name.endswith("h") and name not in seconds | {"CSI ?7h"}:
                self.assertIn(name, firsts, name)
        for name in firsts | seconds | set(d.NO_RESTORE_NEEDED):
            self.assertIn(name, d.ALLOWED_SEQUENCES, name)
        for name in d.ALLOWED_SEQUENCES:
            self.assertTrue(name in firsts or name in seconds
                            or name in d.NO_RESTORE_NEEDED
                            or name.endswith("l") or name in ("CSI r", "CSI ?7h", "ESC ( B"),
                            name)


def tokens(data):
    s = d.Screen(80, 24)
    s.feed(data)
    return s.seen


@unittest.skipUnless(PROBE or REQUIRED, "PEZATE_TERM_PROBE is not set")
class Probe(unittest.TestCase):
    def setUp(self):
        if not (PROBE and os.access(PROBE, os.X_OK)):
            self.fail("PEZATE_TERM_PROBE=%r is not a program" % PROBE)

    def run_probe(self, *args, cols=80, rows=24, env=None, limit=10.0):
        p = d.Pty([PROBE, "--log", "LOG"] + list(args), cols, rows, env, limit)
        p.argv[2] = p.log_path
        p.start()
        self.addCleanup(p.close)
        return p

    def ready(self, p):
        p.wait_screen("term_probe ready")
        s = p.screen()
        self.assertTrue(s.in_alt)
        self.assertIn(2004, s.modes)
        self.assertFalse(s.cursor_visible)

    def given_back(self, p, code):
        """The program ended with <code>, and the terminal is as before:
        the same termios, main screen, cursor shown, no mode left on,
        no unknown sequence in all of the output, and typing echoes."""
        self.assertEqual(p.wait_exit(), code, p.log())
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [], p.out[-300:])
        self.assertEqual(p.after(), p.before)
        self.assertTrue(p.echo_check(), "no echo after the end")
        return s

    # R01 to R04: the keys that end the view.
    def test_r01_to_r04_each_end_key_gives_the_terminal_back(self):
        for keys, name in ((b"q", "Char('q')"), (b"\x03", "Ctrl('c')"),
                           (b"\x1a", "Ctrl('z')"), (b"\x1c", "Ctrl('\\\\')")):
            with self.subTest(key=name):
                p = self.run_probe()
                self.ready(p)
                p.write(keys)
                # Not stopped (WUNTRACED is watched), no signal, no core.
                self.given_back(p, 0)
                self.assertIn("end " + name, p.log())

    # R05: an error inside the view.
    def test_r05_an_error_gives_the_terminal_back(self):
        p = self.run_probe("--fail")
        self.ready(p)
        p.write(b"x")
        s = self.given_back(p, 1)
        self.assertIn("term_probe: asked to fail", s.text(alt=False))
        self.assertIn("failed", p.log())

    # R06: a panic.
    def test_r06_a_panic_gives_the_terminal_back_before_its_message(self):
        p = self.run_probe("--panic-after-enter")
        s = self.given_back(p, 101)
        # The message is on the main screen, in line form.
        self.assertIn("term_probe: panic after enter", s.text(alt=False))
        self.assertFalse(s.in_alt)

    # R07: the terminal goes away. A SIGHUP is outside what is promised:
    # the result is recorded, only a hang fails.
    def test_r07_the_terminal_closing_ends_the_program(self):
        p = self.run_probe()
        self.ready(p)
        os.close(p.master)
        del p.master
        code = p.wait_exit()
        print("\nR07 (recorded, not judged): exit %d, log %r" % (code, p.log()))

    def test_no_full_screen_on_a_dumb_or_small_terminal(self):
        for env, cols, rows in (({"TERM": "dumb"}, 80, 24), ({"TERM": None}, 80, 24),
                                ({}, 79, 24), ({}, 80, 23)):
            with self.subTest(env=env, cols=cols, rows=rows):
                p = self.run_probe(cols=cols, rows=rows, env=env)
                self.assertEqual(p.wait_exit(), 3)
                self.assertEqual(p.out, b"")
                self.assertEqual(p.log(), ["no full screen"])
                self.assertEqual(p.after(), p.before)

    def test_a_change_of_size_is_read_and_drawn(self):
        p = self.run_probe()
        self.ready(p)
        p.resize(60, 20)
        p.wait_log("resize 60x20")
        p.wait_screen("size 60x20")
        p.resize(80, 24)
        p.wait_log("resize 80x24")
        p.wait_screen("size 80x24")
        p.write(b"q")
        self.given_back(p, 0)

    def sentinel(self, p, n, pause=0.1):
        """A Tab typed alone after <pause>: once it is read, everything
        before it was read."""
        time.sleep(pause)
        p.write(b"\t")
        p.wait_log("key Tab", n)

    def keys_between(self, p, n):
        """The log lines after the (n-1)th Tab and before the nth."""
        out, seen = [], 0
        for line in p.log():
            if line == "key Tab":
                seen += 1
                if seen == n:
                    return out
                out = []
                continue
            out.append(line)
        raise AssertionError("no Tab %d" % n)

    def test_k01_k03_k07_replies_and_long_sequences_on_a_real_terminal(self):
        p = self.run_probe(limit=60.0)
        self.ready(p)
        long_csi = b"\x1b[" + b"1;" * 2000 + b"m"
        long_osc = b"\x1b]0;" + b"a\ry\r" * 4096 + b"\x1b\\"
        cases = [b"\x1b[24;80R", b"\x1b[0n", b"\x1b[May\r", b"\x1b[<0;5;5M",
                 b"\x1b[32;5;5M", long_csi, long_osc]
        n = 0
        for c in cases:
            ways = [[c]]
            if len(c) < 64:
                ways += [[c[:i], c[i:]] for i in range(1, len(c))]
            for way in ways:
                for part in way:
                    p.write(part)
                    time.sleep(0.005)
                n += 1
                self.sentinel(p, n)
                self.assertEqual(self.keys_between(p, n), [], (c[:20], way[:1]))
        # Bytes one by one with small gaps: the same.
        p.write_slowly(b"\x1b[12;40R\x1b[Mayy")
        n += 1
        self.sentinel(p, n)
        self.assertEqual(self.keys_between(p, n), [])
        p.write(b"q")
        self.given_back(p, 0)

    def test_k06_k15_pastes_and_typeahead_give_no_enter(self):
        p = self.run_probe(limit=30.0)
        self.ready(p)
        n = 0
        # Bracketed: one paste, no key.
        p.paste(b"Ga\ry\r")
        n += 1
        self.sentinel(p, n)
        self.assertEqual(self.keys_between(p, n), ["paste Gay"])
        # Not bracketed, in one write: characters, no Enter.
        for typed in (b"Ga\ry\r", b"\x1b[Fa\ryes\r", b"Ga\ny\n"):
            p.write(typed)
            n += 1
            self.sentinel(p, n)
            got = self.keys_between(p, n)
            self.assertNotIn("key Enter", got, typed)
        # Only the begin mark: swallowed, then dropped after the long
        # silence; the sentinel after it is read.
        p.write(b"\x1b[200~Ga\ry\r")
        n += 1
        self.sentinel(p, n, pause=2.0)
        self.assertEqual(self.keys_between(p, n), [])
        # 500 CR in one write (K13): no Enter.
        p.write(b"\r" * 500)
        n += 1
        self.sentinel(p, n)
        self.assertNotIn("key Enter", self.keys_between(p, n))
        # The pair: an Enter typed alone is Enter.
        time.sleep(0.15)
        p.write(b"\r")
        p.wait_log("key Enter")
        p.write(b"q")
        self.given_back(p, 0)

    def test_k13_typeahead_before_the_question_does_not_answer_it(self):
        p = self.run_probe("--confirm")
        self.ready(p)
        # c asks; the y lines behind it were typed before the question.
        p.write(b"cy\ryes\ry\n")
        p.wait_output(b"term_probe question [y/N] ")
        time.sleep(0.3)
        # An empty line: no.
        p.write(b"\r")
        p.wait_log("confirm no")
        p.wait_screen("term_probe ready")
        self.assertTrue(p.screen().in_alt)
        # The pair: y typed after the question is yes.
        p.write(b"c")
        p.wait_output(b"[y/N] ", 2)
        time.sleep(0.4)
        p.write(b"y\r")
        p.wait_log("confirm yes")
        p.wait_screen("term_probe ready")
        p.write(b"q")
        self.given_back(p, 0)

    def test_the_bytes_of_entering_and_giving_back_are_in_the_r5_table(self):
        import subprocess
        out = subprocess.run([PROBE, "--tables"], capture_output=True, check=True,
                             timeout=10).stdout.decode("ascii").split()
        tables = dict(zip(out[0::2], out[1::2]))
        enter = tokens(bytes.fromhex(tables["enter"]))
        reset = tokens(bytes.fromhex(tables["reset"]))
        for a, b in d.RESTORED_BY_RESET:
            self.assertIn(b, reset, (a, b))
        # What entering writes turns a mode on that the reset turns off,
        # puts a mode in its default state, or sets no mode.
        for name in enter:
            self.assertTrue(any(name in pair for pair in d.RESTORED_BY_RESET)
                            or name in d.NO_RESTORE_NEEDED, name)
        for name in enter + reset:
            self.assertIn(name, d.ALLOWED_SEQUENCES)


if __name__ == "__main__":
    unittest.main()
