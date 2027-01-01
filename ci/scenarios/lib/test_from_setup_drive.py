# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Host-side tests of the k34/k42 driver (lib/from_setup_drive.py): which
answer each question takes, and the markers of the executor's restart
and of the last screen, on synthetic transcripts. Nothing here starts
pezate-config-apply. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import unittest

import from_setup_drive as d


def restart_ask(n, total):
    return ("\r\n[%d/%d] %s\r\n    %s\r\n%s" % (n, total, d.RESTART_LINE, d.RESTART_NOTE,
                                              d.MARK_PROMPT)).encode()


def marked_ask(n, total):
    return ("\r\n[%d/%d] ~ rollback.mode auto -> manual [LOWER]\r\n%s"
            % (n, total, d.MARK_PROMPT)).encode()


class PickAnswer(unittest.TestCase):
    def test_restart_takes_its_own_answer(self):
        answers = ["y", "Y"]
        self.assertEqual(d.pick_answer(marked_ask(1, 2), answers, "y"), ("y", "list"))
        self.assertEqual(d.pick_answer(restart_ask(2, 2), answers, "n"), ("n", "restart"))
        self.assertEqual(answers, ["Y"])
        whole = ("\r\n" + d.WHOLE_PROMPT).encode()
        self.assertEqual(d.pick_answer(whole, answers, "n"), ("Y", "list"))
        self.assertEqual(d.pick_answer(whole, answers, "n"), ("EOF", "list"))

    def test_without_restart_option_the_list_answers(self):
        answers = ["y"]
        self.assertEqual(d.pick_answer(restart_ask(1, 1), answers, None), ("y", "list"))

    def test_older_screen_has_no_restart(self):
        answers = ["y", "y"]
        self.assertEqual(d.pick_answer(marked_ask(1, 1), answers, "y"), ("y", "list"))
        old = ("\r\n" + d.WHOLE_PROMPT_OLD).encode()
        self.assertEqual(d.pick_answer(old, answers, "y"), ("y", "list"))
        self.assertEqual(answers, [])


def wrapped(s, width=72, indent=""):
    """<s> broken at spaces into lines of at most <width> characters, the
    lines after the first indented like the first (the screen's wrap)."""
    out, line = [], indent
    for w in s.split(" "):
        if line.strip() and len(line) + 1 + len(w) > width:
            out.append(line)
            line = indent + w
        else:
            line = line + " " + w if line.strip() else line + w
    out.append(line)
    return "\n".join(out)


class Wrapped(unittest.TestCase):
    def test_questions_and_sentences_are_found_wrapped(self):
        whole = wrapped(d.WHOLE_PROMPT.rstrip()) + " "
        self.assertIn("\n", whole)
        self.assertEqual(d.count("x\n\n" + whole, d.WHOLE_PROMPT), 1)
        self.assertEqual(d.count("x\n\n" + d.WHOLE_PROMPT, d.WHOLE_PROMPT), 1)
        note = wrapped(d.RESTART_NOTE, indent="    ")
        self.assertTrue(d.paragraph("[2/2] x\n" + note + "\n", d.RESTART_NOTE, "    "))
        self.assertFalse(d.paragraph("[2/2] x\n" + note + "\n", d.RESTART_NOTE))
        risk = wrapped(d.OFFER_RISK, indent="    ")
        t = "%s\n\n%s\n\n%s\n%s\n\n%s" % (d.REVIEW_HEADING, wrapped(d.OFFER_HEADER),
                                         d.OFFER_LINE, risk, wrapped(d.OFFER_PROMPT.rstrip()))
        self.assertTrue(d.paragraph(t, d.OFFER_HEADER))
        self.assertEqual(d.count(t, d.OFFER_PROMPT.rstrip()), 1)

    def test_wrapped_restart_note(self):
        t = ("\n[2/2] %s\n%s\n\n%s" % (d.RESTART_LINE, wrapped(d.RESTART_NOTE, indent="    "),
                                       d.MARK_PROMPT))
        m = d.restart_marks("r", t, [])
        self.assertIn("r:restart-note", m)
        self.assertIn("r:restart-prompts=1", m)


class RestartMarks(unittest.TestCase):
    def test_restarted_then_next_step(self):
        t = (marked_ask(1, 2) + b"y\r\n" + restart_ask(2, 2) + b"y\r\n\r\n"
             + d.WHOLE_PROMPT.encode()).replace(b"\r", b"").decode()
        ol = ["wrote /etc/pezate/pezate.toml", d.RESTARTED_LINE,
              "wrote /etc/pezate/polkit-applied"] + d.FINAL_SCREEN
        m = d.restart_marks("r", t, ol)
        for x in ["r:restart-prompts=1", "r:restart-line", "r:restart-note",
                  "r:restarted-line", "r:final-screen", "r:final-screen-next",
                  "r:final-screen-last", "r:restarted-before-final"]:
            self.assertIn(x, m)
        for x in ["r:restart-failed-line", "r:final-screen-group", "r:final-screen-old",
                  "r:executor-hint-line"]:
            self.assertNotIn(x, m)

    def test_group_screen(self):
        ol = [d.RESTARTED_LINE] + d.FINAL_SCREEN_GROUP
        m = d.restart_marks("r", "", ol)
        for x in ["r:final-screen", "r:final-screen-group", "r:final-screen-last",
                  "r:restart-prompts=0"]:
            self.assertIn(x, m)
        self.assertNotIn("r:final-screen-next", m)

    def test_restart_failed(self):
        ol = ["wrote /etc/pezate/polkit-applied", d.RESTART_FAILED_LINE]
        m = d.restart_marks("r", "", ol)
        self.assertIn("r:restart-failed-line", m)
        self.assertNotIn("r:final-screen", m)
        self.assertNotIn("r:restarted-line", m)

    def test_executor_restart_line(self):
        ol = (["wrote /etc/pezate/polkit-applied", d.EXECUTOR_RESTART_LINE]
              + d.FINAL_SCREEN_UNCHANGED)
        m = d.restart_marks("r", "", ol)
        for x in ["r:final-screen", "r:final-screen-unchanged", "r:final-screen-last",
                  "r:executor-hint-line"]:
            self.assertIn(x, m)
        m = d.restart_marks("r", "", d.FINAL_SCREEN_OLD + ["later"])
        self.assertIn("r:final-screen-old", m)
        self.assertNotIn("r:final-screen-last", m)



def event(name, mask=d.IN_CREATE):
    """One inotify(7) event for <name>, its name padded with NULs as the
    kernel pads it."""
    raw = name.encode() + b"\0" * (16 - len(name) % 16)
    return d.IN_EVENT.pack(1, mask, 0, len(raw)) + raw


class BlockWhen(unittest.TestCase):
    """--block-temp-when: which new names in the directory say that the
    tool has started writing the path."""

    def test_temp_or_name_of_the_tool(self):
        self.assertEqual(d.write_seen(event(".api-key.tmp-42"), "api-key", 42), "temp")
        self.assertEqual(d.write_seen(event("api-key", d.IN_MOVED_TO), "api-key", 42), "name")
        self.assertEqual(d.write_seen(event("x") + event(".api-key.tmp-42"), "api-key", 42),
                         "temp")

    def test_other_names_and_events(self):
        for data in [b"", event(".api-key.tmp-43"), event(".api-key.tmp-4"),
                     event("api-key.tmp-42"), event(".other.tmp-42"), event("api-key2"),
                     event("api-key", 0x200), event(".api-key.tmp-42", 0x4)]:
            self.assertIsNone(d.write_seen(data, "api-key", 42), data)
        # A cut event is not read past its end.
        self.assertIsNone(d.write_seen(event(".api-key.tmp-42")[:10], "api-key", 42))

    def test_watch_sees_a_write_in_the_directory(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            w = d.Writes(os.path.join(t, "api-key"))
            try:
                self.assertIsNone(w.seen(7))
                open(os.path.join(t, "other"), "w").close()
                self.assertIsNone(w.seen(7))
                open(os.path.join(t, ".api-key.tmp-7"), "w").close()
                self.assertEqual(w.seen(7), "temp")
            finally:
                w.close()

    def test_place_temp(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, "polkit-applied")
            got = d.place_temp(p, 9)
            self.assertEqual(got, os.path.join(t, ".polkit-applied.tmp-9"))
            self.assertEqual(os.stat(got).st_mode & 0o777, 0o600)
            self.assertIsNone(d.place_temp(p, 9))


if __name__ == "__main__":
    unittest.main()
