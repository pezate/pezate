# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Host-side tests of the k45 driver's marker reader
(lib/setup_entry_drive.py) on synthetic terminal transcripts. Nothing
here starts pezate or sudo. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import os
import unittest

import setup_entry_drive as d


def marks(out, rc=0, answers=0, passwords=0, seen=(), fd7=None, sudo=b""):
    return d.marks("r", out, rc, answers, passwords, set(seen), fd7 or {}, sudo, None, None)


def levels(which, first=1):
    """The protection level's choices for the levels <which> (0 to 3),
    numbered from <first>, as flow.rs shows them on a line terminal: the
    number and the name, then what the level is wrapped at 72 columns
    and indented by five, an empty line after each."""
    out = b""
    for i, n in enumerate(which, first):
        name, what, applies = d.LEVEL_WHAT[n]
        body = wrapped(what + b" " + applies, width=67).replace(b"\r\n", b"\r\n     ")
        out += b"  %d) " % i + name + b"\r\n     " + body + b"\r\n\r\n"
    return out


def wrapped(s, width=72):
    """<s> wrapped at spaces to <width> columns, as the setup's screens
    show a paragraph (ASCII only)."""
    out, line = [], b""
    for w in s.split(b" "):
        if line and len(line) + 1 + len(w) > width:
            out.append(line)
            line = w
        else:
            line = line + b" " + w if line else w
    out.append(line)
    return b"\r\n".join(out)


class Marks(unittest.TestCase):
    def test_wrapped_paragraphs_and_questions_are_found(self):
        out = (d.HEADING + b"\r\n" + d.LANG_PROMPT + b"1\r\n\r\n"
               + wrapped(d.NOTICE[0]) + b"\r\n\r\n" + wrapped(d.NOTICE[1])
               + b"\r\n\r\n" + d.NOTICE_COMMAND + b"\r\n\r\n" + wrapped(d.NOTICE[2])
               + b"\r\n[sudo] password for pzt-entry: \r\n")
        m = marks(out, rc=28, answers=1, passwords=1)
        self.assertIn("r:notice", m)
        self.assertIn("r:notice-before-password", m)
        ask = wrapped(d.CONSENT_PROMPT.rstrip()) + b" "
        self.assertIn(b"\r\n", ask)
        self.assertEqual(d.asked_count(ask + b"y\r\n", d.loose(d.CONSENT_PROMPT)), 1)
        self.assertEqual(d.key_count(wrapped(d.KEY_PROMPT.rstrip()) + b" "), 1)
        # A Japanese question broken between two characters.
        # The cut is the first place after the sixth character with no
        # space on either side, so that a change of the text cannot move
        # it next to a space (where the break would replace the space).
        ja = d.KEY_PROMPT_JA.decode()
        cut = next(i for i in range(6, len(ja))
                   if ja[i - 1] != " " and ja[i] != " " and ord(ja[i - 1]) > 127
                   and ord(ja[i]) > 127)
        self.assertEqual(d.key_count((ja[:cut] + "\r\n" + ja[cut:]).encode()), 1)
        self.assertTrue(d.shown(b"x\n\n" + wrapped(d.CHANGE_LATER).replace(b"\r", b"")
                                + b"\n", d.CHANGE_LATER))
        self.assertFalse(d.shown(d.CHANGE_LATER[:40] + b"\n", d.CHANGE_LATER))

    def test_menu_notice_sudo_and_launcher_stop(self):
        out = (d.HEADING + b"\r\n  1) English\r\n" + d.LANG_PROMPT + b"\r\n"
               + d.NOTICE[0] + b"\r\n\r\n" + d.NOTICE[1] + b"\r\n\r\n" + d.NOTICE_COMMAND
               + b"\r\n\r\n" + d.NOTICE[2] + b"\r\n[sudo] password for pzt-entry: \r\n"
               + b"pezate-setup-root: refused: dumpable_not_confirmed\r\n"
               + d.RESET + d.MANUAL + b"\r\n")
        sudo = (b"Dec  1 10:00:00 : pzt-entry : TTY=pts/1 ; PWD=/ ; USER=root ; "
                b"COMMAND=/usr/libexec/pezate/pezate-setup-root en\n")
        m = marks(out, rc=28, answers=1, passwords=1,
                  seen=("pezate", "sudo", "pezate-setup-root"),
                  fd7={"pezate-setup-root": False}, sudo=sudo)
        for x in ["r:rc=28", "r:language-menu", "r:language-prompts=1", "r:notice",
                  "r:notice-before-password", "r:root-code=dumpable_not_confirmed",
                  "r:entry-code=none", "r:manual-line", "r:terminal-reset",
                  "r:reset-before-manual", "r:seen:sudo", "r:launcher-ran", "r:sudo-ran",
                  "r:sudo-log-lines=1", "r:fd7:pezate-setup-root=absent",
                  "r:sudo-command=/usr/libexec/pezate/pezate-setup-root_en"]:
            self.assertIn(x, m)
        self.assertNotIn("r:no-sudo", m)

    def test_usage_without_menu(self):
        m = marks(d.NO_COMMAND + b"\nusage:\n  pezate status\n", rc=2)
        for x in ["r:rc=2", "r:no-command-line", "r:usage-line", "r:no-language-menu",
                  "r:notice-absent", "r:no-sudo", "r:launcher-not-run", "r:root-code=none",
                  "r:sudo-log-lines=0"]:
            self.assertIn(x, m)

    def test_after_setup_plain_is_the_dashboard(self):
        """Plain pezate after the setup on a terminal with no size: the
        dashboard's line form, its line before and after the state, the
        executor's refusal for a caller outside pezate-admin; no usage."""
        out = (d.DASH_NO_SIZE + b"\r\nPreview release: x\r\nExecutor: not reached\r\n"
               + d.DASH_NO_SIZE + b"\r\n" + d.EXEC_REFUSED
               + b"; is this user in the pezate-admin group? (log in again after adding it)\r\n")
        m = marks(out, rc=1)
        for x in ["r:rc=1", "r:dash-no-size-lines=2", "r:exec-refused-line",
                  "r:no-language-menu", "r:no-sudo", "r:launcher-not-run"]:
            self.assertIn(x, m)
        for x in ["r:no-command-line", "r:usage-line", "r:dash-keys-line",
                  "r:alt-screen-entered"]:
            self.assertNotIn(x, m)
        # The line inside another line is not counted.
        m = marks(b"x " + d.DASH_NO_SIZE + b"\r\n", rc=1)
        self.assertIn("r:dash-no-size-lines=0", m)

    def test_live_dashboard_marks(self):
        out = (b"\x1b[?1049h\x1b[?1l\x1b>\x1b[H\x1b[2J\x1b[24;1H " + d.DASH_KEYS
               + b"    Updated 12:00:00\x1b[r\x1b[?1049l\x1b[?25h")
        m = marks(out, rc=0)
        for x in ["r:rc=0", "r:alt-screen-entered", "r:alt-screen-left", "r:dash-keys-line",
                  "r:dash-no-size-lines=0"]:
            self.assertIn(x, m)
        # Left before it was entered is not a leave.
        m = marks(b"\x1b[?1049l" + b"\x1b[?1049h " + d.DASH_KEYS, rc="timeout")
        self.assertIn("r:alt-screen-entered", m)
        self.assertNotIn("r:alt-screen-left", m)

    def test_language_chosen_again(self):
        out = (d.HEADING + b"\r\n  1) English\r\n" + d.LANG_PROMPT + b"1\r\n"
               + b"pezate: the display language was not saved: language_write_failed\r\n"
               + d.ALREADY_DONE + b"\r\n")
        m = marks(out, rc=6, answers=1)
        for x in ["r:rc=6", "r:language-menu", "r:language-prompts=1", "r:answers-sent=1",
                  "r:not-saved-line=language_write_failed", "r:already-done-line",
                  "r:notice-absent", "r:no-sudo"]:
            self.assertIn(x, m)
        m = marks(d.HEADING + b"\r\n" + d.LANG_PROMPT + b"1\r\n" + d.ALREADY_DONE + b"\r\n",
                  rc=6, answers=1)
        self.assertFalse(any(x.startswith("r:not-saved-line=") for x in m))

    def test_winsize_and_press_options(self):
        self.assertEqual(d.parse_winsize("80x24"), (80, 24))
        for bad in ["80", "x24", "80x", "0x24", "80x0", "1000x24", "80x24x1", "a x b"]:
            with self.assertRaises(ValueError):
                d.parse_winsize(bad)
        self.assertEqual(d.parse_press("q Quit=q"), (b"q Quit", b"q"))
        self.assertEqual(d.parse_press("a=b=c"), (b"a=b", b"c"))
        for bad in ["q", "=q", "q Quit="]:
            with self.assertRaises(ValueError):
                d.parse_press(bad)

    def test_winsize_is_set_on_the_terminal(self):
        import fcntl
        import pty
        import struct
        import termios
        master, slave = pty.openpty()
        try:
            d.set_winsize(slave, (80, 24))
            rows, cols, _, _ = struct.unpack(
                "HHHH", fcntl.ioctl(slave, termios.TIOCGWINSZ, b"\0" * 8))
            self.assertEqual((cols, rows), (80, 24))
        finally:
            os.close(master)
            os.close(slave)

    def test_presses_in_turn_after_the_delay(self):
        p = d.Presses([(b"q Quit", b"q"), (b"Bye", b"x")], 0.5)
        self.assertIsNone(p.due(b"nothing yet", 0.0))
        self.assertIsNone(p.due(b"nothing yet q Quit", 1.0))
        self.assertIsNone(p.due(b"nothing yet q Quit", 1.4))
        self.assertEqual(p.due(b"nothing yet q Quit", 1.5), b"q")
        self.assertEqual(p.sent, 1)
        # The next text only counts after what was shown before the keys.
        self.assertIsNone(p.due(b"nothing yet q Quit", 3.0))
        self.assertIsNone(p.due(b"nothing yet q QuitBye", 3.0))
        self.assertEqual(p.due(b"nothing yet q QuitBye", 3.5), b"x")
        self.assertIsNone(p.due(b"nothing yet q QuitBye q Quit", 9.0))
        self.assertEqual(p.sent, 2)
        self.assertIsNone(d.Presses([], 0.5).due(b"q Quit", 1.0))

    def test_codes_and_fixed_lines(self):
        m = marks(d.NOT_A_TERMINAL + b"\n", rc=5)
        self.assertIn("r:not-a-terminal-line", m)
        m = marks(b"pezate: the setup did not start: no_language; to configure by hand\n", rc=5)
        self.assertIn("r:entry-code=no_language", m)
        m = marks(d.ALREADY_DONE + b"\r\n", rc=24, seen=("pezate-setup-root",))
        self.assertIn("r:already-done-line", m)
        self.assertIn("r:launcher-ran", m)
        m = marks(d.ENGLISH_ONLY + b"\n" + d.NOTICE[0] + b"\n", rc="timeout")
        self.assertIn("r:english-only-line", m)
        self.assertIn("r:notice-partial", m)
        self.assertIn("r:rc=timeout", m)
        # The command inside the second sentence is not the notice's form.
        m = marks(d.NOTICE[0] + b"\n\n" + d.NOTICE[1] + b" sudo pezate-config-apply\n\n"
                  + d.NOTICE[2] + b"\n", rc=28)
        self.assertIn("r:notice-partial", m)

    def test_japanese_questions_are_the_table_s(self):
        # The run that chooses 6 answers the front's questions in
        # Japanese: the bytes are those of crates/pezate-i18n/ja.txt.
        here = os.path.dirname(os.path.abspath(__file__))
        table = os.path.join(here, "..", "..", "..", "crates", "pezate-i18n", "ja.txt")
        with open(table, "rb") as f:
            entries = dict(line.split(b" = ", 1) for line in f.read().split(b"\n")
                           if b" = " in line and not line.startswith(b"#"))
        self.assertEqual(entries[b"front.service_prompt"], d.SERVICE_PROMPT_JA)
        self.assertEqual(entries[b"front.key_prompt"], d.KEY_PROMPT_JA)
        self.assertEqual(d.service_count(d.SERVICE_PROMPT + d.SERVICE_PROMPT_JA), 2)
        self.assertEqual(d.key_count(d.KEY_PROMPT_JA), 1)

    def test_nothing_saved_is_the_launcher_s_and_config_apply_s(self):
        # The driver's copy is the text of both Rust constants.
        here = os.path.dirname(os.path.abspath(__file__))
        crates = os.path.join(here, "..", "..", "..", "crates")
        start = b'pub const NOTHING_SAVED_LINE: &str = "'
        for rel in (("pezate-setup-root", "src", "last_lines.rs"),
                    ("pezate-config-apply", "src", "from_setup.rs")):
            with open(os.path.join(crates, *rel), "rb") as f:
                src = f.read()
            i = src.index(start) + len(start)
            text = src[i:src.index(b'";', i)]
            parts = text.split(b"\\\n")
            text = parts[0] + b"".join(p.lstrip(b" ") for p in parts[1:])
            self.assertEqual(text, d.NOTHING_SAVED, rel)
        self.assertEqual(d.NOTHING_SAVED,
                         b"pezate did not change anything in /etc/pezate during this setup, "
                         b"so there is nothing to remove or undo. Run pezate again to start over.")

    def test_lang_marks_on_a_translated_screen(self):
        # k65: the texts come from crates/pezate-i18n/ja.txt, read here
        # as the driver reads its copy, so no translated text is in ci/.
        here = os.path.dirname(os.path.abspath(__file__))
        t = d.read_lang_table(os.path.join(here, "..", "..", "..", "crates", "pezate-i18n",
                                           "ja.txt"))
        reason = b"Keep the snapshots of the last seven days so that a late change rolls back."
        cut = reason.index(b" ", 35)
        heading = t["front.change_heading"].replace(b"{k}", b"1").replace(b"{n}", b"1")
        out = (t["front.ai_lines_note"] + b"\r\n" + t["front.ai_not_checked"] + b"\r\n"
               + d.AI_PREFIX + b"Summary here.\r\n\r\n"
               + heading + b": snapshot.retain_days\r\n"
               + d.AI_PREFIX + reason[:cut] + b"\r\n" + d.AI_PREFIX + reason[cut + 1:] + b"\r\n"
               + t["front.select_prompt"] + b"y\r\n"
               + t["apply.wrote"].replace(b"{path}", b"/etc/pezate/pezate.toml") + b"\r\n")
        words = d.lang_counters(t)
        m = d.lang_marks("r", out, t, words, [b"Summary here.", reason])
        for x in ["r:lang-line=front.ai_lines_note", "r:lang-line=front.ai_not_checked",
                  "r:lang-line=front.change_heading",
                  "r:lang-line=front.select_prompt", "r:lang-line=apply.wrote",
                  "r:lang-lines-prefixed=0", "r:lang-prompts:select=1", "r:ai-lines=3",
                  "r:ai-texts-shown=2/2", "r:ai-blocks-foreign=0"]:
            self.assertIn(x, m)
        self.assertNotIn("r:lang-line=front.title", m)
        # A fixed line that starts with the prefix, and AI text outside
        # the prefixed lines, are both seen.
        bad = (d.AI_PREFIX + t["front.select_prompt"] + b"\r\n" + reason[:cut] + b"\r\n"
               + d.AI_PREFIX + reason[cut + 1:] + b"\r\n")
        m = d.lang_marks("r", bad, t, words, [reason])
        self.assertIn("r:lang-lines-prefixed=1", m)
        self.assertIn("r:ai-texts-shown=0/1", m)
        self.assertIn("r:ai-blocks-foreign=2", m)

    def test_key_prompt_text(self):
        # The front's KEY_PROMPT (texts.rs): Enter alone stops the setup.
        self.assertEqual(d.KEY_PROMPT,
                         b"AI API key (shown as * while you type; press Enter alone to stop "
                         b"and configure pezate by hand instead): ")
        self.assertEqual(d.NO_KEY_LINE,
                         b"No key was given: the AI is not used and nothing was sent.")

    def test_key_stars(self):
        out = (d.FRONT_TITLE + b"\r\n" + self.MENU + d.KEY_PROMPT + b"*****\r\n"
               + d.ENDPOINT_PROMPT + b"\r\n")
        m = d.marks("r", out, 29, 1, 1, {"pezate-setup-front"}, {}, b"", None, None,
                    key=b"abcde", echo_at_key="off", inet=0)
        for x in ["r:key-stars=5", "r:key-stars-match", "r:key-not-shown"]:
            self.assertIn(x, m)
        m = d.marks("r", out, 29, 1, 1, {"pezate-setup-front"}, {}, b"", None, None,
                    key=b"abcdef", echo_at_key="off", inet=0)
        self.assertIn("r:key-stars-mismatch", m)
        # Anything but stars on the line is not a match.
        out = out.replace(b"*****", b"**x**")
        m = d.marks("r", out, 29, 1, 1, {"pezate-setup-front"}, {}, b"", None, None,
                    key=b"abcde", echo_at_key="off", inet=0)
        self.assertIn("r:key-stars=-1", m)
        self.assertIn("r:key-stars-mismatch", m)

    def test_front_no_key(self):
        out = (d.FRONT_TITLE + b"\r\n" + self.MENU + d.KEY_PROMPT + b"\r\n"
               + d.NO_KEY_LINE + b"\r\n"
               + d.FRONT_MANUAL + b"\r\n" + d.RESET + d.MANUAL + b"\r\n"
               + b"pezate-setup-root: setup stopped: no_key\r\n")
        m = d.marks("r", out, 29, 1, 1, {"pezate-setup-front"}, {}, b"", None, None,
                    echo_at_key="off", inet=0)
        for x in ["r:rc=29", "r:root-stop=no_key", "r:root-code=none", "r:front-title",
                  "r:service-prompts=1", "r:service-menu", "r:service-bad-lines=0",
                  "r:service-before-key", "r:key-prompts=1", "r:endpoint-prompts=0",
                  "r:key-stars=0", "r:no-key-line",
                  "r:front-manual-line", "r:manual-line", "r:reset-before-manual",
                  "r:seen:pezate-setup-front", "r:echo-at-key=off", "r:inet-sockets=0"]:
            self.assertIn(x, m)
        self.assertNotIn("r:consent-screen", m)
        self.assertNotIn("r:change-later-line", m)

    # The menu of AI services as the front shows it, answered 3.
    MENU = (b"\r\n" + d.SERVICE_HEADER + b"\r\n" + b"\r\n".join(d.SERVICE_LINES) + b"\r\n"
            + d.SERVICE_PROMPT + b"3\r\n")

    def test_service_menu(self):
        self.assertEqual(d.SERVICE_PROMPT, b"Number: ")
        self.assertEqual(d.SERVICE_LINES[2], b"  3) Another service with an OpenAI-compatible "
                         b"Chat Completions API")
        self.assertEqual(d.service_answers([]), [b"3"])
        self.assertEqual(d.service_answers(["x", "1"]), [b"x", b"1"])
        out = (d.FRONT_TITLE + b"\r\n\r\n" + d.SERVICE_HEADER + b"\r\n"
               + b"\r\n".join(d.SERVICE_LINES) + b"\r\n"
               + d.SERVICE_PROMPT + b"\r\n" + d.SERVICE_BAD + b"\r\n"
               + d.SERVICE_PROMPT + b"\r\n" + d.SERVICE_BAD + b"\r\n"
               + d.SERVICE_PROMPT + b"\r\n" + d.SERVICE_BAD + b"\r\n")
        m = marks(out, rc=29)
        for x in ["r:service-prompts=3", "r:service-menu", "r:service-bad-lines=3",
                  "r:key-prompts=0"]:
            self.assertIn(x, m)
        self.assertNotIn("r:service-before-key", m)

    def consent_screen(self, doc, lines=None):
        import json
        exact = json.dumps(doc, separators=(",", ":")).encode()
        values = d.fact_values(doc)
        facts = [("  %s [%s]: %s" % (l, k, v)).encode()
                 for (k, l), v in zip(d.FACT_LABELS, values)]
        if lines is not None:
            facts = lines
        return (d.FRONT_TITLE + b"\r\n" + self.MENU + d.KEY_PROMPT + b"\r\n"
                + d.ENDPOINT_PROMPT + b"https://ai.example.invalid/v1\r\n" + d.MODEL_PROMPT
                + b"m-1\r\n" + d.CHANGE_LATER + b"\r\n\r\n"
                + d.CONSENT_HEADER + b"\r\nEndpoint: https://ai.example.invalid/v1\r\n"
                + b"Destination host: ai.example.invalid\r\nModel: m-1\r\n"
                + d.CONSENT_FACTS_HEADER + b"\r\n" + b"\r\n".join(facts) + b"\r\n"
                + d.CONSENT_ALSO_SENT + b"\r\n" + d.CONSENT_SYSTEM_PROMPT + b"\r\n"
                + d.CONSENT_TERMS + b"\r\n" + d.CONSENT_PROMPT + b"v\r\n"
                + d.EXACT_HEADER + b"\r\n" + exact + b"\r\n" + d.EXACT_END + b"\r\n"
                + d.CONSENT_PROMPT + b"\r\n" + d.NOT_SENT + b"\r\n" + d.FRONT_MANUAL
                + b"\r\n" + d.RESET + d.MANUAL + b"\r\n"
                + b"pezate-setup-root: setup stopped: declined\r\n")

    DOC = {
        "schema": "pezate-setup-facts/1",
        "os": {"id": "ubuntu", "version_id": "24.04", "version_codename": "noble"},
        "package_manager": {"apt": True, "dnf": False},
        "packages": [["nginx", "1.24.0-2ubuntu7"], ["sudo", "1.9.15p5-3ubuntu5"]],
        "units": ["nginx.service"],
        "listening": [["tcp", 22], ["tcp", 80]],
        "snapper_configs": [],
        "root_fs": {"type": "btrfs", "subvolume": "top_level"},
        "fstab": {"root_entry": True, "root_type": "btrfs"},
        "swap": None,
        "tools": {"btrfs": True, "needrestart": True, "packagekitd": False, "polkitd": True,
                  "snapper": False, "ssh_keygen": True},
        "dropped": {"os": 0, "packages": 0, "units": 0, "listening": 0, "snapper_configs": 0},
        "refused": {"units": 0},
        "over_limit": {"packages": 0, "units": 0, "listening": 0, "snapper_configs": 0},
        "unread_entries": {"units": 0, "snapper_configs": 0},
        "unread": [],
    }

    def test_front_consent_declined(self):
        key = b"test-key-not-real-" + b"0123456789abcdef" * 2
        out = self.consent_screen(self.DOC)
        m = d.marks("r", out, 29, 1, 1, set(), {}, b"", None, None, key=key,
                    echo_at_key="off", inet=0)
        for x in ["r:root-stop=declined", "r:consent-screen", "r:consent-prompts=2",
                  "r:consent-endpoint=https://ai.example.invalid/v1",
                  "r:consent-host=ai.example.invalid", "r:consent-model=m-1",
                  "r:consent-facts-header", "r:consent-also-sent", "r:consent-system-prompt",
                  "r:consent-terms", "r:consent-fact-lines=16", "r:exact-bytes-shown",
                  "r:exact-bytes-schema=pezate-setup-facts/1", "r:exact-bytes-keys=as-consent",
                  "r:consent-matches-exact", "r:not-sent-line", "r:front-manual-line",
                  "r:key-not-shown", "r:service-prompts=1", "r:service-before-key",
                  "r:change-later-line"]:
            self.assertIn(x, m)
        self.assertNotIn("r:asking-line", m)
        self.assertFalse(any(key.decode() in x for x in m))
        m = d.marks("r", out + key, 29, 1, 1, set(), {}, b"", None, None, key=key)
        self.assertIn("r:key-shown", m)

    def test_front_consent_lines_differ(self):
        doc = dict(self.DOC, units=["a.service", "b.service"])
        lines = [("  %s [%s]: %s" % (l, k, v)).encode()
                 for (k, l), v in zip(d.FACT_LABELS, d.fact_values(self.DOC))]
        m = d.marks("r", self.consent_screen(doc, lines), 29, 1, 1, set(), {}, b"", None, None)
        self.assertIn("r:consent-differs-from-exact", m)
        self.assertNotIn("r:consent-matches-exact", m)

    def test_front_ai_refused(self):
        tail = b"\r\n" + d.NOTHING_SAVED + b"\r\n" + d.HAND + b"\r\n"
        out = (d.ASKING + b"\r\nNo proposal was received. Code: ai_resolve_failed\r\n"
               + d.AI_REFUSED_SENTENCE + b"\r\n" + d.RESET + d.MANUAL + b"\r\n"
               + b"pezate-setup-root: setup stopped: the AI service gave no usable proposal "
               + b"(ai_resolve_failed). The endpoint's host name could not be resolved; "
               + b"check this server's DNS and network." + tail)
        m = marks(out, rc=29)
        for x in ["r:asking-line", "r:ai-code=ai_resolve_failed", "r:ai-refused-sentence",
                  "r:root-stop=ai_refused", "r:root-ai-code=ai_resolve_failed",
                  "r:root-ai-http=none", "r:reset-before-manual", "r:nothing-saved-line",
                  "r:hand-line"]:
            self.assertIn(x, m)
        out = (b"pezate-setup-root: setup stopped: the AI service gave no usable proposal "
               + b"(ai_unauthorized). The AI service refused the API key (HTTP 401). The key "
               + b"may be incomplete, mistyped or revoked, or it may belong to another "
               + b"service. Nothing was written. Check the key, then start the setup again."
               + tail)
        m = marks(out, rc=29)
        for x in ["r:root-stop=ai_refused", "r:root-ai-code=ai_unauthorized",
                  "r:root-ai-http=401", "r:root-unauthorized-line=401"]:
            self.assertIn(x, m)
        self.assertNotIn("r:root-unauthorized-line=403", m)
        # Wrapped as the launcher wraps it, still the same sentence.
        line = d.ROOT_UNAUTHORIZED.replace(b"{status}", b"403")
        m = marks(b"pezate-setup-root: setup stopped: the AI service gave no usable proposal "
                  + b"(ai_unauthorized). " + line[:40] + b"\r\n  " + line[41:] + tail, rc=29)
        self.assertIn("r:root-unauthorized-line=403", m)
        # The older sentence, without "Nothing was written.", is not it.
        m = marks(b"pezate-setup-root: setup stopped: the AI service gave no usable proposal "
                  + b"(ai_unauthorized). The AI service refused the API key (HTTP 401); check "
                  + b"that the key is right and is for this service." + tail, rc=29)
        self.assertFalse([x for x in m if "root-unauthorized-line" in x])
        self.assertNotIn("r:root-stop=the", m)
        # An answer that was not a proposal: the real code, not ai_refused.
        out = (b"pezate-setup-root: setup stopped: the AI service gave no usable proposal "
               + b"(proposal_not_json). The AI answered twice, but not in the form pezate "
               + b"reads. Run pezate again, or choose another model." + tail)
        m = marks(out, rc=29)
        for x in ["r:root-stop=ai_refused", "r:root-ai-code=proposal_not_json",
                  "r:root-ai-http=none", "r:hand-line"]:
            self.assertIn(x, m)

    def test_reset_with_the_scroll_and_the_kept_screen(self):
        scrolled = d.RESET[:-len(d.RESET_CLEAR)] + b"\x1b[3;1H\r\n\r\n\r\n" + d.RESET_CLEAR
        out = (d.RESTORE + b"pezate setup: creating your approval key\r\n" + scrolled
               + d.MANUAL + b"\r\n")
        m = marks(out, rc=29)
        for x in ["r:terminal-reset", "r:reset-before-manual", "r:terminal-restore",
                  "r:manual-line"]:
            self.assertIn(x, m)
        m = marks(d.RESTORE + d.MANUAL + b"\r\n", rc=29)
        self.assertNotIn("r:terminal-reset", m)
        self.assertIn("r:terminal-restore", m)
        self.assertNotIn("r:key-step-cleared", m)
        self.assertEqual(d.RESTORE[:10], b"\x1b7\x1b[?1049l")

    def test_key_step_starts_after_the_clear(self):
        scrolled = d.RESET[:-len(d.RESET_CLEAR)] + b"\x1b[3;1H\r\n\r\n\r\n" + d.RESET_CLEAR
        out = (b"Handing over\r\n" + scrolled + d.KEY_STEP_TITLE + b"\r\n\r\n"
               + d.KEY_STEP_HEADING + b"\r\n\r\npezate setup: creating your approval key\r\n")
        self.assertIn("r:key-step-cleared", marks(out, rc=29))
        # Without its heading it is an older launcher's screen.
        out = (b"Handing over\r\n" + scrolled + d.KEY_STEP_HEADING + b"\r\n")
        self.assertNotIn("r:key-step-cleared", marks(out, rc=29))
        out = b"Handing over\r\n" + d.KEY_STEP_HEADING + b"\r\n"
        self.assertNotIn("r:key-step-cleared", marks(out, rc=29))

    def test_proposal_and_root_screen(self):
        out = (d.ASKING + b"\r\n\r\n" + d.AI_LINES_NOTE + b"\r\n" + d.AI_NOT_CHECKED_NOTE
               + b"\r\nAI> s, wrapped\r\nAI> over two lines\r\n\r\n" + d.MARK_LEGEND_FIRST
               + b"\r\n\r\nChange 1 of 2: snapshot.retain_days\r\n  now:      3\r\n"
               + b"  proposed: 7\r\nAI> Keep a week.\r\n" + d.SELECT_PROMPT + b"\r\n\r\n"
               + b"Change 2 of 2: [WIDEN] allow.units\r\n  now:      (none)\r\n"
               + b"  proposed: x.service\r\nAI> r\r\n" + d.SELECT_PROMPT + b"\r\n"
               + d.RESULT_HEADER + b"\r\n" + d.HANDOFF + b"\r\n" + d.RESET
               + d.ROOT_SCREEN + b"\r\n" + d.ROOT_KEY_LINE + b"\r\n" + d.ROOT_MARK_PROMPT
               + b"\r\n" + d.ROOT_WHOLE_PROMPT + b"\r\n"
               + b"wrote /etc/pezate/ai.d/api-key (mode 0600; the key is not shown)\r\n"
               + b"wrote /etc/pezate/pezate.toml\r\n" + d.ROOT_FINAL_NEXT + b"\r\n")
        m = marks(out, rc=0)
        for x in ["r:proposal-note", "r:proposal-not-checked", "r:proposal-note-pair",
                  "r:ai-blocks=3", "r:mark-legend", "r:result-header",
                  "r:handoff-line",
                  "r:root-screen", "r:root-key-line", "r:root-final-screen",
                  "r:root-final-next", "r:root-restart-prompts=0",
                  "r:change=1/2:snapshot.retain_days",
                  "r:change=2/2:_WIDEN__allow.units",
                  "r:change-now=1/2:3", "r:change-proposed=1/2:7",
                  "r:change-now=2/2:_none_", "r:change-proposed=2/2:x.service",
                  "r:select-prompts=2", "r:root-mark-prompts=1",
                  "r:root-whole-prompts=1", "r:wrote=/etc/pezate/ai.d/api-key",
                  "r:wrote=/etc/pezate/pezate.toml"]:
            self.assertIn(x, m)
        self.assertNotIn("r:root-declined-line", m)
        # The two lines of the note wrapped at 72 columns are still the
        # pair; the second line missing, or not right below the first, is
        # not.
        pair = wrapped(d.AI_LINES_NOTE) + b"\r\n" + wrapped(d.AI_NOT_CHECKED_NOTE) + b"\r\n"
        self.assertIn("r:proposal-note-pair", marks(pair + b"AI> s\r\n"))
        m = marks(d.AI_LINES_NOTE + b"\r\nAI> s\r\n")
        self.assertIn("r:proposal-note", m)
        self.assertNotIn("r:proposal-not-checked", m)
        self.assertNotIn("r:proposal-note-pair", m)
        m = marks(d.AI_LINES_NOTE + b"\r\n\r\n" + d.AI_NOT_CHECKED_NOTE + b"\r\nAI> s\r\n")
        self.assertIn("r:proposal-not-checked", m)
        self.assertNotIn("r:proposal-note-pair", m)

    # pezate's own change after the AI's (the English texts of
    # crates/pezate-setup-front, texts.rs; only the heading and the
    # trailing [Y/n] are what the driver relies on).
    OWN = (b"\r\nChange 4 of 4: [WIDEN] allow.packages_all_security\r\n"
           b"  now:      false\r\n  proposed: true\r\n"
           b"    Packages not named in allow.packages may also be upgraded.\r\n"
           b"pezate adds this change itself; the AI did not propose it.\r\n"
           b"This decides which packages pezate plans updates for. It does not change what "
           b"Protect-1 automatic approval may approve.\r\n"
           b"Plan updates for every package with a security update? [Y/n]: ")

    def ai_changes(self, n):
        out = d.AI_LINES_NOTE + b"\r\n" + d.AI_NOT_CHECKED_NOTE + b"\r\nAI> s\r\n"
        for k, key in enumerate((b"snapshot.retain_days", b"healthcheck.settle",
                                 b"healthcheck.second_check_after"), 1):
            out += (b"\r\nChange %d of %d: %s\r\n  now:      3\r\n  proposed: 7\r\n"
                    b"AI> r\r\n" % (k, n, key)) + d.SELECT_PROMPT + b"\r\n"
        return out

    def test_own_all_security_change_present(self):
        out = self.ai_changes(4) + self.OWN
        # Asked once it is on the screen, whatever its words; not before.
        self.assertEqual(d.all_security_count(out), 1)
        self.assertEqual(d.all_security_count(out[:-len(b"[Y/n]: ")]), 0)
        reworded = out.replace(b"Plan updates for every package with a security update?",
                               b"Some other question?")
        self.assertEqual(d.all_security_count(reworded), 1)
        out += (b"\r\n" + d.RESULT_HEADER + b"\r\n" + d.HANDOFF + b"\r\n" + d.RESET
                + d.ROOT_SCREEN + b"\r\n\r\n[1/2] ~ allow.packages_all_security false -> true "
                + b"[WIDEN]\r\n    Packages not named in allow.packages may also be upgraded.\r\n"
                + d.ROOT_MARK_PROMPT + b"\r\n")
        m = marks(out, rc=0)
        for x in ["r:all-security-prompts=1", "r:select-prompts=3", "r:ai-blocks=4",
                  "r:change=3/4:healthcheck.second_check_after",
                  "r:change=4/4:_WIDEN__allow.packages_all_security",
                  "r:change-now=4/4:false", "r:change-proposed=4/4:true",
                  "r:root-mark-prompts=1"]:
            self.assertIn(x, m)
        # Enter (yes) unless the scenario gives an answer.
        self.assertEqual(d.all_security_answers([]), [b""])
        self.assertEqual(d.all_security_answers(["n"]), [b"n"])

    def test_own_all_security_change_absent(self):
        # Not added (the key already true): never asked.
        m = marks(self.ai_changes(3) + b"\r\n" + d.RESULT_HEADER + b"\r\n", rc=0)
        self.assertIn("r:all-security-prompts=0", m)
        self.assertIn("r:select-prompts=3", m)
        # The AI proposed the same key: its reason (AI> lines) comes
        # before the question, which is SELECT_PROMPT, answered by
        # --select and not by the own question's answers.
        ai_own = (self.ai_changes(4)
                  + b"\r\nChange 4 of 4: [WIDEN] allow.packages_all_security\r\n"
                  + b"  now:      false\r\n  proposed: true\r\n"
                  + b"    Packages not named in allow.packages may also be upgraded.\r\n"
                  + b"AI> Plan every security update [Y/n]: here.\r\n" + d.SELECT_PROMPT)
        self.assertEqual(d.all_security_count(ai_own), 0)
        m = marks(ai_own + b"\r\n" + d.RESULT_HEADER + b"\r\n", rc=0)
        self.assertIn("r:all-security-prompts=0", m)
        self.assertIn("r:select-prompts=4", m)
        # The root screen's line of the key is not the front's heading.
        root = (d.ROOT_SCREEN + b"\r\n[1/1] ~ allow.packages_all_security false -> true "
                + b"[WIDEN]\r\n" + d.ROOT_MARK_PROMPT)
        self.assertEqual(d.all_security_count(root), 0)

    def test_own_all_security_change_in_japanese(self):
        # The texts come from crates/pezate-i18n/<lang>.txt, read as the
        # driver reads its copy (k65), so no translated text is in ci/.
        here = os.path.dirname(os.path.abspath(__file__))
        tables = os.path.join(here, "..", "..", "..", "crates", "pezate-i18n")

        def own(t):
            heading = t["front.change_heading"].replace(b"{k}", b"4").replace(b"{n}", b"4")
            return (b"\r\n" + heading + b": [WIDEN] allow.packages_all_security\r\n"
                    + b"  " + t["front.change_now"] + b": false\r\n"
                    + b"  " + t["front.change_proposed"] + b": true\r\n"
                    + b"    " + t["front.note_all_security"] + b"\r\n"
                    + t["front.all_security_own"] + b"\r\n"
                    + t["front.all_security_what"] + b"\r\n"
                    + t["front.all_security_prompt"])

        t = d.read_lang_table(os.path.join(tables, "ja.txt"))
        out = (t["front.ai_lines_note"] + b"\r\n" + t["front.ai_not_checked"] + b"\r\n"
               + d.AI_PREFIX + b"s\r\n\r\n"
               + t["front.change_heading"].replace(b"{k}", b"1").replace(b"{n}", b"4")
               + b": snapshot.retain_days\r\n" + d.AI_PREFIX + b"r\r\n"
               + t["front.select_prompt"] + b"\r\n" + own(t))
        self.assertEqual(d.all_security_count(out), 1)
        words = d.lang_counters(t)
        m = d.lang_marks("r", out, t, words, None)
        for x in ["r:lang-prompts:all-security=1", "r:lang-prompts:select=1",
                  "r:lang-line=front.all_security_own", "r:lang-line=front.all_security_what",
                  "r:lang-line=front.all_security_prompt", "r:lang-lines-prefixed=0"]:
            self.assertIn(x, m)
        # Each of the six tables keeps the heading's mark and key and the
        # trailing [Y/n], so the question is known in all of them.
        for lang in ("de", "es", "fr", "ja", "ko", "zh"):
            t = d.read_lang_table(os.path.join(tables, lang + ".txt"))
            self.assertEqual(d.all_security_count(own(t)), 1, lang)

    def final_check(self, items=2, more=()):
        """Root's last check after the draw-only role as it writes it:
        the role's leave of the alternate screen, the heading, the four
        lines, the list and the question; each <more> a page line
        (with the echo of Enter) after that many lines."""
        lines = [d.FINAL_HEADING, b""] + [f + b"x" for f in d.FINAL_FACTS]
        lines += [b"", b"Changes that need your approval: %d" % items]
        for i in range(1, items + 1):
            lines += [b"", b"[%d/%d] ~ a.b 1 -> 2 [LOWER]" % (i, items), b"    why"]
        out = b"\x1b[?1049l\x1b[?25h\r\n"
        for n, line in enumerate(lines):
            out += line + b"\r\n"
            if n + 1 in more:
                out += (b"-- %d of %d lines. Enter: next lines (this does not write "
                        b"anything) --\r\n" % (n + 1, len(lines)))
        return out + d.FINAL_PROMPT

    def test_final_check_after_the_draw_role(self):
        """p386: the role's review, root's last check with its four lines,
        the numbered list and one question, and a page that fits."""
        out = (b"\x1b[?1049h" + d.DRAW_TITLE + b" Lines 1 of 9. " + d.DRAW_READ_ON + b"\r\n"
               + d.DRAW_DO_NOT_WRITE + b"  " + d.DRAW_CONTINUE + b"\r\n" + d.DRAW_CHOOSE
               + self.final_check() + b"\r\n")
        m = d.marks("r", out, 14, 0, 0, set(), {}, b"", None, None, screen=(80, 24))
        for x in ["r:draw-review-screen", "r:draw-choices", "r:final-heading",
                  "r:final-facts=4", "r:final-list=2", "r:final-items=2",
                  "r:final-items-numbered", "r:final-prompts=1", "r:final-prompt-after-check",
                  "r:final-pages=1", "r:final-pages-fit"]:
            self.assertIn(x, m)
        self.assertNotIn("r:draw-fallback-line", m)
        m = marks(d.DRAW_FALLBACK + b"\r\n\r\n" + d.ROOT_SCREEN + b"\r\n", rc=14)
        self.assertIn("r:draw-fallback-line", m)
        self.assertIn("r:final-prompts=0", m)
        self.assertNotIn("r:final-heading", m)

    def test_final_check_page_fit(self):
        """F2 (p386 review): each page of root's last check, from where
        the role gave the terminal back to its page line or question,
        must fit the terminal, or its first line scrolled away. Wrapped
        lines count as the rows they take; so do lines printed before
        the heading after the role stopped."""
        out = self.final_check(items=5)
        m = d.final_marks("r", out.replace(b"\r", b""), [], (80, 24))
        self.assertIn("r:final-page-too-tall", m)
        self.assertIn("r:final-page-rows-max=25", m)
        m = d.final_marks("r", out.replace(b"\r", b""), [], (80, 40))
        self.assertIn("r:final-pages-fit", m)
        # Paged: each page counted on its own, from after the echo.
        out = self.final_check(items=5, more=(12,))
        m = d.final_marks("r", out.replace(b"\r", b""), [], (80, 24))
        self.assertIn("r:final-pages=2", m)
        self.assertIn("r:final-pages-fit", m)
        # The row the role left the cursor on, 12 lines, and the page
        # line (one row on 80 columns).
        self.assertIn("r:final-page-rows-max=14", m)
        # Root clears the screen first (p388): its heading is the top
        # row, so a check of 24 rows fits and one of 25 does not.
        out = self.final_check(items=5).replace(b"\x1b[?25h\r\n", b"\x1b[?25h\x1b[H\x1b[2J")
        m = d.final_marks("r", out.replace(b"\r", b""), [], (80, 24))
        self.assertIn("r:final-heading", m)
        self.assertIn("r:final-page-rows-max=24", m)
        self.assertIn("r:final-pages-fit", m)
        m = d.final_marks("r", (out + b"\r\nx").replace(b"\r", b""), [], (80, 23))
        self.assertIn("r:final-page-too-tall", m)
        # A line the role left after the terminal came back counts.
        text = self.final_check(items=4).replace(b"\r", b"")
        self.assertIn("r:final-pages-fit", d.final_marks("r", text, [], (80, 24)))
        text = text.replace(b"\x1b[?25h\n", b"\x1b[?25h\n" + b"x\n" * 4)
        self.assertIn("r:final-page-too-tall", d.final_marks("r", text, [], (80, 24)))

    def test_screen_rows_and_cells(self):
        self.assertEqual(d.screen_rows(b"a" * 80, 80), 1)
        self.assertEqual(d.screen_rows(b"a" * 81, 80), 2)
        self.assertEqual(d.screen_rows(b"\x1b[1mab\x1b[0m\n\ncd", 80), 3)
        # Wide characters take two columns.
        ja = "\u3042".encode() * 41
        self.assertEqual(d.cells(ja), 82)
        self.assertEqual(d.screen_rows(ja, 80), 2)
        self.assertEqual(d.screen_rows(b"\x1b]104\x07\x1b(Bz", 80), 1)

    def test_final_check_in_a_table_language(self):
        """The Japanese question and page line of root's last check are
        known (its question wraps at 72 columns)."""
        here = os.path.dirname(os.path.abspath(__file__))
        t = d.read_lang_table(os.path.join(here, "..", "..", "..", "crates", "pezate-i18n",
                                           "ja.txt"))
        prompt = t["apply.final_prompt"]
        more = t["apply.final_more"].replace(b"{all}", b"30").replace(b"{shown}", b"12")
        words = d.lang_counters(t)
        self.assertEqual(words["final"](prompt), 1)
        self.assertEqual(words["final-more"](more + b"\r\n"), 1)
        text = (self.final_check(items=1).replace(d.FINAL_PROMPT, prompt)).replace(b"\r", b"")
        m = d.final_marks("r", text, [], (80, 24), d.more_pattern(t["apply.final_more"]),
                          d.loose(prompt))
        self.assertIn("r:final-prompts=1", m)
        self.assertIn("r:final-pages-fit", m)

    def test_final_tio_flags(self):
        """F4 (p386 review): the terminal's line settings when root asks."""
        import pty
        import termios
        master, slave = pty.openpty()
        try:
            f = d.tio_flags(slave)
            self.assertEqual(set(f), {"icanon", "echo", "isig", "icrnl", "iuclc"})
            self.assertTrue(f["icanon"] and f["echo"])
            t = termios.tcgetattr(slave)
            t[3] &= ~termios.ICANON
            termios.tcsetattr(slave, termios.TCSANOW, t)
            self.assertFalse(d.tio_flags(master)["icanon"])
        finally:
            os.close(master)
            os.close(slave)
        m = d.marks("r", b"", 0, 0, 0, set(), {}, b"", None, None,
                    final_tio={"icanon": True, "iuclc": False})
        self.assertIn("r:final-tio:icanon=on", m)
        self.assertIn("r:final-tio:iuclc=off", m)

    def test_resize_options(self):
        self.assertEqual(d.parse_resize("all-security=80x24"), ("all-security", (80, 24)))
        self.assertEqual(d.parse_resize_on("PgDn or Space=132x60"), (b"PgDn or Space", (132, 60)))
        for bad in ["all-security", "=80x24", "all-security=80"]:
            with self.assertRaises(ValueError):
                d.parse_resize(bad)
        for bad in ["=80x24", "x=80"]:
            with self.assertRaises(ValueError):
                d.parse_resize_on(bad)

    def test_proposal_invalid(self):
        out = (d.ASKING + b"\r\nThe proposal did not pass pezate's checks and is not used. "
               b"Nothing was changed. Code: bad_schema (schema)\r\n")
        m = marks(out, rc=29)
        self.assertIn("r:proposal-invalid=bad_schema__schema_", m)
        self.assertNotIn("r:ai-blocks=0", m)

    def test_approval_key_step_and_root_lines(self):
        out = (d.KEY_LINES[0][1] + b" pezate does not read it.\r\n" + d.KEY_LINES[1][1]
               + b" without one, ...\r\nGenerating public/private ed25519 key pair.\r\n"
               + b"Enter passphrase (empty for no passphrase): \r\n"
               + b"Enter same passphrase again: \r\n" + d.KEY_LINES[2][1] + b" type it\r\n"
               + b"Enter passphrase: \r\n" + d.RESET + d.ROOT_SCREEN + b"\r\n"
               + b"\r\n[3/4] + signers.d/pzt-a.pub pzt-a SHA256:AbC+/d0 [APPROVER]\r\n"
               + b"    Registers this public key\r\n" + d.ROOT_MARK_PROMPT + b"\r\n"
               + b"\r\n[4/4] + pezate-admin pzt-a [GROUP]\r\n" + d.ROOT_MARK_PROMPT + b"\r\n"
               + b"Approval key registered: pzt-a SHA256:AbC+/d0 in /etc/pezate/signers.d/"
               + b"pzt-a.pub. Your private key stays in ~/.config\r\n"
               + b"pzt-a was added to the group pezate-admin. It takes effect later\r\n")
        m = marks(out, rc=0)
        for x in ["r:key-create-line", "r:key-passphrase-line", "r:key-recheck-line",
                  "r:passphrase-prompts=3", "r:passphrase-new-prompts=1",
                  "r:passphrase-again-prompts=1", "r:passphrase-other-prompts=1",
                  "r:root-approver=pzt-a.pub:pzt-a", "r:root-approver-fp=SHA256:AbC+/d0",
                  "r:root-group=pzt-a", "r:registered=pzt-a.pub:pzt-a",
                  "r:registered-fp=SHA256:AbC+/d0", "r:group-added=pzt-a",
                  "r:root-mark-prompts=2"]:
            self.assertIn(x, m)
        self.assertNotIn("r:key-check-line", m)
        self.assertNotIn("r:by-hand-line", m)
        self.assertTrue(d.PASSPHRASE_PROMPT.search(b"x\r\nEnter same passphrase again: "))
        self.assertFalse(d.PASSPHRASE_PROMPT.search(b"Enter passphrase: \r\nmore"))

    def test_approval_key_refusals(self):
        for word, line in d.KEY_LINES:
            m = marks(b"\r\n" + d.RESET + line + b" more\r\n", rc=27)
            self.assertIn("r:" + word, m)
        out = (b"Approval key: SHA256:x1 is already registered as /etc/pezate/signers.d/a.pub; "
               b"not written again.\r\nGroup: a is already in pezate-admin; not changed.\r\n")
        m = marks(out)
        for x in ["r:approver-already=a.pub", "r:approver-already-fp=SHA256:x1",
                  "r:group-already=a"]:
            self.assertIn(x, m)
        # The same sentences wrapped by the root screen.
        m = marks(wrapped(out.split(b"\r\n")[0]) + b"\r\n" + wrapped(out.split(b"\r\n")[1])
                  + b"\r\n")
        for x in ["r:approver-already=a.pub", "r:approver-already-fp=SHA256:x1",
                  "r:group-already=a"]:
            self.assertIn(x, m)

    def test_wrapped_root_whole_question(self):
        ask = wrapped(d.ROOT_WHOLE_PROMPT.rstrip()) + b" "
        self.assertIn(b"\r\n", ask)
        self.assertEqual(d.asked_count(b"\r\n" + ask, d.ROOT_WHOLE_ASK), 1)
        self.assertEqual(d.asked_count(b"\r\n" + d.ROOT_WHOLE_PROMPT, d.ROOT_WHOLE_ASK), 1)

    def test_launcher_refusal_lines(self):
        m = marks(b"\r\n" + d.FDS_INHERITED + b"\r\npezate-setup-root: refused: fds_inherited\r\n",
                  rc=28)
        for x in ["r:fds-inherited-line", "r:root-code=fds_inherited", "r:launcher-ran"]:
            self.assertIn(x, m)
        self.assertNotIn("r:manual-line", m)
        out = (b"[sudo] password for pzt-key: \r\npezate-setup-root: line 31 of /etc/passwd "
               b"does not have the passwd(5) or group(5) form (for example a comment)\r\n"
               b"pezate-setup-root: line 7 of /etc/group repeats the name or the id of the "
               b"system user or group pezate-setup; nothing was written.\r\n")
        m = marks(out, rc=26)
        self.assertIn("r:account-line=passwd:31:malformed", m)
        self.assertIn("r:account-line=group:7:duplicate", m)
        self.assertNotIn("r:fds-inherited-line", m)

    def test_new_key_and_front_lines(self):
        words = [w for w, _ in d.KEY_LINES]
        for w in ["key-replaced-line", "approver-fp-note", "key-no-ssh-keygen-line"]:
            self.assertIn(w, words)
        out = d.FRONT_TITLE + b"\r\n" + d.FACTS_INVALID + b"\r\n" + d.FRONT_MANUAL + b"\r\n"
        m = marks(out, rc=29)
        for x in ["r:front-title", "r:facts-invalid-line", "r:front-manual-line",
                  "r:key-prompts=0"]:
            self.assertIn(x, m)

    def test_level_question(self):
        out = (d.MODEL_PROMPT + b"m-1\r\n\r\n" + d.LEVEL_HEADER + b"\r\n" + d.LEVEL_NOT_AI
               + b"\r\n" + levels([0, 1, 2, 3])
               + b"Type the number of the level [1-4]: \r\n" + d.LEVEL_BAD + b"\r\n"
               + b"Type the number of the level [1-4]: 1\r\n\r\n" + d.CONSENT_HEADER
               + b"\r\n")
        m = marks(out, rc=29)
        for x in ["r:level-prompts=2", "r:level-range=1-4", "r:level-after-model",
                  "r:level-before-consent", "r:level-choice=1:Protect-0",
                  "r:level-choice=4:Protect-3", "r:level-bad-lines=1", "r:level-header",
                  "r:level-not-ai-line", "r:level-what=Protect-0", "r:level-what=Protect-3"]:
            self.assertIn(x, m)
        self.assertEqual(len([x for x in m if x.startswith("r:level-choice=")]), 4)
        self.assertEqual(len([x for x in m if x.startswith("r:level-what=")]), 4)
        for x in ["r:level-no-snapper-line", "r:level-not-btrfs-line", "r:level-invalid-line"]:
            self.assertNotIn(x, m)
        self.assertFalse(any(x.startswith("r:level-kept=") for x in m))
        self.assertEqual(d.asked_count(out, d.LEVEL_PROMPT), 2)
        self.assertEqual(d.asked_count(out, d.MODEL_PROMPT), 1)
        out = (b"  1) Protect-0\r\n     " + d.LEVEL_WHAT[0][1] + b" " + d.LEVEL_APPLIES
               + b"\r\n     " + d.LEVEL_NOT_BTRFS + b"\r\n\r\n" + levels([2, 3], first=2)
               + b"Type the number of the level [1-3]: 1\r\n")
        m = marks(out, rc=29)
        for x in ["r:level-prompts=1", "r:level-range=1-3", "r:level-not-btrfs-line",
                  "r:level-choice=1:Protect-0", "r:level-choice=2:Protect-2",
                  "r:level-what=Protect-2"]:
            self.assertIn(x, m)
        m = marks(levels([3]) + d.LEVEL_NO_SNAPPER + b"\r\n", rc=29)
        self.assertIn("r:level-no-snapper-line", m)

    def test_level_choice_form(self):
        """The choice line is the number and the name alone, what the
        level is under it; the form before (name, colon, text on the same
        line) is not taken, nor a choice with nothing under it, nor the
        text of another level under a name."""
        old = (b"  1) Protect-0: a test machine, where a problem affects nobody. pezate "
               b"applies changes here.\r\n")
        m = marks(old, rc=29)
        self.assertFalse(any(x.startswith("r:level-choice=") for x in m))
        self.assertFalse(any(x.startswith("r:level-what=") for x in m))
        m = marks(b"  1) Protect-0\r\n\r\n  2) Protect-1\r\n", rc=29)
        self.assertFalse(any(x.startswith("r:level-choice=") for x in m))
        swapped = (b"  1) Protect-0\r\n     " + d.LEVEL_WHAT[1][1] + b" " + d.LEVEL_APPLIES
                   + b"\r\n")
        m = marks(swapped, rc=29)
        self.assertIn("r:level-choice=1:Protect-0", m)
        self.assertFalse(any(x.startswith("r:level-what=") for x in m))
        # Wrapped at 72 columns with the indentation of five, as flow.rs
        # writes it; the wrapped line alone is not the whole text.
        m = marks(levels([2]), rc=29)
        self.assertIn("r:level-what=Protect-2", m)
        cut = levels([2]).split(b"\r\n")
        m = marks(b"\r\n".join(cut[:2]) + b"\r\n", rc=29)
        self.assertNotIn("r:level-what=Protect-2", m)

    def test_level_declared_and_invalid(self):
        out = (d.MODEL_PROMPT + b"m-1\r\nProtection level: Protect-1, as declared in "
               + b"/etc/pezate/pezate.toml; the setup keeps it.\r\n\r\n" + d.CONSENT_HEADER
               + b"\r\n")
        m = marks(out, rc=29)
        self.assertIn("r:level-kept=Protect-1", m)
        self.assertIn("r:level-prompts=0", m)
        self.assertFalse(any(x.startswith("r:level-choice=") for x in m))
        m = marks(d.FRONT_TITLE + b"\r\n" + d.LEVEL_INVALID + b"\r\n", rc=29)
        self.assertIn("r:level-invalid-line", m)
        self.assertIn("r:key-prompts=0", m)

    def test_root_level_question(self):
        out = (d.RESET + d.ROOT_SCREEN + b"\r\n" + d.ROOT_LEVEL_PROMPT + b"y\r\n"
               + d.ROOT_WHOLE_PROMPT + b"\r\n" + d.ROOT_DECLINED + b"\r\n")
        m = marks(out, rc=14)
        for x in ["r:root-level-prompts=1", "r:root-mark-prompts=0", "r:root-whole-prompts=1"]:
            self.assertIn(x, m)

    def test_root_restart_question(self):
        restart = (b"\r\n[2/2] " + d.ROOT_RESTART_LINE + b"\r\n    Restarts pezate's executor "
                   b"so that it uses this configuration.\r\n" + d.ROOT_MARK_PROMPT)
        asked = (d.RESET + d.ROOT_SCREEN + b"\r\n\r\n[1/2] + pezate-admin pzt-a [GROUP]\r\n"
                 + d.ROOT_MARK_PROMPT + b"y\r\n" + restart)
        # Only the restart's own queue answers its question.
        self.assertEqual(d.root_mark_count(asked), 1)
        self.assertEqual(d.asked_count(asked, d.ROOT_RESTART_ASK), 1)
        self.assertEqual(d.asked_count(asked + b"y\r\n\r\n" + d.ROOT_WHOLE_PROMPT,
                                       d.ROOT_WHOLE_ASK), 1)
        out = (asked + b"y\r\n\r\n" + d.ROOT_WHOLE_PROMPT + b"y\r\n"
               + b"wrote /etc/pezate/pezate.toml\r\n" + d.ROOT_RESTARTED + b"\r\n"
               + b"wrote /etc/pezate/polkit-applied\r\n" + d.ROOT_FINAL_GROUP + b"\r\n"
               + d.ROOT_FINAL_GROUP_HOUR + b"\r\n")
        m = marks(out, rc=0)
        for x in ["r:root-mark-prompts=1", "r:root-restart-prompts=1", "r:root-whole-prompts=1",
                  "r:root-restart-line", "r:root-restarted-line", "r:root-final-screen",
                  "r:root-final-group", "r:root-final-group-hour"]:
            self.assertIn(x, m)
        for x in ["r:root-final-next", "r:root-final-old", "r:root-restart-failed-line"]:
            self.assertNotIn(x, m)
        m = marks(asked + b"y\r\n\r\n" + d.ROOT_WHOLE_PROMPT + b"y\r\n"
                  + d.ROOT_RESTART_FAILED + b"\r\n", rc=32)
        self.assertIn("r:root-restart-failed-line", m)
        self.assertNotIn("r:root-final-screen", m)

    def test_root_screen_before_the_restart(self):
        out = (d.RESET + d.ROOT_SCREEN + b"\r\n\r\n[1/1] + pezate-admin pzt-a [GROUP]\r\n"
               + d.ROOT_MARK_PROMPT + b"y\r\n\r\n" + d.ROOT_WHOLE_PROMPT_OLD + b"y\r\n"
               + d.ROOT_FINAL_OLD + b"\r\n")
        m = marks(out, rc=0)
        for x in ["r:root-mark-prompts=1", "r:root-restart-prompts=0", "r:root-whole-prompts=1",
                  "r:root-final-screen", "r:root-final-old"]:
            self.assertIn(x, m)

    def test_swap_pair_option(self):
        self.assertEqual(d.parse_swap("3:/home/a/x:/home/a/.config/pezate"),
                         (3, "/home/a/x", "/home/a/.config/pezate"))
        for bad in ["0:/a:/b", "x:/a:/b", "3:a:/b", "3:/a"]:
            with self.assertRaises(ValueError):
                d.parse_swap(bad)

    def test_passphrase_answer_empty_keys(self):
        new = (b"Enter passphrase for \"/home/a/.config/pezate/approval_ed25519\" "
               b"(empty for no passphrase): ")
        again = b"Enter same passphrase again: "
        other = b"Enter passphrase for \"/home/a/.config/pezate/approval_ed25519\": "
        st = {"new": 0, "empty_again": False}
        got = [d.passphrase_answer(x, st, 2)
               for x in [new, again, new, again, new, again, other]]
        self.assertEqual(got, [b"", b"", b"", b"", None, None, None])
        st = {"new": 0, "empty_again": False}
        self.assertEqual([d.passphrase_answer(x, st, 0) for x in [new, again, other]],
                         [None, None, None])

    def test_key_kept_line(self):
        out = (b"pezate-setup-root: refused: approval_key_mismatch\r\n" + d.NOTHING_SAVED
               + b"\r\n" + d.HAND + b"\r\n" + d.KEY_KEPT + b"\r\n")
        m = marks(out, rc=27)
        self.assertIn("r:nothing-saved-line", m)
        self.assertIn("r:key-kept-line", m)
        self.assertNotIn("r:key-kept-line", marks(d.NOTHING_SAVED + b"\r\n", rc=29))

    def test_key_ready_prompt(self):
        # The explanation wrapped as a paragraph, an empty line, then the
        # question alone (approver.rs KEY_READY_PROMPT, texts.rs
        # step_prompt).
        head, ask = d.split_question(d.KEY_READY_PROMPT)
        self.assertEqual(ask, b"Press Enter to start ssh-keygen > ")
        self.assertTrue(head.endswith(b"what you type."))
        out = (b"pezate setup: creating your approval key with ssh-keygen as you\r\n\r\n"
               + wrapped(head) + b"\r\n\r\n" + ask
               + b"\r\nEnter passphrase (empty for no passphrase): ")
        m = marks(out, rc=0)
        self.assertIn("r:key-ready-prompts=1", m)
        self.assertEqual(d.asked_count(out, d.KEY_READY), 1)
        # A question answered by Enter alone ends with " > ".
        self.assertTrue(d.KEY_READY_PROMPT.endswith(b" > "))
        m = marks(b"nothing\r\n", rc=0)
        self.assertIn("r:key-ready-prompts=0", m)
        # Every table's question is cut the same way and found wrapped.
        here = os.path.dirname(os.path.abspath(__file__))
        tables = os.path.join(here, "..", "..", "..", "crates", "pezate-i18n")
        for lang in ("de", "es", "fr", "ja", "ko", "zh"):
            t = d.read_lang_table(os.path.join(tables, lang + ".txt"))
            head, ask = d.split_question(t["root.key_ready"])
            self.assertTrue(ask.endswith(b" > "), lang)
            self.assertLess(len(ask), len(head), lang)
            count = d.lang_counters(t)["key-ready"]
            screen = head + b"\r\n\r\n" + ask + b"\r\n"
            self.assertEqual(count(screen), 1, lang)
            # The old form, all on one line, is not the question.
            self.assertEqual(count(t["root.key_ready"] + b"\r\n"), 0, lang)
            # The English question is counted once in every table's run,
            # also where the table still holds the English text.
            en = (wrapped(d.split_question(d.KEY_READY_PROMPT)[0]) + b"\r\n\r\n"
                  + d.split_question(d.KEY_READY_PROMPT)[1] + b"\r\n")
            self.assertEqual(count(en), 1, lang)
            # Shown as two paragraphs, the text is still on the screen.
            one = {"root.key_ready": t["root.key_ready"]}
            self.assertIn("r:lang-line=root.key_ready",
                          d.lang_marks("r", screen, one, {}, None), lang)
            self.assertNotIn("r:lang-line=root.key_ready",
                             d.lang_marks("r", head + b"\r\n", one, {}, None), lang)
            # Two questions on the screen are two, whatever the language.
            self.assertEqual(count(screen + en), 2, lang)
            if lang == "ja":
                self.assertNotEqual(t["root.key_ready"], d.KEY_READY_PROMPT)

    def test_wrapped_key_step_lines(self):
        lines = dict(d.KEY_LINES)
        out = (wrapped(lines["key-create-line"] + b" pezate does not read the private key.")
               + b"\r\n\r\n" + wrapped(lines["key-recheck-line"] + b" type the passphrase")
               + b"\r\n\r\n" + wrapped(b"pezate setup: the key you just made has no passphrase, "
                                     b"and pezate does not accept an approval key without "
                                     b"one, so the key was deleted. ssh-keygen asks again "
                                     b"now (try 2 of 3): type a passphrase that is not "
                                     b"empty.") + b"\r\n")
        self.assertIn(b"\r\n", wrapped(lines["key-create-line"]))
        m = marks(out, rc=0)
        for x in ["r:key-create-line", "r:key-recheck-line", "r:key-retry-lines=1",
                  "r:key-retry=2/3"]:
            self.assertIn(x, m)

    def test_key_retry_and_no_passphrase_lines(self):
        retry = (b"pezate setup: the key you just made has no passphrase, and pezate does not "
                 b"accept an approval key without one, so the key was deleted. ssh-keygen asks "
                 b"again now (try %d of 3): type a passphrase that is not empty. Nothing appears "
                 b"while you type.\r\n")
        lines = dict(d.KEY_LINES)
        out = ((retry % 2) + (retry % 3) + lines["key-no-passphrase-stop-line"]
               + b" Run pezate again\r\n")
        m = marks(out, rc=36)
        for x in ["r:key-retry-lines=2", "r:key-retry=2/3", "r:key-retry=3/3",
                  "r:key-no-passphrase-stop-line"]:
            self.assertIn(x, m)
        for w in ["key-existing-no-passphrase-line", "key-kind-line",
                  "approver-passphrase-note", "key-not-deleted-line", "key-open-line"]:
            self.assertIn(w, lines)
        self.assertIn("r:key-retry-lines=0", marks(b"x\r\n"))

    def test_key_files(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            self.assertEqual(d.key_files(t), "none")
            open(os.path.join(t, "approval_ed25519"), "w").close()
            self.assertEqual(d.key_files(t), "private")
            open(os.path.join(t, "approval_ed25519.pub"), "w").close()
            self.assertEqual(d.key_files(t), "both")

    def test_clean(self):
        self.assertEqual(d.clean(b"/usr/bin/pezate a;b"), "/usr/bin/pezate_a_b")


if __name__ == "__main__":
    unittest.main()
