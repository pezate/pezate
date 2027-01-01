# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of the look of `pezate dashboard` (crate pezate-cli,
dashboard.rs and language.rs; crate pezate-term, text.rs), on a
pseudo-terminal (tui_drive.py):

- test_1 to test_4: a person (not root) with no language file is asked
  the display language on the first page, once, when the screens are in
  English or Japanese. The page is in both (each English line with its
  Japanese line under it) and fits 80x24; the cursor starts on the
  language shown now (English for C.UTF-8 and en_US.UTF-8, Japanese for
  ja_JP.UTF-8) and its row is that of the choice with the mark. Esc
  writes nothing and the page comes again the next time; Enter writes
  ~/.config/pezate/language as the person (mode 0600, "en" or "ja" and
  a line feed) and the screens follow it. Root, LC_ALL=C and the
  locales of the other languages (de_DE.UTF-8, fr_FR.UTF-8) are not
  asked and nothing is written.
- test_5: the pane in use has its top line and side lines in cyan and
  its title in bold, each mark closed with ESC[0m, and the > before its
  title stays. NO_COLOR, TERM=dumb and an output that is not a terminal
  show no colour. After q and after Ctrl-C the terminal is as it was.
- test_6: the time of the last read is a UTC date and time with Z
  (2027-01-15 08:00:05Z), whole on the 80 columns, in English and (with
  PEZATE_LOOK_JA_TABLE) in Japanese; the help says the times are UTC.

They read only (the language file aside). They run inside a disposable
test VM only, as root, never on a real server or a workstation. Without
PEZATE_DASHBOARD and PEZATE_LOOK_USER every case but those of Texts is
skipped.

What the runner does before the run, inside the VM, as root:
1. Install the pezate package under test and finish the first-time
   setup (lib/guest.sh prepare).
2. PEZATE_LOOK_USER: a member of pezate-admin who is not root, with no
   ~/.config/pezate/language (the cases remove the one they write).
3. Optional: PEZATE_LOOK_JA_TABLE, a copy of crates/pezate-i18n/ja.txt
   made for the run (no translated text is written in ci/).
4. Run, as root: python3 -I -m unittest discover -s ci/tui -p
   test_dashboard_look.py

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_look.py
"""

import os
import pwd
import re
import subprocess
import unittest

import test_dashboard as td
import test_dashboard_approve as ta
import tui_drive as d

PEZATE = td.PEZATE
USER = os.environ.get("PEZATE_LOOK_USER", "")
JA_TABLE = os.environ.get("PEZATE_LOOK_JA_TABLE", "")
TABLE = ta.read_table(JA_TABLE) if JA_TABLE else {}

# dashboard.rs (the Japanese parts as escapes: ci/ stays ASCII).
LANGUAGE_TITLE = "Language / \u8a00\u8a9e"
LANGUAGE_HEADING = ("Choose the language of the pezate screens. To change it later, run "
                    "pezate setup.")
LANGUAGE_HEADING_JA = ("pezate \u306e\u753b\u9762\u306b\u4f7f\u3046\u8a00\u8a9e\u3092"
                       "\u9078\u3093\u3067\u304f\u3060\u3055\u3044\u3002\u5f8c\u3067"
                       "\u5909\u3048\u308b\u306b\u306f pezate setup \u3092\u5b9f\u884c"
                       "\u3057\u307e\u3059\u3002")
LANGUAGE_LATER = "Esc: decide later. Nothing is saved, and you are asked again next time."
LANGUAGE_LATER_JA = ("Esc: \u5f8c\u3067\u6c7a\u3081\u307e\u3059\u3002\u4f55\u3082"
                     "\u4fdd\u5b58\u305b\u305a\u3001\u6b21\u306b\u958b\u3044\u305f"
                     "\u3068\u304d\u306b\u3082\u3046\u4e00\u5ea6\u305f\u305a\u306d"
                     "\u307e\u3059\u3002")
KEYS_LANGUAGE = ("Up/Down Choose \u9078\u3076  Enter Save \u4fdd\u5b58  Esc Later "
                 "\u5f8c\u3067")
# LANGUAGE_CHOICES: each language by its own name.
CHOICES = ("English", "\u65e5\u672c\u8a9e")
# The locales of the page (the language each starts on) and two of the
# languages it does not offer (pezate-i18n Lang::from_locale).
OFFERED = (("C.UTF-8", 0), ("en_US.UTF-8", 0), ("ja_JP.UTF-8", 1))
NOT_OFFERED = ("de_DE.UTF-8", "fr_FR.UTF-8")
HELP_UTC = "Times are in UTC (Z)."
UPDATED = re.compile(r"updated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z")
STAMP = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}Z"
# pezate-term text.rs
SGR_CYAN = b"\x1b[36m"
SGR_BOLD = b"\x1b[1m"
SGR_RESET = b"\x1b[0m"
LANGUAGE_FILE = ".config/pezate/language"
KEY_ESC = b"\x1b"
SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


def can_run():
    return td.can_run() and bool(USER)


def home():
    return pwd.getpwnam(USER).pw_dir


def language_path():
    return os.path.join(home(), LANGUAGE_FILE)


def remove_language():
    try:
        os.unlink(language_path())
    except FileNotFoundError:
        pass


def squash(t):
    return "".join(t.split())


def inside(line):
    """A row of the page without the frame's side lines."""
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return line


def cols_of(line):
    return sum(d.width(ch) for ch in line)


def env_of(user, pinned=False, **more):
    """<user>'s environment: LC_ALL=C.UTF-8 of tui_drive (not pinned to
    English, so the page may come), or LC_ALL=C with <pinned>."""
    env = {"HOME": pwd.getpwnam(user).pw_dir} if user else {}
    if pinned:
        env["LC_ALL"] = "C"
    env.update(more)
    return env


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD or PEZATE_LOOK_USER not set")
class Look(unittest.TestCase):
    """The cases run in the order of their names."""

    def setUp(self):
        self.relay = td.Relay(td.ADMIN)
        self.addCleanup(self.relay.close)
        remove_language()
        self.addCleanup(remove_language)

    def start(self, user, env, limit=120.0):
        argv = ta.user_argv(user, PEZATE, "dashboard", "--socket", self.relay.path,
                            "--interval", "2")
        p = d.Pty(argv, 80, 24, env=env, limit=limit)
        p.start()
        self.addCleanup(p.close)
        return p

    def leave(self, p, keys_main=td.KEYS_MAIN):
        p.wait_screen(keys_main)
        td.settle(p, 0.5)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def language_page(self, p, at=0):
        """The first page: every line of it, whole on 80 columns, and the
        cursor on the row of the choice <at>, which has the mark."""
        p.wait_screen(KEYS_LANGUAGE)
        td.settle(p, 1.0)
        s = p.screen()
        text = s.text()
        flat = squash("".join(inside(l) for l in s.lines()))
        for t in (LANGUAGE_TITLE, LANGUAGE_HEADING, LANGUAGE_HEADING_JA, LANGUAGE_LATER,
                  LANGUAGE_LATER_JA, KEYS_LANGUAGE) + CHOICES:
            self.assertIn(squash(t), flat, text)
        self.assertEqual(len(s.lines()), 24, text)
        self.assertTrue(all(cols_of(l) <= 80 for l in s.lines()), text)
        marked = [i for i, l in enumerate(s.lines()) if "> " + CHOICES[at] in l]
        self.assertEqual(len(marked), 1, text)
        self.assertEqual(s.row, marked[0], "cursor %r\n%s" % ((s.row, s.col), text))
        self.assertTrue(s.lines()[s.row][s.col:].startswith("> " + CHOICES[at]),
                        "cursor %r\n%s" % ((s.row, s.col), text))
        other = CHOICES[1 - at]
        self.assertNotIn("> " + other, text)
        return text

    def test_1_esc_writes_nothing_and_asks_again(self):
        for _ in range(2):
            p = self.start(USER, env_of(USER))
            self.language_page(p)
            td.key(p, KEY_ESC)
            self.leave(p)
            self.assertFalse(os.path.lexists(language_path()))
        self.assertFalse(os.path.lexists(os.path.dirname(language_path()) + "/language.new"))

    def chosen(self, locale, moves, want, keys_main, at):
        env = env_of(USER, LC_ALL=locale, LANG=locale)
        p = self.start(USER, env)
        self.language_page(p, at)
        # j (Down) from English or k (Up) from Japanese: the other one.
        for _ in range(moves):
            td.key(p, b"k" if at else b"j")
            td.settle(p, 0.3)
        if moves:
            self.language_page(p, 1 - at)
        td.key(p, td.KEY_ENTER)
        if keys_main:
            self.leave(p, keys_main)
        else:
            self.leave_any(p)
        st = os.lstat(language_path())
        self.assertEqual(st.st_mode & 0o7777, 0o600)
        self.assertEqual((st.st_uid, st.st_gid), (pwd.getpwnam(USER).pw_uid,
                                                  pwd.getpwnam(USER).pw_gid))
        with open(language_path(), "rb") as f:
            self.assertEqual(f.read(), want, locale)
        self.assertFalse(os.path.lexists(os.path.dirname(language_path()) + "/language.new"))
        # Asked only once: the next start has no page.
        p = self.start(USER, env)
        if keys_main:
            p.wait_screen(keys_main)
            td.settle(p, 1.0)
        else:
            self.alt_up(p)
        self.assertNotIn(KEYS_LANGUAGE.encode(), p.out)
        if keys_main:
            self.leave(p, keys_main)
        else:
            self.leave_any(p)
        remove_language()

    def alt_up(self, p, secs=3.0):
        """Until the full screen is drawn (a language whose texts the
        test has not), then <secs> more."""
        for _ in range(200):
            if p.screen().in_alt and p.screen().text().strip():
                break
            p._pump(0.05)
            p._check_time("the full screen")
        td.settle(p, secs)

    def leave_any(self, p):
        """q on the main screen whatever its language."""
        self.alt_up(p, 1.0)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def test_2_enter_alone_saves_the_language_shown(self):
        ja_keys = TABLE["dash.keys_main"] if JA_TABLE else ""
        for locale, at in OFFERED:
            want = b"ja\n" if at else b"en\n"
            self.chosen(locale, 0, want, ja_keys if at else td.KEYS_MAIN, at)

    def test_3_the_other_choice_then_enter_saves_it(self):
        ja_keys = TABLE["dash.keys_main"] if JA_TABLE else ""
        self.chosen("C.UTF-8", 1, b"ja\n", ja_keys, 0)
        self.chosen("ja_JP.UTF-8", 1, b"en\n", td.KEYS_MAIN, 1)

    def test_4_root_lc_all_c_and_other_languages_are_not_asked(self):
        for user, env in (("", env_of("")), (USER, env_of(USER, pinned=True))):
            p = self.start(user, env)
            p.wait_screen(td.KEYS_MAIN)
            td.settle(p, 1.5)
            self.assertNotIn(KEYS_LANGUAGE.encode(), p.out, user)
            self.leave(p)
        for locale in NOT_OFFERED:
            p = self.start(USER, env_of(USER, LC_ALL=locale, LANG=locale))
            self.alt_up(p)
            self.assertNotIn(KEYS_LANGUAGE.encode(), p.out, locale)
            self.assertNotIn(LANGUAGE_TITLE.encode(), p.out, locale)
            self.leave_any(p)
            self.assertFalse(os.path.lexists(language_path()), locale)
            self.assertFalse(os.path.lexists(os.path.dirname(language_path())
                                             + "/language.new"), locale)
        self.assertFalse(os.path.lexists(language_path()))

    def test_5_the_pane_in_use_is_cyan_and_bold(self):
        p = self.start(USER, env_of(USER, pinned=True))
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 2.0)
        out = p.out
        self.assertIn(SGR_CYAN, out)
        self.assertIn(SGR_BOLD, out)
        # Each mark is closed with ESC[0m.
        self.assertGreaterEqual(out.count(SGR_RESET), max(out.count(SGR_CYAN),
                                                          out.count(SGR_BOLD)))
        self.assertTrue(any(l.lstrip("+-|").startswith("> ") or "> " in l[:30]
                            for l in p.screen().lines()), p.screen().text())
        td.key(p, td.KEY_TAB)
        td.settle(p, 1.0)
        self.leave(p)
        # Ctrl-C: the terminal as it was too.
        p = self.start(USER, env_of(USER, pinned=True))
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 1.0)
        td.key(p, td.KEY_CTRL_C)
        p.wait_exit()
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)
        # No colour: NO_COLOR, TERM=dumb.
        for more in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
            p = self.start(USER, env_of(USER, pinned=True, **more))
            if "TERM" in more:
                p.wait_output(b"\n")
                td.settle(p, 3.0)
            else:
                p.wait_screen(td.KEYS_MAIN)
                td.settle(p, 2.0)
            self.assertNotIn(SGR_CYAN, p.out, more)
            self.assertNotIn(SGR_BOLD, p.out, more)
            if "TERM" not in more:
                self.leave(p)
        # Not a terminal.
        r = subprocess.run(ta.user_argv(USER, PEZATE, "dashboard", "--socket", self.relay.path),
                           stdin=subprocess.DEVNULL, capture_output=True,
                           env=dict(d.ENV, **env_of(USER, pinned=True)), timeout=60)
        self.assertNotIn(SGR_CYAN, r.stdout)
        self.assertNotIn(b"\x1b[", r.stdout)

    def test_6_the_last_read_is_dated_in_utc(self):
        p = self.start(USER, env_of(USER, pinned=True))
        p.wait_screen(td.KEYS_MAIN)
        td.settle(p, 3.0)
        rows = [l for l in p.screen().lines() if UPDATED.search(l)]
        self.assertTrue(rows, p.screen().text())
        self.assertTrue(all(len(l) <= 80 for l in p.screen().lines()))
        td.key(p, b"?")
        td.settle(p, 1.0)
        self.assertIn(HELP_UTC, p.screen().text())
        td.key(p, b"q")
        td.settle(p, 0.5)
        self.leave(p)
        if not JA_TABLE:
            return
        os.makedirs(os.path.dirname(language_path()), exist_ok=True)
        with open(language_path(), "wb") as f:
            f.write(b"ja\n")
        os.chown(language_path(), pwd.getpwnam(USER).pw_uid, pwd.getpwnam(USER).pw_gid)
        os.chmod(language_path(), 0o600)
        p = self.start(USER, env_of(USER))
        keys = TABLE["dash.keys_main"]
        p.wait_screen(keys)
        td.settle(p, 3.0)
        word = TABLE["dash.updated"].split("{", 1)[0].strip()
        text = p.screen().text()
        self.assertRegex(text, re.escape(word) + r"\s*" + STAMP)
        td.key(p, b"?")
        td.settle(p, 1.0)
        self.assertIn("".join(TABLE["dash.help_utc"].split()),
                      "".join(p.screen().text().split()))
        td.key(p, b"q")
        td.settle(p, 0.5)
        self.leave(p, keys)


def rust_escaped(t):
    """<t> as written in the Rust source: each character outside ASCII
    as \\u{hex}."""
    return "".join(c if ord(c) < 128 else "\\u{%x}" % ord(c) for c in t)


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):

    def test_the_texts_are_those_of_the_source(self):
        with open(os.path.join(SOURCE, "pezate-cli", "src", "dashboard.rs"),
                  encoding="utf-8") as f:
            src = re.sub(r'"\s*\n\s*"', "", f.read())
        for t in (LANGUAGE_TITLE, LANGUAGE_HEADING, LANGUAGE_HEADING_JA, LANGUAGE_LATER,
                  LANGUAGE_LATER_JA, KEYS_LANGUAGE, HELP_UTC, "updated {time}") + CHOICES:
            self.assertIn('"' + rust_escaped(t) + '"', src)
        with open(os.path.join(SOURCE, "pezate-term", "src", "text.rs"), encoding="utf-8") as f:
            term = f.read()
        for b in (SGR_CYAN, SGR_BOLD, SGR_RESET):
            self.assertIn('b"' + b.decode().replace("\x1b", "\\x1b") + '"', term)

    def test_the_locales_are_those_of_the_code(self):
        with open(os.path.join(SOURCE, "pezate-cli", "src", "dashboard.rs"),
                  encoding="utf-8") as f:
            src = f.read()
        self.assertIn("(Lang::En, \"English\")", src)
        self.assertIn("(Lang::Ja, \"" + rust_escaped(CHOICES[1]) + "\")", src)
        with open(os.path.join(SOURCE, "pezate-i18n", "src", "lib.rs"), encoding="utf-8") as f:
            i18n = f.read()
        for tag in ("de", "fr"):
            self.assertIn('"%s"' % tag, i18n)

    def test_the_stamp_pattern(self):
        self.assertRegex("updated 2027-01-15 08:00:05Z", UPDATED)
        self.assertNotRegex("updated 08:00:05", UPDATED)


if __name__ == "__main__":
    unittest.main()
