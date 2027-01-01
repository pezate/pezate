# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Terminal tests of `pezate dashboard` in Japanese (crate pezate-cli,
the dash.* keys of crates/pezate-i18n/ja.txt), on a pseudo-terminal
(tui_drive.py).

The fixed texts (pane titles, the line of keys, the help, the Menu)
come from the Japanese table for a person whose language file says ja;
values, symbols, state names, plan ids and key letters stay as they
are, and the status warnings stay in English. At 80x24 every frame row
is exactly 80 columns wide, counting a wide (CJK) character as two, so
no row runs over into the next. The same screen as root (English) shows
the same plan ids and the same warning codes.

These cases send nothing. They run only inside a disposable test VM,
as root, never on a real server or a workstation. Without
PEZATE_DASHBOARD, PEZATE_JA_USER and PEZATE_JA_TABLE every case but
those of Texts is skipped.

What the runner does before the run, inside the VM, as root:
1. As test_dashboard_approve.py steps 1 to 3: the package installed and
   set up, at least one plan waiting for its first approval.
2. PEZATE_JA_USER: a member of pezate-admin who finished the first-time
   setup in Japanese (~/.config/pezate/language below its home says
   ja). Copy crates/pezate-i18n/ja.txt next to this file for the run and
   name it in PEZATE_JA_TABLE (no translated text is written in ci/),
   and remove it after.

Run: python3 -I -m unittest discover -s ci/tui -p test_dashboard_ja.py
"""

import os
import re
import unittest

import test_dashboard as td
import test_dashboard_approve as ta
import test_dashboard_menu as tm
import tui_drive as d

PEZATE = td.PEZATE
JA_USER = os.environ.get("PEZATE_JA_USER", "")
JA_TABLE = os.environ.get("PEZATE_JA_TABLE", "")

# The keys of the fixed texts checked, by name.
KEYS = {
    "server": "dash.t_server",
    "flow": "dash.t_flow",
    "waiting": "dash.t_waiting",
    "apply": "dash.t_apply",
    "events": "dash.t_events",
    "keys_main": "dash.keys_main",
    "keys_back": "dash.keys_back",
    "help": "dash.t_help",
    "help_keys": "dash.help_keys",
    "menu": "dash.menu_title",
    "keys_menu": "dash.keys_menu",
    "menu_plan": "dash.menu_plan",
    "read_in_full": "dash.menu_read_in_full",
    "reject": "dash.menu_reject",
    "planner": "dash.menu_planner",
    "server_head": "dash.menu_server",
    "check": "dash.menu_check",
    "all_plans": "dash.menu_all_plans",
    "integrity": "dash.menu_integrity",
    "audit": "dash.menu_audit",
}
# The English texts that must not be left on the Japanese screens.
ENGLISH = (td.KEYS_MAIN, "Waiting for approval (", "Apply and rollback", "Recent events",
           tm.KEYS_MENU, tm.READ_IN_FULL, tm.PLANNER, tm.CHECK)
WARNING_CODE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
PLAN_ID = re.compile(r"\bpp-[0-9][0-9A-Za-z-]*")
COLS, ROWS = 80, 24


def can_run():
    return td.can_run() and bool(JA_USER and JA_TABLE)


def cols_of(line):
    return sum(d.width(ch) for ch in line)


class Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        table = ta.read_table(JA_TABLE)
        cls.ja = {name: ta.fixed_part(table[k]) for name, k in KEYS.items()}

    def start(self, user):
        argv = [PEZATE, "dashboard", "--interval", "2"]
        if user:
            argv = ta.user_argv(user, *argv)
        p = d.Pty(argv, COLS, ROWS, env=ta.user_env(user, english=False), limit=180.0)
        p.start()
        self.addCleanup(p.close)
        return p

    def assert_fits(self, p, what):
        """Every frame row is exactly the width of the terminal and
        closed on both sides; no row is wider."""
        lines = p.screen().lines()
        for i, l in enumerate(lines):
            self.assertLessEqual(cols_of(l), COLS, "%s row %d: %r" % (what, i, l))
            if l[:1] in ("+", "|"):
                self.assertEqual(cols_of(l), COLS, "%s row %d: %r" % (what, i, l))
                self.assertIn(l[-1], "+|", "%s row %d: %r" % (what, i, l))

    def assert_no_english(self, text, what):
        for e in ENGLISH:
            self.assertNotIn(e, text, what)

    def leave(self, p, keys_main):
        for _ in range(6):
            if keys_main in p.screen().text():
                break
            td.key(p, b"q")
            td.settle(p, 0.5)
        td.key(p, b"q")
        self.assertEqual(p.wait_exit(), 0)
        s = p.screen(final=True)
        self.assertEqual(s.restored(), [])
        self.assertFalse(s.in_alt)

    def server_rows(self, lines, title):
        """The rows of the first band (Server and Flow) below its top."""
        tops = [i for i, l in enumerate(lines) if l.startswith("+")]
        self.assertGreaterEqual(len(tops), 2, lines)
        return lines[tops[0] + 1:tops[1]]


@unittest.skipUnless(can_run(), "PEZATE_DASHBOARD, PEZATE_JA_USER or PEZATE_JA_TABLE not set")
class Japanese(Base):

    def test_1_the_panes_are_in_japanese_and_the_values_are_not(self):
        p = self.start(JA_USER)
        p.wait_screen(self.ja["keys_main"])
        td.settle(p, 2.0)
        text = p.screen().text()
        for name in ("server", "flow", "waiting", "apply", "events"):
            self.assertIn(self.ja[name], text, name)
        self.assertIn(self.ja["keys_main"], p.screen().lines()[-1])
        self.assert_no_english(text, "main")
        self.assert_fits(p, "main")
        ja_lines = p.screen().lines()
        self.leave(p, self.ja["keys_main"])
        # The same server in English (root reads no language file).
        e = self.start(None)
        e.wait_screen(td.KEYS_MAIN)
        td.settle(e, 2.0)
        en_lines = e.screen().lines()
        self.leave(e, td.KEYS_MAIN)
        self.assertEqual(set(PLAN_ID.findall("\n".join(ja_lines))),
                         set(PLAN_ID.findall("\n".join(en_lines))))
        self.assertTrue(PLAN_ID.findall("\n".join(ja_lines)), ja_lines)
        # The warnings of the Server pane: the same codes, in English.
        ja_codes = set(WARNING_CODE.findall("\n".join(self.server_rows(ja_lines, "ja"))))
        en_codes = set(WARNING_CODE.findall("\n".join(self.server_rows(en_lines, "en"))))
        self.assertEqual(ja_codes, en_codes, (ja_lines, en_lines))
        for label in ("OK", "WARN", "STOP"):
            self.assertEqual(label in "\n".join(self.server_rows(ja_lines, "ja")),
                             label in "\n".join(self.server_rows(en_lines, "en")), label)

    def test_2_the_key_letters_still_work(self):
        p = self.start(JA_USER)
        p.wait_screen(self.ja["keys_main"])
        td.settle(p, 1.0)
        marked = [l for l in p.screen().lines() if "> " in l[:4] or "+> " in l[:4]]
        td.key(p, td.KEY_TAB)
        td.settle(p, 1.0)
        self.assertNotEqual(marked, [l for l in p.screen().lines()
                                     if "> " in l[:4] or "+> " in l[:4]])
        # ? opens the help, q goes back.
        td.key(p, b"?")
        p.wait_screen(self.ja["help_keys"])
        td.settle(p, 0.5)
        self.assertIn(self.ja["keys_back"], p.screen().text())
        self.assert_fits(p, "help")
        td.key(p, b"q")
        p.wait_screen(self.ja["keys_main"])
        # m opens the Menu, j moves the mark, q goes back.
        td.key(p, td.KEY_TAB)
        td.key(p, td.KEY_TAB)
        td.key(p, td.KEY_TAB)
        td.key(p, td.KEY_TAB)
        td.settle(p, 0.5)
        td.key(p, b"m")
        p.wait_screen(self.ja["keys_menu"])
        td.settle(p, 0.5)
        self.assertIn(self.ja["menu"], p.screen().lines()[0])
        before = tm.inner_rows(p.screen())
        td.key(p, b"j")
        td.settle(p, 0.5)
        self.assertNotEqual(before, tm.inner_rows(p.screen()))
        self.assert_fits(p, "menu")
        td.key(p, b"q")
        p.wait_screen(self.ja["keys_main"])
        self.leave(p, self.ja["keys_main"])

    def test_3_the_menu_of_a_waiting_plan_is_in_japanese(self):
        p = self.start(JA_USER)
        p.wait_screen(self.ja["keys_main"])
        td.settle(p, 1.0)
        td.key(p, b"m")
        p.wait_screen(self.ja["keys_menu"])
        td.settle(p, 0.5)
        rows = tm.inner_rows(p.screen())
        head = re.match(r"^" + re.escape(self.ja["menu_plan"]) + r" (pp-\S+)   (\S+)$", rows[0])
        self.assertIsNotNone(head, rows)
        # The state name stays as it is.
        self.assertEqual(head.group(2), "pending", rows)
        flat = [r[2:] if r[:2] in ("> ", "  ") else r for r in rows]
        for name in ("read_in_full", "reject", "planner", "server_head", "check",
                     "all_plans", "integrity", "audit"):
            self.assertIn(self.ja[name], flat, name)
        self.assert_no_english("\n".join(rows), "menu")
        self.assert_fits(p, "menu")
        td.key(p, b"q")
        p.wait_screen(self.ja["keys_main"])
        self.leave(p, self.ja["keys_main"])


SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates")


@unittest.skipUnless(os.path.isdir(SOURCE), "not in a checkout")
class Texts(unittest.TestCase):

    def test_the_keys_are_in_the_japanese_table_and_the_source(self):
        table = ta.read_table(os.path.join(SOURCE, "pezate-i18n", "ja.txt"))
        src = ""
        for n in ("dashboard.rs", "dashboard_menu.rs"):
            with open(os.path.join(SOURCE, "pezate-cli", "src", n), encoding="utf-8") as f:
                src += f.read()
        for k in KEYS.values():
            self.assertIn(k, table)
            self.assertTrue(ta.fixed_part(table[k]))
            self.assertIn('"%s"' % k, src)

    def test_the_width_counts_wide_characters_twice(self):
        self.assertEqual(cols_of("ab"), 2)
        self.assertEqual(cols_of("\u30e1\u30cb\u30e5\u30fc"), 8)


if __name__ == "__main__":
    unittest.main()
