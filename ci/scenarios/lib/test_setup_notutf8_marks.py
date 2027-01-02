# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Host-side tests of lib/setup_notutf8_marks.py on synthetic
transcripts. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import unittest

import fixed_texts
import setup_notutf8_marks as sn


def menu(names):
    return b"".join(("  %d) %s\n" % (i, n)).encode("utf-8") for i, n in enumerate(names, 1))


# Synthetic names in another script: the English word, then a bracket
# that opens on a byte above 0x7f (not pezate's own names).
# One of them ASCII, as an own name may be.
OWN = [n if " (" not in n else n.split(" (")[0] + " (\u00e9\u00e9)"
       for n in fixed_texts.LANG_NAMES_ASCII]
OWN[3] = OWN[3].split(" (")[0] + " (Plain)"


class Marks(unittest.TestCase):
    def test_ascii_menu_and_sudo(self):
        out = (b"== Language ==\r\n" + menu(fixed_texts.LANG_NAMES_ASCII)
               + b"[sudo] password for pzt: \r\n\xe3\x81\x82\r\n")
        m = sn.marks(out, "r")
        self.assertIn("r:menu=ascii", m)
        self.assertIn("r:menu-lines=8/8", m)
        self.assertIn("r:sudo-prompt=seen", m)
        self.assertIn("r:nonascii-before-sudo=0", m)
        self.assertIn("r:nonascii-after-sudo=3", m)
        self.assertIn("r:nonascii-total=3", m)
        self.assertIn("r:locale-line=absent", m)

    def test_own_menu(self):
        m = sn.marks(menu(OWN), "r")
        self.assertIn("r:menu=own", m)
        self.assertIn("r:menu-lines=2/8", m)
        self.assertIn("r:sudo-prompt=none", m)
        self.assertIn("r:nonascii-before-sudo=20", m)

    def test_mixed_none_and_locale_line(self):
        mixed = menu(fixed_texts.LANG_NAMES_ASCII[:3] + OWN[3:])
        self.assertIn("r:menu=mixed", sn.marks(mixed, "r"))
        self.assertIn("r:menu=none", sn.marks(b"nothing\n", "r"))
        line = b"The Locale is not right.\n"
        self.assertIn("r:locale-line=present", sn.marks(line, "r"))
        # After sudo's question it is not looked for.
        self.assertIn("r:locale-line=absent",
                      sn.marks(b"password for x: \n" + line, "r"))


if __name__ == "__main__":
    unittest.main()
