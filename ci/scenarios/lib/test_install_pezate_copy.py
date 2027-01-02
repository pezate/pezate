# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""The k25 scenarios run lib/install-pezate-copy.sh in the VM, because the
runner copies only ci/scenarios/ there. The copy must stay the same
bytes as packaging/install_pezate.sh, so the scenarios test the script that
ships. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import os
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
COPY = os.path.join(HERE, "install-pezate-copy.sh")
SHIPPED = os.path.join(HERE, "..", "..", "..", "packaging", "install_pezate.sh")
PLACEHOLDERS = (
    "@PEZATE_VERSION@",
    "@PEZATE_KEY_FINGERPRINT@",
    "@PEZATE_REPO_URL@",
    "@PEZATE_KEY_URL@",
    "@PEZATE_PUBLISHED_TARGETS@",
)


class InstallPezateCopy(unittest.TestCase):
    def test_copy_is_the_shipped_template(self):
        if not os.path.isfile(SHIPPED):
            self.skipTest("packaging/install_pezate.sh is not beside ci/scenarios")
        with open(COPY, "rb") as a, open(SHIPPED, "rb") as b:
            self.assertEqual(
                a.read(), b.read(),
                "ci/scenarios/lib/install-pezate-copy.sh differs from packaging/install_pezate.sh; copy it again",
            )

    def test_copy_has_each_placeholder_once(self):
        # lib/install_pezate_guest.sh fills these five with sed and checks
        # that none is left.
        with open(COPY, encoding="ascii") as f:
            text = f.read()
        for p in PLACEHOLDERS:
            self.assertEqual(text.count(p), 1, p)


def function(text, name):
    """The definition of the shell function `name` in `text`."""
    start = text.index("\n%s() {\n" % name) + 1
    return text[start:text.index("\n}\n", start) + 3]


class NextStepsLanguage(unittest.TestCase):
    """The next steps are in the language of the locale: the first
    non-empty of LC_ALL, LC_MESSAGES and LANG, with the codeset UTF-8
    only; else en.
    Only the function that picks it runs here, alone (it only reads the
    three variables and prints one word)."""

    def setUp(self):
        with open(COPY, encoding="ascii") as f:
            self.text = f.read()

    def lang(self, env):
        code = "say() { printf '%s\\n' \"$*\"; }\n" + function(self.text, "message_lang") + "message_lang\n"
        full = {"PATH": "/usr/bin:/bin"}
        full.update(env)
        out = subprocess.run(["sh", "-euc", code], env=full, capture_output=True, text=True, check=True)
        return out.stdout

    def test_the_language_of_the_locale(self):
        for env, want in [
            ({}, "en"),
            ({"LANG": "ja_JP.UTF-8"}, "ja"),
            ({"LANG": "zh_CN.UTF-8"}, "zh"),
            ({"LANG": "fr_FR.utf8"}, "fr"),
            ({"LANG": "de_DE.UTF-8"}, "de"),
            ({"LANG": "es_ES.UTF-8"}, "es"),
            ({"LANG": "ko_KR.UTF-8"}, "ko"),
            ({"LANG": "pt_BR.UTF-8"}, "en"),
            ({"LANG": "C.UTF-8"}, "en"),
            ({"LANG": "C"}, "en"),
            ({"LANG": "ja_JP.eucJP"}, "en"),
            ({"LANG": "ja_JP"}, "en"),
            ({"LANG": "ja_JP.utf-8"}, "ja"),
            ({"LANG": "ja_JP.UTF8"}, "ja"),
            ({"LANG": "ja_JP.Utf-8"}, "ja"),
            ({"LANG": "de_DE.UTF-8@euro"}, "de"),
            ({"LANG": "de_DE@euro"}, "en"),
            ({"LANG": "ja@x.UTF-8"}, "en"),
            ({"LANG": "ja_JP.UTF_8"}, "en"),
            ({"LANG": "ja_JP.utf88"}, "en"),
            ({"LANG": "ja_JP.utf"}, "en"),
            ({"LANG": "ja_JP.UTF--8"}, "en"),
            ({"LANG": "ja_JP.ISO-8859-1"}, "en"),
            ({"LANG": "ja_JP.x.UTF-8"}, "en"),
            ({"LC_ALL": "C", "LANG": "ja_JP.UTF-8"}, "en"),
            ({"LC_ALL": "", "LC_MESSAGES": "de_DE.UTF-8", "LANG": "ja_JP.UTF-8"}, "de"),
            ({"LC_MESSAGES": "ko_KR.UTF-8", "LANG": "ja_JP.UTF-8"}, "ko"),
            ({"LC_ALL": "fr_FR.UTF-8", "LC_MESSAGES": "de_DE.UTF-8"}, "fr"),
        ]:
            self.assertEqual(self.lang(env), want + "\n", env)

    def test_english_is_printed_when_pezate_does_not(self):
        steps = function(self.text, "next_steps")
        call = steps.index('/usr/bin/pezate install-message "$lang"')
        english = steps.index('say "pezate $now is installed."')
        self.assertLess(call, english)
        self.assertIn('if [ "$lang" != en ]; then', steps)
        self.assertIn("&& [ -n \"$msg\" ]; then", steps)
        for line in (
            'say "pezate $now is installed."',
            'say "pezate is installed."',
            'say "Next: run pezate in a terminal as your normal user. It sets pezate up"',
            'say "and tells you if anything is left for you to do."',
            'say "== Next steps =="',
            'say "Details (configure by hand, upgrades, removal): pezate help"',
        ):
            self.assertIn(line, steps)


if __name__ == "__main__":
    unittest.main()
