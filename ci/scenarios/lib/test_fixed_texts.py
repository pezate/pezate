# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Host-side tests of lib/fixed_texts.py: each English text is the text
of its Rust constants in crates/, no other file in ci/ holds a copy of
it, and every "@fixed_texts.<NAME>" in an expect.json names one of
them. Run: python3 -I -m unittest discover -s ci/scenarios/lib"""

import json
import os
import re
import unittest

import fixed_texts

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))


def rust_str_const(src, name):
    """The text of `pub const <name>: &str = "...";` in the Rust source
    <src> (str): the escapes \\", \\\\ and \\n, and a backslash at the end
    of a line, which drops the line end and the next line's leading
    white space."""
    m = re.search(r"pub const " + re.escape(name) + r": &str =\s*\"", src)
    if m is None:
        raise KeyError(name)
    out, i = [], m.end()
    while True:
        ch = src[i]
        if ch == "\"":
            return "".join(out)
        if ch == "\\":
            nxt = src[i + 1]
            if nxt == "\n":
                i += 2
                while src[i] in " \t":
                    i += 1
                continue
            out.append({"\"": "\"", "\\": "\\", "n": "\n"}[nxt])
            i += 2
            continue
        out.append(ch)
        i += 1


def rust_str_list_const(src, name):
    """The texts of `pub const <name>: &[&str] = &[ "...", ... ];` in the
    Rust source <src> (str), each plain ASCII text with the escapes
    \\" and \\\\ only."""
    m = re.search(r"pub const " + re.escape(name) + r": &\[&str\] = &\[(.*?)\];", src, re.S)
    if m is None:
        raise KeyError(name)
    body = m.group(1)
    items = re.findall(r'"((?:[^"\\]|\\.)*)"', body)
    return [x.replace('\\"', '"').replace("\\\\", "\\") for x in items]


class FixedTexts(unittest.TestCase):
    def test_parser(self):
        src = ('pub const A: &str =\n    "x \\"y\\" \\\n     z";\n'
               'pub const B: &str = "one";\n')
        self.assertEqual(rust_str_const(src, "A"), 'x "y" z')
        self.assertEqual(rust_str_const(src, "B"), "one")
        with self.assertRaises(KeyError):
            rust_str_const(src, "C")

    def test_each_text_is_its_rust_constant(self):
        for name, sources in fixed_texts.SOURCES.items():
            text = getattr(fixed_texts, name)
            self.assertTrue(text.isascii(), name)
            for rel, const in sources:
                with open(os.path.join(ROOT, "crates", rel), encoding="utf-8") as f:
                    src = f.read()
                self.assertEqual(rust_str_const(src, const), text,
                                 "%s differs from %s %s: change lib/fixed_texts.py"
                                 % (name, rel, const))

    def test_list_parser(self):
        src = 'pub const L: &[&str] = &[\n    "One",\n    "Two (t)",\n];\n'
        self.assertEqual(rust_str_list_const(src, "L"), ["One", "Two (t)"])
        with self.assertRaises(KeyError):
            rust_str_list_const(src, "M")

    def test_each_list_is_its_rust_constant(self):
        for name, sources in fixed_texts.LIST_SOURCES.items():
            texts = getattr(fixed_texts, name)
            for text in texts:
                self.assertTrue(text.isascii(), name)
            for rel, const in sources:
                with open(os.path.join(ROOT, "crates", rel), encoding="utf-8") as f:
                    src = f.read()
                self.assertEqual(rust_str_list_const(src, const), texts,
                                 "%s differs from %s %s: change lib/fixed_texts.py"
                                 % (name, rel, const))

    def test_no_other_copy_in_ci(self):
        texts = {n: getattr(fixed_texts, n).strip() for n in fixed_texts.SOURCES}
        # The entries of a list that are not a plain word (a word such as
        # English is in many files for other reasons).
        for n in fixed_texts.LIST_SOURCES:
            for i, t in enumerate(getattr(fixed_texts, n)):
                if " (" in t:
                    texts["%s[%d]" % (n, i)] = t
        mine = os.path.join(HERE, "fixed_texts.py")
        for top, dirs, files in os.walk(os.path.join(ROOT, "ci")):
            dirs[:] = [x for x in dirs if x != "__pycache__"]
            for fn in files:
                path = os.path.join(top, fn)
                if path == mine:
                    continue
                with open(path, "rb") as f:
                    data = f.read().decode("utf-8", "replace")
                for name, text in texts.items():
                    self.assertNotIn(text, data, "%s copies %s; use lib/fixed_texts.py"
                                     % (os.path.relpath(path, ROOT), name))

    def test_expect_entries_name_fixed_texts(self):
        cases = os.path.join(HERE, "..", "cases")
        seen = 0
        for case in sorted(os.listdir(cases)):
            path = os.path.join(cases, case, "expect.json")
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
            for key in ("approve_screen_contains", "approve_screen_absent"):
                for entry in doc.get(key, []):
                    if entry.startswith("@"):
                        seen += 1
                        self.assertIn(fixed_texts.resolve(entry),
                                      [getattr(fixed_texts, n) for n in fixed_texts.SOURCES],
                                      "%s %s" % (case, entry))
        self.assertGreater(seen, 0)

    def test_resolve(self):
        self.assertEqual(fixed_texts.resolve("@fixed_texts.AI_LINES_NOTE"),
                         fixed_texts.AI_LINES_NOTE)
        self.assertEqual(fixed_texts.resolve("plain"), "plain")
        with self.assertRaises(KeyError):
            fixed_texts.resolve("@fixed_texts.SOURCES")


if __name__ == "__main__":
    unittest.main()
