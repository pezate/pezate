#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/setup_notutf8_guest.sh inside a disposable test VM (k74):
#
#   setup_notutf8_marks.py <transcript> <run>
#
# Reads the terminal's bytes of one run of lib/setup_entry_drive.py
# (setup-entry-<run>.out) and prints one marker per line:
#
#   <run>:menu=ascii      every name of fixed_texts.LANG_NAMES_ASCII
#                         that has a bracket is on the screen, and no
#                         own name (a bracket that opens on a byte that
#                         is not ASCII after one of those English names)
#   <run>:menu=own        no such ASCII name, each of those English
#                         names followed by a bracket, at least one by a
#                         bracket and a byte that is not ASCII (the names
#                         in their own scripts; an own name may be ASCII)
#   <run>:menu=none | mixed
#   <run>:menu-lines=<k>/8   (line form) lines that are exactly
#                         "  <n>) <name>" of LANG_NAMES_ASCII
#   <run>:sudo-prompt=seen | none   ("assword for " of sudo's question)
#   <run>:nonascii-before-sudo=<n>  bytes >= 0x80 before sudo's first
#                         question (the whole transcript without one)
#   <run>:nonascii-after-sudo=<n>   the same from that question on
#   <run>:nonascii-total=<n>
#   <run>:locale-line=present | absent   a line before sudo's question
#                         with the word "locale" in any case
#
# Standard library only.

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixed_texts  # noqa: E402

SUDO_ASK = b"assword for "


def nonascii(b):
    return sum(1 for x in b if x >= 0x80)


def menu_kind(text):
    names = [n.encode() for n in fixed_texts.LANG_NAMES_ASCII if " (" in n]
    words = [n.split(b" (")[0] for n in names]
    ascii_seen = sum(1 for n in names if n in text)
    own_seen = sum(1 for w in words
                   if re.search(re.escape(w) + rb" \([\x80-\xff]", text))
    if ascii_seen == len(names) and own_seen == 0:
        return "ascii"
    # An own name may be ASCII (German's): each English name with a
    # bracket, at least one of them opening on a byte above 0x7f.
    if ascii_seen == 0 and own_seen and all(w + b" (" in text for w in words):
        return "own"
    if ascii_seen == 0 and own_seen == 0:
        return "none"
    return "mixed"


def marks(out, run):
    text = out.replace(b"\r", b"")
    at = out.find(SUDO_ASK)
    before = out if at < 0 else out[:at]
    after = b"" if at < 0 else out[at:]
    m = ["%s:menu=%s" % (run, menu_kind(text))]
    lines = text.split(b"\n")
    k = sum(1 for i, n in enumerate(fixed_texts.LANG_NAMES_ASCII, 1)
            if ("  %d) %s" % (i, n)).encode() in lines)
    m.append("%s:menu-lines=%d/%d" % (run, k, len(fixed_texts.LANG_NAMES_ASCII)))
    m.append("%s:sudo-prompt=%s" % (run, "none" if at < 0 else "seen"))
    m.append("%s:nonascii-before-sudo=%d" % (run, nonascii(before)))
    m.append("%s:nonascii-after-sudo=%d" % (run, nonascii(after)))
    m.append("%s:nonascii-total=%d" % (run, nonascii(out)))
    loc = any(b"locale" in x.lower() for x in before.replace(b"\r", b"").split(b"\n"))
    m.append("%s:locale-line=%s" % (run, "present" if loc else "absent"))
    return m


def main(argv):
    if len(argv) != 3:
        print("usage: setup_notutf8_marks.py <transcript> <run>", file=sys.stderr)
        return 2
    with open(argv[1], "rb") as f:
        out = f.read()
    print("\n".join(marks(out, argv[2])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
