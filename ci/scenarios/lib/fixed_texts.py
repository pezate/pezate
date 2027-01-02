# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""The English fixed texts of pezate that several scenario tools look
for, kept here once so that a change of wording is made in one place.

The guest has none of pezate's source, so the texts are copied, not
read from crates/. lib/test_fixed_texts.py checks on the host that each
copy is the text of its Rust constant (SOURCES), and that no other file
in ci/ holds a copy of it.

Users: lib/setup_entry_drive.py (the setup's proposal screen and the
pause before ssh-keygen), lib/setup_notutf8_marks.py (the language
menu in a locale that is not UTF-8), lib/guest.sh (phase not-planned, what
pezate show prints) and lib/verdict.py (an entry "@fixed_texts.<NAME>"
of approve_screen_contains or approve_screen_absent in expect.json).
Standard library only. The users run with python3 -I, which does not
put the script's directory on sys.path, so each adds this directory
before the import."""

# The note right above the AI's lines (pezate-render ai.rs and
# pezate-setup-front texts.rs, AI_LINES_NOTE).
AI_LINES_NOTE = "Information from the AI is shown with \"AI>\" at the start of each line."

# The fixed line always shown right below AI_LINES_NOTE (pezate-render
# ai.rs and pezate-setup-front texts.rs, AI_NOT_CHECKED_NOTE).
AI_NOT_CHECKED_NOTE = "pezate checks only the form of these lines, not whether they are right."

# The launcher's pause before ssh-keygen makes a new key (pezate-setup-root
# approver.rs, KEY_READY_PROMPT), with its trailing space.
KEY_READY_PROMPT = ("Do not type the passphrase yet. After you press Enter, ssh-keygen "
                    "starts and asks for it 3 times: twice to make the key and once to check "
                    "it. Nothing appears while you type, not even *; ssh-keygen works that "
                    "way, and it does receive what you type. Press Enter to start "
                    "ssh-keygen > ")

# The names of the setup's language menu in a locale that is not UTF-8
# (pezate-cli setup.rs, LANG_NAMES_ASCII): 1 to 8, in that order.
LANG_NAMES_ASCII = ["English", "Chinese (zh)", "French (fr)", "German (de)",
                    "Spanish (es)", "Japanese (ja)", "Korean (ko)", "Other"]

# Each list of texts above: the Rust constants (relative to crates/,
# `pub const <NAME>: &[&str] = &[...];`) whose texts it holds.
LIST_SOURCES = {
    "LANG_NAMES_ASCII": [("pezate-cli/src/setup.rs", "LANG_NAMES_ASCII")],
}

# Each name above: the Rust constants (relative to crates/) whose text
# it is.
SOURCES = {
    "AI_LINES_NOTE": [("pezate-render/src/ai.rs", "AI_LINES_NOTE"),
                      ("pezate-setup-front/src/texts.rs", "AI_LINES_NOTE")],
    "AI_NOT_CHECKED_NOTE": [("pezate-render/src/ai.rs", "AI_NOT_CHECKED_NOTE"),
                            ("pezate-setup-front/src/texts.rs", "AI_NOT_CHECKED_NOTE")],
    "KEY_READY_PROMPT": [("pezate-setup-root/src/approver.rs", "KEY_READY_PROMPT")],
}


def resolve(entry):
    """<entry> of expect.json: "@fixed_texts.<NAME>" is the text of NAME
    (KeyError for a name not in SOURCES); any other string is itself."""
    prefix = "@fixed_texts."
    if not entry.startswith(prefix):
        return entry
    name = entry[len(prefix):]
    if name not in SOURCES:
        raise KeyError(name)
    return globals()[name]
