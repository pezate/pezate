#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/setup_entry_guest.sh inside a disposable test VM, as root
# (k45). Starts the pezate entry point (plain pezate, pezate setup, or
# sudo pezate) as a person or as root and records what it did:
#
#   setup_entry_drive.py run <out-dir> <run> --user <name|root>
#       [--stdio pty|null|stdout-file] [--answer <a>]... [--env K=V]...
#       [--password-file <f>] [--sudo-log <f>] [--extra-fd <path>]
#       [--service <a>]... [--key-empty | --key-env <NAME>] [--endpoint <e>]
#       [--model <m>]
#       [--level <a>]... [--consent <a>]... [--select <a>]...
#       [--all-security <a>]...
#       [--root-level <a>]...
#       [--root-mark <a>]... [--root-restart <a>]... [--root-whole <a>]...
#       [--answer-delay <s>] [--stdio-devtty]
#       [--passphrase-env <NAME>] [--sample-dir <dir>]
#       [--swap-pair <n>:<from-dir>:<to-dir>]
#       [--swap-pair-before-select <n>:<from-dir>:<to-dir>]
#       [--passphrase-empty <n>] [--key-dir <dir>]
#       [--lang-table <file>] [--ai-text-file <file>]
#       [--winsize <cols>x<rows>] [--press <text>=<keys>]...
#       [--timeout <s>] -- <program> [<arg>...]
#
# pty: a pseudo-terminal (pty(7), Python's pty.fork) is the controlling
# terminal and stdin, stdout and stderr; each time the language question
# of pezate (crate pezate-cli, setup.rs) appears the next --answer is
# typed (an empty one is Enter), and each time sudo asks for a password
# the test user's password is typed (from --password-file; it is never
# written to the output). The questions of the front
# (crate pezate-setup-front, flow.rs and texts.rs) are answered the same
# way, each once it is on the screen and --answer-delay seconds later
# (as a person would; the front drops input typed ahead): the menu of AI
# services ("Number: ", each --service in turn; 3, another service with
# an OpenAI-compatible API, when none is given, so that the endpoint is
# typed and stays the scenario's test endpoint), the API key
# (Enter with --key-empty, or the value of the environment variable
# --key-env names, which is taken out of this process's environment
# first and never written to the output: the transcript is checked for
# it and it is replaced by <key> before the transcript is written), the
# endpoint, the model, the protection level (--level, each time "Type
# the number of the level [1-<n>]: " is asked; the front asks it only
# when the current pezate.toml declares no level, and has no default),
# and each consent question in turn (--consent; an empty one is Enter). After a proposal (k46, with the stand-in for the
# AI part): each question of the front on one proposed change in turn
# (--select, marked or not: the front asks each the same way), then
# pezate's own change of allow.packages_all_security, asked last with
# its own question when the front adds it (--all-security; Enter, yes,
# when none is given; known by its heading, not by its words), then the questions of the root screen
# (pezate-config-apply --from-setup, from_setup.rs): --root-level for
# the protection level's line (asked when the change sets the level),
# --root-mark for each marked line but the executor's restart,
# --root-restart for the restart's marked line ("+ restart
# pezated-exec.service [RESTART]", asked last among the marked lines
# since the setup restarts the executor itself; an older root screen
# has none) and --root-whole for the whole change. null: no terminal at all (a new session, stdin
# /dev/null, stdout and stderr a file). stdout-file: the pseudo-terminal,
# but stdout a file. The child drops to --user (initgroups, setgid,
# setuid) unless it is root, works in /, and gets exactly PATH, TERM,
# HOME, USER, LOGNAME, SHELL and the --env values. --extra-fd opens the
# path read-only on descriptor 7 without close-on-exec (as a shell's
# exec 7<path would). --stdio-devtty (pty only): stdin, stdout and
# stderr are a new open of /dev/tty instead of the pseudo-terminal's
# own device (the same terminal; fstat(2) of it names /dev/tty, 5:0).
# --passphrase-env (k46, k47): each question of ssh-keygen(1) for a
# passphrase (the approval key step of pezate-setup-root, run as the
# person) is answered with the value of that environment variable, taken
# out of this process's environment first; a synthetic test value, never
# written to the output (replaced by <passphrase>), at most 10 times.
# --winsize (pty only): the pseudo-terminal's size, set in the child
# before the program starts (without it the terminal reports 0x0, no
# size). --press (pty only): once the text is on the screen, and
# --answer-delay seconds later, the keys are typed as they are, no line
# feed; each --press in turn (marker <run>:pressed=<n>).
# --passphrase-empty <n> (k60, k61; with --passphrase-env): for each of
# the first <n> new keys (ssh-keygen's question "... (empty for no
# passphrase): " and the "again" question after it) Enter alone is typed
# instead; records <run>:passphrases-empty-typed=<n>. The launcher's
# pause before the first new key (KEY_READY_PROMPT) is answered with
# Enter alone; records <run>:key-ready-prompts=<n>.
# --key-dir <dir>: right before each new key's first passphrase question
# is answered, records which of approval_ed25519 and its .pub are in
# <dir> (lstat, by name), as <run>:keyfiles-at-new-<i>=none | private |
# public | both.
# --swap-pair-before-select (k60): as --swap-pair, right before the
# <n>-th --select answer is typed instead.
# --swap-pair (k46): right before the <n>-th passphrase is typed (with
# --passphrase-env; while ssh-keygen waits at that question), renames
# approval_ed25519 and approval_ed25519.pub from <from-dir> over the
# same names in <to-dir> (rename(2), both in the person's home), and
# records <run>:swap-pair=done, failed or not-reached.
# --sample-dir: a thread lists that directory every millisecond while
# the run lasts and records every name seen in it (k46: signers.d, to
# see that no temporary name ever appears there).
#
# While it runs, the process tree below the child is read every 20 ms
# (/proc/<pid>/stat for the parent, /proc/<pid>/exe for the program), so
# whether sudo, the root launcher and its parts ran is seen without
# auditd. New lines in the sudo log file (sudoers logfile, set by the
# guest) say what sudo ran. The descriptors of every pezate-setup-*
# process seen are read too: a socket of theirs that /proc/net/tcp,
# tcp6, udp, udp6, raw or raw6 lists is an internet socket (counted).
#
# Writes <out-dir>/setup-entry-<run>.out (the terminal's bytes, and the
# file of stdout-file or null) and <out-dir>/setup-entry-<run>.marks, one
# marker per line (listed at the top of lib/setup_entry_guest.sh).
# Exit 0 when the run was made (whatever pezate did), 2 when it could
# not be.

import argparse
import json
import os
import pwd
import re
import select
import signal
import sys
import termios
import time

# The English texts shared with guest.sh and verdict.py (lib/fixed_texts.py),
# from this file's directory (python3 -I does not add it to sys.path).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixed_texts  # noqa: E402


def loose(s, whole=False):
    """The pattern of the text <s> (bytes) as the setup's screens show it
    wrapped at the terminal's width (at most 72 columns; the wrap of
    crate pezate-i18n): any space may be a line break followed by the
    next line's indentation, and text without spaces (Japanese, Chinese)
    may break between two characters. With <whole>, the text is all of
    its lines (a paragraph of its own, maybe indented)."""
    t = s.decode("utf-8")
    parts = []
    for i, ch in enumerate(t):
        if ch == " ":
            parts.append(rb"(?: |\r?\n *)")
            continue
        if i and t[i - 1] != " ":
            parts.append(rb"(?:\r?\n *)?")
        parts.append(re.escape(ch.encode()))
    body = b"".join(parts)
    return re.compile(rb"^ *" + body + rb" *$" if whole else body, re.M)


def shown(text, s):
    """Whether the text <s> is a paragraph of its own in <text> (no CR),
    wrapped or not."""
    return loose(s, whole=True).search(text) is not None


LANG_PROMPT = b"Language [1-8, Enter for 1]: "
HEADING = b"pezate first-time setup. Choose a language:"
NOTICE = [
    b"First-time setup runs as root, in separate unprivileged parts; sudo may ask for your password once.",
    b"To skip it, edit /etc/pezate/pezate.toml and run:",
    b"If sudo is not allowed for you, ask an administrator to run pezate.",
]
# The command of the second paragraph: on a line of its own, indented by
# four, after an empty line (crate pezate-cli, setup.rs notice_lines).
NOTICE_COMMAND = b"    sudo pezate-config-apply"


def notice_shown(text):
    """Whether the notice is in <text> (no CR): its three paragraphs,
    wrapped or not, the second followed by an empty line and its
    command."""
    second = re.compile(loose(NOTICE[1], whole=True).pattern + rb"\n\n"
                        + re.escape(NOTICE_COMMAND) + rb"$", re.M)
    return all(shown(text, n) for n in NOTICE) and second.search(text) is not None
ENGLISH_ONLY = (b"Fixed texts are shown in English in this version; text written by the AI "
                b"uses your language.")
NOT_A_TERMINAL = (b"pezate: first-time setup is not done; run pezate in a terminal (or edit "
                  b"/etc/pezate/pezate.toml and run: sudo pezate-config-apply)")
ALREADY_DONE = (b"pezate: a configuration already exists; to change it, edit "
                b"/etc/pezate/pezate.toml and run: sudo pezate-config-apply")
MANUAL = (b"pezate-setup-root: to configure by hand, edit /etc/pezate/pezate.toml and run: "
          b"sudo pezate-config-apply")
# The launcher's line when it was started with a descriptor above 2 that
# is not close-on-exec (crate pezate-setup-root, FDS_INHERITED_LINE).
FDS_INHERITED = (b"pezate-setup-root: it was started with a file descriptor open other than "
                 b"0, 1 and 2, which every part of the setup would inherit; nothing was "
                 b"written. Run pezate setup from a shell that holds no other descriptor open "
                 b"(sudo closes them unless told otherwise).")
# The launcher's line on a refused account line (crate pezate-setup-root,
# account.rs): the line number and the fixed path only.
ACCOUNT_LINE = re.compile(rb"pezate-setup-root: line ([0-9]+) of (/etc/passwd|/etc/group) "
                          rb"(does not have the passwd\(5\) or group\(5\) form|repeats the "
                          rb"name or the id of the system user or group pezate-setup)")
NO_COMMAND = b"pezate: no command"
# After the setup, plain pezate on a terminal is pezate dashboard (crate
# pezate-cli, main.rs setup_entry): on a terminal that reports no size
# the line form, said before the state and again after it
# (dashboard.rs NO_SIZE_LINE); with a size of at least 80x24 the live
# view on the alternate screen (pezate-term TERMINAL_ENTER and
# TERMINAL_RESET) with its key line (dashboard.rs KEYS_MAIN), which q
# ends.
DASH_NO_SIZE = (b"The terminal did not report its size; the live view needs at least 80 "
                b"columns by 24 rows. Run stty cols 80 rows 24 (or your real size), then "
                b"pezate dashboard again.")
DASH_KEYS = b"q Quit  r Refresh  Enter Open  Tab Next pane  ? Help"
ALT_ENTER = b"\x1b[?1049h"
ALT_LEAVE = b"\x1b[?1049l"
# pezate status's refusal when the caller may not open the executor's
# admin socket (main.rs, the line after "pezate: ").
EXEC_REFUSED = (b"pezate: cannot connect to the executor: permission denied on "
                b"/run/pezate-exec/admin/admin.sock")
# pezate setup after the setup, as a person on a terminal: the language
# is chosen again and written to the person's own language file; when
# that cannot be done this line says why (setup.rs NOT_SAVED, English).
NOT_SAVED = re.compile(rb"^pezate: the display language was not saved: ([a-z_]+)$", re.M)
SETUP_NO_ARGS = b"pezate: setup takes no arguments"
# The launcher's fixed terminal reset that clears the screen (crate
# pezate-setup-root, TERMINAL_RESET and terminal_clear; the same bytes
# lib/setup_root_guest.sh looks for). When the terminal reports its
# size, the cursor is put on the last line and as many line feeds are
# written between the resets and the clear (RESET_RE), so that the
# screen's lines go to the scrollback.
RESET = (b"\x1b[?1049l\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07"
         b"\x1b[r\x1b[?6l\x1b[?7h\x1b[?25h\x1b[H\x1b[2J")
RESET_CLEAR = b"\x1b[H\x1b[2J"
RESET_RE = re.compile(re.escape(RESET[:-len(RESET_CLEAR)])
                      + rb"(?:\x1b\[[0-9]+;1H(?:\r?\n)*)?" + re.escape(RESET_CLEAR))
# The launcher's reset that keeps the screen, written after each
# ssh-keygen run of the approval key step (TERMINAL_RESTORE). It saves the
# cursor before it leaves the alternate screen, which restores the cursor.
RESTORE = (b"\x1b7\x1b[?1049l\x1b7\x1b[?6l\x1b[r\x1b8\x0f\x1b(B\x1b[0m\x1b]104\x07"
           b"\x1b]110\x07\x1b]111\x07\x1b[?7h\x1b[?25h")
# The launcher's last line after the AI part gave no proposal
# (pezate-setup-root, aistop.rs): the AI part's code (or ai_refused when
# it could not be checked) and the HTTP status's digits.
ROOT_AI_STOP = re.compile(rb"pezate-setup-root: setup stopped: the AI service gave no usable "
                          rb"proposal \(([a-z0-9_]+)\)\. ([^\r\n]*)")
# The reason the launcher gives for the AI part's refusal of the key
# (ai_unauthorized, HTTP 401 or 403; pezate-setup-root, aistop.rs
# reason), after ROOT_AI_STOP's code, with {status} for the status.
ROOT_UNAUTHORIZED = (b"The AI service refused the API key (HTTP {status}). The key may be "
                     b"incomplete, mistyped or revoked, or it may belong to another service. "
                     b"Nothing was written. Check the key, then start the setup again.")
# The launcher's line after every stop before the hand-off to the root
# writer (pezate-setup-root, last_lines.rs, NOTHING_SAVED_LINE).
NOTHING_SAVED = (b"pezate did not change anything in /etc/pezate during this setup, so there "
                 b"is nothing to remove or undo. Run pezate again to start over.")
# The line right after it (last_lines.rs, HAND_LINE; the same text from
# pezate-config-apply, from_setup.rs).
HAND = b"To configure pezate by hand instead, see pezate help."
# The line after it when the approval key made in this run stays
# (last_lines.rs, KEY_KEPT_LINE).
KEY_KEPT = (b"Your approval key stays in ~/.config/pezate; the next run checks it "
            b"and asks for its passphrase.")
# The launcher's pause before ssh-keygen makes a new key (approver.rs,
# KEY_READY_PROMPT): it drops typed-ahead input, then waits for a line.
# Answered with Enter alone, once it has been on the screen for the
# answer delay. Shown wrapped, its explanation a paragraph above the
# question (KEY_READY).
KEY_READY_PROMPT = fixed_texts.KEY_READY_PROMPT.encode("ascii")


def split_question(t):
    """<t> (bytes) cut before its last sentence, as the launcher shows a
    question that explains before it asks (crate pezate-i18n,
    split_question): (explanation, question), or None for one
    sentence."""
    body = t.rstrip(b" ")
    stop = "\u3002".encode()
    a, w = body.rfind(b". "), body.rfind(stop)
    if a < 0 and w < 0:
        return None
    if a > w:
        head_end, tail_start = a + 1, a + 2
    else:
        head_end = tail_start = w + len(stop)
    head, tail = t[:head_end], t[tail_start:].lstrip(b" ")
    if not head.strip() or not tail.strip():
        return None
    return head, tail


def question_pattern(t):
    """The pattern of the launcher's question <t> (bytes) on the screen:
    its explanation as a paragraph, an empty line, then the question
    alone, each wrapped (loose)."""
    parts = split_question(t)
    if parts is None:
        return loose(t)
    return re.compile(loose(parts[0]).pattern + rb" *\r?\n\r?\n *" + loose(parts[1]).pattern,
                      re.M)


KEY_READY = question_pattern(KEY_READY_PROMPT)
PASSWORD_PROMPT = re.compile(rb"[Pp]assword for [^\r\n]*: ?$")
NAMES = ("pezate", "sudo", "pezate-setup-root", "pezate-setup-lower", "pezate-setup-inspect",
         "pezate-setup-front", "pezate-setup-ai", "pezate-config-apply")
# The front's fixed texts (crate pezate-setup-front, texts.rs).
FRONT_TITLE = b"pezate setup"
# The menu of AI services, before the key (flow.rs choose_service).
SERVICE_HEADER = b"Which AI service do you use?"
SERVICE_LINES = [
    b"  1) OpenAI",
    b"  2) Anthropic (Claude)",
    b"  3) Another service with an OpenAI-compatible Chat Completions API",
]
SERVICE_PROMPT = b"Number: "
SERVICE_BAD = b"That number is not accepted: type 1, 2 or 3."
# After the model, whatever service was chosen.
CHANGE_LATER = (b"To change these later, edit [ai] in /etc/pezate/pezate.toml and "
                b"/etc/pezate/ai.d/api-key, then run sudo pezate-config-apply.")
KEY_PROMPT = (b"AI API key (shown as * while you type; press Enter alone to stop and "
              b"configure pezate by hand instead): ")
ENDPOINT_PROMPT = (b"AI endpoint (the https:// base URL of an OpenAI-compatible Chat "
                   b"Completions API): ")
MODEL_PROMPT = b"Model name: "
# The service and key questions in Japanese (crates/pezate-i18n/ja.txt,
# front.service_prompt and front.key_prompt) as UTF-8 escapes, so that
# the run that chooses 6 (Japanese) can answer them; the host-side tests
# keep them equal to the table.
SERVICE_PROMPT_JA = b"\xe7\x95\xaa\xe5\x8f\xb7: "
KEY_PROMPT_JA = (b"AI \xe3\x81\xae API \xe3\x82\xad\xe3\x83\xbc\xef\xbc\x88\xe5\x85"
                 b"\xa5\xe5\x8a\x9b\xe3\x81\x97\xe3\x81\x9f\xe6\x96\x87\xe5\xad\x97"
                 b"\xe3\x81\xaf * \xe3\x81\xa7\xe8\xa1\xa8\xe7\xa4\xba\xe3\x81\x97"
                 b"\xe3\x81\xbe\xe3\x81\x99\xe3\x80\x82Enter \xe3\x81\xa0\xe3\x81"
                 b"\x91\xe3\x82\x92\xe6\x8a\xbc\xe3\x81\x99\xe3\x81\xa8\xe6\xad\xa2"
                 b"\xe3\x82\x81\xe3\x81\xa6\xe3\x80\x81pezate \xe3\x82\x92\xe6\x89"
                 b"\x8b\xe3\x81\xa7\xe8\xa8\xad\xe5\xae\x9a\xe3\x81\x97\xe3\x81\xbe"
                 b"\xe3\x81\x99\xef\xbc\x89: ")
# The protection level, after the model (flow.rs protection_level): the
# choices numbered from 1, lowest level first, then the question; or one
# line on the level the current file declares, and no question.
LEVEL_PROMPT = re.compile(rb"Type the number of the level \[1-([0-9])\]: ")
LEVEL_HEADER = (b"Protection level of this server. pezate applies changes in this version only "
                b"on Protect-0 and Protect-1.")
LEVEL_NOT_AI = b"You choose it; the AI model does not, and it is not sent to the AI model."
# Each choice: its number and public name alone on a line, then what
# it is, indented by five, on the next (flow.rs protection_level).
LEVEL_CHOICE = re.compile(rb"^  ([0-9])\) (Protect-[0-3])\n     \S", re.M)
# What each level is (texts.rs LEVEL_PL0_WHAT to LEVEL_PL3_WHAT), then
# whether pezate applies changes at it (LEVEL_APPLIES,
# LEVEL_DOES_NOT_APPLY), under its choice line.
LEVEL_APPLIES = b"pezate applies changes here."
LEVEL_DOES_NOT_APPLY = (b"pezate does not apply changes here in this version: it collects "
                        b"advisories and reports only.")
LEVEL_WHAT = [
    (b"Protect-0", b"a test machine, where a problem affects nobody.", LEVEL_APPLIES),
    (b"Protect-1", b"your own machine, where a problem affects only you.", LEVEL_APPLIES),
    (b"Protect-2", b"other people depend on this server.", LEVEL_DOES_NOT_APPLY),
    (b"Protect-3", b"critical or regulated.", LEVEL_DOES_NOT_APPLY),
]
LEVEL_BAD = b"Type one of the numbers shown."
LEVEL_NOT_BTRFS = (b"/ is not btrfs: rollback would use the experimental diff backup (you are "
                   b"asked about it on the last screen).")
LEVEL_NO_SNAPPER = (b"snapper is not installed, so Protect-1 is not offered. To offer it: stop "
                    b"here (Ctrl-D), run sudo apt install snapper, then run pezate again.")
LEVEL_KEPT = re.compile(rb"^" + loose(b"Protection level: ").pattern + rb"(Protect-[0-3])"
                        + loose(b", as declared in /etc/pezate/pezate.toml; the setup keeps "
                                b"it.").pattern + rb"$", re.M)
LEVEL_INVALID = (b"The protection level in /etc/pezate/pezate.toml is not one of \"PL0\", "
                 b"\"PL1\", \"PL2\" or \"PL3\". Fix that line by hand, then run pezate again.")
CONSENT_PROMPT = (b"Send these facts? Press Enter or type y to send, n to stop, v to view the "
                  b"exact bytes sent [Y/n/v]: ")
NO_KEY_LINE = b"No key was given: the AI is not used and nothing was sent."
# The key is read with one "*" per character typed (term.rs
# read_masked); the stars stay on the prompt's line.
STARS = re.compile(rb"\**")
FACTS_INVALID = (b"The facts collected on this server did not pass pezate's checks; nothing "
                 b"was sent.")
FRONT_MANUAL = (b"To configure by hand, edit /etc/pezate/pezate.toml and run: "
                b"sudo pezate-config-apply")
CONSENT_HEADER = b"Before anything is sent, read what will be sent and where."
CONSENT_FACTS_HEADER = (b"These facts about this server are sent, and nothing else from it "
                        b"(label [key in the data]):")
CONSENT_ALSO_SENT = (b"Also sent: the model name and the language the AI is to write in. "
                     b"Your API key is sent to the destination host only, in the request "
                     b"header. The provider also sees the network address the request comes "
                     b"from, and the pezate version in the request header.")
CONSENT_SYSTEM_PROMPT = (b"The AI part adds only a fixed public instruction text to the "
                         b"request: the system prompt in the source of pezate-setup-ai "
                         b"(prompt.rs).")
CONSENT_TERMS = (b"The AI provider's terms and data policy apply to what is sent. You must "
                 b"have your own account with that provider and accept its terms yourself; "
                 b"pezate cannot accept them on your behalf.")
EXACT_HEADER = b"The exact bytes sent as the facts (one line):"
EXACT_END = b"(end of the exact bytes)"
NOT_SENT = b"Nothing was sent."
ASKING = b"Asking the AI model for one proposal; this can take a few minutes."
AI_CODE = re.compile(rb"^No proposal was received\. Code: (.*)$", re.M)
AI_REFUSED_SENTENCE = (b"The AI part stopped with this code (checked for form only). "
                       b"Nothing was changed.")
AI_FAILED = b"The AI part ended without an answer. Nothing was changed."
# After a proposal (texts.rs of the front).
PROPOSAL_INVALID = re.compile(rb"^" + loose(b"The proposal did not pass pezate's checks and "
                                             b"is not used. Nothing was changed. Code: ").pattern
                              + rb"(.*)$", re.M)
# The proposal screen: one note and the line right below it, then the
# AI's lines (each starts with AI_PREFIX), then for each change pezate's heading ("Change k of n:
# [MARK] <key>"), its values now and proposed, the AI's reason and the
# question.
AI_LINES_NOTE = fixed_texts.AI_LINES_NOTE.encode("ascii")
# The line always right below it (AI_NOT_CHECKED_NOTE).
AI_NOT_CHECKED_NOTE = fixed_texts.AI_NOT_CHECKED_NOTE.encode("ascii")
AI_PREFIX = b"AI> "
CHANGE_LINE = re.compile(rb"^Change ([0-9]+) of ([0-9]+): (.*)$", re.M)
CHANGE_VALUES = re.compile(rb"^Change ([0-9]+) of ([0-9]+): [^\n]*\n  now:      ([^\n]*)\n"
                           rb"  proposed: ([^\n]*)$", re.M)
MARK_LEGEND_FIRST = b"Some changes carry a mark; pezate asks about each of them on its own:"
SELECT_PROMPT = b"Apply this change? [Y/n]: "
# pezate's own change, added after the AI's unless the configuration
# holds allow.packages_all_security = true already, the AI proposed the
# same key, or there is no room left (flow.rs, own_all_security): its
# heading "Change <n> of <n>: [WIDEN] allow.packages_all_security", its
# values and note, pezate's lines (none starts with AI_PREFIX) and its
# own question. The question's words may change and are translated, so
# it is known by what does not change: that heading (the mark and the
# key are never translated) and the first line after it that ends in
# "[Y/n]:" (French puts a space before the colon). The same key proposed
# by the AI has its reason, lines that start with AI_PREFIX, between
# the heading and SELECT_PROMPT, so it is not this question.
ALL_SECURITY_KEY = b"allow.packages_all_security"
ALL_SECURITY_ASK = re.compile(rb"^[^\r\n]*: \[WIDEN\] " + re.escape(ALL_SECURITY_KEY)
                              + rb"\r?\n(?:(?!" + re.escape(AI_PREFIX) + rb")[^\r\n]*\r?\n)"
                              + rb"{0,32}?(?!" + re.escape(AI_PREFIX) + rb")[^\r\n]*"
                              + rb"\[Y/n\] ?:", re.M)
RESULT_HEADER = b"The change handed to the root screen (from the current configuration):"
HANDOFF = (b"Handing over to the root screen. It shows the change again and asks you before "
           b"anything is written.")
# The root screen (pezate-config-apply, from_setup.rs).
ROOT_SCREEN = b"pezate setup: review the change to /etc/pezate/pezate.toml."
ROOT_KEY_LINE = b"AI key: will be placed (not shown)"
ROOT_LEVEL_PROMPT = b"Approve this protection level? [Y/n]: "
ROOT_MARK_PROMPT = b"Approve this marked change? [Y/n]: "
# On a full-screen terminal the setup's last screen is drawn by the
# draw-only role (crate pezate-setup-draw, review.rs: TITLE, READ_ON,
# CHOOSE, DO_NOT_WRITE, CONTINUE); then root prints its last check
# (crate pezate-config-apply, from_setup/review.rs: FINAL_HEADING, the
# four lines, LIST_HEADING and each line with [n/m]) and asks once
# (FINAL_PROMPT), paged with MORE_LINE when it does not fit. When a role
# handed over is not used, one line says so (DRAW_FALLBACK_LINE).
DRAW_TITLE = b"Review and save"
DRAW_READ_ON = b"Down, PgDn or Space: read to the end."
DRAW_CHOOSE = b"Left/Right or Tab: choose. Enter: take it. Esc: stop without writing."
DRAW_DO_NOT_WRITE = b"Do not write"
DRAW_CONTINUE = b"Continue to the final check"
FINAL_HEADING = b"== Final check (printed by pezate's root part) =="
FINAL_FACTS = [b"Approval key:     ", b"AI destination:   ", b"Protection level: ",
               b"Files to write:   "]
FINAL_LIST = re.compile(rb"^Changes that need your approval: ([0-9]+)$", re.M)
FINAL_ITEM = re.compile(rb"^\[([0-9]+)/([0-9]+)\] ", re.M)
FINAL_PROMPT = b"Write all of this? Type y to write; Enter alone writes nothing [y/N]: "
FINAL_MORE = re.compile(rb"-- [0-9]+ of [0-9]+ lines\. Enter: next lines \(this does not write "
                        rb"anything\) --")
DRAW_FALLBACK = b"The full-screen view did not start. The setup continues here as text."
ROOT_WHOLE_PROMPT = (b"Write this configuration, make the system changes above and restart "
                     b"the executor? [Y/n]: ")
ROOT_WHOLE_PROMPT_OLD = (b"Write this configuration to /etc/pezate/pezate.toml and apply it? "
                         b"Type y to write [y/N]: ")
# The whole question, either text; the root screen wraps its sentences
# at the terminal's width (at most 72 columns) since the screens' layout
# of 0.5.1.
ROOT_WHOLE_ASK = re.compile(loose(ROOT_WHOLE_PROMPT).pattern + b"|"
                            + loose(ROOT_WHOLE_PROMPT_OLD).pattern)
ROOT_DECLINED = b"Nothing was written."
# The executor's restart (pezate-config-apply, setup_restart.rs): its
# marked line, asked with ROOT_MARK_PROMPT, and its question (the
# numbered line, its note, the question); the line after a restart that
# succeeded, and the last line when it failed. An empty line comes
# before the question since the screens' layout of 0.5.1.
ROOT_RESTART_LINE = b"+ restart pezated-exec.service [RESTART]"
ROOT_RESTART_ASK = re.compile(rb"\[[0-9]+/[0-9]+\] " + re.escape(ROOT_RESTART_LINE)
                              + rb"\r?\n(?:    [^\r\n]*\r?\n)*(?:\r?\n)?"
                              + re.escape(ROOT_MARK_PROMPT))
ROOT_RESTARTED = b"restarted pezated-exec.service"
ROOT_RESTART_FAILED = (b"pezate setup wrote the configuration, but pezated-exec did not start "
                       b"again. See: journalctl -u pezated-exec.service. When it is fixed: sudo "
                       b"systemctl restart pezated-exec.service")
# The last screen: the setup is complete, or (this run added the person
# to pezate-admin) log in again; then, in both, the first download.
ROOT_FINAL_NEXT = b"pezate setup is complete."
ROOT_FINAL_GROUP = (b"pezate setup is complete. Log in again for the group pezate-admin to "
                    b"take effect.")
ROOT_FINAL_GROUP_HOUR = (b"pezate now downloads vulnerability information for the first time. "
                         b"This usually takes 2 to 3 hours (about 2.5 hours in our tests); "
                         b"most of this time is spent downloading data, and pezate asks the AI "
                         b"only when there is something to plan from. To see the progress, run "
                         b"pezate status.")
# The first line of the last screen before the setup restarted the
# executor.
ROOT_FINAL_OLD = (b"pezate setup is complete: /etc/pezate/pezate.toml is written and its "
                  b"polkit rules are applied.")
WROTE = re.compile(rb"^wrote (/[^ \n]*)", re.M)
# The heading of the approval key step, right after the clear, then an
# empty line and the step's first line.
KEY_STEP_TITLE = b"== Approval key =="
KEY_STEP_HEADING = b"pezate setup: approval key step"
# The approval key step (crate pezate-setup-root, approver.rs; the
# getting-started guide, "Your approval key and the group"). Matched
# anywhere in the transcript: the launcher may print them right after
# its terminal reset.
KEY_LINES = (
    ("key-create-line", b"pezate setup: creating your approval key with ssh-keygen as you "
                        b"(not as root), in ~/.config/pezate/approval_ed25519."),
    ("key-passphrase-line", b"Choose a passphrase for this key. You type it at every "
                            b"approval, and pezate refuses an empty one."),
    ("key-recheck-line", b"pezate setup: the key was made. To check it, ssh-keygen -y asks "
                         b"you for the same passphrase once more."),
    ("key-check-line", b"pezate setup: checking your approval key "
                       b"~/.config/pezate/approval_ed25519 with ssh-keygen -y as you"),
    ("key-no-ssh-keygen-line", b"pezate-setup-root: /usr/bin/ssh-keygen is missing, is not a "
                               b"regular file of root that only root may change, or is not "
                               b"executable, so the approval key cannot be made or checked; "
                               b"nothing was written."),
    ("key-unusable-line", b"pezate-setup-root: ~/.config/pezate/approval_ed25519 and "
                          b"approval_ed25519.pub must be two regular files, or both absent; "
                          b"nothing was written."),
    ("key-mismatch-line", b"pezate-setup-root: ~/.config/pezate/approval_ed25519.pub is not "
                          b"the public key of ~/.config/pezate/approval_ed25519;"),
    ("key-failed-line", b"pezate-setup-root: ssh-keygen did not finish; no approval key was "
                        b"registered and nothing was written."),
    ("key-replaced-line", b"pezate-setup-root: ~/.config/pezate/approval_ed25519 was "
                          b"replaced by another file while the setup was checking it; it was "
                          b"not used and nothing was written."),
    # A key without a passphrase (approver.rs, KEY_NO_PASSPHRASE_STOP_LINE,
    # KEY_EXISTING_NO_PASSPHRASE_LINE, KEY_NOT_DELETED_LINE, KEY_KIND_LINE,
    # KEY_OPEN_LINE).
    ("key-no-passphrase-stop-line", b"pezate setup: the key you just made still has no "
                                    b"passphrase after 3 tries, so nothing was written."),
    ("key-existing-no-passphrase-line", b"pezate setup: your approval key "
                                        b"~/.config/pezate/approval_ed25519 has no passphrase, "
                                        b"and pezate does not use an approval key without one. "
                                        b"Add a passphrase with: ssh-keygen -p -f "
                                        b"~/.config/pezate/approval_ed25519"),
    ("key-not-deleted-line", b"pezate-setup-root: ~/.config/pezate/approval_ed25519 has no "
                             b"passphrase and could not be deleted;"),
    ("key-kind-line", b"pezate setup: your approval key ~/.config/pezate/approval_ed25519.pub "
                      b"is a security key (sk-ssh-ed25519), and pezate does not use a security "
                      b"key as the approval key in this version; nothing was written."),
    ("key-open-line", b"pezate-setup-root: ~/.config/pezate/approval_ed25519 has a permission "
                      b"bit for your group or for others; nothing was written."),
    # The root screen (crate pezate-config-apply, approver.rs).
    ("by-hand-line", b"No approval key was registered and nobody was added to pezate-admin:"),
    # The second note under [APPROVER] (APPROVER_FINGERPRINT_NOTE).
    ("approver-fp-note", b"The fingerprint shown is that of the public key ssh-keygen printed "
                         b"from your private key (ssh-keygen -y), not one pezate read from "
                         b"anywhere else; when the key was just made, it should be the "
                         b"fingerprint ssh-keygen printed then: if it is not, type n."),
    # The third note under [APPROVER] (APPROVER_PASSPHRASE_NOTE).
    ("approver-passphrase-note", b"The key has a passphrase (ssh-keygen checked it as you; "
                                 b"pezate does not read it). You type it at every approval."),
)
# After a new key with an empty passphrase was deleted (approver.rs,
# key_retry_line): the try that comes next, of KEY_TRIES.
# Wrapped at the terminal's width like the step's other lines: any
# space may be a line break and the next line's indentation.
KEY_RETRY = re.compile((rb"pezate setup: the key you just made has no passphrase, and pezate "
                        rb"does not accept an approval key without one, so the key was deleted\. "
                        rb"ssh-keygen asks again now \(try ([0-9]+) of ([0-9]+)\): type a "
                        rb"passphrase that is not empty\.").replace(b" ", rb"(?: |\r?\n *)"))
# On the root screen each asked line has its number first ("[5/6] ").
APPROVER_LINE = re.compile(rb"^(?:\[[0-9]+/[0-9]+\] )?\+ signers\.d/([^ \r\n]+) ([^ \r\n]+) "
                           rb"(SHA256:[A-Za-z0-9+/=]+) \[APPROVER\]$", re.M)
GROUP_LINE = re.compile(rb"^(?:\[[0-9]+/[0-9]+\] )?\+ pezate-admin ([^ \r\n]+) \[GROUP\]$",
                        re.M)
# Sentences of the root screen, wrapped there: any space may be a line
# break and the next line's indentation.
APPROVER_ALREADY = re.compile((rb"Approval key: (SHA256:[A-Za-z0-9+/=]+) is already registered "
                               rb"as /etc/pezate/signers\.d/([^;\r\n]+); not written again\.")
                              .replace(b" ", rb"(?: |\r?\n *)"))
GROUP_ALREADY = re.compile(rb"Group: ([^\x20\r\n]+) is already in pezate-admin; not changed\."
                           .replace(b" ", rb"(?: |\r?\n *)"))
REGISTERED = re.compile(rb"Approval key registered: ([^ \r\n]+) (SHA256:[A-Za-z0-9+/=]+) in "
                        rb"/etc/pezate/signers\.d/([^ \r\n]+?)\. ")
GROUP_ADDED = re.compile(rb"([^ \r\n]+) was added to the group pezate-admin\.")
# ssh-keygen's questions for a passphrase (ssh-keygen(1)): a new key asks
# twice, -y on a key with a passphrase once. Only the shape is relied on.
PASSPHRASE_PROMPT = re.compile(rb"Enter [^\r\n]*passphrase[^\r\n]*: ?$")
PASSPHRASE_MAX = 10
# ssh-keygen's first question for a new key's passphrase.
NEW_KEY_ASK = b"empty for no passphrase"
FACT_LABELS = (
    ("schema", "Format of the facts"),
    ("os", "Operating system release (ID, VERSION_ID, VERSION_CODENAME)"),
    ("package_manager", "Package managers present"),
    ("packages", "Installed packages, name and version"),
    ("units", "Enabled systemd unit names"),
    ("listening", "Listening ports, tcp or udp and number, no address"),
    ("snapper_configs", "Snapper configuration names"),
    ("root_fs", "Type of the / file system, btrfs subvolume kind"),
    ("fstab", "Whether fstab mounts /, and its type"),
    ("swap", "Kind of swap in use"),
    ("tools", "Tools present"),
    ("dropped", "Values left out by the character rules (counts)"),
    ("refused", "Unit names pezate refuses (count)"),
    ("over_limit", "Entries left out over the limits (counts)"),
    ("unread_entries", "Directory entries not read (counts)"),
    ("unread", "Sources not read"),
)
NET_TABLES = ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")
EXTRA_FD = 7


def clean(s):
    """A value as a marker word: anything outside the set becomes _."""
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    return re.sub(r"[^A-Za-z0-9._,:/=+@-]", "_", s)


def fact_values(doc):
    """The value the front shows for each key of pezate-setup-facts/1
    (crate pezate-setup-front, facts.rs), in FACT_LABELS order, from the
    parsed exact bytes. Every value is printable ASCII already, so the
    front's escaping changes nothing."""
    def word(v):
        return "(none)" if v is None else v

    def yes(b):
        return "yes" if b else "no"

    def names(v):
        return "(none)" if not v else ", ".join(v)

    os_, pm, rf, fs = doc["os"], doc["package_manager"], doc["root_fs"], doc["fstab"]
    t, dr, ol, ue = doc["tools"], doc["dropped"], doc["over_limit"], doc["unread_entries"]
    return [
        doc["schema"],
        "id=%s version_id=%s version_codename=%s" % (
            word(os_["id"]), word(os_["version_id"]), word(os_["version_codename"])),
        "apt=%s dnf=%s" % (yes(pm["apt"]), yes(pm["dnf"])),
        "%d entries" % len(doc["packages"]),
        "%d names" % len(doc["units"]),
        "%d entries" % len(doc["listening"]),
        "%d names: %s" % (len(doc["snapper_configs"]), names(doc["snapper_configs"])),
        "type=%s subvolume=%s" % (word(rf["type"]), word(rf["subvolume"])),
        "root_entry=%s root_type=%s" % (yes(fs["root_entry"]), word(fs["root_type"])),
        word(doc["swap"]),
        "btrfs=%s needrestart=%s packagekitd=%s polkitd=%s snapper=%s ssh_keygen=%s" % (
            yes(t["btrfs"]), yes(t["needrestart"]), yes(t["packagekitd"]),
            yes(t["polkitd"]), yes(t["snapper"]), yes(t["ssh_keygen"])),
        "os=%d packages=%d units=%d listening=%d snapper_configs=%d" % (
            dr["os"], dr["packages"], dr["units"], dr["listening"], dr["snapper_configs"]),
        "units=%d" % doc["refused"]["units"],
        "packages=%d units=%d listening=%d snapper_configs=%d" % (
            ol["packages"], ol["units"], ol["listening"], ol["snapper_configs"]),
        "units=%d snapper_configs=%d" % (ue["units"], ue["snapper_configs"]),
        names(doc["unread"]),
    ]


def key_stars(text):
    """The stars right after the last key question (English or
    Japanese), up to the end of its line; -1 when there is no question or
    the line holds anything else."""
    ends = [x.end() for p in (KEY_PROMPT, KEY_PROMPT_JA) for x in loose(p).finditer(text)]
    at = max(ends) if ends else -1
    if at < 0:
        return -1
    end = text.find(b"\n", at)
    line = text[at:] if end < 0 else text[at:end]
    return len(line) if STARS.fullmatch(line) else -1


def front_marks(run, text, lines):
    """The markers of the front's screen: its questions, the consent
    screen, the exact bytes and how it ended."""
    import json
    m = []
    if FRONT_TITLE in lines:
        m.append(run + ":front-title")
    for word, prompt in (("service", SERVICE_PROMPT), ("key", KEY_PROMPT),
                         ("endpoint", ENDPOINT_PROMPT), ("model", MODEL_PROMPT),
                         ("consent", CONSENT_PROMPT)):
        m.append("%s:%s-prompts=%d" % (run, word, len(loose(prompt).findall(text))))
    if SERVICE_HEADER in lines and all(x in lines for x in SERVICE_LINES):
        m.append(run + ":service-menu")
    m.append("%s:service-bad-lines=%d" % (run, lines.count(SERVICE_BAD)))
    m.append("%s:key-stars=%d" % (run, key_stars(text)))
    k = loose(KEY_PROMPT).search(text)
    service, key = text.find(SERVICE_PROMPT), k.start() if k else -1
    if 0 <= service < key:
        m.append(run + ":service-before-key")
    if shown(text, CHANGE_LATER):
        m.append(run + ":change-later-line")
    m.extend(level_marks(run, text, lines))
    for word, line in (("no-key-line", NO_KEY_LINE), ("front-manual-line", FRONT_MANUAL),
                       ("facts-invalid-line", FACTS_INVALID),
                       ("not-sent-line", NOT_SENT), ("asking-line", ASKING),
                       ("ai-refused-sentence", AI_REFUSED_SENTENCE),
                       ("ai-failed-line", AI_FAILED)):
        if shown(text, line):
            m.append("%s:%s" % (run, word))
    c = AI_CODE.search(text)
    if c:
        m.append("%s:ai-code=%s" % (run, clean(c.group(1))))
    m.extend(proposal_marks(run, text, lines))
    if not shown(text, CONSENT_HEADER):
        return m
    m.append(run + ":consent-screen")
    for word, label in (("endpoint", b"Endpoint: "), ("host", b"Destination host: "),
                        ("model", b"Model: ")):
        v = [x[len(label):] for x in lines if x.startswith(label)]
        if v:
            m.append("%s:consent-%s=%s" % (run, word, clean(v[0])))
    for word, line in (("facts-header", CONSENT_FACTS_HEADER), ("also-sent", CONSENT_ALSO_SENT),
                       ("system-prompt", CONSENT_SYSTEM_PROMPT), ("terms", CONSENT_TERMS)):
        if shown(text, line):
            m.append("%s:consent-%s" % (run, word))
    # Each fact line, with the lines it was wrapped onto (indented
    # deeper) joined back by one space.
    facts = []
    for x in lines:
        if (facts and x.startswith(b"    ") and facts[-1].startswith(b"  ")
                and not facts[-1].startswith(b"   ")):
            facts[-1] += b" " + x.strip()
        else:
            facts.append(x)
    seen = []
    for key, label in FACT_LABELS:
        head = ("  %s [%s]: " % (label, key)).encode()
        v = [x[len(head):] for x in facts if x.startswith(head)]
        seen.append(v[0].decode("ascii", "replace") if v else None)
    m.append("%s:consent-fact-lines=%d" % (run, sum(v is not None for v in seen)))
    if EXACT_HEADER in lines:
        i = lines.index(EXACT_HEADER)
        if i + 2 < len(lines) and lines[i + 2].endswith(EXACT_END):
            exact = lines[i + 1]
            m.append(run + ":exact-bytes-shown")
            try:
                doc = json.loads(exact.decode("ascii"))
                # The top level's keys in the order of the bytes.
                keys = [k for k, _ in json.loads(exact.decode("ascii"),
                                                 object_pairs_hook=lambda p: p)]
            except (ValueError, UnicodeDecodeError, TypeError):
                doc = None
            if not isinstance(doc, dict):
                m.append(run + ":exact-bytes-not-json")
            else:
                m.append("%s:exact-bytes-schema=%s" % (run, clean(str(doc.get("schema")))))
                if keys == [k for k, _ in FACT_LABELS]:
                    m.append(run + ":exact-bytes-keys=as-consent")
                else:
                    m.append(run + ":exact-bytes-keys=other")
                try:
                    want = fact_values(doc)
                except (KeyError, TypeError):
                    want = None
                if want is not None and want == seen:
                    m.append(run + ":consent-matches-exact")
                else:
                    m.append(run + ":consent-differs-from-exact")
    return m


def level_marks(run, text, lines):
    """The markers of the protection level's question: how often it was
    asked and its range, the choices shown, its fixed lines, where it
    came (after the model question, before the consent screen), or the
    line on a declared level kept."""
    m = []
    asked = list(LEVEL_PROMPT.finditer(text))
    m.append("%s:level-prompts=%d" % (run, len(asked)))
    if asked:
        m.append("%s:level-range=1-%s" % (run, asked[0].group(1).decode()))
        first = asked[0].start()
        model = text.find(MODEL_PROMPT)
        if 0 <= model < first:
            m.append(run + ":level-after-model")
        consent = text.find(CONSENT_HEADER)
        if consent > first:
            m.append(run + ":level-before-consent")
    seen = []
    for n, name in LEVEL_CHOICE.findall(text):
        c = "%s:%s" % (n.decode(), name.decode())
        if c not in seen:
            seen.append(c)
    for c in seen:
        m.append("%s:level-choice=%s" % (run, c))
    for name, what, applies in LEVEL_WHAT:
        under = re.compile(rb"^  [0-9]\) " + re.escape(name) + rb"\n     "
                           + loose(what + b" " + applies).pattern + rb" *$", re.M)
        if under.search(text):
            m.append("%s:level-what=%s" % (run, name.decode()))
    m.append("%s:level-bad-lines=%d" % (run, lines.count(LEVEL_BAD)))
    for word, line in (("level-header", LEVEL_HEADER), ("level-not-ai-line", LEVEL_NOT_AI),
                       ("level-invalid-line", LEVEL_INVALID)):
        if shown(text, line):
            m.append("%s:%s" % (run, word))
    # Indented under the first choice.
    if shown(text, LEVEL_NOT_BTRFS):
        m.append(run + ":level-not-btrfs-line")
    if shown(text, LEVEL_NO_SNAPPER):
        m.append(run + ":level-no-snapper-line")
    for name in LEVEL_KEPT.findall(text):
        m.append("%s:level-kept=%s" % (run, name.decode()))
    return m


def proposal_marks(run, text, lines):
    """The markers of what follows a proposal: the front's screen of the
    changes and the root screen."""
    m = []
    c = PROPOSAL_INVALID.search(text)
    if c:
        m.append("%s:proposal-invalid=%s" % (run, clean(c.group(1))))
    for word, line in (("proposal-note", AI_LINES_NOTE),
                       ("proposal-not-checked", AI_NOT_CHECKED_NOTE),
                       ("result-header", RESULT_HEADER),
                       ("handoff-line", HANDOFF)):
        if shown(text, line):
            m.append("%s:%s" % (run, word))
    # The two lines of the note together, the second right below the
    # first (each maybe wrapped).
    pair = re.compile(loose(AI_LINES_NOTE, whole=True).pattern + rb"\n"
                      + loose(AI_NOT_CHECKED_NOTE, whole=True).pattern[1:], re.M)
    if pair.search(text):
        m.append(run + ":proposal-note-pair")
    for word, line in (("root-screen", ROOT_SCREEN),
                       ("root-key-line", ROOT_KEY_LINE), ("root-declined-line", ROOT_DECLINED),
                       ("root-final-next", ROOT_FINAL_NEXT),
                       ("root-final-group", ROOT_FINAL_GROUP),
                       ("root-final-old", ROOT_FINAL_OLD),
                       ("root-restarted-line", ROOT_RESTARTED),
                       ("root-restart-failed-line", ROOT_RESTART_FAILED)):
        # The root screen's first line comes right after the launcher's
        # terminal reset, on the same line.
        if any(x.endswith(line) for x in lines):
            m.append("%s:%s" % (run, word))
            if word in ("root-final-next", "root-final-group", "root-final-old"):
                m.append(run + ":root-final-screen")
    if ROOT_FINAL_GROUP in lines and ROOT_FINAL_GROUP_HOUR in lines:
        if lines.index(ROOT_FINAL_GROUP_HOUR) == lines.index(ROOT_FINAL_GROUP) + 1:
            m.append(run + ":root-final-group-hour")
    if not (shown(text, AI_LINES_NOTE) or any(x.endswith(ROOT_SCREEN) for x in lines)):
        return m
    m.append("%s:ai-blocks=%d" % (run, ai_blocks(lines)))
    if shown(text, MARK_LEGEND_FIRST):
        m.append(run + ":mark-legend")
    for k, n, line in CHANGE_LINE.findall(text):
        m.append("%s:change=%s/%s:%s" % (run, k.decode(), n.decode(), clean(line)))
    for k, n, now, proposed in CHANGE_VALUES.findall(text):
        m.append("%s:change-now=%s/%s:%s" % (run, k.decode(), n.decode(), clean(now)))
        m.append("%s:change-proposed=%s/%s:%s" % (run, k.decode(), n.decode(), clean(proposed)))
    for word, prompt in (("select", SELECT_PROMPT), ("all-security", all_security_count),
                         ("root-level", ROOT_LEVEL_PROMPT), ("root-mark", root_mark_count),
                         ("root-restart", ROOT_RESTART_ASK), ("root-whole", ROOT_WHOLE_ASK)):
        m.append("%s:%s-prompts=%d" % (run, word, asked_count(text, prompt)))
    if ROOT_RESTART_ASK.search(text):
        m.append(run + ":root-restart-line")
    for path in WROTE.findall(text):
        m.append("%s:wrote=%s" % (run, clean(path)))
    return m


def ai_blocks(lines):
    """How many runs of lines that start with AI_PREFIX there are: the
    summary, and the reason of each change shown."""
    n, inside = 0, False
    for x in lines:
        ai = x.startswith(AI_PREFIX)
        if ai and not inside:
            n += 1
        inside = ai
    return n


def key_marks(run, text):
    """The markers of the approval key step and of the root screen's
    approval key and group lines."""
    m = []
    # The step's own lines are wrapped at the terminal's width; the
    # reasons it stops with (its last lines) are not.
    for word, line in KEY_LINES:
        if loose(line).search(text):
            m.append("%s:%s" % (run, word))
    asked = re.findall(rb"Enter [^\r\n]*?passphrase[^\r\n]*?: ", text)
    new = sum(1 for x in asked if b"empty for no passphrase" in x)
    again = sum(1 for x in asked if b"again" in x)
    m.append("%s:key-ready-prompts=%d" % (run, len(KEY_READY.findall(text))))
    m.append("%s:passphrase-prompts=%d" % (run, len(asked)))
    m.append("%s:passphrase-new-prompts=%d" % (run, new))
    m.append("%s:passphrase-again-prompts=%d" % (run, again))
    m.append("%s:passphrase-other-prompts=%d" % (run, len(asked) - new - again))
    retries = KEY_RETRY.findall(text)
    m.append("%s:key-retry-lines=%d" % (run, len(retries)))
    for k, n in retries:
        m.append("%s:key-retry=%s/%s" % (run, k.decode(), n.decode()))
    for f, name, fp in APPROVER_LINE.findall(text):
        m.append("%s:root-approver=%s:%s" % (run, clean(f), clean(name)))
        m.append("%s:root-approver-fp=%s" % (run, clean(fp)))
    for name in GROUP_LINE.findall(text):
        m.append("%s:root-group=%s" % (run, clean(name)))
    for fp, f in APPROVER_ALREADY.findall(text):
        m.append("%s:approver-already=%s" % (run, clean(f)))
        m.append("%s:approver-already-fp=%s" % (run, clean(fp)))
    for name in GROUP_ALREADY.findall(text):
        m.append("%s:group-already=%s" % (run, clean(name)))
    for name, fp, f in REGISTERED.findall(text):
        m.append("%s:registered=%s:%s" % (run, clean(f), clean(name)))
        m.append("%s:registered-fp=%s" % (run, clean(fp)))
    for name in GROUP_ADDED.findall(text):
        m.append("%s:group-added=%s" % (run, clean(name)))
    return m


def marks(run, out, rc, answers_sent, passwords_sent, seen, fd7, sudo_new, tio_before, tio_after,
          key=None, echo_at_key=None, inet=None, screen=None, more=None, final_tio=None,
          prompt_tr=None, draw_tr=None):
    """The markers of one run, from what was recorded. out: the terminal's
    bytes (and the stdout file); rc: an int, "timeout" or "signal-<n>";
    seen: program names in the tree; fd7: {name: True/False} for the
    first process of each name; sudo_new: the new bytes of the sudo log;
    key: the API key typed (bytes, never a marker), echo_at_key: "on" or
    "off" when it was typed; inet: internet sockets of setup parts seen."""
    m = ["%s:rc=%s" % (run, rc)]
    text = out.replace(b"\r", b"")
    lines = text.split(b"\n")
    m.append("%s:language-prompts=%d" % (run, out.count(LANG_PROMPT)))
    m.append("%s:answers-sent=%d" % (run, answers_sent))
    m.append("%s:password-prompts=%d" % (run, passwords_sent))
    if HEADING in text:
        m.append(run + ":language-menu")
    else:
        m.append(run + ":no-language-menu")
    # Three paragraphs, each wrapped at the terminal's width, and the
    # command on its own line.
    if notice_shown(text):
        m.append(run + ":notice")
        # The notice comes before sudo's question.
        first_pw = text.find(b"assword for ")
        if first_pw >= 0 and loose(NOTICE[2]).search(text).start() < first_pw:
            m.append(run + ":notice-before-password")
    elif not any(loose(n).search(text) for n in NOTICE):
        m.append(run + ":notice-absent")
    else:
        m.append(run + ":notice-partial")
    for word, line in (("english-only-line", ENGLISH_ONLY),
                       ("not-a-terminal-line", NOT_A_TERMINAL),
                       ("no-command-line", NO_COMMAND),
                       ("setup-no-args-line", SETUP_NO_ARGS)):
        if line in lines:
            m.append("%s:%s" % (run, word))
    if FDS_INHERITED in lines:
        m.append(run + ":fds-inherited-line")
    for n, path, what in ACCOUNT_LINE.findall(text):
        m.append("%s:account-line=%s:%s:%s" % (
            run, path.decode()[5:], n.decode(),
            "malformed" if what.startswith(b"does not") else "duplicate"))
    if any(x.endswith(ALREADY_DONE) for x in lines):
        m.append(run + ":already-done-line")
    if any(x.startswith(b"usage:") for x in lines):
        m.append(run + ":usage-line")
    m.append("%s:dash-no-size-lines=%d" % (run, lines.count(DASH_NO_SIZE)))
    if DASH_KEYS in out:
        m.append(run + ":dash-keys-line")
    enter = out.find(ALT_ENTER)
    if enter >= 0:
        m.append(run + ":alt-screen-entered")
        if out.find(ALT_LEAVE, enter) >= 0:
            m.append(run + ":alt-screen-left")
    if any(x.startswith(EXEC_REFUSED) for x in lines):
        m.append(run + ":exec-refused-line")
    for code in NOT_SAVED.findall(text):
        m.append("%s:not-saved-line=%s" % (run, clean(code)))
    e = re.search(rb"pezate: the setup did not start: ([a-z_]+);", text)
    m.append("%s:entry-code=%s" % (run, clean(e.group(1)) if e else "none"))
    r = re.search(rb"pezate-setup-root: refused: ([a-z_]+)", text)
    m.append("%s:root-code=%s" % (run, clean(r.group(1)) if r else "none"))
    if any(x.endswith(MANUAL) and (x == MANUAL or x.endswith(RESET_CLEAR + MANUAL))
           for x in lines):
        m.append(run + ":manual-line")
    if RESET_RE.search(out):
        m.append(run + ":terminal-reset")
        if re.search(RESET_RE.pattern + re.escape(MANUAL), text):
            m.append(run + ":reset-before-manual")
    if RESTORE in out:
        m.append(run + ":terminal-restore")
    # The approval key step starts on a cleared screen with its heading
    # (approver.rs key_step_heading), an empty line and its first line
    # (KEY_STEP_HEADING).
    if re.search(RESET_RE.pattern + re.escape(KEY_STEP_TITLE) + rb"\r?\n\r?\n"
                 + re.escape(KEY_STEP_HEADING) + rb"\r?\n", out):
        m.append(run + ":key-step-cleared")
    if NOTHING_SAVED in lines:
        m.append(run + ":nothing-saved-line")
    if HAND in lines:
        m.append(run + ":hand-line")
    if KEY_KEPT in lines:
        m.append(run + ":key-kept-line")
    for n in NAMES:
        if n in seen:
            m.append("%s:seen:%s" % (run, n))
    for n, has in sorted(fd7.items()):
        m.append("%s:fd7:%s=%s" % (run, n, "present" if has else "absent"))
    launcher = "pezate-setup-root" in seen or b"pezate-setup-root:" in text
    m.append(run + (":launcher-ran" if launcher else ":launcher-not-run"))
    sudo_lines = [x for x in sudo_new.replace(b"\r", b"").split(b"\n") if x.strip()]
    m.append("%s:sudo-log-lines=%d" % (run, len(sudo_lines)))
    for x in sudo_lines:
        c = re.search(rb"COMMAND=(.*)$", x)
        if c:
            m.append("%s:sudo-command=%s" % (run, clean(c.group(1).strip())))
        if b"incorrect password" in x or b"authentication failure" in x:
            m.append(run + ":sudo-auth-failure")
    if "sudo" in seen or sudo_lines:
        m.append(run + ":sudo-ran")
    else:
        m.append(run + ":no-sudo")
    if tio_before is not None and tio_after is not None:
        m.append("%s:termios=%s" % (run, "same" if tio_before == tio_after else "differs"))
        m.append("%s:echo-after=%s" % (run, "on" if tio_after[3] & termios.ECHO else "off"))
    ai_st = ROOT_AI_STOP.search(text)
    st = re.search(rb"pezate-setup-root: setup stopped: ([a-z0-9_]+)", text)
    if ai_st:
        m.append(run + ":root-stop=ai_refused")
        m.append("%s:root-ai-code=%s" % (run, clean(ai_st.group(1))))
        http = re.search(rb"HTTP ([0-9]{3})", ai_st.group(2))
        m.append("%s:root-ai-http=%s" % (run, http.group(1).decode() if http else "none"))
        for status in (b"401", b"403"):
            if loose(ROOT_UNAUTHORIZED.replace(b"{status}", status)).search(text):
                m.append("%s:root-unauthorized-line=%s" % (run, status.decode()))
    else:
        m.append("%s:root-stop=%s" % (run, clean(st.group(1)) if st else "none"))
    m.extend(front_marks(run, text, lines))
    m.extend(final_marks(run, text, lines, screen, more, prompt_tr, draw_tr))
    for name, on in (final_tio or {}).items():
        m.append("%s:final-tio:%s=%s" % (run, name, "on" if on else "off"))
    m.extend(key_marks(run, text))
    if key:
        m.append(run + (":key-shown" if key in out else ":key-not-shown"))
        m.append(run + (":key-stars-match" if key_stars(text) == len(key)
                        else ":key-stars-mismatch"))
    if echo_at_key is not None:
        m.append("%s:echo-at-key=%s" % (run, echo_at_key))
    if inet is not None:
        m.append("%s:inet-sockets=%d" % (run, inet))
    return m


def tree(top):
    """top and every process below it (by the parent in /proc/<pid>/stat)."""
    kids = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % d, "rb") as f:
                s = f.read()
        except OSError:
            continue
        f = s[s.rfind(b")") + 2:].split()
        if len(f) > 1:
            kids.setdefault(int(f[1]), []).append(int(d))
    out, todo, done = [], [top], set()
    while todo:
        p = todo.pop()
        if p in done:
            continue
        done.add(p)
        out.append(p)
        todo.extend(kids.get(p, []))
    return out


class Watch:
    """The program names seen in the tree, and descriptor 7 of the first
    process of each name."""

    def __init__(self):
        self.seen = set()
        self.fd7 = {}
        self.pids = set()
        # Socket inodes of setup parts already looked up, and those that
        # were internet sockets.
        self.sockets = set()
        self.inet = set()

    def sockets_of(self, p):
        """New socket inodes held by process p, looked up in the kernel's
        internet socket tables."""
        new = set()
        try:
            for fd in os.listdir("/proc/%d/fd" % p):
                try:
                    t = os.readlink("/proc/%d/fd/%s" % (p, fd))
                except OSError:
                    continue
                if t.startswith("socket:[") and t.endswith("]"):
                    i = t[8:-1]
                    if i not in self.sockets:
                        new.add(i)
        except OSError:
            return
        if not new:
            return
        self.sockets |= new
        for name in NET_TABLES:
            try:
                with open("/proc/net/" + name) as f:
                    rows = f.read().splitlines()[1:]
            except OSError:
                continue
            for r in rows:
                cols = r.split()
                if len(cols) > 9 and cols[9] in new:
                    self.inet.add(cols[9])

    def look(self, top):
        try:
            pids = tree(top)
        except OSError:
            return
        for p in pids:
            self.pids.add(p)
            try:
                n = os.path.basename(os.readlink("/proc/%d/exe" % p))
            except OSError:
                continue
            if n.endswith(" (deleted)"):
                n = n[:-10]
            if n not in NAMES:
                continue
            self.seen.add(n)
            if n.startswith("pezate-setup-"):
                self.sockets_of(p)
            if n not in self.fd7:
                self.fd7[n] = os.path.lexists("/proc/%d/fd/%d" % (p, EXTRA_FD))


class Sampler:
    """Lists a directory about every millisecond in a thread, until
    stop(), and keeps every name seen in it."""

    def __init__(self, path):
        import threading
        self.path = path
        self.names = set()
        self.samples = 0
        self.absent = 0
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while not self.done.is_set():
            try:
                self.names.update(os.listdir(self.path))
            except OSError:
                self.absent += 1
            self.samples += 1
            time.sleep(0.001)

    def stop(self):
        self.done.set()
        self.thread.join()

    def marks(self, run):
        m = ["%s:sample-dir-samples=%d" % (run, self.samples),
             "%s:sample-dir-absent-samples=%d" % (run, self.absent),
             "%s:sample-dir-names=%d" % (run, len(self.names))]
        for n in sorted(self.names):
            m.append("%s:sample-dir-seen=%s" % (run, clean(n)))
        return m


def child_setup(a, env, stdout_path):
    """In the child, before exec. Never returns."""
    try:
        os.chdir("/")
        if a.winsize:
            set_winsize(0, a.winsize)
        if a.stdio_devtty:
            fd = os.open("/dev/tty", os.O_RDWR)
            for n in (0, 1, 2):
                os.dup2(fd, n)
            os.close(fd)
        if a.extra_fd:
            fd = os.open(a.extra_fd, os.O_RDONLY)
            if fd != EXTRA_FD:
                os.dup2(fd, EXTRA_FD, inheritable=True)
                os.close(fd)
            else:
                os.set_inheritable(fd, True)
        if stdout_path is not None:
            fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.dup2(fd, 1)
            if a.stdio == "null":
                os.dup2(fd, 2)
            os.close(fd)
        if a.user != "root":
            pw = pwd.getpwnam(a.user)
            os.initgroups(a.user, pw.pw_gid)
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
        os.execve(a.argv[0], a.argv, env)
    except BaseException as e:
        # On the terminal (or the stdout file), so that the transcript
        # says why the program did not start.
        try:
            os.write(2, ("setup_entry_drive: the child could not start: %s\n"
                         % type(e).__name__).encode())
        except OSError:
            pass
    os._exit(127)


def parse_winsize(v):
    """--winsize <cols>x<rows>: (cols, rows), each 1 to 999."""
    c, sep, r = v.partition("x")
    if not sep or not c.isdigit() or not r.isdigit():
        raise ValueError("--winsize is <cols>x<rows>")
    cols, rows = int(c), int(r)
    if not (0 < cols < 1000 and 0 < rows < 1000):
        raise ValueError("--winsize out of range")
    return cols, rows


def parse_resize(v):
    """--resize-after <question>=<cols>x<rows>: (question, (cols,
    rows)); <question> names one of the driver's answer queues."""
    word, sep, size = v.partition("=")
    if not sep or not word:
        raise ValueError("--resize-after is <question>=<cols>x<rows>")
    return word, parse_winsize(size)


TIO_FLAGS = (("icanon", 3, "ICANON"), ("echo", 3, "ECHO"), ("isig", 3, "ISIG"),
             ("icrnl", 0, "ICRNL"), ("iuclc", 0, "IUCLC"))


def tio_flags(fd):
    """{name: on} of the terminal's line settings that root's question
    needs (stty(1) names), or {} when they cannot be read."""
    try:
        t = termios.tcgetattr(fd)
    except termios.error:
        return {}
    return {name: bool(t[i] & getattr(termios, flag, 0)) for name, i, flag in TIO_FLAGS}


def parse_resize_on(v):
    """--resize-on <text>=<cols>x<rows>: (text as bytes, (cols, rows)),
    split at the last =."""
    text, sep, size = v.rpartition("=")
    if not sep or not text:
        raise ValueError("--resize-on is <text>=<cols>x<rows>")
    return text.encode(), parse_winsize(size)


def final_marks(run, text, lines, screen=None, more=None, prompt_tr=None, draw_tr=None):
    """The markers of the draw-only role's screen and of root's last
    check after it. <screen>: (cols, rows) of the terminal as the person
    sees it; <more>, <prompt_tr>: the page line and the question in a
    table's language (patterns)."""
    m = []
    # The role's page in English or, with a table, in its language
    # (<draw_tr>: title, the end of the line under the window, choose
    # line and the two choices, as bytes). The title alone is also the
    # line-form root screen's heading.
    for title, read_on, choose, no, go in [
            (DRAW_TITLE, DRAW_READ_ON, DRAW_CHOOSE, DRAW_DO_NOT_WRITE, DRAW_CONTINUE)] + (
            [draw_tr] if draw_tr else []):
        if title in text and read_on in text and run + ":draw-review-screen" not in m:
            m.append(run + ":draw-review-screen")
        if (choose in text and no in text and go in text
                and run + ":draw-choices" not in m):
            m.append(run + ":draw-choices")
    if DRAW_FALLBACK in lines:
        m.append(run + ":draw-fallback-line")
    found = FINAL_HEAD.search(text)
    head = found.start() if found else -1
    asks = sorted(question_ends(text, loose(FINAL_PROMPT))
                  | (question_ends(text, prompt_tr) if prompt_tr is not None else set()))
    m.append("%s:final-prompts=%d" % (run, len(asks)))
    if head < 0:
        return m
    m.append(run + ":final-heading")
    tail = text[head:]
    after = [e for e in asks if e > head]
    ask_end = after[0] if after else -1
    start = loose(FINAL_PROMPT).search(text, head)
    if prompt_tr is not None:
        tr = prompt_tr.search(text, head)
        if tr and (start is None or tr.start() < start.start()):
            start = tr
    prompt = start.start() - head if start and ask_end >= 0 else -1
    check = tail[:prompt] if prompt >= 0 else tail
    facts = [f for f in FINAL_FACTS if re.search(rb"^" + re.escape(f) + rb"\S", check, re.M)]
    m.append("%s:final-facts=%d" % (run, len(facts)))
    lst = FINAL_LIST.search(check)
    if lst:
        m.append("%s:final-list=%s" % (run, lst.group(1).decode()))
    items = FINAL_ITEM.findall(check)
    m.append("%s:final-items=%d" % (run, len(items)))
    if lst and items and all(int(t) == int(lst.group(1)) for _, t in items) and \
            [int(n) for n, _ in items] == list(range(1, len(items) + 1)):
        m.append(run + ":final-items-numbered")
    if prompt >= 0 and FINAL_MORE.search(tail[prompt:]) is None:
        m.append(run + ":final-prompt-after-check")
    if screen and prompt >= 0:
        m.extend(page_marks(run, text, ask_end, screen, more))
    return m


# The heading of root's last check at the start of a line or right after
# the screen was cleared (ESC [ 2 J, the cursor at the top first).
CLEAR = b"\x1b[2J"
FINAL_HEAD = re.compile(rb"(?:\n|" + re.escape(CLEAR) + rb")" + re.escape(FINAL_HEADING) + rb"\r?\n")

ESCAPE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][0-9A-Za-z]|.)")


def cells(line):
    """The columns <line> (bytes, no escapes) takes: two for a wide or
    full-width character, one for the others, none for a control."""
    import unicodedata
    n = 0
    for ch in line.decode("utf-8", "replace"):
        if unicodedata.category(ch) in ("Cc", "Cf", "Mn"):
            continue
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def screen_rows(segment, cols):
    """The rows <segment> (what was written, no CR) takes on a terminal
    <cols> wide, from the start of its first line to its last character:
    each line at least one row, a longer one as many as it needs."""
    plain = ESCAPE.sub(b"", segment)
    return sum(max(1, -(-cells(x) // cols)) for x in plain.split(b"\n"))


def page_marks(run, text, end, screen, more=None):
    """Whether each page of root's last check fits the terminal of
    <screen> (cols, rows): from where the draw-only role gave the
    terminal back (the last leave of the alternate screen before the
    check) or from the end of the page line answered before it, to the
    page line or the question (ending at <end>), so that the first line
    of the page is still on the screen when the page line or the
    question is. More than <rows> rows means that line scrolled away."""
    cols, rows = screen
    found = [x for x in FINAL_HEAD.finditer(text, 0, end)]
    head = found[-1].start()
    if text.startswith(CLEAR, head):
        # Root cleared the screen: the heading is its first row.
        start = head + len(CLEAR)
    else:
        start = text.rfind(ALT_LEAVE, 0, head)
        start = head + 1 if start < 0 else start + len(ALT_LEAVE)
    ends = [x.end() for x in FINAL_MORE.finditer(text, start, end)]
    if more is not None:
        ends += [x.end() for x in more.finditer(text, start, end)]
    pages, at = [], start
    for e in sorted(ends) + [end]:
        pages.append(screen_rows(text[at:e], cols))
        # The answer to a page line is echoed with its line feed.
        nl = text.find(b"\n", e, end)
        at = e if nl < 0 else nl + 1
    m = ["%s:final-pages=%d" % (run, len(pages)),
         "%s:final-page-rows-max=%d" % (run, max(pages))]
    m.append(run + (":final-pages-fit" if max(pages) <= rows else ":final-page-too-tall"))
    return m


def set_winsize(fd, size):
    """The terminal's size (TIOCSWINSZ), before the program starts, so
    that its first look at the size sees it."""
    import fcntl
    import struct
    cols, rows = size
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def parse_press(v):
    """--press <text>=<keys>: (text, keys) as bytes. The keys are typed
    (no line feed) once the text is on the screen; the text is split at
    the last =, so it may hold one."""
    text, sep, keys = v.rpartition("=")
    if not sep or not text or not keys:
        raise ValueError("--press is <text>=<keys>")
    return text.encode(), keys.encode()


class Presses:
    """The --press list: each (text, keys) in turn, the keys due once the
    text is in what the terminal showed after the last keys typed, and
    <delay> seconds have passed since it was first seen there."""

    def __init__(self, presses, delay):
        self.left = list(presses)
        self.delay = delay
        self.sent = 0
        self.start = 0
        self.since = None

    def due(self, shown, now):
        """The keys to type now (bytes), or None. <shown>: all the
        terminal's bytes so far."""
        if not self.left or self.left[0][0] not in shown[self.start:]:
            return None
        if self.since is None:
            self.since = now
        if now - self.since < self.delay:
            return None
        keys = self.left.pop(0)[1]
        self.sent += 1
        self.start = len(shown)
        self.since = None
        return keys


def build_env(a):
    if a.user == "root":
        home, name = "/root", "root"
    else:
        home, name = "/", a.user
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "TERM": "xterm",
        "HOME": home,
        "USER": name,
        "LOGNAME": name,
        "SHELL": "/bin/sh",
    }
    for kv in a.env:
        k, _, v = kv.partition("=")
        env[k] = v
    return env


def status_word(st):
    if os.WIFEXITED(st):
        return str(os.WEXITSTATUS(st))
    if os.WIFSIGNALED(st):
        return "signal-%d" % os.WTERMSIG(st)
    return "unknown"


def kill_all(watch, top):
    for p in [top] + sorted(watch.pids):
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass


KEY_NAMES = ("approval_ed25519", "approval_ed25519.pub")


def parse_swap(v):
    """--swap-pair <n>:<from-dir>:<to-dir> as (n, from, to)."""
    n, src, dst = v.split(":", 2)
    if not n.isdigit() or int(n) < 1 or not src.startswith("/") or not dst.startswith("/"):
        raise ValueError("bad --swap-pair")
    return int(n), src, dst


def swap_pair(src, dst):
    """Rename both key files from src over those in dst: "done" or
    "failed"."""
    try:
        for name in KEY_NAMES:
            os.replace(os.path.join(src, name), os.path.join(dst, name))
    except OSError:
        return "failed"
    return "done"


def passphrase_answer(prompt, st, empty_keys):
    """What to type at ssh-keygen's passphrase question <prompt> (the
    question's bytes): b"" (Enter alone) at both questions for each of
    the first <empty_keys> new keys, else None (the passphrase). <st>
    holds the count of new keys asked for ("new") and whether the next
    "again" question belongs to a key typed empty ("empty_again")."""
    if NEW_KEY_ASK in prompt:
        st["new"] += 1
        st["empty_again"] = st["new"] <= empty_keys
        return b"" if st["empty_again"] else None
    if b"again" in prompt and st["empty_again"]:
        st["empty_again"] = False
        return b""
    return None


def key_files(d):
    """Which of the two key files are at directory <d>, by name only
    (lstat): none, private, public or both."""
    have = [os.path.lexists(os.path.join(d, n)) for n in KEY_NAMES]
    return {(False, False): "none", (True, False): "private", (False, True): "public",
            (True, True): "both"}[tuple(have)]


def service_answers(given):
    """The answers to the menu of AI services: the --service values, or
    3 (another service, whose endpoint is typed) when none is given."""
    return [x.encode() for x in (given or ["3"])]


def asked_count(b, prompt):
    """How often the question <prompt> (bytes, a compiled pattern for a
    question whose text varies, or a function of <b>) is in <b>."""
    if isinstance(prompt, bytes):
        return b.count(prompt)
    if callable(prompt):
        return prompt(b)
    return len(prompt.findall(b))


def service_count(b):
    """The menu's number question, in English or in Japanese."""
    return len(loose(SERVICE_PROMPT).findall(b)) + len(loose(SERVICE_PROMPT_JA).findall(b))


def key_count(b):
    """The key question of another service, in English or in Japanese."""
    return len(loose(KEY_PROMPT).findall(b)) + len(loose(KEY_PROMPT_JA).findall(b))


def all_security_answers(given):
    """The answers to pezate's own question: --all-security, or Enter
    alone (yes, the front's default) when none is given."""
    return [x.encode() for x in (given or [""])]


def all_security_count(b):
    """pezate's own question on allow.packages_all_security, in any
    language (ALL_SECURITY_ASK)."""
    return len(ALL_SECURITY_ASK.findall(b))


def root_mark_count(b):
    """The root screen's marked questions but the restart's."""
    return b.count(ROOT_MARK_PROMPT) - len(ROOT_RESTART_ASK.findall(b))


# --lang-table (k65): a translation table of crates/pezate-i18n
# (<lang>.txt), copied next to this file for the run by
# lib/standin_run.sh, so that no translated text is written in ci/. The
# questions the driver answers are then also recognised in that
# language: each word below, by the table's text for these keys (as
# bytes, as the table holds them).
LANG_TABLE_MAX = 1024 * 1024
LANG_PROMPT_KEYS = {
    "endpoint": "front.endpoint_prompt",
    "model": "front.model_prompt",
    "consent": "front.consent_prompt",
    "select": "front.select_prompt",
    "root-level": "apply.level_prompt",
    "root-whole": "apply.whole_prompt",
    "key-ready": "root.key_ready",
    "final": "apply.final_prompt",
}
PLACEHOLDER = re.compile(rb"\{[a-z_]+\}")


def read_lang_table(path):
    """{key: text as bytes} of a table in the format of
    crates/pezate-i18n/src/lib.rs: one "key = text" per line, lines that
    start with # are comments."""
    with open(path, "rb") as f:
        data = f.read(LANG_TABLE_MAX + 1)
    if len(data) > LANG_TABLE_MAX:
        raise ValueError("the language table is too large")
    table = {}
    for line in data.split(b"\n"):
        if b" = " in line and not line.startswith(b"#"):
            k, v = line.split(b" = ", 1)
            table[k.decode("ascii")] = v
    if not table:
        raise ValueError("the language table is empty")
    return table


def lang_pattern(text):
    """The pattern of one translated text, wrapped or not (loose): each
    {name} of the table matches any text on one line."""
    return re.compile(b"[^\n]*?".join(loose(x).pattern if x else b""
                                      for x in PLACEHOLDER.split(text)))


def question_ends(b, prompt):
    """The set of offsets in <b> where the question <prompt> (bytes or a
    pattern) ends."""
    if isinstance(prompt, bytes):
        ends, i = set(), b.find(prompt)
        while i >= 0:
            ends.add(i + len(prompt))
            i = b.find(prompt, i + len(prompt))
        return ends
    return {x.end() for x in prompt.finditer(b)}


def lang_counters(table):
    """{word: function of the screen} counting each question in English
    and in the table's language."""
    def either(en, tr, pattern=loose):
        # A table may still hold the English text of a question (until it
        # is translated): a question is counted once where it ends, not
        # once for each language that has the same text.
        tr = pattern(tr)
        return lambda b: len(question_ends(b, en) | question_ends(b, tr))
    out = {}
    en = {"endpoint": loose(ENDPOINT_PROMPT), "model": MODEL_PROMPT,
          "consent": loose(CONSENT_PROMPT),
          "select": SELECT_PROMPT,
          "root-level": ROOT_LEVEL_PROMPT, "root-whole": ROOT_WHOLE_ASK,
          "key-ready": KEY_READY, "final": loose(FINAL_PROMPT)}
    for word, key in LANG_PROMPT_KEYS.items():
        out[word] = either(en[word], table[key],
                           question_pattern if word == "key-ready" else loose)
    levels = [table[k] for k in ("front.level_prompt_3", "front.level_prompt_4")]
    levels = [loose(x) for x in levels]
    out["level"] = lambda b: (asked_count(b, LEVEL_PROMPT)
                              + sum(len(x.findall(b)) for x in levels))
    mark = table["apply.mark_prompt"]
    restart = re.compile(rb"\[[0-9]+/[0-9]+\] " + re.escape(ROOT_RESTART_LINE)
                         + rb"\r?\n(?:    [^\r\n]*\r?\n)*(?:\r?\n)?" + re.escape(mark))
    out["root-mark"] = lambda b: root_mark_count(b) + b.count(mark) - len(restart.findall(b))
    out["root-restart"] = lambda b: asked_count(b, ROOT_RESTART_ASK) + len(restart.findall(b))
    # Known by its heading in every language, not by the table's text.
    out["all-security"] = all_security_count
    more = more_pattern(table["apply.final_more"])
    out["final-more"] = lambda b: len(FINAL_MORE.findall(b)) + len(more.findall(b))
    return out


def more_pattern(text):
    """The page line of root's last check in a table's language: its
    numbers any digits, wrapped as the screens wrap."""
    parts = PLACEHOLDER.split(text)
    body = rb"[0-9]+".join(loose(x).pattern for x in parts)
    return re.compile(body)


def read_ai_texts(path):
    """The AI's texts of a proposal (pezate-setup-proposal/1, the reply
    the stand-in gives): the summary and each reason, white space runs
    made one space, as pezate shows them."""
    with open(path, "rb") as f:
        doc = json.loads(f.read(LANG_TABLE_MAX).decode("utf-8"))
    texts = [doc.get("summary", "")] + [c.get("reason", "") for c in doc.get("changes", [])]
    return [b" ".join(t.encode("utf-8").split()) for t in texts if t]


def lang_marks(run, out, table, words, ai_texts):
    """The markers of a run in the table's language (k65):
    lang-line=<key> for each key whose text is on the screen,
    lang-lines-prefixed=<n> (such lines that start with "AI>"),
    lang-prompts:<word>=<n>, and with the AI's texts: ai-lines=<n>,
    ai-texts-shown=<k>/<n> (texts that are, word for word, one run of
    lines that start with AI_PREFIX) and ai-blocks-foreign=<n> (runs that
    are none of the AI's texts)."""
    m = []
    text = out.replace(b"\r", b"")
    lines = text.split(b"\n")
    prefixed = 0
    for key in sorted(table):
        found = False
        # A question that explains before it asks (split_question) is
        # shown as two paragraphs; it is also found in that form.
        pats = [lang_pattern(table[key])]
        if split_question(table[key]) and not PLACEHOLDER.search(table[key]):
            pats.append(question_pattern(table[key]))
        for x in (y for p in pats for y in p.finditer(text)):
            found = True
            start = text.rfind(b"\n", 0, x.start()) + 1
            if text[start:].startswith(b"AI>"):
                prefixed += 1
        if found:
            m.append("%s:lang-line=%s" % (run, key))
    m.append("%s:lang-lines-prefixed=%d" % (run, prefixed))
    for word in sorted(words):
        m.append("%s:lang-prompts:%s=%d" % (run, word, words[word](out)))
    m.append("%s:ai-lines=%d" % (run, sum(1 for x in lines if x.startswith(b"AI>"))))
    if ai_texts is not None:
        blocks, cur = [], None
        for x in lines:
            if x.startswith(AI_PREFIX):
                cur = (cur + [x[len(AI_PREFIX):]]) if cur is not None else [x[len(AI_PREFIX):]]
            elif cur is not None:
                blocks.append(b" ".join(cur))
                cur = None
        if cur is not None:
            blocks.append(b" ".join(cur))
        shown = sum(1 for t in ai_texts if t in blocks)
        m.append("%s:ai-texts-shown=%d/%d" % (run, shown, len(ai_texts)))
        m.append("%s:ai-blocks-foreign=%d" % (run, sum(1 for b in blocks if b not in ai_texts)))
    return m


def run(a):
    out_path =os.path.join(a.out_dir, "setup-entry-%s.out" % a.run)
    marks_path = os.path.join(a.out_dir, "setup-entry-%s.marks" % a.run)
    file_path = os.path.join(a.out_dir, "setup-entry-%s.stdout" % a.run)
    password = b""
    if a.password_file:
        with open(a.password_file, "rb") as f:
            password = f.read().strip()
    key = None
    if a.key_env:
        key = os.environ.pop(a.key_env, "").encode()
        if not key:
            raise ValueError("the key variable is empty")
    passphrase = None
    if a.passphrase_env:
        passphrase = os.environ.pop(a.passphrase_env, "").encode()
        if not passphrase:
            raise ValueError("the passphrase variable is empty")
    sudo_off = 0
    if a.sudo_log and os.path.exists(a.sudo_log):
        sudo_off = os.path.getsize(a.sudo_log)
    env = build_env(a)
    watch = Watch()
    # Started in the parent after the fork, so that the child is forked
    # from a process with one thread.
    sampler = None
    buf = bytearray()
    # (word, prompt, answers, delay); sent and since per word.
    keys = [b""] if a.key_empty else ([key] if key else [])
    queues = [
        ["language", LANG_PROMPT, [x.encode() for x in a.answer], 0.0],
        ["service", service_count, service_answers(a.service), a.answer_delay],
        ["key", key_count, keys, a.answer_delay],
        ["endpoint", loose(ENDPOINT_PROMPT), [a.endpoint.encode()] if a.endpoint is not None else [],
         a.answer_delay],
        ["model", MODEL_PROMPT, [a.model.encode()] if a.model is not None else [],
         a.answer_delay],
        ["level", LEVEL_PROMPT, [x.encode() for x in a.level], a.answer_delay],
        ["consent", loose(CONSENT_PROMPT), [x.encode() for x in a.consent], a.answer_delay],
        ["select", SELECT_PROMPT, [x.encode() for x in a.select], a.answer_delay],
        # pezate's own change: Enter (yes) unless --all-security is given.
        ["all-security", all_security_count, all_security_answers(a.all_security),
         a.answer_delay],
        ["root-level", ROOT_LEVEL_PROMPT, [x.encode() for x in a.root_level],
         a.answer_delay],
        ["root-mark", root_mark_count, [x.encode() for x in a.root_mark], a.answer_delay],
        ["root-restart", ROOT_RESTART_ASK, [x.encode() for x in a.root_restart],
         a.answer_delay],
        ["root-whole", ROOT_WHOLE_ASK, [x.encode() for x in a.root_whole], a.answer_delay],
        # The launcher's pause before ssh-keygen: Enter alone.
        ["key-ready", KEY_READY, [b""], a.answer_delay],
        # Root's last check after the draw-only role: Enter for each
        # page but the last, then --root-final for its one question.
        ["final-more", FINAL_MORE, [b""] * 20, a.answer_delay],
        ["final", FINAL_PROMPT, [x.encode() for x in a.root_final], a.answer_delay],
    ]
    table = read_lang_table(a.lang_table) if a.lang_table else None
    words = lang_counters(table) if table else {}
    for q in queues:
        if q[0] in words:
            q[1] = words[q[0]]
    ai_texts = read_ai_texts(a.ai_text_file) if a.ai_text_file else None
    sent = {q[0]: 0 for q in queues}
    since = {}
    echo_at_key = None
    passwords_sent = 0
    pw_from = 0
    phrases_sent = 0
    phrase_from = 0
    phrase_since = None
    echo_at_phrase = set()
    swap = parse_swap(a.swap_pair) if a.swap_pair else None
    swap_select = parse_swap(a.swap_pair_before_select) if a.swap_pair_before_select else None
    swap_state = "not-reached"
    phrase_st = {"new": 0, "empty_again": False}
    empties_sent = 0
    keyfiles = []
    presses = Presses(a.press, a.answer_delay)
    resize = a.resize_after
    resized = False
    # The size the person's terminal has: the first size given. A
    # --resize-on size is one the test sets as a program on the terminal
    # might; it is not the person's screen.
    screen = a.winsize or (resize[1] if resize else None)
    # At once, before any --press due on the same text (those wait
    # --answer-delay): the program sees the new size before the keys.
    resizes = Presses(a.resize_on, 0)
    final_tio = None
    rc = None
    tio_before = tio_after = None
    deadline = time.monotonic() + a.timeout

    if a.stdio == "null":
        pid = os.fork()
        if pid == 0:
            os.setsid()
            nul = os.open("/dev/null", os.O_RDONLY)
            os.dup2(nul, 0)
            os.close(nul)
            child_setup(a, env, file_path)
        sampler = Sampler(a.sample_dir) if a.sample_dir else None
        while rc is None:
            watch.look(pid)
            p, st = os.waitpid(pid, os.WNOHANG)
            if p:
                rc = status_word(st)
                break
            if time.monotonic() > deadline:
                kill_all(watch, pid)
                os.waitpid(pid, 0)
                rc = "timeout"
                break
            time.sleep(0.02)
    else:
        import pty
        pid, master = pty.fork()
        if pid == 0:
            child_setup(a, env, file_path if a.stdio == "stdout-file" else None)
        sampler = Sampler(a.sample_dir) if a.sample_dir else None
        try:
            tio_before = termios.tcgetattr(master)
        except termios.error:
            tio_before = None
        exited_at = None
        while True:
            now = time.monotonic()
            if rc is None:
                watch.look(pid)
                p, st = os.waitpid(pid, os.WNOHANG)
                if p:
                    rc = status_word(st)
                    exited_at = now
                elif now > deadline:
                    kill_all(watch, pid)
                    os.waitpid(pid, 0)
                    rc = "timeout"
                    exited_at = now
            if exited_at is not None and now - exited_at > 1.5:
                break
            r, _, _ = select.select([master], [], [], 0.02)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    if exited_at is not None:
                        break
                    time.sleep(0.02)
                    continue
                buf += chunk
            elif exited_at is not None and now - exited_at > 0.3:
                break
            if rc is not None:
                continue
            b = bytes(buf)
            # Each question, as often as it was asked, once it has been on
            # the screen for its delay.
            for word, prompt, answers, delay in queues:
                if not answers or asked_count(b, prompt) <= sent[word]:
                    continue
                t0 = since.setdefault(word, now)
                if now - t0 < delay:
                    continue
                if (word == "select" and swap_select and swap_state == "not-reached"
                        and sent[word] + 1 == swap_select[0]):
                    swap_state = swap_pair(swap_select[1], swap_select[2])
                if word == "final" and final_tio is None:
                    final_tio = tio_flags(master)
                if word == "key":
                    try:
                        echo_at_key = ("on" if termios.tcgetattr(master)[3] & termios.ECHO
                                       else "off")
                    except termios.error:
                        echo_at_key = "unknown"
                os.write(master, answers.pop(0) + b"\n")
                sent[word] += 1
                del since[word]
                if resize and resize[0] == word and not answers:
                    set_winsize(master, resize[1])
                    resized = True
            # Keys typed once a text is on the screen, each in turn, the
            # answer delay after it came.
            typed = presses.due(b, now)
            if typed is not None:
                os.write(master, typed)
            size = resizes.due(b, now)
            if size is not None:
                set_winsize(master, size)
            # sudo's question, at the end of what was written so far.
            if password and passwords_sent < 3 and PASSWORD_PROMPT.search(b[pw_from:]):
                os.write(master, password + b"\n")
                passwords_sent += 1
                pw_from = len(buf)
            # ssh-keygen's question for a passphrase, likewise, once it has
            # been on the screen for the answer delay.
            ask = PASSPHRASE_PROMPT.search(b[phrase_from:]) if passphrase else None
            if ask and phrases_sent < PASSPHRASE_MAX:
                if phrase_since is None:
                    phrase_since = now
                if now - phrase_since >= a.answer_delay:
                    if swap and swap_state == "not-reached" and phrases_sent + 1 == swap[0]:
                        swap_state = swap_pair(swap[1], swap[2])
                    try:
                        echo_at_phrase.add("on" if termios.tcgetattr(master)[3] & termios.ECHO
                                           else "off")
                    except termios.error:
                        echo_at_phrase.add("unknown")
                    if a.key_dir and NEW_KEY_ASK in ask.group(0):
                        keyfiles.append(key_files(a.key_dir))
                    typed = passphrase_answer(ask.group(0), phrase_st, a.passphrase_empty)
                    if typed is None:
                        typed = passphrase
                    else:
                        empties_sent += 1
                    os.write(master, typed + b"\n")
                    phrases_sent += 1
                    phrase_from = len(buf)
                    phrase_since = None
        try:
            tio_after = termios.tcgetattr(master)
        except termios.error:
            tio_after = None
        os.close(master)
        if a.stdio == "stdout-file":
            buf += b"\n--- stdout file ---\n"
    if a.stdio != "pty":
        try:
            with open(file_path, "rb") as f:
                buf += f.read()
        except OSError:
            pass
    if sampler:
        sampler.stop()
    out = bytes(buf)
    if password:
        out = out.replace(password, b"<password>")
    sudo_new = b""
    if a.sudo_log and os.path.exists(a.sudo_log):
        with open(a.sudo_log, "rb") as f:
            f.seek(sudo_off)
            sudo_new = f.read()
    # The markers are read from the transcript as it was (key-shown when
    # the key is in it); the file never holds the key.
    m = marks(a.run, out, rc, sent["language"], passwords_sent, watch.seen, watch.fd7,
              sudo_new, tio_before, tio_after, key=key, echo_at_key=echo_at_key,
              inet=len(watch.inet) if a.stdio == "pty" else None, screen=screen,
              more=more_pattern(table["apply.final_more"]) if table else None,
              final_tio=final_tio,
              prompt_tr=loose(table["apply.final_prompt"]) if table else None,
              draw_tr=(table["draw.title"], PLACEHOLDER.split(table["draw.read_on"])[-1].strip(),
                       table["draw.choose"], table["draw.do_not_write"], table["draw.continue"])
              if table else None)
    if a.resize_on:
        m.append("%s:resized-on=%d" % (a.run, resizes.sent))
    if table:
        m.extend(lang_marks(a.run, out, table, words, ai_texts))
    if passphrase:
        m.append("%s:passphrases-typed=%d" % (a.run, phrases_sent))
        m.append("%s:passphrases-empty-typed=%d" % (a.run, empties_sent))
        for i, k in enumerate(keyfiles, 1):
            m.append("%s:keyfiles-at-new-%d=%s" % (a.run, i, k))
        m.append(a.run + (":passphrase-shown" if passphrase in out else ":passphrase-not-shown"))
        for e in sorted(echo_at_phrase):
            m.append("%s:echo-at-passphrase=%s" % (a.run, e))
        out = out.replace(passphrase, b"<passphrase>")
        passphrase = None
    if a.press:
        m.append("%s:pressed=%d" % (a.run, presses.sent))
    if resize:
        m.append("%s:resized=%s" % (a.run, "yes" if resized else "no"))
    m.append("%s:final-more-answered=%d" % (a.run, sent["final-more"]))
    if swap or swap_select:
        m.append("%s:swap-pair=%s" % (a.run, swap_state))
    if sampler:
        m.extend(sampler.marks(a.run))
    if key:
        out = out.replace(key, b"<key>")
        key = None
    with open(out_path, "wb") as f:
        f.write(out)
    with open(marks_path, "w") as f:
        f.write("\n".join(m) + "\n")
    return 0


def main(argv):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("out_dir")
    r.add_argument("run")
    r.add_argument("--user", required=True)
    r.add_argument("--stdio", choices=["pty", "null", "stdout-file"], default="pty")
    r.add_argument("--answer", action="append", default=[])
    r.add_argument("--env", action="append", default=[])
    r.add_argument("--password-file")
    r.add_argument("--sudo-log")
    r.add_argument("--extra-fd")
    r.add_argument("--timeout", type=float, default=90)
    k = r.add_mutually_exclusive_group()
    r.add_argument("--service", action="append", default=[])
    k.add_argument("--key-empty", action="store_true")
    k.add_argument("--key-env")
    r.add_argument("--endpoint")
    r.add_argument("--model")
    r.add_argument("--level", action="append", default=[])
    r.add_argument("--consent", action="append", default=[])
    r.add_argument("--select", action="append", default=[])
    r.add_argument("--all-security", action="append", default=[])
    r.add_argument("--root-level", action="append", default=[])
    r.add_argument("--root-mark", action="append", default=[])
    r.add_argument("--root-restart", action="append", default=[])
    r.add_argument("--root-whole", action="append", default=[])
    r.add_argument("--answer-delay", type=float, default=0.5)
    r.add_argument("--stdio-devtty", action="store_true")
    r.add_argument("--passphrase-env")
    r.add_argument("--sample-dir")
    r.add_argument("--swap-pair")
    r.add_argument("--swap-pair-before-select")
    r.add_argument("--passphrase-empty", type=int, default=0)
    r.add_argument("--key-dir")
    r.add_argument("--lang-table")
    r.add_argument("--ai-text-file")
    r.add_argument("--winsize", type=parse_winsize)
    r.add_argument("--press", type=parse_press, action="append", default=[])
    r.add_argument("--resize-after", type=parse_resize)
    r.add_argument("--root-final", action="append", default=[])
    r.add_argument("--resize-on", type=parse_resize_on, action="append", default=[])
    r.add_argument("argv", nargs="+")
    a = p.parse_args(argv)
    try:
        return run(a)
    except (OSError, ValueError, KeyError) as e:
        print("setup_entry_drive: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
