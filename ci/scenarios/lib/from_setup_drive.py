# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/from_setup_guest.sh inside a disposable test VM, as root.
# Drives `pezate-config-apply --from-setup` the way its code expects:
# the bundle `pezate-setup-bundle/1` on fd 0 (a pipe), an environment
# with only PATH and TERM, and the operator's answers typed on the
# controlling terminal (a pseudo-terminal, pty(7)). Each answer is sent
# only after its question has been printed, because the tool drops
# typed-ahead input before each question.
#
#   from_setup_drive.py bundle <out.json> --config <file>
#       [--base current|none|<literal>] [--key <k>] [--lang <tag>]
#       [--extra-field] [--pad <bytes>]
#   from_setup_drive.py run <run> <prefix> <bundle.json>
#       [--answers a,b,...] [--restart <a>] [--no-tty] [--key <k>]
#       [--done-line <text>] [--block-temp <path>
#       [--block-temp-when <path>]] [--fd3 frame|closed]
#
# `bundle` writes one JSON object with exactly the keys the tool reads
# (base_sha256, config_toml, language and, with --key, ai_key);
# --extra-field adds one more key, --pad makes the file that many bytes
# (padding with spaces after the object, still one JSON value). The base
# is "sha256:" and the SHA-256 of /etc/pezate/pezate.toml (current), the
# word none, or a literal.
#
# `run` writes <prefix>.tty (what the terminal showed), <prefix>.out
# (stdout) and <prefix>.err (stderr), and prints one marker per line
# (listed at the top of lib/from_setup_guest.sh). An answer token EOF
# sends the end of input (Ctrl-D) instead of a line. Every key used is
# made up for the test; the key is never printed, only whether it was
# seen in an output.
#
# --restart <a>: the answer to the marked line of the executor's restart
# ("+ restart pezated-exec.service [RESTART]", asked last among the
# marked lines since 0.5.1's setup restarts the executor itself), sent
# only when that line is the one asked; every other question takes the
# next answer of --answers. Without --restart, the restart's question
# takes the next answer of --answers like any other. A screen with no
# such line (an older tool) is answered from --answers alone.
#
# --block-temp <path>: just before the last answer of --answers is sent,
# create (O_EXCL, root 0600, empty) the temporary name the tool's atomic
# write uses for <path>, ".<name>.tmp-<pid>" next to it, with the pid of
# the tool (the child of the pty); the tool's own create of it then
# fails with EEXIST (temp_file_exists). The file is removed again when
# the tool has exited. Markers <run>:blocked-temp or
# <run>:blocked-temp-failed. Placed there, it is under /etc/pezate
# before the tool's last check of everything under /etc/pezate (item 11
# of from_setup.rs), which refuses it (since_review) before anything is
# written.
#
# --block-temp-when <other>: the temporary name is placed instead once
# the tool starts writing <other> (its temporary name ".<name>.tmp-<pid>"
# or <name> itself made in its directory, seen with inotify(7)): after
# the last check, while the tool writes, so that it is the tool's own
# write of <path> that meets it. The tool is stopped (SIGSTOP) from the
# moment that is seen until the name is in place, then continued
# (SIGCONT), so that it cannot reach <path> first. When <other> is never
# written, nothing is placed (<run>:blocked-temp-failed) and
# <run>:block-trigger=none; else <run>:block-trigger=<name seen>
# (temp or name).
#
# The tool reads the launcher's frame from fd 3 when one is open (a
# pipe). It is run here in the launcher's place, so every descriptor
# above 2 is closed before the exec and fd 3 is a pipe holding the frame
# the launcher sends when there is no approval key (LAUNCHER_FRAME, no
# person), the pty child and the no-tty child alike. With --fd3 closed
# no frame is given: fd 3 is closed at the exec, the by-hand form of
# pezate-config-apply(8) (`3<&-`: no key and no group step), marker
# <run>:fd3-given=closed (else <run>:fd3-given=frame). This expects the
# 0.5.1 behaviour: before it, the tool's own copy of fd 0 landed on fd 3
# and was read as the frame (launcher_invalid, not_the_format).
# <run>:fd3-inherited=fifo | other | none says what fd 3 of this driver
# was (from the shell that started it).

import argparse
import hashlib
import json
import os
import re
import select
import signal
import struct
import sys
import time

BIN = "/usr/sbin/pezate-config-apply"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "xterm"}
CONFIG = "/etc/pezate/pezate.toml"
LIMIT = 60
# Each answer is typed this long after its question is on the screen.
# The tool drops what is typed in the first 300 ms after its last
# question (QUIET_BEFORE_READ in from_setup.rs), so an answer typed at
# once would be lost and the run would wait until LIMIT.
ANSWER_DELAY = 0.5
# What pezate-setup-root writes on fd 3 when it passes no approval key.
LAUNCHER_FRAME = b'{"schema":"pezate-setup-launcher/1"}'


# The heading of the approval screen, its first line, then an empty
# line and SCREEN_HEADER (from_setup.rs review_heading); when the diff
# backup is offered, the offer's screen comes under the heading and the
# approval screen has none.
REVIEW_HEADING = "== Review and save =="
SCREEN_HEADER = "pezate setup: review the change to /etc/pezate/pezate.toml."
UNCHANGED_LINE = "The configuration is unchanged."
KEY_LINE = "AI key: will be placed (not shown)"
KEY_REPLACE_LINE = "AI key: will replace the key placed now (neither is shown)"
MARK_PROMPT = "Approve this marked change? [Y/n]: "
# The whole question names the executor's restart (from_setup.rs); the
# earlier texts are counted too, so that an older tool is still read.
WHOLE_PROMPT = ("Write this configuration, make the system changes above and restart the "
                "executor? [Y/n]: ")
WHOLE_PROMPT_OLD = ("Write this configuration to /etc/pezate/pezate.toml and apply it? "
                    "Type y to write [y/N]: ")
UNCHANGED_PROMPT = ("Finish the setup with this configuration (place the AI key, if any, "
                    "make the system changes above, apply the polkit rules and restart the "
                    "executor)? [Y/n]: ")
UNCHANGED_PROMPT_OLD = ("Finish the setup with this configuration (place the AI key, if any, "
                        "and apply the polkit rules)? Type y to finish [y/N]: ")
# The executor's restart (setup_restart.rs): its marked line, the line
# after a restart that succeeded, and the last line when it failed.
RESTART_LINE = "+ restart pezated-exec.service [RESTART]"
RESTART_NOTE = ("Restarts pezate's executor so that it uses this configuration. No procedure "
                "can be running now: none starts before the setup is finished.")
RESTARTED_LINE = "restarted pezated-exec.service"
RESTART_FAILED_LINE = ("pezate setup wrote the configuration, but pezated-exec did not start "
                       "again. See: journalctl -u pezated-exec.service. When it is fixed: sudo "
                       "systemctl restart pezated-exec.service")
# The hand-written apply's last line when the executor still uses the
# previous settings (lib.rs EXECUTOR_RESTART_LINE), which the setup does
# not print: it restarts the executor itself.
EXECUTOR_RESTART_LINE = ("The executor still uses the previous settings. When no procedure is "
                         "running (pezate status), run: sudo systemctl restart pezated-exec")
# The question of the restart's line: the numbered line, its note, an
# empty line (since the screens' layout of 0.5.1), then the marked
# question.
RESTART_ASK = re.compile(r"\[\d+/\d+\] " + re.escape(RESTART_LINE) + r"\n(?:    [^\n]*\n)*\n?"
                         + re.escape(MARK_PROMPT))
DECLINED_LINE = "Nothing was written."
NOTHING_WRITTEN_LINE = "pezate setup: stopped before writing anything; no file was changed"
RESTORED_LINE = "pezate setup: a write failed; every file was put back as it was before the setup"
RESTORED_COPY_KEPT_LINE = ("pezate setup: a write failed; every file was put back as it was "
                           "before the setup (the copy pezate.toml.before-setup is kept)")
FAILED_RECORD_NOT_SENT_LINE = ("pezate-config-apply: warning: setup_record_not_sent: the record "
                               "of this failed setup could not be sent to the system log "
                               "(/dev/log)")
RESTORE_FAILED_LINE = ("pezate setup: a write failed and the files could not all be put back; "
                       "these files may be left as the setup wrote them:")
RESTORE_BY_HAND = [
    "To put the configuration back by hand, run:",
    "  sudo cp /etc/pezate/pezate.toml.before-setup /etc/pezate/pezate.toml",
    "then run: sudo pezate-config-apply",
]
CONFIG_KEPT_BY_HAND = [
    "/etc/pezate/pezate.toml was not changed by this run: remove the files listed above",
    "by hand (sudo rm <file>), then run the setup again.",
]
REMOVE_BY_HAND = [
    "There was no /etc/pezate/pezate.toml before the setup: remove the files listed above",
    "by hand (sudo rm <file>), then run the setup again.",
]
KEY_NOT_RESTORED_LINE = ("the AI key was not put back to the previous one: run the "
                         "setup again, or remove /etc/pezate/ai.d/api-key by hand")
# The last screen (from_setup.rs): FINAL_SCREEN_GROUP when this run
# added the person to pezate-admin, else FINAL_SCREEN; the same for an
# unchanged pezate.toml.
FINAL_SCREEN_GROUP = [
    "pezate setup is complete. Log in again for the group pezate-admin to take effect.",
    "pezate now downloads vulnerability information for the first time. This usually takes "
    "2 to 3 hours (about 2.5 hours in our tests); most of this time is spent downloading "
    "data, and pezate asks the AI only when there is something to plan from. To see the "
    "progress, run pezate status.",
]
FINAL_SCREEN = ["pezate setup is complete.", FINAL_SCREEN_GROUP[1]]
# The last screens of the tools before the setup restarted the executor:
# written, or (an empty diff, the file there) unchanged.
FINAL_SCREEN_OLD = [
    "pezate setup is complete: /etc/pezate/pezate.toml is written and its polkit rules are applied.",
    "Next step: run pezate check to see that pezate is ready.",
    "The first plans appear in pezate status within about an hour.",
]
FINAL_SCREEN_UNCHANGED = [
    "pezate setup is complete: /etc/pezate/pezate.toml is unchanged and its polkit rules are applied.",
] + FINAL_SCREEN_OLD[1:]
KEY_SUFFIX = " (mode 0600; the key is not shown)"
# The setup's own proposal of the diff backup (a host declared Protect-0
# whose / is not btrfs, the proposed file keeping snapper), shown before
# the approval screen; pezate-config-apply(8), from_setup.rs.
OFFER_HEADER = ("pezate setup proposes one more change of its own: / on this host is not "
                "btrfs, so snapper cannot take restore points here, and this host is "
                "declared Protect-0.")
OFFER_LINE = "~ snapshot.backend snapper -> diff-backup [LOWER]"
OFFER_RISK = ("The diff backup (experimental) takes no snapshot. It saves only the earlier "
              "versions of the packages an update upgrades, and their conffiles, and "
              "reinstalls them on rollback. Nothing else is saved, so a rollback cannot undo "
              "every change, and the rollback itself can fail. Steps it cannot cover are "
              "handed over for you to run. If the earlier versions cannot be saved after you "
              "approve, pezate stops before it changes any package and does not apply the "
              "update.")
OFFER_PROMPT = ("Add this change? Type y to add it, n to keep snapshot.backend as it is "
                "[y/N]: ")
OFFER_KEPT_LINE = "snapshot.backend is kept as it is; the proposal was not added."
DIFF_NOTICE = ("Diff backup (experimental): pezate saves the configuration files and the "
               "previous packages that this procedure changes. Other files changed by package "
               "scripts, data and other state are not saved, so a rollback may not put the "
               "system back completely.")
# The end of a question: [Y/n] for the approval questions, [y/N] for
# the diff backup's offer.
ASK_END = re.compile(rb"\[(?:Y/n|y/N)\]: ")


def loose(s):
    """The pattern of the text <s> as the screen shows it, wrapped at the
    terminal's width (at most 72 columns; crate pezate-i18n's wrap,
    since the screens' layout of 0.5.1): any space may be a line break
    followed by the next line's indentation."""
    return r"(?: |\n *)".join(re.escape(w) for w in s.split(" "))


def count(t, s):
    """How often the text <s> is in <t> (no CR), wrapped or not."""
    return len(re.findall(loose(s), t))


def paragraph(t, s, indent=""):
    """Whether the text <s> is lines of their own in <t> (no CR), wrapped
    or not, its first line indented by <indent>."""
    return re.search(r"^" + indent + loose(s) + r" *$", t, re.M) is not None


def clean(s):
    return re.sub(r"[^A-Za-z0-9._/=:,+-]", "_", s)


def make_bundle(a):
    with open(a.config, "rb") as f:
        text = f.read().decode("ascii")
    if a.base == "current":
        with open(CONFIG, "rb") as f:
            base = "sha256:" + hashlib.sha256(f.read()).hexdigest()
    else:
        base = a.base
    v = {"base_sha256": base, "config_toml": text, "language": a.lang}
    if a.key is not None:
        v["ai_key"] = a.key
    if a.extra_field:
        v["note"] = "an extra field"
    data = json.dumps(v).encode()
    if a.pad:
        data += b" " * max(0, a.pad - len(data))
    with open(a.out, "wb") as f:
        f.write(data)


def child_exec(bundle, prefix, fd3="frame"):
    """In the child of pty.fork: stdout and stderr to files, the bundle
    on a pipe as fd 0 (written by a grandchild, so a bundle larger than
    the pipe's buffer does not block), then exec. fd3 "closed": nothing
    above 2 is open at the exec."""
    o = os.open(prefix + ".out", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    e = os.open(prefix + ".err", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(o, 1)
    os.dup2(e, 2)
    os.close(o)
    os.close(e)
    r, w = os.pipe()
    if os.fork() == 0:
        os.close(r)
        for fd in (0, 1, 2):
            os.close(fd)
        try:
            _write_all(w, bundle)
        finally:
            os._exit(0)
    os.close(w)
    os.dup2(r, 0)
    os.close(r)
    # Nothing above 2 reaches the tool but the launcher's frame on fd 3.
    os.closerange(3, os.sysconf("SC_OPEN_MAX"))
    if fd3 == "closed":
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        os.execve(BIN, [BIN, "--from-setup"], ENV)
    fr, fw = os.pipe()
    _write_all(fw, LAUNCHER_FRAME)
    os.close(fw)
    if fr != 3:
        os.dup2(fr, 3)
        os.close(fr)
    else:
        os.set_inheritable(3, True)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    os.execve(BIN, [BIN, "--from-setup"], ENV)


def fd3_kind():
    """What fd 3 of this process is: fifo, other or none."""
    import stat
    try:
        st = os.fstat(3)
    except OSError:
        return "none"
    return "fifo" if stat.S_ISFIFO(st.st_mode) else "other"


def _write_all(fd, data):
    v = memoryview(data)
    while v:
        try:
            n = os.write(fd, v)
        except BrokenPipeError:
            return
        v = v[n:]


def pick_answer(asked_text, answers, restart):
    """The answer to the question at the end of <asked_text> (what was
    shown since the last question, bytes): <restart> when it is the
    restart's marked question and <restart> is given, else the next of
    <answers> (popped), or EOF when none is left. Also says which."""
    if (restart is not None and RESTART_LINE.encode() in asked_text
            and asked_text.rstrip().endswith(MARK_PROMPT.encode().rstrip())):
        return restart, "restart"
    return (answers.pop(0) if answers else "EOF"), "list"


IN_CLOEXEC = 0o2000000
IN_NONBLOCK = 0o4000
IN_CREATE = 0x100
IN_MOVED_TO = 0x80
IN_EVENT = struct.Struct("iIII")


class Writes:
    """inotify(7) on the directory of one path: whether the tool has
    started writing it (its temporary name or the name itself made)."""

    def __init__(self, path):
        import ctypes
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.dir = os.path.dirname(path)
        self.name = os.path.basename(path)
        self.fd = self.libc.inotify_init1(IN_CLOEXEC | IN_NONBLOCK)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")
        if self.libc.inotify_add_watch(self.fd, self.dir.encode(), IN_CREATE | IN_MOVED_TO) < 0:
            os.close(self.fd)
            raise OSError(ctypes.get_errno(), "inotify_add_watch")

    def seen(self, pid):
        """'temp' or 'name' when a new name in the directory is the
        tool's temporary name for the path or the path itself, else
        None. Reads what is there without waiting."""
        try:
            data = os.read(self.fd, 65536)
        except BlockingIOError:
            return None
        return write_seen(data, self.name, pid)

    def close(self):
        os.close(self.fd)


def write_seen(data, name, pid):
    """From inotify events <data> (bytes): 'temp' when one names the
    temporary name ".<name>.tmp-<pid>", 'name' when one names <name>,
    else None (the first of either)."""
    temp = (".%s.tmp-%d" % (name, pid)).encode()
    off = 0
    while off + IN_EVENT.size <= len(data):
        _, mask, _, n = IN_EVENT.unpack_from(data, off)
        raw = data[off + IN_EVENT.size:off + IN_EVENT.size + n].split(b"\0", 1)[0]
        off += IN_EVENT.size + n
        if not mask & (IN_CREATE | IN_MOVED_TO):
            continue
        if raw == temp:
            return "temp"
        if raw == name.encode():
            return "name"
    return None


def place_temp(block, pid):
    """Create the temporary name of <block> for the tool <pid> (O_EXCL,
    0600, empty): its path, or None when it could not be made."""
    t = os.path.join(os.path.dirname(block), ".%s.tmp-%d" % (os.path.basename(block), pid))
    try:
        os.close(os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        return t
    except OSError:
        return None


def drive_pty(bundle, prefix, answers, block=None, fd3="frame", restart=None, when=None):
    import pty
    writes = Writes(when) if block and when else None
    trigger = None
    pid, fd = pty.fork()
    if pid == 0:
        try:
            child_exec(bundle, prefix, fd3)
        finally:
            os._exit(127)
    buf = b""
    pos = 0
    asked = 0
    timed_out = False
    deadline = time.monotonic() + LIMIT
    status = None
    blocked = None
    block_failed = False
    sent = []
    while True:
        if time.monotonic() > deadline:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
            break
        watched = [fd] if writes is None or trigger else [fd, writes.fd]
        r, _, _ = select.select(watched, [], [], 0.5)
        if writes is not None and not trigger and writes.fd in r:
            seen = writes.seen(pid)
            if seen:
                trigger = seen
                os.kill(pid, signal.SIGSTOP)
                try:
                    blocked = place_temp(block, pid)
                    block_failed = blocked is None
                finally:
                    os.kill(pid, signal.SIGCONT)
        if fd not in r:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b""
        if not data:
            # EIO also comes while no descriptor of the terminal is open
            # in the child (between its redirections and the tool's open
            # of /dev/tty): the end only once the child has exited.
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
                break
            time.sleep(0.05)
            continue
        buf += data
        if ASK_END.search(buf, pos):
            asked += 1
            a, src = pick_answer(buf[pos:], answers, restart)
            sent.append((src, a))
            pos = len(buf)
            if (src == "list" and block and not when and not answers and blocked is None
                    and not block_failed):
                blocked = place_temp(block, pid)
                block_failed = blocked is None
            time.sleep(ANSWER_DELAY)
            os.write(fd, b"\x04" if a == "EOF" else a.encode() + b"\n")
    if status is None:
        _, status = os.waitpid(pid, 0)
    try:
        os.close(fd)
    except OSError:
        pass
    if writes is not None:
        writes.close()
    with open(prefix + ".tty", "wb") as f:
        f.write(buf)
    block_mark = None
    if blocked is not None:
        try:
            os.unlink(blocked)
        except OSError:
            pass
        block_mark = "blocked-temp"
    elif block:
        block_mark = "blocked-temp-failed"
    if when:
        block_mark = [block_mark, "block-trigger=%s" % (trigger or "none")]
    return os.waitstatus_to_exitcode(status), buf, asked, timed_out, block_mark, sent


def drive_plain(bundle, prefix, fd3="frame"):
    """The same child as the pty's, in a new session with no terminal."""
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            devnull = os.open("/dev/null", os.O_RDWR)
            os.dup2(devnull, 0)
            if devnull != 0:
                os.close(devnull)
            child_exec(bundle, prefix, fd3)
        finally:
            os._exit(127)
    timed_out = False
    deadline = time.monotonic() + LIMIT
    while True:
        done, st = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        if time.monotonic() > deadline:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
            _, st = os.waitpid(pid, 0)
            break
        time.sleep(0.05)
    rc = os.waitstatus_to_exitcode(st)
    with open(prefix + ".tty", "wb") as f:
        f.write(b"")
    return rc, b"", 0, timed_out, None, []


def run(a):
    with open(a.bundle, "rb") as f:
        bundle = f.read()
    answers = [x for x in a.answers.split(",")] if a.answers else []
    fd3 = fd3_kind()
    if a.no_tty:
        rc, tty, asked, timed_out, block_mark, sent = drive_plain(bundle, a.prefix, a.fd3)
    else:
        rc, tty, asked, timed_out, block_mark, sent = drive_pty(bundle, a.prefix, answers,
                                                                a.block_temp, a.fd3,
                                                                a.restart,
                                                                a.block_temp_when)
    with open(a.prefix + ".out", "rb") as f:
        out = f.read()
    with open(a.prefix + ".err", "rb") as f:
        err = f.read()
    t = tty.replace(b"\r", b"").decode("ascii", "replace")
    o = out.decode("ascii", "replace")
    e = err.decode("ascii", "replace")
    m = []
    r = a.run
    m.append("%s:rc=%d" % (r, rc))
    m.append("%s:fd3-inherited=%s" % (r, fd3))
    m.append("%s:fd3-given=%s" % (r, a.fd3))
    if timed_out:
        m.append(r + ":timeout")
    for bm in ([block_mark] if isinstance(block_mark, str) else block_mark or []):
        m.append(r + ":" + bm)
    line = None
    for ln in e.splitlines():
        if ln.startswith("pezate-config-apply: refused: "):
            line = ln[len("pezate-config-apply: refused: "):]
            break
    if line is None:
        m.append(r + ":code=none")
    else:
        g = re.match(r"([a-z0-9_]+)(?: \(([a-z0-9_.]+)(?:, ([a-z0-9_.]+))?\))?", line)
        if g:
            m.append(r + ":code=" + g.group(1))
            if g.group(2):
                m.append(r + ":detail=" + g.group(2))
            if g.group(3):
                m.append(r + ":field=" + g.group(3))
    if "nothing was written" in e:
        m.append(r + ":hint-nothing-written")
    for ln in e.splitlines():
        w = re.match(r"pezate-config-apply: warning: ([a-z0-9_]+)", ln)
        if w:
            m.append(r + ":warning=" + w.group(1))
    m.append(r + (":tty-silent" if not tty else ":tty-used"))
    tl = t.split("\n")
    if t.startswith(SCREEN_HEADER) or t.startswith(REVIEW_HEADING + "\n\n" + SCREEN_HEADER):
        m.append(r + ":screen-header")
    for text, name in ((UNCHANGED_LINE, "unchanged-line"), (KEY_LINE, "key-line"),
                       (KEY_REPLACE_LINE, "key-replace-line")):
        if text in tl:
            m.append(r + ":" + name)
    if SCREEN_HEADER in tl:
        m.append(r + ":screen-header-line")
    # The offer: its screen comes first, exactly the heading, blank,
    # header, blank, the line, the risk sentence indented by four spaces,
    # blank, the question (the sentences wrapped).
    offer = r"%s\n\n%s\n\n%s\n    %s\n\n%s" % (re.escape(REVIEW_HEADING), loose(OFFER_HEADER),
                                            re.escape(OFFER_LINE), loose(OFFER_RISK),
                                            loose(OFFER_PROMPT))
    if re.match(offer, t):
        m.append(r + ":offer-screen-first")
    if paragraph(t, OFFER_HEADER):
        m.append(r + ":offer-header")
    m.append("%s:offer-prompts=%d" % (r, count(t, OFFER_PROMPT)))
    m.append("%s:offer-risk=%d" % (r, len(re.findall(r"^    " + loose(OFFER_RISK) + r" *$", t,
                                                     re.M))))
    if OFFER_LINE in tl:
        m.append(r + ":offer-line")
    if paragraph(t, OFFER_KEPT_LINE):
        m.append(r + ":offer-kept-line")
    if paragraph(t, DIFF_NOTICE):
        m.append(r + ":diff-notice")
    # The marked line of the offer asked again, with the same sentence.
    if re.search(r"^\[\d+/\d+\] " + re.escape(OFFER_LINE) + r"\n    " + loose(OFFER_RISK)
                 + r" *$", t, re.M):
        m.append(r + ":offer-marked-risk")
    m.append("%s:mark-prompts=%d" % (r, t.count(MARK_PROMPT)))
    m.append("%s:whole-prompts=%d" % (r, count(t, WHOLE_PROMPT) + count(t, WHOLE_PROMPT_OLD)))
    m.append("%s:unchanged-prompts=%d" % (r, count(t, UNCHANGED_PROMPT)
                                          + count(t, UNCHANGED_PROMPT_OLD)))
    m.append("%s:asked=%d" % (r, asked))
    for src, ans in sent:
        if src == "restart":
            m.append("%s:restart-answered=%s" % (r, ans))
    for ln in tl:
        g = re.match(r"\[(\d+)/(\d+)\] [+~-] ([a-z_.]+) .* \[([A-Z]+)\]$", ln)
        if g:
            m.append("%s:marked:%s=%s:%s" % (r, g.group(1), g.group(3), g.group(4)))
            m.append("%s:marked-total=%s" % (r, g.group(2)))
    if any(ln.endswith(DECLINED_LINE) for ln in tl):
        m.append(r + ":declined-line")
    ol = o.splitlines()
    m.extend(restart_marks(r, t, ol))
    for ln in ol:
        if ln.startswith("wrote "):
            p = ln[len("wrote "):]
            if p.endswith(KEY_SUFFIX):
                p = p[: -len(KEY_SUFFIX)]
                m.append(r + ":wrote-key-suffix")
            m.append(r + ":wrote=" + clean(p.split(" ")[0]))
    if NOTHING_WRITTEN_LINE in ol:
        m.append(r + ":nothing-written-line")
    if RESTORED_LINE in ol:
        m.append(r + ":restored-line")
    if RESTORED_COPY_KEPT_LINE in ol:
        m.append(r + ":restored-copy-kept-line")
    if FAILED_RECORD_NOT_SENT_LINE in ol:
        m.append(r + ":failed-record-not-sent-line")
    if any("pezate.toml.before-setup" in ln for ln in ol if not ln.startswith("wrote ")):
        m.append(r + ":names-copy")
    if RESTORE_FAILED_LINE in ol:
        m.append(r + ":restore-failed-line")
        i = ol.index(RESTORE_FAILED_LINE) + 1
        n = 0
        while i < len(ol) and ol[i].startswith("  /"):
            m.append(r + ":left=" + clean(ol[i][2:]))
            n += 1
            i += 1
        m.append("%s:left-total=%d" % (r, n))
        if ol[i:i + len(RESTORE_BY_HAND)] == RESTORE_BY_HAND:
            m.append(r + ":by-hand=restore")
        elif ol[i:i + len(CONFIG_KEPT_BY_HAND)] == CONFIG_KEPT_BY_HAND:
            m.append(r + ":by-hand=config-kept")
        elif ol[i:i + len(REMOVE_BY_HAND)] == REMOVE_BY_HAND:
            m.append(r + ":by-hand=remove")
        else:
            m.append(r + ":by-hand=other")
    if KEY_NOT_RESTORED_LINE in ol:
        m.append(r + ":key-not-restored-line")
        if [x for x in ol if x.strip()][-1] == KEY_NOT_RESTORED_LINE:
            m.append(r + ":key-not-restored-last")
    if a.done_line and a.done_line in ol:
        m.append(r + ":already-done-line")
    if a.key:
        k = a.key.encode()
        m.append(r + (":key-shown" if k in tty or k in out or k in err else ":key-not-shown"))
    for x in m:
        print(clean(x))


def restart_marks(r, t, ol):
    """The markers of the executor's restart and of the last screen. t:
    the terminal's text (no CR), ol: the lines of stdout."""
    m = []
    m.append("%s:restart-prompts=%d" % (r, len(RESTART_ASK.findall(t))))
    tl = t.split("\n")
    if any(re.match(r"\[\d+/\d+\] " + re.escape(RESTART_LINE) + "$", ln) for ln in tl):
        m.append(r + ":restart-line")
    if paragraph(t, RESTART_NOTE, "    "):
        m.append(r + ":restart-note")
    if RESTARTED_LINE in ol:
        m.append(r + ":restarted-line")
    if RESTART_FAILED_LINE in ol:
        m.append(r + ":restart-failed-line")
    last = [x for x in ol if x.strip()]
    for screen, name in ((FINAL_SCREEN, "final-screen-next"),
                         (FINAL_SCREEN_GROUP, "final-screen-group"),
                         (FINAL_SCREEN_OLD, "final-screen-old"),
                         (FINAL_SCREEN_UNCHANGED, "final-screen-unchanged")):
        if all(x in ol for x in screen):
            m.append(r + ":final-screen")
            m.append(r + ":" + name)
            # The last screen is the end of stdout.
            if last[-len(screen):] == screen:
                m.append(r + ":final-screen-last")
            break
    # The restart is told before the last screen.
    final = [ol.index(x) for x in FINAL_SCREEN[:1] + FINAL_SCREEN_GROUP[:1] if x in ol]
    if RESTARTED_LINE in ol and final and ol.index(RESTARTED_LINE) < min(final):
        m.append(r + ":restarted-before-final")
    # The hand-written apply's line on restarting the executor by hand.
    if EXECUTOR_RESTART_LINE in ol:
        m.append(r + ":executor-hint-line")
    return m


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("out")
    b.add_argument("--config", required=True)
    b.add_argument("--base", default="current")
    b.add_argument("--key")
    b.add_argument("--lang", default="en")
    b.add_argument("--extra-field", action="store_true")
    b.add_argument("--pad", type=int, default=0)
    r = sub.add_parser("run")
    r.add_argument("run")
    r.add_argument("prefix")
    r.add_argument("bundle")
    r.add_argument("--answers", default="")
    r.add_argument("--restart")
    r.add_argument("--no-tty", action="store_true")
    r.add_argument("--key")
    r.add_argument("--done-line", default="")
    r.add_argument("--block-temp")
    r.add_argument("--block-temp-when")
    r.add_argument("--fd3", choices=("frame", "closed"), default="frame")
    a = ap.parse_args()
    if a.cmd == "bundle":
        make_bundle(a)
    else:
        run(a)


if __name__ == "__main__":
    sys.exit(main())
