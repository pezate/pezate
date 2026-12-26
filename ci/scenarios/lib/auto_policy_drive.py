# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/auto_policy_cli_guest.sh inside a disposable test VM, as root.
# Drives `pezate-config-apply --auto-policy` on a pseudo-terminal (pty(7))
# as its code expects: the policy screen and the question are written to
# the controlling terminal, an answer is typed only after its question
# is shown (the tool drops typed-ahead input), and ssh-keygen asks
# for the key's passphrase on the same terminal.
#
#   auto_policy_drive.py <run> <prefix> [--answer y|n|ENTER|EOF]
#       [--pass-file <f>] [--canary <path>] [--key <path>]
#       [--uid <n>] [--gid <n>] [--env K=V]... -- <argv>...
#
# <argv> runs as the session leader of the pty, with the environment
# PATH, TERM and LANG and the --env pairs. The driver keeps:
#   <prefix>.tty     what the terminal showed (carriage returns removed)
#   <prefix>.shown   the policy line shown after the header, if any
#   <prefix>.placed  "<hash> <fingerprint> <until>" of the placed line
# and prints one marker per line, "<run>:<marker>":
#   rc=<n> | timeout              the exit status of <argv>
#   refused=<code>                "pezate-config-apply: refused: <code>"
#   prompt=sign | prompt=replace  the question that was shown
#   prompts=<n>                   questions shown
#   answered=<y|n|ENTER|EOF>      what was typed at the question
#   screen:old-header, screen:old-not-shown, screen:header,
#   screen:note, screen:in-advance, screen:signing-line,
#   screen:declined-line, screen:placed-line, screen:mode-line,
#   screen:wrote-policy, screen:wrote-signature
#   shown:canonical | shown:not-canonical | shown:unparsed
#   shown:<field>=<value> for schema, mode, enabled, protection_level,
#     restore_backend; shown:host_id=this-host|other;
#     shown:policy_id=hex32|other; shown:validity-seconds=<n>;
#     shown:issued-near-now | shown:issued-far; shown:fields=<n>
#   shown:before-prompt          the policy line came before the question
#   tool:seen, tool:fd:count=<n>, tool:fd:canary=present|absent
#     (at the question, /proc/<pid>/fd of pezate-config-apply)
#   With --pass-file, once the signing line is shown: the ssh-keygen child
#   of the tool is looked for, and once the terminal shows its passphrase
#   question, its /proc entries are recorded, then the passphrase is
#   typed (it is never printed or written anywhere):
#   child:seen | child:not-seen, child:prompt-seen | child:prompt-not-seen
#   child:uid=user|other, child:gid=user|other, child:groups=none|other,
#   child:nonewprivs=<n>, child:env=<NAME,NAME>, child:cwd=root|other,
#   child:fd:<n>=<kind> (kind: pipe, tty, key, canary, null, socket,
#     other), child:fd-count=<n>, child:fd-beyond-2=<n>,
#   child:parent=tool | child:parent=other
#   passphrase:typed
# Nothing here prints a key, a passphrase or a signature.

import argparse
import calendar
import json
import os
import pty
import re
import select
import signal
import sys
import time

TOOL = "/usr/sbin/pezate-config-apply"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
HOST_ID_FILE = "/run/pezate-exec/host_id"
LIMIT = 180

POLICY_HEADER = "The automatic-approval policy to sign (/etc/pezate/auto-approval/policy.json):"
OLD_HEADER = "The policy in place now (it would be replaced):"
OLD_NOT_SHOWN = "(the file in place is not printable text; it is not shown)"
NOTE_START = 'With it, and with [approval] mode = "auto-low-risk" and [rollback] mode = "auto" in'
IN_ADVANCE = ("Signing a policy is your approval, given in advance, of every procedure it "
              "covers; pezate does not ask you again before it applies them. A rollback itself "
              "can fail.")
SIGN_Q = "Type y to sign [y/N]: "
REPLACE_Q = "Type y to replace [y/N]: "
SIGNING_LINE = ("ssh-keygen now signs the policy as you; it asks for your approval key's "
                "passphrase.")
DECLINED_LINE = "Nothing was written."
MODE_START = 'It takes effect only with [approval] mode = "auto-low-risk"'
PLACED_RE = re.compile(
    r"Automatic approval policy placed: /etc/pezate/auto-approval/policy\.json "
    r"\((\S+), signed by (\S+), until (\S+)\)\.")
REFUSED_RE = re.compile(r"pezate-config-apply: refused: ([a-z0-9_]+)")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def marks_out(run, items):
    for m in items:
        print("%s:%s" % (run, m))


def readlink(p):
    try:
        return os.readlink(p)
    except OSError:
        return None


def pids_with_exe(exe):
    out = []
    for n in os.listdir("/proc"):
        if n.isdigit() and readlink("/proc/%s/exe" % n) == exe:
            out.append(int(n))
    return out


def status_fields(pid):
    f = {}
    try:
        with open("/proc/%d/status" % pid) as s:
            for line in s:
                k, _, v = line.partition(":")
                f[k] = v.strip()
    except OSError:
        pass
    return f


def fd_kind(target, key, canary):
    if target is None:
        return "gone"
    if target.startswith("pipe:"):
        return "pipe"
    if target.startswith("socket:"):
        return "socket"
    if target.startswith("/dev/pts/") or target in ("/dev/tty", "/dev/console"):
        return "tty"
    if target == "/dev/null":
        return "null"
    if key and target == key:
        return "key"
    if canary and target == canary:
        return "canary"
    return "other"


def fds(pid):
    try:
        names = os.listdir("/proc/%d/fd" % pid)
    except OSError:
        return {}
    return {int(n): readlink("/proc/%d/fd/%s" % (pid, n)) for n in names if n.isdigit()}


def env_names(pid):
    try:
        with open("/proc/%d/environ" % pid, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    names = sorted({e.split(b"=", 1)[0].decode("ascii", "replace") for e in raw.split(b"\0") if e})
    return ",".join(n if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", n) else "other" for n in names)


def child_marks(pid, tool, a):
    m = ["child:seen"]
    st = status_fields(pid)
    ids = lambda k: st.get(k, "").split()
    m.append("child:uid=" + ("user" if ids("Uid") and all(x == str(a.uid) for x in ids("Uid")) else "other"))
    m.append("child:gid=" + ("user" if ids("Gid") and all(x == str(a.gid) for x in ids("Gid")) else "other"))
    m.append("child:groups=" + ("none" if st.get("Groups", "x") == "" else "other"))
    nn = st.get("NoNewPrivs", "unknown")
    m.append("child:nonewprivs=" + (nn if nn in ("0", "1") else "unknown"))
    m.append("child:parent=" + ("tool" if tool is not None and st.get("PPid") == str(tool) else "other"))
    e = env_names(pid)
    m.append("child:env=" + (e if e is not None else "unreadable"))
    m.append("child:cwd=" + ("root" if readlink("/proc/%d/cwd" % pid) == "/" else "other"))
    f = fds(pid)
    for n in sorted(f):
        m.append("child:fd:%d=%s" % (n, fd_kind(f[n], a.key, a.canary)))
    m.append("child:fd-count=%d" % len(f))
    m.append("child:fd-beyond-2=%d" % len([n for n in f if n > 2]))
    return m


def tool_marks(pid, a):
    f = fds(pid)
    kinds = [fd_kind(t, a.key, a.canary) for t in f.values()]
    return ["tool:seen", "tool:fd:count=%d" % len(f),
            "tool:fd:canary=" + ("present" if "canary" in kinds else "absent")]


def shown_marks(line, prompt_at, line_at):
    m = []
    if line_at is not None and prompt_at is not None and line_at < prompt_at:
        m.append("shown:before-prompt")
    try:
        p = json.loads(line)
    except ValueError:
        return m + ["shown:unparsed"]
    if not isinstance(p, dict):
        return m + ["shown:unparsed"]
    canon = json.dumps(p, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    m.append("shown:canonical" if canon == line else "shown:not-canonical")
    m.append("shown:fields=%d" % len(p))
    for k in ("schema", "mode", "protection_level", "restore_backend"):
        v = p.get(k)
        m.append("shown:%s=%s" % (k, v if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9./_-]{1,40}", v) else "other"))
    m.append("shown:enabled=" + {True: "true", False: "false"}.get(p.get("enabled"), "other"))
    try:
        with open(HOST_ID_FILE) as f:
            host = f.read().strip()
    except OSError:
        host = None
    m.append("shown:host_id=" + ("this-host" if host and p.get("host_id") == host else "other"))
    pid = p.get("policy_id")
    m.append("shown:policy_id=" + ("hex32" if isinstance(pid, str) and HEX32.match(pid) else "other"))
    ia, na = p.get("issued_at"), p.get("not_after")
    if isinstance(ia, str) and isinstance(na, str) and TIME_RE.match(ia) and TIME_RE.match(na):
        t = lambda s: calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
        m.append("shown:validity-seconds=%d" % (t(na) - t(ia)))
        now = int(time.time())
        m.append("shown:issued-near-now" if abs(now - t(ia)) <= 600 else "shown:issued-far")
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("prefix")
    ap.add_argument("--answer")
    ap.add_argument("--pass-file")
    ap.add_argument("--canary")
    ap.add_argument("--key")
    ap.add_argument("--uid", type=int, default=-1)
    ap.add_argument("--gid", type=int, default=-1)
    ap.add_argument("--env", action="append", default=[])
    # The command is everything after the first "--" (argparse's
    # REMAINDER would also swallow the options given before it).
    args = sys.argv[1:]
    if "--" not in args:
        sys.exit("no command")
    cut = args.index("--")
    a = ap.parse_args(args[:cut])
    argv = args[cut + 1:]
    if not argv:
        sys.exit("no command")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "xterm", "LANG": "C.UTF-8"}
    for kv in a.env:
        k, _, v = kv.partition("=")
        env[k] = v
    passphrase = None
    if a.pass_file:
        with open(a.pass_file, "rb") as f:
            passphrase = f.read().strip()

    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)

    run = a.run
    m = []
    buf = b""
    start = time.monotonic()
    answered = False
    prompts = 0
    prompt_at = None
    signing_at = None
    sign_deadline = None
    child_done = False
    rc = None
    eof = False
    while True:
        if time.monotonic() - start > LIMIT:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            m.append("timeout")
            break
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try:
                d = os.read(fd, 4096)
            except OSError:
                d = b""
            if not d:
                eof = True
            buf += d
        text = buf.decode("utf-8", "replace").replace("\r", "")
        # The question: answer once, after it is shown.
        if not answered:
            q = None
            if text.endswith(SIGN_Q) or SIGN_Q in text:
                q = "sign"
            elif text.endswith(REPLACE_Q) or REPLACE_Q in text:
                q = "replace"
            if q is not None:
                prompts += 1
                prompt_at = text.find(SIGN_Q if q == "sign" else REPLACE_Q)
                m.append("prompt=" + q)
                tools = pids_with_exe(TOOL)
                if tools:
                    m.extend(tool_marks(tools[0], a))
                if a.answer is not None:
                    w = {"ENTER": b"\n", "EOF": b"\x04"}.get(a.answer, a.answer.encode() + b"\n")
                    os.write(fd, w)
                    m.append("answered=" + a.answer)
                answered = True
        # The signing child and its passphrase question.
        if passphrase is not None and not child_done and SIGNING_LINE in text:
            if signing_at is None:
                signing_at = text.find(SIGNING_LINE) + len(SIGNING_LINE)
                sign_deadline = time.monotonic() + 60
            after = text[signing_at:]
            tools = pids_with_exe(TOOL)
            kids = [k for k in pids_with_exe(SSH_KEYGEN)
                    if tools and status_fields(k).get("PPid") == str(tools[0])]
            if kids and "assphrase" in after:
                m.extend(child_marks(kids[0], tools[0] if tools else None, a))
                m.append("child:prompt-seen")
                os.write(fd, passphrase + b"\n")
                m.append("passphrase:typed")
                child_done = True
            elif time.monotonic() > sign_deadline:
                m.append("child:seen" if kids else "child:not-seen")
                m.append("child:prompt-not-seen")
                child_done = True
        if rc is None:
            p, st = os.waitpid(pid, os.WNOHANG)
            if p == pid:
                rc = os.waitstatus_to_exitcode(st)
        if rc is not None and (eof or not r):
            # Read what is left, then stop.
            try:
                while True:
                    r2, _, _ = select.select([fd], [], [], 0.2)
                    if not r2:
                        break
                    d = os.read(fd, 4096)
                    if not d:
                        break
                    buf += d
            except OSError:
                pass
            break
    if passphrase is not None and not child_done and signing_at is not None:
        m.append("child:prompt-not-seen")
    if passphrase is not None and signing_at is None:
        m.append("child:no-signing-line")
    os.close(fd)
    if rc is not None:
        m.append("rc=%d" % rc)

    text = buf.decode("utf-8", "replace").replace("\r", "")
    with open(a.prefix + ".tty", "w", encoding="utf-8") as f:
        f.write(text)
    lines = text.split("\n")
    m.append("prompts=%d" % prompts)
    for c in REFUSED_RE.findall(text):
        m.append("refused=" + c)
    for needle, mk in ((OLD_HEADER, "old-header"), (OLD_NOT_SHOWN, "old-not-shown"),
                       (POLICY_HEADER, "header"), (NOTE_START, "note"),
                       (IN_ADVANCE, "in-advance"), (SIGNING_LINE, "signing-line"),
                       (MODE_START, "mode-line")):
        if needle in text:
            m.append("screen:" + mk)
    if any(l.strip() == DECLINED_LINE for l in lines):
        m.append("screen:declined-line")
    if "wrote /etc/pezate/auto-approval/policy.json" in lines:
        m.append("screen:wrote-policy")
    if "wrote /etc/pezate/auto-approval/policy.json.sig" in lines:
        m.append("screen:wrote-signature")
    pm = PLACED_RE.search(text)
    if pm:
        m.append("screen:placed-line")
        with open(a.prefix + ".placed", "w") as f:
            f.write("%s %s %s\n" % pm.groups())
    if POLICY_HEADER in lines:
        i = lines.index(POLICY_HEADER)
        if i + 1 < len(lines):
            shown = lines[i + 1]
            with open(a.prefix + ".shown", "w", encoding="utf-8") as f:
                f.write(shown)
            m.extend(shown_marks(shown, prompt_at, text.find(shown)))
    marks_out(run, m)


if __name__ == "__main__":
    main()
