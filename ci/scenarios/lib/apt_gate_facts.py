# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record the facts the executor's apt-lists signature gate would read
on the image's own InRelease files. A record, not a judgement.

Run by lib/apt_gate_guest.sh in a disposable test VM only, as root:
python3 -I apt_gate_facts.py <out-dir> <work-dir> <lists-copy-dir>
    <keyring> <os-id> <codename>

<lists-copy-dir> holds copies of the image's *_InRelease files, taken
before anything else ran (phase apt-gate-keep). Nothing is fetched and
the real lists are never written: every file is read into memory and
piped to gpgv on stdin, as pezate does, and the changed copy of the
tamper run exists only in memory.

gpgv runs as nobody (runuser), in a fresh empty home directory of
nobody's (0700) below <work-dir>, with the arguments of pezate's fixed
call (pezate-apt-index gpgv.rs, Gpgv::args):
  env -i /usr/bin/gpgv --homedir <home> --keyring <keyring>
      --log-file /dev/null --status-fd 2 --output - -- -
<keyring> is the file the release's row of pezate's DISTROS names
(Debian 12 debian-archive-keyring.gpg, Debian 13 its .pgp name, Ubuntu
ubuntu-archive-keyring.gpg).

Every command, its exit code and its stderr verbatim go to
<out-dir>/apt-gate-gpgv.txt; short facts are printed on stdout, one
per line, and become path-present markers (lib/apt_gate_guest.sh lists
them). The Valid-Until rule applied in the valid-until-rule markers is
the one the gate's documentation states (pezate-apt-index lists.rs,
ListsIndex::security_gate); it is computed here from the file's text,
not observed from pezate.

Written from the manuals only: gpgv(1), runuser(1), GnuPG's doc/DETAILS
(the status keywords, read as documentation), RFC 2822 section 3.3 (the
date format) and the Debian repository format wiki (InRelease fields).
"""

import email.utils
import os
import pwd
import re
import shutil
import subprocess
import sys
import time

OUT, WORK, LISTS, KEYRING, OS_ID, CODENAME = sys.argv[1:7]
REPORT = os.path.join(OUT, "apt-gate-gpgv.txt")
GPGV = "/usr/bin/gpgv"
USER = "nobody"
STATUS_PREFIX = b"[GNUPG:] "
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}
MAX_FILE = 16 * 1024 * 1024
# The status keywords counted for each run (gpgv(1), doc/DETAILS).
COUNTED = ["NEWSIG", "GOODSIG", "VALIDSIG", "EXPKEYSIG", "REVKEYSIG",
           "BADSIG", "EXPSIG", "ERRSIG", "NO_PUBKEY", "NODATA", "FAILURE",
           "ERROR"]
FIELDS = ["Origin", "Suite", "Codename", "Date", "Valid-Until"]
WORD = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,63}$")


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text if c.isalnum() or c in "@._:=-+,/")
    print(clean[:150], flush=True)


def show(b):
    return b.decode("ascii", errors="backslashreplace")


def signed_part(data):
    """The text between the cleartext header and the signature block
    (record only: the fields shown are not trusted for anything)."""
    begin = data.find(b"-----BEGIN PGP SIGNED MESSAGE-----")
    sig = data.find(b"\n-----BEGIN PGP SIGNATURE-----")
    if begin < 0 or sig < 0:
        return None, None
    blank = data.find(b"\n\n", begin)
    if blank < 0 or blank > sig:
        return None, None
    return blank + 2, sig


def fields(body):
    got = {}
    for line in body.decode("utf-8", errors="replace").split("\n"):
        m = re.match(r"^([A-Za-z-]+):[ \t]*(.*?)[ \t\r]*$", line)
        if m and m.group(1) in FIELDS and m.group(1) not in got:
            got[m.group(1)] = m.group(2)
    return got


def epoch(text):
    if not text:
        return None
    t = email.utils.parsedate_tz(text)
    if t is None:
        return None
    try:
        return email.utils.mktime_tz(t)
    except (OverflowError, ValueError):
        return None


def is_security(f):
    """The security suite of this release, as the gate's documentation
    names it (pezate-apt-index lib.rs, SecurityNaming)."""
    suite, codename, origin = f.get("Suite"), f.get("Codename"), f.get("Origin")
    if OS_ID == "debian":
        return (origin == "Debian" and codename == CODENAME + "-security"
                and re.match(r"^[a-z]+-security$", suite or "") is not None)
    return (origin == "Ubuntu" and suite == CODENAME + "-security"
            and codename == CODENAME)


def home():
    pw = pwd.getpwnam(USER)
    h = os.path.join(WORK, "home-%d" % time.monotonic_ns())
    os.mkdir(h, 0o700)
    os.chown(h, pw.pw_uid, pw.pw_gid)
    return h


def gpgv(tag, data):
    """pezate's fixed gpgv call, as nobody, on <data> piped to stdin.
    Returns (exit code, {keyword: count})."""
    h = home()
    argv = ["runuser", "-u", USER, "--", "env", "-i", GPGV,
            "--homedir", h, "--keyring", KEYRING, "--log-file", "/dev/null",
            "--status-fd", "2", "--output", "-", "--", "-"]
    try:
        p = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=PATH_ENV, timeout=120)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        rc, out, err = -1, b"", b"timed out"
    shutil.rmtree(h, ignore_errors=True)
    counts = {k: 0 for k in COUNTED}
    for ln in err.splitlines():
        if ln.startswith(STATUS_PREFIX):
            kw = ln[len(STATUS_PREFIX):].split(b" ")[0].decode("ascii", "replace")
            if kw in counts:
                counts[kw] += 1
    log("\n--- %s ---\n$ %s < (%d bytes)\nexit=%d\nstdout: %d bytes\n"
        "stderr verbatim:\n%s" % (tag, " ".join(argv), len(data), rc,
                                  len(out), show(err)))
    return rc, counts


def counts_marks(tag, rc, c):
    mark("%s:gpgv-rc=%d" % (tag, rc))
    for k in COUNTED:
        mark("%s:%s=%d" % (tag, k.lower().replace("_", "-"), c[k]))


def tamper(label, data, start, end):
    """One byte of the signed text changed, in memory only."""
    body = data[start:end]
    at = None
    for needle, what in ((b"Origin: ", "origin"), (b"Suite: ", "suite"),
                         (b"Date: ", "date")):
        i = body.find(needle)
        if i >= 0 and i + len(needle) < len(body):
            at, kind = start + i + len(needle), what
            break
    if at is None:
        mark("tamper:%s:skipped=no-field" % label)
        return
    b = bytearray(data)
    b[at] = ord("x") if b[at] != ord("x") else ord("y")
    mark("tamper:%s:changed=%s-first-byte" % (label, kind))
    rc, c = gpgv("tamper " + label, bytes(b))
    counts_marks("tamper:" + label, rc, c)


def main():
    now = int(time.time())
    mark("image:now=%d" % now)
    mark("image:now-date=%s" % time.strftime("%Y-%m-%d", time.gmtime(now)))
    p = subprocess.run([GPGV, "--version"], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=PATH_ENV)
    first = show(p.stdout).split("\n", 1)[0]
    log("$ gpgv --version | head -1\n%s" % first)
    m = re.search(r"([0-9]+\.[0-9]+(\.[0-9]+)?)", first)
    mark("gpgv:version=%s" % (m.group(1) if m else "unknown"))
    mark("gpgv:keyring=%s" % os.path.basename(KEYRING))
    try:
        with open(KEYRING, "rb") as f:
            head = f.read(16)
        mark("gpgv:keyring-format=%s" % ("armored" if head.startswith(b"-----BEGIN")
                                         else "binary"))
    except OSError:
        mark("gpgv:keyring-format=unreadable")
    names = sorted(n for n in os.listdir(LISTS) if n.endswith("_InRelease"))
    mark("inrelease:count=%d" % len(names))
    seen = set()
    for i, name in enumerate(names, 1):
        path = os.path.join(LISTS, name)
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            mark("inrelease:n%d:skipped=too-large" % i)
            continue
        start, end = signed_part(data)
        fl = fields(data[start:end]) if start is not None else {}
        suite = (fl.get("Suite") or "").lower()
        label = suite if WORD.match(suite) and suite not in seen else "n%d" % i
        seen.add(label)
        log("\n==== %s: %s ====" % (label, name))
        for k in FIELDS:
            log("%s: %s" % (k, fl.get(k, "(none)")))
        tag = "inrelease:" + label
        cn = (fl.get("Codename") or "").lower()
        mark("%s:codename=%s" % (tag, cn if WORD.match(cn) else "other"))
        sec = is_security(fl)
        mark("%s:security=%s" % (tag, "yes" if sec else "no"))
        mark("%s:mtime=%d" % (tag, int(os.stat(path).st_mtime)))
        date = epoch(fl.get("Date"))
        until = epoch(fl.get("Valid-Until"))
        mark("%s:date=%s" % (tag, "missing" if date is None else date))
        if date is not None:
            mark("%s:age-hours=%d" % (tag, (now - date) // 3600))
        if until is None:
            state = "missing"
        elif until < now:
            state = "past"
            mark("%s:hours-past-valid-until=%d" % (tag, (now - until) // 3600))
        else:
            state = "future"
        mark("%s:valid-until=%s" % (tag, "missing" if until is None else until))
        mark("%s:valid-until-state=%s" % (tag, state))
        if sec:
            # The rule the gate's documentation states for a package of
            # this suite; computed here, not observed.
            rule = {"past": "refuse-valid-until", "future": "pass"}.get(state)
            if rule is None:
                rule = ("refuse-valid-until-missing" if OS_ID == "debian"
                        else "pass-no-valid-until")
            mark("%s:valid-until-rule=%s" % (tag, rule))
        rc, c = gpgv(label + " " + name, data)
        counts_marks(tag, rc, c)
        if start is not None:
            tamper(label, data, start, end)
        else:
            mark("tamper:%s:skipped=no-signed-text" % label)
    mark("facts:done")


if __name__ == "__main__":
    main()
