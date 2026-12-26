# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record how gpgv reports on stdout and stderr for an apt InRelease file.

Run by lib/gpgv_probe_guest.sh in a disposable test VM only, as root:
python3 -I gpgv_probe.py <out-dir> <work-dir>

A record, not a judgement. Every command, its exit code, the length and
SHA-256 of its stdout and its stderr verbatim go to
<out-dir>/gpgv-probe.txt; short facts are printed on stdout, one per
line, and become path-present markers. Nothing here talks to the
network: the InRelease files are the ones already in /var/lib/apt/lists
from the image build, and the only key made is a throwaway one in a
temporary home directory.

The form measured is
  env -i /usr/bin/gpgv --homedir <empty 0700 dir> --keyring <keyring>
      --status-fd 2 [human log option] --output - <file>
with the human log left as it is, sent to fd 3 opened on /dev/null
(--logger-fd 3) or to --log-file /dev/null (the name gpgv(1) gives);
on a good and a bad file also --logger-file, --logger-fd 3 with fd 3
closed, --log-file in a missing directory and --quiet.

Written from the manuals only: gpgv(1), gpg(1) (key generation and
export, the status line prefix) and setpriv(1).
"""

import glob
import gzip
import hashlib
import os
import shutil
import subprocess
import sys

OUT = sys.argv[1]
WORK = sys.argv[2]
REPORT = os.path.join(OUT, "gpgv-probe.txt")
GPGV = "/usr/bin/gpgv"
UBUNTU_KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
STATUS_PREFIX = b"[GNUPG:] "
PATH_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}

# name -> (extra argv, needs fd 3 on /dev/null). LOGGERS are run in
# every case; EXTRA_LOGGERS only on a good and a bad file.
LOGGERS = [
    ("default", [], False),
    ("logger-fd3-devnull", ["--logger-fd", "3"], True),
    ("log-file-devnull", ["--log-file", "/dev/null"], False),
]
EXTRA_LOGGERS = [
    ("logger-file-devnull", ["--logger-file", "/dev/null"], False),
    ("logger-fd3-closed", ["--logger-fd", "3"], False),
    ("log-file-unwritable", ["--log-file", "/nonexistent-dir/gpgv.log"], False),
    ("quiet", ["--quiet"], False),
]


def log(text):
    with open(REPORT, "a", encoding="ascii", errors="backslashreplace") as f:
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")


def mark(text):
    clean = "".join(c for c in text if c.isalnum() or c in "@._:=-+,/")
    print(clean[:150], flush=True)


def section(title):
    log("\n==== %s ====" % title)


def show(b):
    return b.decode("ascii", errors="backslashreplace")


def plain(argv, inp=None):
    """Run a helper command and log it with its output."""
    p = subprocess.run(argv, input=inp, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=PATH_ENV)
    log("$ %s\n[rc=%d]\n%s" % (" ".join(argv), p.returncode, show(p.stdout)))
    return p


def fresh_home(name, mode=0o700):
    h = os.path.join(WORK, "home-" + name)
    shutil.rmtree(h, ignore_errors=True)
    os.mkdir(h)
    os.chmod(h, mode)
    return h


def gpgv(case, home, keyring, target, logger="default", user=None,
         keep_home=False):
    """Run the fixed form once and record everything about it."""
    extra, fd3 = next((e, f) for n, e, f in LOGGERS + EXTRA_LOGGERS
                      if n == logger)
    argv = ["env", "-i", GPGV, "--homedir", home, "--keyring", keyring,
            "--status-fd", "2"] + extra + ["--output", "-", target]
    if user:
        argv = ["setpriv", "--reuid=" + user, "--regid=nogroup",
                "--clear-groups"] + argv
    if fd3:
        # as a shell caller would write it: 3>/dev/null
        argv = ["sh", "-c", 'exec "$@" 3>/dev/null', "sh"] + argv
    elif logger == "logger-fd3-closed":
        argv = ["sh", "-c", 'exec "$@" 3>&-', "sh"] + argv
    p = subprocess.run(argv, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=PATH_ENV)
    lines = p.stderr.splitlines()
    others = [ln for ln in lines if not ln.startswith(STATUS_PREFIX)]
    gpgv_lines = [ln for ln in lines if ln.startswith(b"gpgv:")]
    status_kw = [ln[len(STATUS_PREFIX):].split(b" ")[0].decode("ascii", "replace")
                 for ln in lines if ln.startswith(STATUS_PREFIX)]
    log("\n--- %s / logger=%s%s ---" % (case, logger,
                                        " / user=" + user if user else ""))
    log("$ " + " ".join(argv))
    log("exit=%d" % p.returncode)
    log("stdout: %d bytes sha256=%s" % (len(p.stdout),
                                         hashlib.sha256(p.stdout).hexdigest()))
    if p.stdout:
        log("stdout first line: %s" % show(p.stdout.split(b"\n", 1)[0]))
        log("stdout last line: %s" % show(p.stdout.rstrip(b"\n").rsplit(b"\n", 1)[-1]))
    log("stderr: %d bytes, %d lines, %d not starting with '[GNUPG:] ', "
        "%d starting with 'gpgv:'" % (len(p.stderr), len(lines), len(others),
                                      len(gpgv_lines)))
    log("stderr verbatim:\n" + show(p.stderr))
    if os.path.isdir(home):
        try:
            left = sorted(os.listdir(home))
        except OSError as e:
            left = ["<cannot list: %s>" % e]
        log("homedir after: %s" % (left or "empty"))
    else:
        log("homedir after: not a directory")
    tag = "%s:%s%s" % (case, logger, ":" + user if user else "")
    mark("gpgv:%s:rc=%d" % (tag, p.returncode))
    mark("gpgv:%s:stdout=%d" % (tag, len(p.stdout)))
    mark("gpgv:%s:only_status=%s" % (tag, "yes" if not others else
                                      "no-%d" % len(others)))
    mark("gpgv:%s:status=%s" % (tag, ",".join(status_kw) or "none"))
    if not keep_home and os.path.isdir(home) and home.startswith(WORK):
        shutil.rmtree(home, ignore_errors=True)
    return p


def all_loggers(case, keyring, target, **kw):
    for name, _, _ in LOGGERS:
        gpgv(case, fresh_home(case + "-" + name), keyring, target, name, **kw)


def manual():
    section("gpgv --version")
    plain([GPGV, "--version"])
    section("gpgv --help")
    plain([GPGV, "--help"])
    section("gpgv(1) as installed")
    pages = sorted(glob.glob("/usr/share/man/man1/gpgv.1*"))
    log("man page files: %s" % (pages or "none"))
    for page in pages:
        try:
            raw = gzip.open(page).read() if page.endswith(".gz") \
                else open(page, "rb").read()
        except OSError as e:
            log("cannot read %s: %s" % (page, e))
            continue
        log("--- raw roff of %s ---\n%s" % (page, show(raw)))
    if shutil.which("man"):
        p = subprocess.run(["man", "-P", "cat", "gpgv"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT,
                           env=dict(PATH_ENV, MANWIDTH="80"))
        log("--- man -P cat gpgv [rc=%d] ---\n%s" % (p.returncode, show(p.stdout)))
    else:
        log("man: not installed")
    section("/usr/share/doc/gpgv")
    plain(["ls", "-la", "/usr/share/doc/gpgv"])
    plain(["dpkg-query", "-W", "-f=${Package} ${Version}\n", "gpgv", "gpg",
           "gnupg", "ubuntu-keyring"])
    plain(["dpkg", "-L", "gpgv"])


def throwaway_keyring():
    section("throwaway key (gpg, temporary homedir)")
    gh = os.path.join(WORK, "gpg-gen")
    shutil.rmtree(gh, ignore_errors=True)
    os.mkdir(gh, 0o700)
    if not shutil.which("gpg"):
        log("gpg: not installed")
        return None
    plain(["gpg", "--homedir", gh, "--batch", "--pinentry-mode", "loopback",
           "--passphrase", "", "--quick-generate-key",
           "Probe Key <probe@example.invalid>", "ed25519", "sign", "never"])
    kr = os.path.join(WORK, "unrelated.gpg")
    with open(kr, "wb") as f:
        p = subprocess.run(["gpg", "--homedir", gh, "--batch", "--export"],
                           stdout=f, stderr=subprocess.PIPE, env=PATH_ENV)
    log("export rc=%d size=%d stderr=%s" % (p.returncode, os.path.getsize(kr),
                                            show(p.stderr)))
    plain(["gpgconf", "--homedir", gh, "--kill", "all"])
    shutil.rmtree(gh, ignore_errors=True)
    os.chmod(kr, 0o644)
    return kr if p.returncode == 0 and os.path.getsize(kr) > 0 else None


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    os.chmod(WORK, 0o755)
    manual()

    section("InRelease files in /var/lib/apt/lists")
    found = sorted(glob.glob("/var/lib/apt/lists/*InRelease"))
    plain(["ls", "-la", "/var/lib/apt/lists"])
    plain(["ls", "-la", UBUNTU_KEYRING])
    mark("gpgv:inrelease_count=%d" % len(found))
    if not found:
        log("no InRelease file in /var/lib/apt/lists")
        mark("probe:gpgv:no-inrelease")
        return
    for f in found:
        log("%s: %d bytes sha256=%s" % (f, os.path.getsize(f),
                                        hashlib.sha256(open(f, "rb").read()).hexdigest()))

    section("case 1: real InRelease files, Ubuntu keyring")
    for i, f in enumerate(found):
        loggers = LOGGERS if i == 0 else LOGGERS[:2]
        for name, _, _ in loggers:
            gpgv("c1-file%d" % i, fresh_home("c1-%d-%s" % (i, name)),
                 UBUNTU_KEYRING, f, name)
    src = found[0]
    data = open(src, "rb").read()
    log("primary file: %s" % src)
    section("case 1b: other ways to send the human log away (good file)")
    for name, _, _ in EXTRA_LOGGERS:
        gpgv("c1x", fresh_home("c1x-" + name), UBUNTU_KEYRING, src, name)

    def put(name, b):
        p = os.path.join(WORK, name)
        with open(p, "wb") as fh:
            fh.write(b)
        os.chmod(p, 0o644)
        return p

    section("case 2: one byte changed inside the signed body")
    start = data.find(b"\n\n")
    pos = start + 2 if start >= 0 else len(data) // 4
    old = data[pos:pos + 1]
    new = b"X" if old != b"X" else b"Y"
    log("changed offset %d from %r to %r (first byte after the armor header "
        "blank line)" % (pos, old, new))
    bad = put("bad.InRelease", data[:pos] + new + data[pos + 1:])
    all_loggers("c2-badbyte", UBUNTU_KEYRING, bad)
    for name, _, _ in EXTRA_LOGGERS[1:]:
        gpgv("c2x", fresh_home("c2x-" + name), UBUNTU_KEYRING, bad, name)

    section("case 3: unrelated keyring")
    kr = throwaway_keyring()
    if kr:
        all_loggers("c3-unrelated", kr, src)
    else:
        mark("gpgv:c3:no-throwaway-key")
    empty = put("empty.gpg", b"")
    gpgv("c3-empty-keyring", fresh_home("c3-empty"), empty, src)
    gpgv("c3-missing-keyring", fresh_home("c3-missing"),
         os.path.join(WORK, "no-such.gpg"), src)

    section("case 4: two clearsigned blocks, text around the block")
    two = put("two.InRelease", data + data)
    all_loggers("c4-two-same", UBUNTU_KEYRING, two)
    if len(found) > 1:
        two2 = put("two-diff.InRelease", data + open(found[1], "rb").read())
        log("c4-two-diff: %s then %s" % (found[0], found[1]))
        all_loggers("c4-two-diff", UBUNTU_KEYRING, two2)
    after = put("after.InRelease", data + b"Trailing: text after the signature\n")
    all_loggers("c4-text-after", UBUNTU_KEYRING, after)
    before = put("before.InRelease", b"Leading: text before the block\n\n" + data)
    all_loggers("c4-text-before", UBUNTU_KEYRING, before)

    section("case 5: homedir missing or not writable")
    missing = os.path.join(WORK, "no-such-home")
    for name, _, _ in LOGGERS[:2]:
        gpgv("c5-missing-root", missing, UBUNTU_KEYRING, src, name)
    h = fresh_home("c5-ro-root", 0o500)
    gpgv("c5-ro-0500-root", h, UBUNTU_KEYRING, src, "logger-fd3-devnull")
    h = fresh_home("c5-file")
    os.rmdir(h)
    put("home-c5-file", b"")
    gpgv("c5-home-is-file-root", h, UBUNTU_KEYRING, src, "logger-fd3-devnull")
    os.unlink(h)
    for name, _, _ in LOGGERS[:2]:
        gpgv("c5-missing-nobody", missing, UBUNTU_KEYRING, src, name,
             user="nobody")
        h = fresh_home("c5-rootowned-%s" % name, 0o700)
        gpgv("c5-root-0700-nobody", h, UBUNTU_KEYRING, src, name,
             user="nobody")
        h = fresh_home("c5-nobody-ro-%s" % name, 0o500)
        os.chown(h, 65534, 65534)
        gpgv("c5-own-0500-nobody", h, UBUNTU_KEYRING, src, name,
             user="nobody")
        h = fresh_home("c5-nobody-rw-%s" % name, 0o700)
        os.chown(h, 65534, 65534)
        gpgv("c5-own-0700-nobody", h, UBUNTU_KEYRING, src, name,
             user="nobody")
    h = fresh_home("c5-0755-root", 0o755)
    gpgv("c5-0755-root", h, UBUNTU_KEYRING, src, "logger-fd3-devnull")

    section("case 6: human log not redirected")
    log("(the logger=default runs above are case 6; one more here)")
    gpgv("c6-default", fresh_home("c6"), UBUNTU_KEYRING, src, "default")
    gpgv("c6-default-badbyte", fresh_home("c6b"), UBUNTU_KEYRING, bad, "default")


if __name__ == "__main__":
    main()
    mark("probe:gpgv:done")
