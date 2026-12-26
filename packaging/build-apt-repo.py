# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Build the unsigned static apt repository tree of a release.

Usage:
    SOURCE_DATE_EPOCH=<seconds> python3 -I packaging/build-apt-repo.py \\
        [--suite SUITE]... [--valid-days N] --output <new or empty dir> <file.deb>...

It writes, under the output directory (the root of the repository, the
URL that install_pezate.sh writes into URIs:), for each suite given
with --suite (noble when none is given):

    pool/main/<p>/<package>/<file.deb>      each .deb, copied unchanged
    dists/<suite>/main/binary-amd64/Packages
    dists/<suite>/main/binary-amd64/Packages.gz
    dists/<suite>/main/binary-amd64/by-hash/SHA256/<sha256>  (both indexes)
    dists/<suite>/Release

and prints, last, one line per suite, sorted by suite name:
"<sha256 of Release>  dists/<suite>/Release". It never signs: the
maintainer makes dists/<suite>/InRelease (the clearsigned Release) by
hand on the signing machine, one per suite; the unsigned Release stays
in the tree. It uses no network and never calls gpg.

The suites (bookworm, trixie, noble, resolute), the
component (main) and the architecture (amd64) are the ones
install_pezate.sh writes into its deb822 source on Debian 12, Debian
13, Ubuntu 24.04 and Ubuntu 26.04, and the only package accepted is the
one its apt pin lets apt install (pezate; every other package of the
repository is pinned to -1). The tests check that these agree with
install_pezate.sh and with packaging/deb-target.sh. A release version
names the release it was made for (<upstream>-1~<target>.<N>, see
packaging/deb-release-version.sh); a .deb whose version names the
target of another suite is refused, so a package for one release
cannot be published in the suite of another.

--suite may be given more than once (each suite at most once), to
build several suites into one tree in one run. With one suite, a .deb
with no ~<target>.<N> at the end of its version is accepted into it.
With two or more, every .deb must end in ~<target>.<N> and goes into
the suite of that target; all the suites share one pool, and they are
built with the same SOURCE_DATE_EPOCH and --valid-days, so every
Release has the same Date and Valid-Until. A tree is always built
whole, from all the .deb files to keep: a suite cannot be added to an
existing tree. <p> is the first
letter of the package name ("lib" and the next letter for a name
starting with "lib").

Release holds Origin, Label, Suite, Codename, Date, Valid-Until,
Architectures, Components, Acquire-By-Hash: yes and SHA256. Only
SHA256 is written, in Release and in Packages: the format requires a
SHA-2 hash (SHA256 or SHA512) and says clients must not rely on MD5Sum
or SHA1 for security, and MD5Sum is only recommended for an unsigned
Release, which is never published here.

Packages holds one stanza per .deb: the fields of its control file as
`dpkg-deb -f <file>` prints them (Package moved first, the others in
their order, values unchanged, so Depends, Installed-Size and
Multi-Arch match the package exactly), then Filename (relative to the
repository root), Size and SHA256. Stanzas are sorted by package name,
then architecture, then file name, and separated by one empty line.

What is read is what is published: each .deb is opened without
following a symbolic link, copied into a private (0700) staging
directory next to the output directory, and its control fields, size
and SHA-256 are read from that copy, which becomes the pool file. The
tree is built in the staging directory and renamed into place only
when complete (directories 0755, files 0644); on any failure the
staging directory is removed and the output directory is left as it
was. A run that is killed (SIGKILL) cannot remove it: the staging
directory is .<name>.tmp-<random> in the parent of the output
directory, <name> being the output directory's own name, and can be
removed by hand.

Reproducible: the output depends only on the .deb files, their file
names, --valid-days and SOURCE_DATE_EPOCH (required, whole seconds).
Date is SOURCE_DATE_EPOCH and Valid-Until is Date plus --valid-days
days (default 30; only 30 to 90 is accepted), both in UTC with English
day and month names, whatever the locale. Packages.gz is a gzip member
with mtime 0, no file name, OS 255, and the data in stored (not
compressed) deflate blocks, so it is the same bytes whatever zlib
version the machine has; the index is small. Every list is sorted.

The clock of the machine is read once, only to refuse a Release that
would expire too soon or whose Date is in the future: Valid-Until must
be at least 7 days after now, and Date at most 1 day after now (apt
refuses a Release whose Date is in the future). SOURCE_DATE_EPOCH is
the tag time, so a late publish (or a re-sign) needs a more recent
SOURCE_DATE_EPOCH. The clock never changes the output bytes, and
nothing turns these checks off.

Refuses (exit 2): an unknown --suite, or one given twice; a .deb whose
Architecture is not amd64 or all, whose Package is not pezate, or whose
Version ends in ~<target>.<N> with the target of a suite not given;
with two or more suites, a .deb whose Version does not end in
~<target>.<N>, and a suite that gets no .deb; two .debs with the
same Package and Version, or the same file name, in the whole run;
more than MAX_DEBS files in the whole run, a file over
MAX_DEB_BYTES or a control file over MAX_CONTROL_BYTES (dpkg-deb -f
output beyond it is not read); an input that is a symbolic link or not
a regular file (a FIFO or device is never opened); an output directory
that exists and is not empty, or is a symbolic link, or whose parent
directory does not exist; a file name outside
A-Z a-z 0-9 . _ - (first character a letter or digit) or other than
<Package>_<Version>_<Architecture>.deb, where <Version> is the Version
of the .deb without its epoch and with each "~" written as "." (the
release asset name); a control file that is not UTF-8, has a carriage
return, another C0 control character other than tab, or DEL, a field
name that does not start with a letter or digit, a field twice, or a
field Filename, Size or a checksum; a missing or bad SOURCE_DATE_EPOCH,
or one more than 1 day after now; a Valid-Until less than 7 days from
now or after the year 9999.

Implements the Debian repository format
(https://wiki.debian.org/DebianRepository/Format: Release, Packages
indices, by-hash, compression of indices) and sources.list(5), with
deb822(5), deb-control(5), dpkg-deb(1), apt-secure(8), apt.conf(5),
apt_preferences(5), Debian Policy 5.6.1 (package names) and 5.6.12
(epoch), and RFC 1951 3.2.4 and RFC 1952 (gzip with stored blocks).
Python 3.8 or later, standard library only.
"""

import argparse
import fcntl
import hashlib
import os
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib

# The suites, each with the target that names its release in a release
# version (packaging/deb-target.sh). Suite and Codename are the same.
SUITES = {
    "bookworm": "deb12",
    "trixie": "deb13",
    "noble": "ubuntu24.04",
    "resolute": "ubuntu26.04",
}
DEFAULT_SUITE = "noble"
COMPONENT = "main"
ARCH = "amd64"
ACCEPTED_ARCHS = ("amd64", "all")
# The packages install_pezate.sh's pin lets apt install from this
# repository (its specific-form "Package:" records with priority 500).
PINNED_PACKAGES = ("pezate",)
ORIGIN = "pezate"
LABEL = "pezate"

VALID_DAYS_DEFAULT = 30
VALID_DAYS_MIN = 30
VALID_DAYS_MAX = 90
# Valid-Until must be at least this far after the time of the build.
MIN_REMAINING_SECONDS = 7 * 86400
# Date (SOURCE_DATE_EPOCH) may be at most this far after it.
MAX_AHEAD_SECONDS = 86400
# 10000-01-01 00:00:00 UTC: Date and Valid-Until have four-digit years.
LAST_SECOND = 253402300800

MAX_DEBS = 64
# GitHub Pages refuses files over 100 MiB.
MAX_DEB_BYTES = 100 * 1024 * 1024
MAX_CONTROL_BYTES = 256 * 1024
# dpkg-deb -f: at most this long, and this much of its stderr is kept.
DPKG_DEB_TIMEOUT = 120
STDERR_KEEP = 64 * 1024

SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
# Debian Policy 5.6.1, without "+", so that every path component of
# the tree stays in the safe set above.
PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9.-]+\Z")
# Debian Policy 5.6.12: [epoch:]upstream[-revision].
VERSION = re.compile(r"(?:[0-9]+:)?[0-9][0-9A-Za-z.+~-]*\Z")
# The end of a release version: ~<target>.<N> (deb-version(7)).
TARGET_SUFFIX = re.compile(r"~(deb[0-9]+|ubuntu[0-9]+\.[0-9]+)\.[0-9]+\Z")
# deb822(5) field names, here starting with a letter or digit.
FIELD = re.compile(r"([A-Za-z0-9][!-9;-~]*):(.*)\Z")
# C0 control characters other than tab, and DEL.
BAD_CHAR = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
ADDED_FIELDS = ("filename", "size", "md5sum", "sha1", "sha256", "sha512")

DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class Fail(Exception):
    pass


def epoch_from_env():
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or not re.fullmatch(r"[0-9]{1,12}", raw):
        raise Fail("SOURCE_DATE_EPOCH must be set to a whole number of seconds")
    return int(raw)


def rfc_date(seconds):
    """The Release date form, in UTC: Sat, 02 Jul 2016 05:20:50 UTC."""
    days, rest = divmod(seconds, 86400)
    hour, rest = divmod(rest, 3600)
    minute, second = divmod(rest, 60)
    # Civil date from days since 1970-01-01 (proleptic Gregorian).
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (1 if month <= 2 else 0)
    weekday = (days + 3) % 7  # 1970-01-01 was a Thursday
    return "%s, %02d %s %04d %02d:%02d:%02d UTC" % (
        DAYS[weekday], day, MONTHS[month - 1], year, hour, minute, second)


def check_validity(epoch, valid_days, now):
    """Refuses a validity outside 30-90 days, a Date (epoch) more than
    1 day after now, or a Valid-Until less than 7 days after now. now
    is used for this decision only."""
    if not VALID_DAYS_MIN <= valid_days <= VALID_DAYS_MAX:
        raise Fail("--valid-days must be from %d to %d" % (VALID_DAYS_MIN, VALID_DAYS_MAX))
    if epoch > now + MAX_AHEAD_SECONDS:
        raise Fail(
            "SOURCE_DATE_EPOCH (%s) is more than 1 day in the future (now %s): "
            "apt refuses a Release whose Date is in the future"
            % (rfc_date(epoch) if epoch < LAST_SECOND else str(epoch), rfc_date(now)))
    until = epoch + valid_days * 86400
    if until >= LAST_SECOND:
        raise Fail("SOURCE_DATE_EPOCH is too far in the future")
    if until < now + MIN_REMAINING_SECONDS:
        raise Fail(
            "Valid-Until (%s) would be less than 7 days from now (%s): "
            "SOURCE_DATE_EPOCH is too old for --valid-days %d; rebuild with a "
            "recent SOURCE_DATE_EPOCH (see packaging/README)"
            % (rfc_date(until), rfc_date(now), valid_days))


def gzip_stored(data):
    """A gzip member (RFC 1952) holding data in stored deflate blocks."""
    out = bytearray(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
    pos = 0
    while True:
        block = data[pos:pos + 65535]
        pos += len(block)
        final = 1 if pos >= len(data) else 0
        out += bytes([final])
        out += struct.pack("<HH", len(block), len(block) ^ 0xFFFF)
        out += block
        if final:
            break
    out += struct.pack("<II", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFFFFFF)
    return bytes(out)


def check_name(deb):
    name = os.path.basename(deb)
    if not SAFE_NAME.match(name) or not name.endswith(".deb"):
        raise Fail("%r: file name must be A-Z a-z 0-9 . _ - only, start with a letter or digit, and end in .deb" % name)
    return name


def copy_private(deb, dest):
    """Copies deb (not a symbolic link, a regular file, at most
    MAX_DEB_BYTES) to dest; returns (sha256, size) of what was copied.

    The name is checked with lstat before it is opened, so a FIFO or a
    device is never opened; it is then opened with O_NOFOLLOW and
    O_NONBLOCK (an open of a FIFO swapped in meanwhile cannot block),
    and the open file must be the same regular file, not over the size
    limit, before O_NONBLOCK is cleared and anything is read."""
    name = os.path.basename(deb)
    try:
        before = os.lstat(deb)
    except OSError as e:
        raise Fail("%s: %s" % (name, e.strerror))
    if stat.S_ISLNK(before.st_mode):
        raise Fail("%s: is a symbolic link" % name)
    if not stat.S_ISREG(before.st_mode):
        raise Fail("%s: not a regular file" % name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(deb, flags)
    except OSError as e:
        raise Fail("%s: cannot open it without following a symbolic link: %s" % (name, e.strerror))
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise Fail("%s: not a regular file" % name)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise Fail("%s: the file changed while it was opened" % name)
        if st.st_size > MAX_DEB_BYTES:
            raise Fail("%s: larger than %d bytes" % (name, MAX_DEB_BYTES))
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        h = hashlib.sha256()
        size = 0
        with open(dest, "xb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DEB_BYTES:
                    raise Fail("%s: larger than %d bytes" % (name, MAX_DEB_BYTES))
                h.update(chunk)
                dst.write(chunk)
    return h.hexdigest(), size


def run_limited(argv, limit, timeout):
    """Runs argv in its own process group with stdin closed; returns
    (exit code, stdout, stderr). Reads at most limit + 1 bytes of
    stdout and refuses more; keeps the first STDERR_KEEP bytes of
    stderr. Gives up after timeout seconds. The process group is killed
    and the child reaped whatever happens."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    try:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env, close_fds=True,
                             start_new_session=True)
    except OSError as e:
        raise Fail("cannot run %s: %s" % (argv[0], e))
    sel = selectors.DefaultSelector()
    try:
        out_fd = p.stdout.fileno()
        bufs = {out_fd: bytearray(), p.stderr.fileno(): bytearray()}
        caps = {out_fd: limit + 1, p.stderr.fileno(): STDERR_KEEP}
        sel.register(p.stdout, selectors.EVENT_READ)
        sel.register(p.stderr, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                raise Fail("%s took longer than %d seconds" % (argv[0], timeout))
            for key, _ in sel.select(left):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                buf = bufs[key.fd]
                buf += chunk[:max(caps[key.fd] - len(buf), 0)]
                if key.fd == out_fd and len(buf) > limit:
                    return None, bytes(buf), b""
        try:
            p.wait(max(deadline - time.monotonic(), 0))
        except subprocess.TimeoutExpired:
            raise Fail("%s took longer than %d seconds" % (argv[0], timeout))
        return p.returncode, bytes(bufs[out_fd]), bytes(bufs[p.stderr.fileno()])
    finally:
        sel.close()
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            p.wait()
        p.stdout.close()
        p.stderr.close()


def read_control(copy, name):
    """The control fields of the copy as [(name, lines)], in order."""
    code, raw, err = run_limited(["dpkg-deb", "-f", "--", copy], MAX_CONTROL_BYTES,
                                 DPKG_DEB_TIMEOUT)
    if len(raw) > MAX_CONTROL_BYTES:
        raise Fail("%s: control file larger than %d bytes" % (name, MAX_CONTROL_BYTES))
    if code != 0:
        raise Fail("%s: dpkg-deb -f failed: %s" % (name, err.decode("utf-8", "replace").strip()))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Fail("%s: the control file is not UTF-8" % name)
    if "\r" in text:
        raise Fail("%s: the control file has a carriage return" % name)
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    fields = []
    for line in lines:
        if BAD_CHAR.search(line):
            raise Fail("%s: a control character in the control file: %r" % (name, line))
        if line[:1] in (" ", "\t"):
            if not fields or line.strip() == "":
                raise Fail("%s: the control file is not one stanza" % name)
            fields[-1][1].append(line)
            continue
        m = FIELD.match(line)
        if not m:
            raise Fail("%s: unexpected control line: %r" % (name, line))
        fields.append((m.group(1), [line]))
    if not fields:
        raise Fail("%s: empty control file" % name)
    seen = set()
    for field, _ in fields:
        key = field.lower()
        if key in seen:
            raise Fail("%s: control field %s appears twice" % (name, field))
        if key in ADDED_FIELDS:
            raise Fail("%s: the control file already has a %s field" % (name, field))
        seen.add(key)
    return fields


def field_value(fields, name):
    for n, lines in fields:
        if n.lower() == name.lower():
            if len(lines) != 1:
                return None
            return lines[0].split(":", 1)[1].strip()
    return None


def asset_version(version):
    """The version as a release asset name writes it: no epoch, "." for "~"."""
    if ":" in version:
        version = version.split(":", 1)[1]
    return version.replace("~", ".")


def pool_dir(package):
    prefix = package[:4] if package.startswith("lib") and len(package) > 3 else package[0]
    return "pool/%s/%s/%s" % (COMPONENT, prefix, package)


def inspect(name, fields, suites):
    package = field_value(fields, "Package")
    version = field_value(fields, "Version")
    arch = field_value(fields, "Architecture")
    if package is None or not PACKAGE_NAME.match(package):
        raise Fail("%s: missing or unexpected Package: %r" % (name, package))
    if package not in PINNED_PACKAGES:
        raise Fail("%s: package %s is not one that install_pezate.sh lets apt install (%s)"
                   % (name, package, ", ".join(PINNED_PACKAGES)))
    if version is None or not VERSION.match(version):
        raise Fail("%s: missing or unexpected Version: %r" % (name, version))
    if arch not in ACCEPTED_ARCHS:
        raise Fail("%s: Architecture %r is not one of %s" % (name, arch, ", ".join(ACCEPTED_ARCHS)))
    target = TARGET_SUFFIX.search(version)
    if len(suites) == 1:
        suite = suites[0]
        if target and target.group(1) != SUITES[suite]:
            raise Fail("%s: version %s is made for %s, not for the suite %s (%s)"
                       % (name, version, target.group(1), suite, SUITES[suite]))
    else:
        if not target:
            raise Fail("%s: version %s does not end in ~<target>.<N>, which names its "
                       "suite when more than one --suite is given" % (name, version))
        given = [s for s in suites if SUITES[s] == target.group(1)]
        if not given:
            raise Fail("%s: version %s is made for %s, whose suite is not among the "
                       "given suites (%s)" % (name, version, target.group(1), ", ".join(suites)))
        suite = given[0]
    want = "%s_%s_%s.deb" % (package, asset_version(version), arch)
    if name != want:
        raise Fail("%s: the file name does not match the package, whose control fields give %s"
                   % (name, want))
    return {"name": name, "package": package, "version": version, "arch": arch,
            "fields": fields, "suite": suite}


def check_output(out):
    if os.path.islink(out):
        raise Fail("%s: the output directory is a symbolic link" % out)
    if os.path.exists(out):
        if not os.path.isdir(out):
            raise Fail("%s: the output exists and is not a directory" % out)
        if os.listdir(out):
            raise Fail("%s: the output directory is not empty" % out)
    elif not os.path.isdir(os.path.dirname(out)):
        raise Fail("%s: the parent directory of the output does not exist" % out)


def makedirs(path):
    os.makedirs(path, mode=0o755, exist_ok=True)


def write_file(path, data):
    makedirs(os.path.dirname(path))
    with open(path, "xb") as f:
        f.write(data)


def stanza(deb):
    fields = deb["fields"]
    ordered = [f for f in fields if f[0].lower() == "package"]
    ordered += [f for f in fields if f[0].lower() != "package"]
    lines = []
    for _, value_lines in ordered:
        lines.extend(value_lines)
    lines.append("Filename: %s" % deb["filename"])
    lines.append("Size: %d" % deb["size"])
    lines.append("SHA256: %s" % deb["sha256"])
    return "\n".join(lines) + "\n"


def stage_debs(debs, stage, suites):
    """Copies, reads and places every .deb in the staging tree."""
    incoming = os.path.join(stage, "incoming")
    os.mkdir(incoming, 0o700)
    infos = []
    names = set()
    versions = set()
    for n, deb in enumerate(debs):
        name = check_name(deb)
        if name in names:
            raise Fail("%s: given twice" % name)
        names.add(name)
        copy = os.path.join(incoming, "%d.deb" % n)
        digest, size = copy_private(deb, copy)
        info = inspect(name, read_control(copy, name), suites)
        key = (info["package"], info["version"])
        if key in versions:
            raise Fail("two .deb files for %s version %s" % key)
        versions.add(key)
        info["filename"] = "%s/%s" % (pool_dir(info["package"]), name)
        info["sha256"] = digest
        info["size"] = size
        dest = os.path.join(stage, info["filename"])
        makedirs(os.path.dirname(dest))
        os.rename(copy, dest)
        infos.append(info)
    os.rmdir(incoming)
    infos.sort(key=lambda i: (i["package"], i["arch"], i["name"]))
    return infos


def build(infos, stage, epoch, valid_days, suite):
    packages = "\n".join(stanza(i) for i in infos).encode("utf-8")
    packages_gz = gzip_stored(packages)

    index_dir = "%s/binary-%s" % (COMPONENT, ARCH)
    dist = os.path.join(stage, "dists", suite)
    entries = []
    for rel, data in ((index_dir + "/Packages", packages),
                      (index_dir + "/Packages.gz", packages_gz)):
        digest = hashlib.sha256(data).hexdigest()
        write_file(os.path.join(dist, rel), data)
        write_file(os.path.join(dist, index_dir, "by-hash", "SHA256", digest), data)
        entries.append((rel, digest, len(data)))
    entries.sort()

    width = max(len(str(size)) for _, _, size in entries)
    release = [
        "Origin: %s" % ORIGIN,
        "Label: %s" % LABEL,
        "Suite: %s" % suite,
        "Codename: %s" % suite,
        "Date: %s" % rfc_date(epoch),
        "Valid-Until: %s" % rfc_date(epoch + valid_days * 86400),
        "Architectures: %s" % ARCH,
        "Components: %s" % COMPONENT,
        "Acquire-By-Hash: yes",
        "SHA256:",
    ]
    for rel, digest, size in entries:
        release.append(" %s %*d %s" % (digest, width, size, rel))
    release_bytes = ("\n".join(release) + "\n").encode("ascii")
    write_file(os.path.join(dist, "Release"), release_bytes)
    return hashlib.sha256(release_bytes).hexdigest()


def fix_modes(stage):
    """Directories 0755 and files 0644, whatever the umask."""
    for root, dirs, files in os.walk(stage):
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o755)
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    os.chmod(stage, 0o755)


def main(argv):
    ap = argparse.ArgumentParser(
        prog="build-apt-repo.py",
        description="Build the unsigned apt repository tree from release .deb files.")
    ap.add_argument("--output", required=True, help="a new or empty directory")
    ap.add_argument("--suite", action="append", choices=sorted(SUITES),
                    help="a suite to write; may be given once per suite (default %s)"
                    % DEFAULT_SUITE)
    ap.add_argument("--valid-days", type=int, default=VALID_DAYS_DEFAULT,
                    help="days from Date to Valid-Until (30 to 90, default 30)")
    ap.add_argument("debs", nargs="+", metavar="DEB")
    a = ap.parse_args(argv)
    out = os.path.abspath(a.output)
    stage = None
    suites = sorted(a.suite or [DEFAULT_SUITE])
    try:
        for s in suites:
            if suites.count(s) > 1:
                raise Fail("--suite %s is given more than once" % s)
        epoch = epoch_from_env()
        check_validity(epoch, a.valid_days, int(time.time()))
        if len(a.debs) > MAX_DEBS:
            raise Fail("more than %d .deb files" % MAX_DEBS)
        for d in a.debs:
            check_name(d)
        check_output(out)
        # mkdtemp makes it 0700: private until it is complete.
        stage = tempfile.mkdtemp(prefix=".%s.tmp-" % os.path.basename(out),
                                 dir=os.path.dirname(out))
        infos = stage_debs(a.debs, stage, suites)
        digests = []
        for suite in suites:
            mine = [i for i in infos if i["suite"] == suite]
            if not mine:
                raise Fail("no .deb is made for the suite %s (%s)" % (suite, SUITES[suite]))
            digests.append((suite, build(mine, stage, epoch, a.valid_days, suite)))
        fix_modes(stage)
        # rename(2) replaces an empty directory and fails on any other.
        os.rename(stage, out)
        stage = None
    except (Fail, OSError) as e:
        print("build-apt-repo.py: %s" % e, file=sys.stderr)
        return 2
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    for i in infos:
        where = "%s: " % i["suite"] if len(suites) > 1 else ""
        print("build-apt-repo.py: %s%s %s %s" % (where, i["package"], i["version"], i["arch"]),
              file=sys.stderr)
    print("Release is unsigned; make InRelease from it by hand, one per suite.", file=sys.stderr)
    for suite, digest in digests:
        print("%s  dists/%s/Release" % (digest, suite))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
