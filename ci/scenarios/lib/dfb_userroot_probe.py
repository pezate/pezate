# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Record the save's credentials with and without User=root (u15).

Run by lib/dfb_userroot_probe_guest.sh in a disposable test VM only, as
root, after a plan whose save unit ended:
  python3 -I dfb_userroot_probe.py <out-dir> <plan id> <helper> <mimic>

A record, not a judgement. The settings of the [Service] section of the
installed pezate-diffbackup-save@.service are read from the file (all
but ExecStart and User), and the save of <plan id> runs, each time
through <mimic> (lib/dfb_userroot_mimic.py), in four ways:
  unit-no-user    systemd-run with every one of those settings
  unit-user-root  the same and -p User=root
  shipped-unit    the installed unit itself, with a runtime drop-in that
                  only puts <mimic> in front of the same ExecStart
  by-hand         <mimic> run from this shell (root, no unit)
When strace(1) is installed it is attached (-p, -f) to the unit's main
process while <mimic> waits for it, traces the id and group calls,
execve(2) with the environment (-v) and kill(2), and delays every
execve(2) by 1.5 s (-e inject=execve:delay_enter=), so that the helper's
gpgv child can be read from /proc/<pid>/status (proc(5)) after its
setuid(2) and before its exec. Without strace, /proc is still polled.
The helper's own process (the same pid as <mimic>, after its exec) is
read when its first child appears, with its environment.

Everything is written to <out-dir>/dfb-userroot-probe.txt (and the
strace output to dfb-userroot-strace-<way>.txt); short facts are printed
on stdout, one per line, and become path-present markers.

Written from systemd.exec(5), systemd.service(5), systemd-run(1),
strace(1), proc(5), setgroups(2) and initgroups(3) only.
"""

import os
import re
import shutil
import subprocess
import sys
import time

OUT, PLAN, HELPER, MIMIC = sys.argv[1:5]
REPORT = os.path.join(OUT, "dfb-userroot-probe.txt")
STORE = "/var/lib/pezate-diffbackup"
RESULT = "/var/lib/pezate-exec/diff/%s.save.result" % PLAN
UNIT = "pezate-diffbackup-save@%s.service" % PLAN
DROPIN_DIR = "/run/systemd/system/%s.d" % UNIT
DROPIN = os.path.join(DROPIN_DIR, "zz-test-userroot.conf")
KEYS = (
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
    "Seccomp_filters",
    "TracerPid",
)
# Settings whose value is a list that systemd-run takes one per -p here.
LIST_KEYS = ("ReadWritePaths",)

report = open(REPORT, "w")
marks = []


def rec(s=""):
    report.write(s + "\n")
    report.flush()


def mark(s):
    marks.append(s)


def word(s):
    s = s.strip()
    if not s or not re.fullmatch(r"[A-Za-z0-9._:/+~,=@-]+", s):
        return "bad"
    return s[:160]


def run(cmd, **kw):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, **kw)
        return p.returncode, p.stdout + p.stderr
    except (OSError, subprocess.SubprocessError) as e:
        return -1, "error: %s" % e


def picks(text):
    out = []
    for line in text.splitlines():
        if line.split(":", 1)[0] in KEYS:
            out.append(" ".join(line.split()))
    return out


def read(path, binary=False):
    try:
        with open(path, "rb" if binary else "r") as f:
            return f.read()
    except OSError:
        return None


def field(lines, key):
    for x in lines:
        if x.startswith(key + ":"):
            return x.split(":", 1)[1].strip()
    return None


def groups_word(lines):
    if lines is None:
        return "unseen"
    g = field(lines, "Groups")
    if g is None:
        return "none"
    return ",".join(g.split()) or "empty"


def unit_file():
    for p in (
        "/usr/lib/systemd/system/pezate-diffbackup-save@.service",
        "/lib/systemd/system/pezate-diffbackup-save@.service",
    ):
        if os.path.isfile(p):
            return p
    return None


def unit_settings(path):
    """The [Service] settings of the unit file, in order, as key=value."""
    out = []
    section = None
    for raw in read(path).splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        if section != "[Service]" or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in LIST_KEYS:
            out += ["%s=%s" % (k, x) for x in v.split()]
        else:
            out.append("%s=%s" % (k, v))
    return out


def children(ppid):
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        st = read("/proc/%s/status" % d)
        if st is None:
            continue
        for line in st.splitlines():
            if line.startswith("PPid:"):
                if line.split()[1] == str(ppid):
                    found.append((int(d), st))
                break
    return found


def exe(pid):
    try:
        return os.readlink("/proc/%d/exe" % pid)
    except OSError:
        return "?"


def remove_copy():
    """Removes this plan's copy and the latest link; True when one was there."""
    there = os.path.lexists(os.path.join(STORE, PLAN))
    shutil.rmtree(os.path.join(STORE, PLAN), ignore_errors=True)
    try:
        os.unlink(os.path.join(STORE, "latest"))
    except OSError:
        shutil.rmtree(os.path.join(STORE, "latest"), ignore_errors=True)
    return there


def clean_saved(text):
    """A save that succeeded leaves its copy; the next one would refuse."""
    if "code=saved" in text or '"code":"saved"' in text:
        remove_copy()
        return True
    return False


def journal_cursor():
    rc, out = run(["journalctl", "--show-cursor", "-n", "0"])
    m = re.search(r"^-- cursor: (.*)$", out, re.M)
    return m.group(1) if m else None


STRACE = shutil.which("strace")


def start_strace(pid, way, inject):
    path = os.path.join(OUT, "dfb-userroot-strace-%s.txt" % way)
    cmd = [
        STRACE,
        "-f",
        "-tt",
        "-v",
        "-s",
        "256",
        "-e",
        "trace=setgroups,setresgid,setresuid,setgid,setuid,setfsuid,setfsgid,capset,execve,kill,exit_group",
    ]
    if inject:
        cmd += ["-e", "inject=execve:delay_enter=1500000"]
    cmd += ["-o", path, "-p", str(pid)]
    err = open(os.path.join(OUT, "dfb-userroot-strace-%s.err" % way), "w")
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
    time.sleep(1.0)
    if p.poll() is not None:
        return None, path
    return p, path


def one(way, settings):
    rec("== way %s" % way)
    try:
        os.unlink(RESULT)
    except OSError:
        pass
    env = dict(os.environ)
    env.pop("INVOCATION_ID", None)
    mode = "wait" if STRACE else "nowait"
    mimic_cmd = ["/usr/bin/python3", "-I", MIMIC, PLAN, HELPER, mode]
    cursor = None
    tunit = None
    if way == "shipped-unit":
        os.makedirs(DROPIN_DIR, exist_ok=True)
        with open(DROPIN, "w") as f:
            f.write(
                "[Service]\nExecStart=\nExecStart=/usr/bin/python3 -I %s %%i %s %s\n"
                % (MIMIC, HELPER, mode)
            )
        run(["systemctl", "daemon-reload"])
        rc, out = run(["systemctl", "cat", UNIT])
        rec("-- systemctl cat (no comments)")
        for line in out.splitlines():
            if line.strip() and not line.startswith("#"):
                rec("  " + line)
        cursor = journal_cursor()
        cmd = ["systemctl", "start", UNIT]
        tunit = UNIT
    elif way == "by-hand":
        cmd = mimic_cmd
    else:
        tunit = "pezate-test-userroot-%s.service" % way
        cmd = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit=" + tunit]
        for s in settings:
            cmd += ["-p", s]
        cmd += mimic_cmd
    rec("-- command: " + " ".join(cmd))
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    pid = 0
    if way == "by-hand":
        pid = proc.pid
    else:
        while time.monotonic() - t0 < 30 and proc.poll() is None:
            rc, out = run(["systemctl", "show", "-p", "MainPID", "--value", tunit])
            if out.strip().isdigit() and int(out.strip()) > 0:
                pid = int(out.strip())
                break
            time.sleep(0.05)
    rec("-- main pid seen: %s" % ("yes" if pid else "no"))
    tracer, spath = None, None
    if STRACE and pid:
        tracer, spath = start_strace(pid, way, True)
        if tracer is None:
            rec("-- strace with inject did not start; again without it")
            tracer, spath = start_strace(pid, way, False)
        rec("-- strace attached: %s" % ("yes" if tracer else "no"))
    parent = None
    parent_env = None
    kids = {}
    while proc.poll() is None and time.monotonic() - t0 < 600:
        if pid:
            for c, st in children(pid):
                if exe(pid) == HELPER and parent is None:
                    parent = picks(read("/proc/%d/status" % pid) or "")
                    e = read("/proc/%d/environ" % pid, binary=True)
                    parent_env = (
                        sorted(x.decode(errors="replace") for x in e.split(b"\0") if x)
                        if e is not None
                        else None
                    )
                snap = (exe(c), tuple(picks(st)))
                lst = kids.setdefault(c, [])
                if not lst or lst[-1] != snap:
                    lst.append(snap)
        time.sleep(0.03)
    try:
        out, _ = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    out = out.decode(errors="replace")
    rc = proc.returncode
    if tracer is not None:
        try:
            tracer.wait(timeout=15)
        except subprocess.TimeoutExpired:
            tracer.kill()
            tracer.wait()
    if way == "shipped-unit":
        if cursor:
            r2, jout = run(
                ["journalctl", "--no-pager", "-o", "cat", "--after-cursor=" + cursor, "-u", UNIT]
            )
        else:
            jout = ""
        out = out + jout
        os.unlink(DROPIN)
        try:
            os.rmdir(DROPIN_DIR)
        except OSError:
            pass
        run(["systemctl", "daemon-reload"])
    rec("-- exit code %s" % rc)
    rec("-- output")
    for line in out.splitlines():
        rec("  " + line)
    res = read(RESULT)
    rec("-- result file: %s" % (res.strip() if res else "none"))
    rec("-- helper parent (when its first child appeared)")
    for x in parent or ["unseen"]:
        rec("  " + x)
    rec("-- helper parent environment")
    for x in parent_env or ["unseen"]:
        rec("  " + x)
    rec("-- children of the main process, each distinct reading (exe, lines)")
    child_last = None
    for c in sorted(kids):
        for i, (ex, lines) in enumerate(kids[c]):
            rec("  child %d reading %d exe=%s" % (c, i, ex))
            for x in lines:
                rec("    " + x)
            if ex == HELPER:
                child_last = list(lines)
    # Markers.
    code = re.search(r"pezate-diffbackup code=([a-z0-9_]+)", out)
    det = re.search(r"pezate-diffbackup code=[a-z0-9_]+ detail=([a-z0-9_:]+)", out)
    mark("probe:userroot:%s:rc=%s" % (way, rc))
    mark("probe:userroot:%s:helper-code=%s" % (way, word(code.group(1)) if code else "none"))
    mark("probe:userroot:%s:helper-detail=%s" % (way, word(det.group(1)) if det else "none"))
    mark("probe:userroot:%s:parent-groups=%s" % (way, word(groups_word(parent))))
    mark("probe:userroot:%s:gpgv-child-groups=%s" % (way, word(groups_word(child_last))))
    m = re.search(r"^mimic:child:setgroups=(\S+)$", out, re.M)
    mark("probe:userroot:%s:mimic-setgroups=%s" % (way, word(m.group(1)) if m else "none"))
    m = re.search(r"^mimic:self:status:Groups:(.*)$", out, re.M)
    mark("probe:userroot:%s:mimic-groups=%s" % (way, word(",".join(m.group(1).split()) or "empty") if m else "none"))
    m = re.search(r"^mimic:child:status:Groups:(.*)$", out, re.M)
    mark("probe:userroot:%s:mimic-child-groups=%s" % (way, word(",".join(m.group(1).split()) or "empty") if m else "none"))
    if spath and os.path.exists(spath):
        st = read(spath) or ""
        sg = sorted(set(re.findall(r"setgroups\((.*)$", st, re.M)))
        rec("-- strace setgroups lines (distinct, after the call name)")
        for x in sg:
            rec("  setgroups(" + x)
        ok = any(re.search(r"\) = 0\s*$", x) for x in sg)
        bad = any(re.search(r"\) = -1 ", x) for x in sg)
        w = "none" if not sg else ("ok" if ok and not bad else ("failed" if bad and not ok else "mixed"))
        mark("probe:userroot:%s:strace-setgroups=%s" % (way, w))
    cleaned = clean_saved(out + (res or ""))
    rec("-- copy removed after a saved: %s" % ("yes" if cleaned else "no"))
    rec("-- seconds %.1f" % (time.monotonic() - t0))
    rec()


def main():
    rec("pezate-diffbackup save with and without User=root (u15); a record")
    rec()
    for cmd in (
        ["getent", "group", "root"],
        ["id", "root"],
        ["getent", "passwd", "pezate-gpgv"],
        ["getent", "group", "pezate-gpgv"],
        ["id", "pezate-gpgv"],
        ["systemctl", "--version"],
        ["sh", "-c", "grep -E '^(Uid|Gid|Groups):' /proc/1/status"],
        ["sh", "-c", "grep -E '^(Uid|Gid|Groups):' /proc/self/status"],
    ):
        rc, out = run(cmd)
        rec("$ %s  (rc=%s)" % (" ".join(cmd), rc))
        for line in out.splitlines()[:3]:
            rec("  " + line)
    rc, out = run(["getent", "group", "root"])
    mark("probe:userroot:getent-group-root=%s" % word(out.strip().replace(" ", "")))
    rc, out = run(["id", "root"])
    # uid=0(root) gid=0(root) groups=0(root): the names in parentheses
    # become ":<name>", so the marker keeps them.
    ids = re.sub(r"\(([A-Za-z0-9._-]*)\)", r":\1", out.strip())
    mark("probe:userroot:id-root=%s" % word(ids.replace(" ", "/")))
    if STRACE:
        rc, out = run([STRACE, "-V"])
        rec("strace: %s" % (out.splitlines()[0] if out else "?"))
        mark("probe:userroot:strace=present")
    else:
        rec("strace: not installed")
        mark("probe:userroot:strace=absent")
    path = unit_file()
    if path is None:
        rec("no unit file")
        mark("probe:userroot:unit-file=absent")
        return 1
    rec("unit file: " + path)
    settings = unit_settings(path)
    passed = [s for s in settings if not s.startswith(("ExecStart=", "User="))]
    rec("[Service] settings in the file: " + " | ".join(settings))
    rec("passed to systemd-run (all but ExecStart and User): " + " | ".join(passed))
    rec()
    mark("probe:userroot:file-user=%s" % word(",".join(s[5:] for s in settings if s.startswith("User=")) or "none"))
    # The shipped save unit ran after approve; when it saved, its copy
    # is there and every save below would refuse (already_saved).
    first = remove_copy()
    rec("copy of the shipped save removed first: %s" % ("yes" if first else "no"))
    mark("probe:userroot:shipped-copy-removed=%s" % ("yes" if first else "no"))
    for way, props in (
        ("unit-no-user", passed),
        ("unit-user-root", passed + ["User=root"]),
        ("shipped-unit", None),
        ("by-hand", None),
    ):
        try:
            one(way, props)
        except Exception as e:  # a record: note it and go on
            rec("-- way %s stopped: %r" % (way, e))
            mark("probe:userroot:%s:error" % way)
    return 0


rc = main()
report.close()
for m in marks:
    print(m)
sys.exit(rc)
