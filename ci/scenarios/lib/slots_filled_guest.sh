# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Sourced by guest.sh (POSIX sh, set -eu; uses its observe, infra,
# blocked, failed, copy_logs and $BASE, $OUT, $CASE).
#
# slots-filled (q03, after prepare): the executor's connection limits
# (crates/pezated-exec/src/conn.rs) with slow clients from local users
# the sockets let through. Each socket has its own pool and a cap per
# peer uid (SO_PEERCRED at accept):
#
#   plan.sock   pool 4, per uid 4
#   admin.sock  pool 8, per uid 3 (root: 8), one place kept for root, so
#               uids other than root hold at most 7 between them
#   audit.sock  pool 4, per uid 4
#
# A connection over a limit gets one line, the error executor_busy with
# "too many connections; try again later", and is closed unread; the
# journal gets "pezated-exec connection_refused socket=<s> uid=<u>
# code=executor_busy limit=socket|uid". A served connection must send its
# whole request within 5 s of its accept, else it is closed without an
# answer and the journal gets "pezated-exec connection_closed socket=<s>
# uid=<u> code=request_timeout". Each journal line is written at most
# once per (socket, uid, line) in 60 s; the next one adds suppressed=<n>.
# The CLI shows "Executor: busy (executor_busy)" and exits 4 when it is
# refused by a limit.
#
# One stdlib python driver (run as root, -I) does the whole phase. It
# forks one child per user; each child drops to that user (its groups
# from /etc/group, so pezate-admin for the three throwaway users
# pzt-slot-a, -b, -c) and opens connections when told, so the executor
# sees that user's uid. A thread in the child notes when the executor
# closes each held connection. The CLI runs as a user through subprocess
# with that user's uid, gid and groups. Steps:
#
#   round 1 (admin.sock, the connections send nothing)
#     a opens 4: 3 held, the 4th refused by its uid cap (limit=uid);
#     b opens 3: held (6 held);
#     c opens 2: 1 held (7, every place not kept for root), the 2nd, the
#       8th connection overall, refused by the pool (limit=socket).
#     While they are held: `pezate status` as a (exit 4, busy), as c
#     (exit 4, busy), as root (exit 0, Executor: running, the place kept
#     for root) and `pezate status --json` as a (recorded). The phase
#     checks that each of these ended before the executor closed the
#     first held connection. The executor closes the 7 held connections
#     about 5 s after their accept; then their places are free: a full
#     status request from a is answered, `pezate status` as root says
#     running.
#   round 2 (admin.sock, 65 s after round 1, past the journal window)
#     a opens 4 again, the 3 held ones sending one byte a second (the
#     drip must not stretch the 5 s deadline); the new journal lines for
#     a carry suppressed=2 (refusals: a's two `pezate status` runs;
#     timeouts: a's 2nd and 3rd connection of round 1).
#   plan.sock and audit.sock
#     the planner's user (pezate) opens 5 on plan.sock: 4 held, the 5th
#     refused (limit=uid, its cap being the pool); the auditor's user
#     (pezate-audit) the same on audit.sock. The client then closes them.
#   large request
#     as pezate, one plan.sock request of 3 MiB less 1 KiB (the limit is
#     3 MiB, the newline included), built before connecting and sent in
#     one go: it must be read and answered within the 5 s deadline, with
#     no connection_closed line. Its fields are not a valid submit, so
#     the executor refuses it while parsing, without its core. The
#     planner's own submit of a large plan needs an AI answer this case
#     does not drive: planner-path=not-measured.
#
# Markers in after_slots_filled (a, b, c are the three users; no uid in
# a marker; <code> is an answer's error code, ok, eof, reset, held,
# none or unparsed):
#   pre:admin-ok                     a status request as root answered
#   r1:a-held=<n>, r1:a-4th=<code>, r1:b-held=<n>
#   r1:c-held=<n>, r1:c-2nd=<code>
#   r1:a-status-rc=<n>, r1:a-status-busy-line, r1:a-status-not-reached,
#   r1:a-status-refusal (stderr "executor refused: executor_busy (too
#   many connections; try again later)")
#   r1:c-status-rc=<n>, r1:c-status-busy-line
#   r1:root-status-rc=<n>, r1:root-status-running
#   r1:a-json-rc=<n>, r1:a-json-parses, r1:a-json-busy-seen|absent
#   r1:checks-ms=<n>                 first held connect to the last check's end
#   r1:first-close-ms=<n>            first held connect to the first close
#   r1:window-ok                     every check ended before that close
#   r1:closed=<n>, r1:open-left=<n>  held connections closed / still open
#   r1:close-ms-min=<n>, r1:close-ms-max=<n>   each from its own connect
#   r1:close-in-window               all within 4500..8000 ms
#   r1:answer-on-held                a held connection got bytes
#   free:a-raw-code=<code>, free:a-raw-ok
#   free:root-status-rc=<n>, free:root-status-running
#   free:a-status-rc=<n>             recorded
#   j1:refused-a-uid=<lines>, j1:refused-c-socket=<lines>,
#   j1:refused-b=<lines>, j1:refused-other=<lines>,
#   j1:closed-a=<lines>, j1:closed-b=<lines>, j1:closed-c=<lines>,
#   j1:suppressed-seen               a round-1 line already had suppressed=
#   r2:a-held=<n>, r2:a-4th=<code>, r2:closed=<n>, r2:drip-sent=<n>,
#   r2:close-ms-max=<n>, r2:close-in-window
#   j2:refused-a-uid-suppressed=<n|none>, j2:closed-a-suppressed=<n|none>
#   p:plan-held=<n>, p:plan-5th=<code>, p:audit-held=<n>, p:audit-5th=<code>
#   j3:refused-plan-uid=<lines>, j3:refused-audit-uid=<lines>
#   big:bytes=<n>, big:code=<code>, big:ms=<n>, big:answered,
#   big:in-deadline, j4:closed-plan=<lines>
#   planner-path=not-measured
#   slots:done

SF_PHASE=after_slots_filled
SF_W=$BASE/slots
SF_PY=$SF_W/driver.py
SF_PLAN_SOCK=/run/pezate-exec/plan/plan.sock
SF_ADMIN_SOCK=/run/pezate-exec/admin/admin.sock
SF_AUDIT_SOCK=/run/pezate-exec/audit/audit.sock

sf_write_driver() {
    cat > "$SF_PY" <<'PY'
# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# The q03 driver: see lib/slots_filled_guest.sh. Run as root with -I.
# argv: markers_file journal_file pezate_path admin_sock plan_sock audit_sock
import json
import os
import pwd
import re
import select
import socket
import subprocess
import sys
import threading
import time

MARKS, JOURNAL, PZ, ADMIN, PLAN, AUDIT = sys.argv[1:7]
OUTDIR = os.path.dirname(JOURNAL)
BUSY = "executor_busy"
BUSY_LINE = "Executor: busy (executor_busy)"
REFUSAL = "executor refused: executor_busy (too many connections; try again later)"
STATUS_REQ = b'{"v":1,"op":"status","args":{}}\n'
# 3 MiB, the newline included, is the most plan.sock reads.
BIG_TOTAL = 3 * 1024 * 1024 - 1024

marks = open(MARKS, "w")


def mark(m):
    marks.write(m + "\n")
    marks.flush()


def now():
    return time.monotonic()


def ms(a, b):
    return int(round((b - a) * 1000))


def code_of(data):
    try:
        v = json.loads(data.split(b"\n", 1)[0])
    except ValueError:
        return "unparsed"
    if not isinstance(v, dict):
        return "unparsed"
    if v.get("ok") is True:
        return "ok"
    e = v.get("error") or {}
    c = e.get("code") if isinstance(e, dict) else None
    return c if isinstance(c, str) and re.fullmatch(r"[a-z_]{1,64}", c) else "unparsed"


# ---- the child: one per user, connections opened as that user ----

class Watch(threading.Thread):
    """Note when the executor closes each held connection; with drip,
    send one byte a second on each still open."""

    def __init__(self, held, drip):
        super().__init__(daemon=True)
        self.held = held
        self.drip = drip
        self.stop = False
        self.closes = []
        self.data = False
        self.sent = 0

    def run(self):
        left = list(self.held)
        nxt = now() + 1.0
        end = now() + 30
        while left and not self.stop and now() < end:
            r, _, _ = select.select([x[0] for x in left], [], [], 0.05)
            for pair in list(left):
                s, t = pair
                if s in r:
                    at = now()
                    try:
                        d = s.recv(4096)
                    except OSError:
                        d = b""
                    if d:
                        self.data = True
                    self.closes.append([ms(t, at), at])
                    left.remove(pair)
            if self.drip and now() >= nxt:
                nxt = now() + 1.0
                for s, _ in left:
                    try:
                        s.send(b"{")
                        self.sent += 1
                    except OSError:
                        pass
        self.left = len(left)
        for s, _ in self.held:
            try:
                s.close()
            except OSError:
                pass


def child(ctl, name):
    pw = pwd.getpwnam(name)
    os.setgroups(os.getgrouplist(name, pw.pw_gid))
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    f = ctl.makefile("rwb")
    watch = None
    while True:
        line = f.readline()
        if not line:
            break
        cmd = json.loads(line)
        op = cmd["op"]
        out = {}
        if op == "open":
            socks = []
            for _ in range(cmd["n"]):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(cmd["sock"])
                socks.append([s, now()])
            r, _, _ = select.select([x[0] for x in socks], [], [], 0.3)
            res, held = [], []
            for s, t in socks:
                if s in r:
                    try:
                        d = s.recv(4096)
                        res.append(code_of(d) if d else "eof")
                    except OSError:
                        res.append("reset")
                    s.close()
                else:
                    res.append("held")
                    held.append([s, t])
            watch = Watch(held, cmd.get("drip", False))
            watch.start()
            out = {"res": res, "first": min(x[1] for x in socks)}
        elif op in ("watch", "close"):
            if watch is not None:
                if op == "close":
                    watch.stop = True
                watch.join(40)
                out = {"closes": watch.closes, "left": getattr(watch, "left", -1),
                       "data": watch.data, "sent": watch.sent}
                watch = None
        elif op == "raw":
            if "big" in cmd:
                head = b'{"v":1,"op":"submit","args":{"plan":"'
                tail = b'","planner_audit_head":"x"}}\n'
                req = head + b"A" * (cmd["big"] - len(head) - len(tail)) + tail
            else:
                req = STATUS_REQ
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(15)
            buf = b""
            t0 = now()
            try:
                s.connect(cmd["sock"])
                t0 = now()
                s.sendall(req)
                s.shutdown(socket.SHUT_WR)
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    buf += d
            except OSError:
                pass
            t1 = now()
            s.close()
            out = {"len": len(req), "code": code_of(buf) if buf else "none",
                   "ms": ms(t0, t1)}
        elif op == "exit":
            break
        f.write(json.dumps(out).encode() + b"\n")
        f.flush()


class Peer:
    def __init__(self, name):
        self.name = name
        a, b = socket.socketpair()
        pid = os.fork()
        if pid == 0:
            a.close()
            try:
                child(b, name)
            finally:
                os._exit(0)
        b.close()
        self.pid = pid
        self.f = a.makefile("rwb")

    def send(self, **cmd):
        self.f.write(json.dumps(cmd).encode() + b"\n")
        self.f.flush()

    def recv(self):
        line = self.f.readline()
        if not line:
            raise RuntimeError("child %s gave no answer" % self.name)
        return json.loads(line)

    def ask(self, **cmd):
        self.send(**cmd)
        return self.recv()

    def end(self):
        try:
            self.send(op="exit")
        except OSError:
            pass
        os.waitpid(self.pid, 0)


def cli(name, args):
    """`pezate <args>` as user name (root for None): rc, out, err, end."""
    kw = {}
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root"}
    if name:
        pw = pwd.getpwnam(name)
        kw = {"user": pw.pw_uid, "group": pw.pw_gid,
              "extra_groups": os.getgrouplist(name, pw.pw_gid)}
        env["HOME"] = pw.pw_dir
    try:
        p = subprocess.run([PZ] + args, capture_output=True, timeout=20, env=env,
                           cwd="/", **kw)
        rc = p.returncode
        o = p.stdout.decode("utf-8", "replace")
        e = p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        rc, o, e = 124, "", "timeout\n"
    return rc, o, e, now()


def uid(name):
    return pwd.getpwnam(name).pw_uid


LINE = re.compile(r"(pezated-exec (?:connection_refused|connection_closed|peer_not_allowed) [^\n]*)$")


def journal(since, until):
    """The executor's connection lines in [since, until) (wall clock)."""
    time.sleep(1.5)
    p = subprocess.run(["journalctl", "-u", "pezated-exec.service", "--no-pager",
                        "-o", "short-unix", "--since", "@%d" % int(since - 1)],
                       capture_output=True, timeout=60)
    got = []
    for raw in p.stdout.decode("utf-8", "replace").splitlines():
        m = LINE.search(raw)
        if not m:
            continue
        try:
            ts = float(raw.split(" ", 1)[0])
        except ValueError:
            continue
        if since <= ts < until:
            got.append(m.group(1))
    with open(JOURNAL, "a") as j:
        for g in got:
            j.write(g + "\n")
        j.write("--\n")
    return got


def refused(lines, sock, u, limit=None):
    pat = re.compile(r"^pezated-exec connection_refused socket=%s uid=%d "
                     r"code=executor_busy limit=(socket|uid)( suppressed=(\d+))?$"
                     % (re.escape(sock), u))
    ms_ = [pat.match(x) for x in lines]
    return [m for m in ms_ if m and (limit is None or m.group(1) == limit)]


def closed(lines, sock, u):
    pat = re.compile(r"^pezated-exec connection_closed socket=%s uid=%d "
                     r"code=request_timeout( suppressed=(\d+))?$" % (re.escape(sock), u))
    return [m for m in (pat.match(x) for x in lines) if m]


def write_out(name, rc, o, e):
    with open(os.path.join(OUTDIR, "slots-cli-%s.txt" % name), "w") as w:
        w.write("rc=%d\n--- stdout\n%s--- stderr\n%s" % (rc, o, e))


def status_marks(tag, name, args):
    rc, o, e, end = cli(name, args)
    write_out(tag, rc, o, e)
    return rc, o, e, end


def run(peers, a, b, c, ua, ub, uc):
    pa, pb, pc = peers[a], peers[b], peers[c]
    if peers["root"].ask(op="raw", sock=ADMIN)["code"] == "ok":
        mark("pre:admin-ok")

    # ---- round 1 ----
    w1 = time.time()
    ra = pa.ask(op="open", sock=ADMIN, n=4)
    rb = pb.ask(op="open", sock=ADMIN, n=3)
    rcc = pc.ask(op="open", sock=ADMIN, n=2)
    first = ra["first"]
    ends = []
    rc, o, e, t = status_marks("r1-a-status", a, ["status"])
    ends.append(t)
    rc2, o2, e2, t = status_marks("r1-c-status", c, ["status"])
    ends.append(t)
    rc3, o3, e3, t = status_marks("r1-root-status", None, ["status"])
    ends.append(t)
    rc4, o4, e4, t = status_marks("r1-a-json", a, ["status", "--json"])
    ends.append(t)

    mark("r1:a-held=%d" % ra["res"].count("held"))
    mark("r1:a-4th=%s" % ra["res"][3])
    mark("r1:b-held=%d" % rb["res"].count("held"))
    mark("r1:c-held=%d" % rcc["res"].count("held"))
    mark("r1:c-2nd=%s" % rcc["res"][1])
    mark("r1:a-status-rc=%d" % rc)
    if BUSY_LINE in o.splitlines():
        mark("r1:a-status-busy-line")
    if "not reached" in o or "not reached" in e:
        mark("r1:a-status-not-reached")
    if REFUSAL in e:
        mark("r1:a-status-refusal")
    mark("r1:c-status-rc=%d" % rc2)
    if BUSY_LINE in o2.splitlines():
        mark("r1:c-status-busy-line")
    mark("r1:root-status-rc=%d" % rc3)
    if "Executor: running" in o3:
        mark("r1:root-status-running")
    mark("r1:a-json-rc=%d" % rc4)
    try:
        json.loads(o4)
        mark("r1:a-json-parses")
    except ValueError:
        pass
    mark("r1:a-json-busy-%s" % ("seen" if BUSY in o4 else "absent"))
    mark("r1:checks-ms=%d" % ms(first, max(ends)))

    for p in (pa, pb, pc):
        p.send(op="watch")
    closes, data, left = [], False, 0
    for p in (pa, pb, pc):
        r = p.recv()
        closes += r.get("closes", [])
        data = data or r.get("data", False)
        left += max(r.get("left", 0), 0)
    if data:
        mark("r1:answer-on-held")
    mark("r1:closed=%d" % len(closes))
    mark("r1:open-left=%d" % left)
    if closes:
        first_close = min(x[1] for x in closes)
        mark("r1:first-close-ms=%d" % ms(first, first_close))
        if max(ends) < first_close:
            mark("r1:window-ok")
        lo, hi = min(x[0] for x in closes), max(x[0] for x in closes)
        mark("r1:close-ms-min=%d" % lo)
        mark("r1:close-ms-max=%d" % hi)
        if 4500 <= lo and hi <= 8000:
            mark("r1:close-in-window")

    # The places are free again.
    r = pa.ask(op="raw", sock=ADMIN)
    mark("free:a-raw-code=%s" % r["code"])
    if r["code"] == "ok":
        mark("free:a-raw-ok")
    rc, o, e, _ = status_marks("free-root-status", None, ["status"])
    mark("free:root-status-rc=%d" % rc)
    if "Executor: running" in o:
        mark("free:root-status-running")
    rc, o, e, _ = status_marks("free-a-status", a, ["status"])
    mark("free:a-status-rc=%d" % rc)

    j1 = journal(w1, time.time())
    mark("j1:refused-a-uid=%d" % len(refused(j1, "admin.sock", ua, "uid")))
    mark("j1:refused-c-socket=%d" % len(refused(j1, "admin.sock", uc, "socket")))
    mark("j1:refused-b=%d" % len(refused(j1, "admin.sock", ub)))
    other = [x for x in j1 if "connection_refused" in x
             and not refused([x], "admin.sock", ua, "uid")
             and not refused([x], "admin.sock", uc, "socket")]
    mark("j1:refused-other=%d" % len(other))
    mark("j1:closed-a=%d" % len(closed(j1, "admin.sock", ua)))
    mark("j1:closed-b=%d" % len(closed(j1, "admin.sock", ub)))
    mark("j1:closed-c=%d" % len(closed(j1, "admin.sock", uc)))
    if any("suppressed=" in x for x in j1):
        mark("j1:suppressed-seen")

    # ---- round 2, past the 60 s journal window ----
    wait = first + 65 - now()
    if wait > 0:
        time.sleep(wait)
    w2 = time.time()
    ra = pa.ask(op="open", sock=ADMIN, n=4, drip=True)
    mark("r2:a-held=%d" % ra["res"].count("held"))
    mark("r2:a-4th=%s" % ra["res"][3])
    r = pa.ask(op="watch")
    cl = r.get("closes", [])
    mark("r2:closed=%d" % len(cl))
    mark("r2:drip-sent=%d" % r.get("sent", 0))
    if cl:
        lo, hi = min(x[0] for x in cl), max(x[0] for x in cl)
        mark("r2:close-ms-max=%d" % hi)
        if 4500 <= lo and hi <= 8000:
            mark("r2:close-in-window")
    j2 = journal(w2, time.time())
    m = refused(j2, "admin.sock", ua, "uid")
    mark("j2:refused-a-uid-suppressed=%s" % ((m[0].group(3) or "0") if m else "none"))
    m = closed(j2, "admin.sock", ua)
    mark("j2:closed-a-suppressed=%s" % ((m[0].group(2) or "0") if m else "none"))

    # ---- plan.sock and audit.sock ----
    w3 = time.time()
    pp, pd = peers["pezate"], peers["pezate-audit"]
    r = pp.ask(op="open", sock=PLAN, n=5)
    mark("p:plan-held=%d" % r["res"].count("held"))
    mark("p:plan-5th=%s" % r["res"][4])
    pp.ask(op="close")
    r = pd.ask(op="open", sock=AUDIT, n=5)
    mark("p:audit-held=%d" % r["res"].count("held"))
    mark("p:audit-5th=%s" % r["res"][4])
    pd.ask(op="close")
    time.sleep(1)
    j3 = journal(w3, time.time())
    mark("j3:refused-plan-uid=%d" % len(refused(j3, "plan.sock", uid("pezate"), "uid")))
    mark("j3:refused-audit-uid=%d" % len(refused(j3, "audit.sock", uid("pezate-audit"), "uid")))

    # ---- one large request on plan.sock ----
    w4 = time.time()
    r = pp.ask(op="raw", sock=PLAN, big=BIG_TOTAL)
    mark("big:bytes=%d" % r["len"])
    mark("big:code=%s" % r["code"])
    mark("big:ms=%d" % r["ms"])
    if r["code"] not in ("none", "unparsed"):
        mark("big:answered")
        if r["ms"] < 5000:
            mark("big:in-deadline")
    time.sleep(6)
    j4 = journal(w4, time.time())
    mark("j4:closed-plan=%d" % len(closed(j4, "plan.sock", uid("pezate"))))
    mark("planner-path=not-measured")


def main():
    a, b, c = "pzt-slot-a", "pzt-slot-b", "pzt-slot-c"
    ua, ub, uc = uid(a), uid(b), uid(c)
    peers = {n: Peer(n) for n in (a, b, c, "pezate", "pezate-audit", "root")}
    try:
        run(peers, a, b, c, ua, ub, uc)
    finally:
        for p in peers.values():
            p.end()


main()
PY
    chmod 0644 "$SF_PY"
}

phase_slots_filled() {
    observe phase "$SF_PHASE" state checked
    pz=$(command -v pezate) || failed "pezate is not on PATH"
    id pezate > /dev/null 2>&1 || blocked "no pezate user in the image"
    id pezate-audit > /dev/null 2>&1 || blocked "no pezate-audit user in the image"
    getent group pezate-admin > /dev/null 2>&1 || blocked "no pezate-admin group"
    [ -S "$SF_PLAN_SOCK" ] || blocked "no plan socket"
    [ -S "$SF_ADMIN_SOCK" ] || blocked "no admin socket"
    [ -S "$SF_AUDIT_SOCK" ] || blocked "no audit socket"

    rm -rf "$SF_W"
    install -d -m 0700 "$SF_W"
    sf_write_driver

    # Wait for the executor to be up and idle before the test.
    i=0
    while [ "$i" -lt 30 ] && ! "$pz" status --json > /dev/null 2>&1; do
        sleep 2
        i=$((i + 1))
    done
    "$pz" status --json > /dev/null 2>&1 || blocked "the executor does not answer before the test"

    for u in pzt-slot-a pzt-slot-b pzt-slot-c; do
        if ! id "$u" > /dev/null 2>&1; then
            useradd --create-home --shell /bin/sh "$u" || infra "cannot add $u"
        fi
        usermod -aG pezate-admin "$u" || infra "cannot add $u to pezate-admin"
    done

    : > "$OUT/slots-journal.txt"
    rc=0
    timeout -k 10 400 python3 -I "$SF_PY" "$SF_W/marks.txt" "$OUT/slots-journal.txt" \
        "$pz" "$SF_ADMIN_SOCK" "$SF_PLAN_SOCK" "$SF_AUDIT_SOCK" \
        > "$OUT/slots-driver.txt" 2>&1 || rc=$?
    cp "$SF_W/marks.txt" "$OUT/slots-marks.txt" 2>/dev/null || true
    [ "$rc" -eq 0 ] || infra "slots: the driver stopped (exit $rc, see slots-driver.txt)"
    while IFS= read -r m; do
        case $m in
            '' | *[!A-Za-z0-9:=_.-]*) infra "slots: bad marker from the driver" ;;
        esac
        observe phase "$SF_PHASE" path-present "$m"
    done < "$SF_W/marks.txt"

    journalctl -u pezated-exec.service --no-pager -o short-iso -b \
        > "$OUT/slots-journal-full.txt" 2>&1 || true
    observe phase "$SF_PHASE" path-present "slots:done"
    rm -rf "$SF_W"
    copy_logs
    observe phase "$SF_PHASE" state checked
}
