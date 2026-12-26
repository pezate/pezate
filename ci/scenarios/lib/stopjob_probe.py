# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
#
# Run by lib/unit_marks_guest.sh (phase stopjob-probe) inside a
# disposable test VM, as root. Records what systemd reports for one
# stop job issued over D-Bus; it judges nothing.
#
#   stopjob_probe.py <unit> <raw-log> [<timeout-secs>]
#
# On one connection to the system bus it calls AddMatch for the
# manager's signals, Manager.Subscribe, then Manager.StopUnit(<unit>,
# "replace") and waits (at most <timeout-secs>, default 10) for the
# JobRemoved signal of the job path StopUnit returned. Right after that,
# on the same connection, it calls GetUnit and reads LoadState,
# ActiveState, SubState (org.freedesktop.systemd1.Unit) and Result
# (org.freedesktop.systemd1.Service) with Properties.Get on the path
# GetUnit gave, then the same after LoadUnit (each Get on the path of
# a unit systemd has released may load it again). Then it keeps reading the
# manager's signals for one more second. The methods, signals and
# properties are those of org.freedesktop.systemd1(5); the wire format
# is that of the D-Bus Specification (marshalling, the SASL EXTERNAL
# mechanism, the message bus methods Hello and AddMatch).
#
# It prints one marker per line (without the probe:stopjob: prefix the
# caller adds) and appends every message it saw, with the time in
# milliseconds since StopUnit was sent, to <raw-log>:
#   stop=ok | stop=error:<name>       the StopUnit reply
#   removed=<result>                  the result string of each JobRemoved
#                                     for that job path (none if it did
#                                     not come in time)
#   removed-count=<n>, removed-id=<n>, removed-unit=<name>
#   removed-ms=<n>                    when it came
#   after:getunit=ok | error:<name>
#   after:load-state=, :active-state=, :sub-state=, :result=  (or
#                                     =error:<name>)
#   after:ms=<n>                      when the GetUnit reply came
#   loadunit:loadunit=ok | error:<name>, loadunit:<property>=...
#   before:getunit=ok | error:<name>  GetUnit before the stop (its path is
#                                     matched for PropertiesChanged)
#   seq<nn>=<kind>@<ms>               the signals that name the unit or the
#                                     job, in order, the first 16: job-new,
#                                     job-removed, unit-new, unit-removed
#                                     (Manager) and changed-<property>-
#                                     <value> for ActiveState, SubState
#                                     and Result in PropertiesChanged on
#                                     the unit's path; seq-more=<n> beyond
#   unit-new-count=<n>, unit-removed-count=<n>
#   unit-removed-first-ms=<n>         when the first UnitRemoved came

import os
import re
import socket
import struct
import sys
import time

BUS = "/run/dbus/system_bus_socket"
SD = "org.freedesktop.systemd1"
SD_PATH = "/org/freedesktop/systemd1"
MGR = "org.freedesktop.systemd1.Manager"
PROPS = "org.freedesktop.DBus.Properties"


def pad(n, a):
    return (a - n % a) % a


class W:
    """Marshals values (little endian) for one message."""

    def __init__(self):
        self.b = bytearray()

    def align(self, a):
        self.b += b"\0" * pad(len(self.b), a)

    def y(self, v):
        self.b += struct.pack("<B", v)

    def u(self, v):
        self.align(4)
        self.b += struct.pack("<I", v)

    def s(self, v):
        d = v.encode()
        self.u(len(d))
        self.b += d + b"\0"

    def g(self, v):
        d = v.encode()
        self.y(len(d))
        self.b += d + b"\0"


def message(serial, path, iface, member, dest, sig="", args=()):
    body = W()
    for t, v in zip(sig, args):
        if t in "so":
            body.s(v)
        elif t == "u":
            body.u(v)
        else:
            raise ValueError(t)
    fields = []
    fields.append((1, "o", path))
    if iface:
        fields.append((2, "s", iface))
    fields.append((3, "s", member))
    if dest:
        fields.append((6, "s", dest))
    if sig:
        fields.append((8, "g", sig))
    h = W()
    # Little endian, a method call, no flags, protocol version 1.
    h.b += b"l" + bytes([1, 0, 1])
    h.u(len(body.b))
    h.u(serial)
    arr = W()
    for code, t, v in fields:
        arr.align(8)
        arr.y(code)
        arr.g(t)
        if t == "g":
            arr.g(v)
        else:
            arr.s(v)
    # The header so far is 16 bytes, so the array's first element
    # needs no padding and its length is that of the fields.
    h.u(len(arr.b))
    h.align(8)
    h.b += arr.b
    h.align(8)
    return bytes(h.b) + bytes(body.b)


class R:
    """Unmarshals values of a signature from a buffer."""

    def __init__(self, buf, pos, little):
        self.buf = buf
        self.p = pos
        self.e = "<" if little else ">"

    def align(self, a):
        self.p += pad(self.p, a)

    def fixed(self, fmt, size):
        self.align(size)
        v = struct.unpack_from(self.e + fmt, self.buf, self.p)[0]
        self.p += size
        return v

    def one(self, sig, i):
        t = sig[i]
        if t == "y":
            v = self.buf[self.p]
            self.p += 1
            return v, i + 1
        simple = {"b": ("I", 4), "n": ("h", 2), "q": ("H", 2), "i": ("i", 4),
                  "u": ("I", 4), "x": ("q", 8), "t": ("Q", 8), "d": ("d", 8),
                  "h": ("I", 4)}
        if t in simple:
            return self.fixed(*simple[t]), i + 1
        if t in "so":
            n = self.fixed("I", 4)
            v = self.buf[self.p:self.p + n].decode(errors="replace")
            self.p += n + 1
            return v, i + 1
        if t == "g":
            n = self.buf[self.p]
            v = self.buf[self.p + 1:self.p + 1 + n].decode(errors="replace")
            self.p += n + 2
            return v, i + 1
        if t == "v":
            s, _ = self.one("g", 0)
            v, _ = self.one(s, 0)
            return v, i + 1
        if t == "a":
            j = end_of(sig, i + 1)
            elem = sig[i + 1:j]
            n = self.fixed("I", 4)
            self.align(align_of(elem[0]))
            stop = self.p + n
            out = []
            while self.p < stop:
                v, _ = self.one(elem, 0)
                out.append(v)
            return out, j
        if t in "({":
            close = ")" if t == "(" else "}"
            self.align(8)
            out = []
            k = i + 1
            while sig[k] != close:
                v, k = self.one(sig, k)
                out.append(v)
            return tuple(out), k + 1
        raise ValueError("type " + t)

    def all(self, sig):
        out = []
        i = 0
        while i < len(sig):
            v, i = self.one(sig, i)
            out.append(v)
        return out


def align_of(t):
    return {"y": 1, "g": 1, "v": 1, "n": 2, "q": 2}.get(t, 4 if t not in "xtd({" else 8)


def end_of(sig, i):
    """The index after the single complete type starting at sig[i]."""
    t = sig[i]
    if t == "a":
        return end_of(sig, i + 1)
    if t in "({":
        close = ")" if t == "(" else "}"
        k = i + 1
        while sig[k] != close:
            k = end_of(sig, k)
        return k + 1
    return i + 1


class Bus:
    def __init__(self, log):
        self.log = log
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(BUS)
        self.buf = b""
        self.serial = 0
        self.queue = []
        self.t0 = time.monotonic()
        self.auth()

    def ms(self):
        return int((time.monotonic() - self.t0) * 1000)

    def auth(self):
        uid = str(os.getuid()).encode().hex()
        self.sock.sendall(b"\0AUTH EXTERNAL " + uid.encode() + b"\r\n")
        line = self.readline()
        if not line.startswith(b"OK "):
            raise RuntimeError("auth: " + line.decode(errors="replace"))
        self.sock.sendall(b"BEGIN\r\n")

    def readline(self):
        while b"\r\n" not in self.buf:
            d = self.sock.recv(4096)
            if not d:
                raise RuntimeError("bus closed")
            self.buf += d
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def need(self, n, deadline):
        while len(self.buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            self.sock.settimeout(left)
            try:
                d = self.sock.recv(65536)
            except socket.timeout:
                return False
            if not d:
                raise RuntimeError("bus closed")
            self.buf += d
        return True

    def read(self, deadline):
        """One message as a dict, or None at the deadline."""
        if not self.need(16, deadline):
            return None
        little = self.buf[0:1] == b"l"
        e = "<" if little else ">"
        mtype = self.buf[1]
        blen, serial, flen = struct.unpack_from(e + "III", self.buf, 4)
        hend = 16 + flen + pad(16 + flen, 8)
        if not self.need(hend + blen, deadline):
            return None
        r = R(self.buf, 12, little)
        fields = dict(r.one("a(yv)", 0)[0])
        sig = fields.get(8, "")
        try:
            body = R(self.buf[:hend + blen], hend, little).all(sig)
        except (ValueError, IndexError, struct.error):
            body = ["<unparsed " + sig + ">"]
        self.buf = self.buf[hend + blen:]
        m = {"type": mtype, "serial": serial, "fields": fields, "body": body,
             "ms": self.ms()}
        kind = {1: "call", 2: "return", 3: "error", 4: "signal"}.get(mtype, "other")
        self.log("%6d ms %s serial=%s reply_serial=%s path=%s member=%s error=%s sig=%s body=%r"
                 % (m["ms"], kind, serial, fields.get(5), fields.get(1), fields.get(3),
                    fields.get(4), sig, body))
        return m

    def call(self, path, iface, member, dest, sig="", args=(), timeout=10):
        self.serial += 1
        s = self.serial
        self.log("%6d ms send %s.%s %r" % (self.ms(), iface, member, list(args)))
        self.sock.sendall(message(s, path, iface, member, dest, sig, args))
        deadline = time.monotonic() + timeout
        while True:
            m = self.read(deadline)
            if m is None:
                return None
            if m["type"] in (2, 3) and m["fields"].get(5) == s:
                return m
            self.queue.append(m)


def reply_word(m):
    """ok, error:<name> or error:timeout for a reply."""
    if m is None:
        return "error:timeout"
    if m["type"] == 3:
        return "error:" + clean(m["fields"].get(4, "unnamed"))
    return "ok"


def clean(s):
    return re.sub(r"[^A-Za-z0-9@._:-]", "", str(s))[:120]


def word(s):
    return s if isinstance(s, str) and re.fullmatch(r"[a-z0-9-]{1,40}", s) else "other"


def read_unit(bus, method, unit, label, out):
    m = bus.call(SD_PATH, MGR, method, SD, "s", [unit])
    w = reply_word(m)
    out.append("%s:%s=%s" % (label, method.lower(), w))
    out.append("%s:ms=%d" % (label, m["ms"] if m else -1))
    if w != "ok":
        return
    path = m["body"][0]
    for iface, prop in (("org.freedesktop.systemd1.Unit", "LoadState"),
                        ("org.freedesktop.systemd1.Unit", "ActiveState"),
                        ("org.freedesktop.systemd1.Unit", "SubState"),
                        ("org.freedesktop.systemd1.Service", "Result")):
        k = re.sub(r"([a-z])([A-Z])", r"\1-\2", prop).lower()
        r = bus.call(path, PROPS, "Get", SD, "ss", [iface, prop])
        rw = reply_word(r)
        out.append("%s:%s=%s" % (label, k, word(r["body"][0]) if rw == "ok" else rw))


def main():
    unit = sys.argv[1]
    raw = sys.argv[2]
    timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 10.0
    lf = open(raw, "a", encoding="utf-8")

    def log(s):
        lf.write(s + "\n")
        lf.flush()

    log("== stopjob probe %s" % unit)
    out = []
    bus = Bus(log)
    h = bus.call("/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "org.freedesktop.DBus")
    if reply_word(h) != "ok":
        print("hello=" + reply_word(h))
        return
    rule = "type='signal',sender='%s',interface='%s'" % (SD, MGR)
    bus.call("/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "org.freedesktop.DBus", "s", [rule])
    # The unit's object path (it is running now), for the
    # PropertiesChanged signals on it.
    g = bus.call(SD_PATH, MGR, "GetUnit", SD, "s", [unit])
    upath = g["body"][0] if reply_word(g) == "ok" else None
    out.append("before:getunit=" + reply_word(g))
    if upath:
        rule = ("type='signal',sender='%s',interface='%s',member='PropertiesChanged',path='%s'"
                % (SD, PROPS, upath))
        bus.call("/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "org.freedesktop.DBus", "s", [rule])
    sub = bus.call(SD_PATH, MGR, "Subscribe", SD)
    out.append("subscribe=" + reply_word(sub))
    bus.queue.clear()
    bus.t0 = time.monotonic()
    m = bus.call(SD_PATH, MGR, "StopUnit", SD, "ss", [unit, "replace"], timeout)
    w = reply_word(m)
    out.append("stop=" + w)
    job = m["body"][0] if w == "ok" else None
    log("job path: %s" % job)
    removed = []
    seen = []

    def note(sm):
        f = sm["fields"]
        if sm["type"] == 4 and f.get(2) == PROPS and f.get(3) == "PropertiesChanged" \
                and upath and f.get(1) == upath and len(sm["body"]) >= 2:
            for kv in sm["body"][1]:
                if isinstance(kv, tuple) and len(kv) == 2 and kv[0] in ("ActiveState", "SubState", "Result"):
                    k = re.sub(r"([a-z])([A-Z])", r"\1-\2", kv[0]).lower()
                    seen.append(("changed-%s-%s" % (k, word(kv[1])), sm["ms"]))
            return
        if sm["type"] != 4 or f.get(2) != MGR:
            return
        name = f.get(3)
        b = sm["body"]
        if name in ("JobNew", "JobRemoved") and len(b) >= 3 and (b[1] == job or b[2] == unit):
            seen.append(("job-new" if name == "JobNew" else "job-removed", sm["ms"]))
            if name == "JobRemoved" and b[1] == job:
                removed.append((b, sm["ms"]))
        elif name in ("UnitNew", "UnitRemoved") and len(b) >= 1 and b[0] == unit:
            seen.append(("unit-new" if name == "UnitNew" else "unit-removed", sm["ms"]))

    deadline = time.monotonic() + timeout
    if job:
        while not removed:
            if bus.queue:
                note(bus.queue.pop(0))
                continue
            sm = bus.read(deadline)
            if sm is None:
                break
            note(sm)
    # Read at once, on the same connection.
    read_unit(bus, "GetUnit", unit, "after", out)
    read_unit(bus, "LoadUnit", unit, "loadunit", out)
    for sm in bus.queue:
        note(sm)
    bus.queue.clear()
    end = time.monotonic() + 1.0
    while True:
        sm = bus.read(end)
        if sm is None:
            break
        note(sm)
    for b, ms in removed:
        out.append("removed=" + word(b[3]))
        out.append("removed-id=%d" % b[0])
        out.append("removed-unit=" + clean(b[2]))
        out.append("removed-ms=%d" % ms)
    if not removed:
        out.append("removed=none")
    out.append("removed-count=%d" % len(removed))
    for i, (k, ms) in enumerate(seen[:16], 1):
        out.append("seq%02d=%s@%d" % (i, k, ms))
    if len(seen) > 16:
        out.append("seq-more=%d" % (len(seen) - 16))
    for kind in ("unit-new", "unit-removed"):
        out.append("%s-count=%d" % (kind, sum(1 for k, _ in seen if k == kind)))
    firsts = [ms for k, ms in seen if k == "unit-removed"]
    if firsts:
        out.append("unit-removed-first-ms=%d" % firsts[0])
    bus.call(SD_PATH, MGR, "Unsubscribe", SD)
    bus.sock.close()
    for x in out:
        print(x)
    lf.close()


if __name__ == "__main__":
    main()
