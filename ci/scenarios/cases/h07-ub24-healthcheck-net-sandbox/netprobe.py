# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Probe h07: what this process can reach. Prints one marker per line,
"netprobe: <marker>", and judges nothing (lib/verdict.py does).

Usage: python3 -I netprobe.py <non-loopback IPv4 address> <port>

Run by lib/guest.sh (phase netprobe) twice: as root outside any sandbox,
and as ExecStart of one instance of the shipped
pezate-healthcheck-net@.service. It connects only to a listener the
guest started inside the VM, at 127.0.0.1, at "localhost" and at the
given address of the VM itself. Standard library only.
"""

import errno
import ipaddress
import socket
import sys

TIMEOUT = 5


def mark(m):
    print("netprobe: " + m, flush=True)


def err_name(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, socket.gaierror):
        return "gai%d" % (e.errno if isinstance(e.errno, int) else 0)
    return errno.errorcode.get(e.errno, "E%s" % e.errno) if e.errno else "unknown"


def connect(label, host, port):
    try:
        s = socket.create_connection((host, port), TIMEOUT)
        s.close()
        mark("connect-%s:ok" % label)
    except OSError as e:
        mark("connect-%s:refused" % label)
        mark("connect-%s:refused:%s" % (label, err_name(e)))


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    addr = str(ipaddress.IPv4Address(argv[1]))
    port = int(argv[2])

    # "localhost" by name, through the system's resolver (nsswitch). The
    # launcher itself takes only literal addresses; this shows whether a
    # name lookup inside the sandbox needs anything it has not got.
    try:
        infos = socket.getaddrinfo("localhost", port, 0, socket.SOCK_STREAM)
        mark("resolve-localhost:ok")
        ips = {i[4][0] for i in infos}
        if ips and all(ipaddress.ip_address(ip.split("%")[0]).is_loopback for ip in ips):
            mark("resolve-localhost:loopback-only")
    except OSError as e:
        mark("resolve-localhost:error:%s" % err_name(e))

    # A Unix socket, made only, connected nowhere.
    try:
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
        mark("unix-socket:created")
    except OSError as e:
        mark("unix-socket:%s" % err_name(e))

    connect("127.0.0.1", "127.0.0.1", port)
    connect("localhost", "localhost", port)
    connect("nonlo", addr, port)
    mark("done")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
