# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""A stand-in for the crates.io part of the OSV data bucket, inside a
test VM only (lib/crates_osv_guest.sh).

    python3 -I osv_fake_serve.py <address> <cert.pem> <key.pem> <tree> <log>

Listens on <address>:443 with TLS (a certificate made in the VM for the
bucket's host name, from a throw-away CA added to the VM's trust store)
and answers HTTP GET:

  /osv-vulnerabilities/crates.io/modified_id.csv   <tree>/modified_id.csv
  /osv-vulnerabilities/crates.io/<name>.json       <tree>/records/<name>.json

where <name> is 1 to 64 of [A-Za-z0-9._-] and does not start with a
dot. Anything else, or a file that is not there, is a 404. The files are
read at each request, so the guest can change the tree between fetcher
runs. Every request is appended to <log> as one line
"<status> <bytes> <path>", the path with every byte outside printable
ASCII written as %XX, so the guest can tell which paths were asked for.
Answers are HTTP/1.0 with Content-Length, an ETag and no compression;
the connection closes after each answer.
"""

import hashlib
import http.server
import os
import re
import ssl
import sys
import threading

PREFIX = "/osv-vulnerabilities/crates.io/"
NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}\.json")

ADDR, CERT, KEY, TREE, LOG = sys.argv[1:6]
LOCK = threading.Lock()


def shown(path):
    out = []
    for b in path.encode("utf-8", "surrogateescape"):
        if 0x21 <= b <= 0x7E and b != 0x25:
            out.append(chr(b))
        else:
            out.append("%%%02X" % b)
    return "".join(out)


def target(path):
    if not path.startswith(PREFIX):
        return None
    rest = path[len(PREFIX):]
    if rest == "modified_id.csv":
        return os.path.join(TREE, "modified_id.csv")
    if NAME.fullmatch(rest) and ".." not in rest:
        return os.path.join(TREE, "records", rest)
    return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "pezate-scenario-osv"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def note(self, status, n):
        with LOCK, open(LOG, "a") as f:
            f.write("%d %d %s\n" % (status, n, shown(self.path)))

    def do_GET(self):
        p = target(self.path)
        data = None
        if p is not None:
            try:
                with open(p, "rb") as f:
                    data = f.read()
            except OSError:
                data = None
        if data is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.note(404, 0)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", '"%s"' % hashlib.sha256(data).hexdigest()[:32])
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass
        self.note(200, len(data))

    def do_HEAD(self):
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()
        self.note(405, 0)


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    srv = http.server.ThreadingHTTPServer((ADDR, 443), Handler)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("listening on %s:443" % ADDR, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
