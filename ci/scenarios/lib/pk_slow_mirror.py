# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""A slow mirror of the synthetic repository, on loopback (PKX_CHECK=slow-mirror).

Runs inside the test VM, in a transient unit started by pkx-arm
(lib/pk_apply_guest.sh):

    python3 -I pk_slow_mirror.py <dir> <port> <rate file> <log>

Serves the files directly in <dir> (no subdirectories, no listing) over
HTTP/1.0 GET and HEAD on 127.0.0.1:<port>. A .deb is sent at most at
the number of bytes a second that <rate file> holds when the request
comes (in 1 KiB pieces; 0, or no file: as fast as it goes, as when the
loopback device is slowed by tc netem instead); the indexes always at
full speed. Writes one line per request to <log>: the file name, the
status, the bytes sent and whether the whole file went out
(complete=yes|no).
"""

import http.server
import os
import socketserver
import sys
import time

CHUNK = 1024


def read_rate(path):
    try:
        with open(path) as f:
            return max(0, int(f.read(32).strip() or "0"))
    except (OSError, ValueError):
        return 0


def make_handler(root, rate_file, log):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def note(self, name, status, sent, complete):
            with open(log, "a") as f:
                f.write("%s %d sent=%d complete=%s\n" % (name, status, sent,
                                                        "yes" if complete else "no"))

        def target(self):
            name = self.path.split("?", 1)[0].lstrip("/")
            if name.startswith("./"):
                name = name[2:]
            if not name or "/" in name or name.startswith("."):
                return None, name
            p = os.path.join(root, name)
            return (p if os.path.isfile(p) else None), name

        def head_only(self, p, name):
            size = os.path.getsize(p)
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            return size

        def do_HEAD(self):
            p, name = self.target()
            if p is None:
                self.send_error(404)
                self.note(name[:80] or "-", 404, 0, False)
                return
            self.head_only(p, name)
            self.note(name[:80], 200, 0, True)

        def do_GET(self):
            p, name = self.target()
            if p is None:
                self.send_error(404)
                self.note(name[:80] or "-", 404, 0, False)
                return
            size = self.head_only(p, name)
            rate = read_rate(rate_file) if name.endswith(".deb") else 0
            slow = rate > 0
            sent = 0
            try:
                with open(p, "rb") as f:
                    t0 = time.monotonic()
                    while True:
                        b = f.read(CHUNK if slow else 1 << 16)
                        if not b:
                            break
                        self.wfile.write(b)
                        sent += len(b)
                        if slow:
                            ahead = sent / rate - (time.monotonic() - t0)
                            if ahead > 0:
                                time.sleep(ahead)
                self.wfile.flush()
            except OSError:
                pass
            self.note(name[:80], 200, sent, sent == size)

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv):
    root, port, rate_file, log = argv[1], int(argv[2]), argv[3], argv[4]
    srv = Server(("127.0.0.1", port), make_handler(root, rate_file, log))
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
