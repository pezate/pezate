# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Probe h07 https: a small HTTPS listener on 127.0.0.1 only, answering
every GET with 200. Judges nothing.

Usage: python3 -I tlsserver.py <certificate.pem> <key.pem> <port>

Run by lib/guest.sh (phase tlsprobe) inside the test VM, with a
certificate made there for the test. The handshake runs in the
connection's own thread, so a client that connects and closes (the
guest's readiness check) does not hold up the next one. Standard
library only.
"""

import http.server
import ssl
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("tlsserver: %s\n" % (fmt % args))


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, context):
        self.context = context
        super().__init__(addr, Handler)

    def finish_request(self, request, client_address):
        request.settimeout(10)
        try:
            conn = self.context.wrap_socket(request, server_side=True)
        except (OSError, ValueError) as e:
            sys.stderr.write("tlsserver: handshake: %s\n" % type(e).__name__)
            return
        try:
            Handler(conn, client_address, self)
        finally:
            try:
                conn.close()
            except OSError:
                pass


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(argv[1], argv[2])
    server = Server(("127.0.0.1", int(argv[3])), context)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
