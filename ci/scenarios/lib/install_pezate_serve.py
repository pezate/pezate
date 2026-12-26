# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
"""Serve a directory over HTTPS on 127.0.0.1:443, inside a test VM only.

Usage: python3 -I install_pezate_serve.py <root> <cert> <key> <access-log>

Started by lib/install_pezate_guest.sh (k25) as a transient systemd unit, so
install_pezate.sh can fetch its key and apt its repository from an https URL
with a host name and no port, as in a release. The certificate is made
in the VM from a throw-away CA added to the VM's trust store. Each
request is logged as one line "<method> <path> <status>" (path in
printable ASCII only), so the scenario can count what was fetched.
Standard library only.
"""

import functools
import http.server
import ssl
import sys


def clean(text):
    return "".join(c if 0x21 <= ord(c) < 0x7F else "?" for c in str(text))[:300]


def main(argv):
    if len(argv) != 5:
        sys.stderr.write(__doc__)
        return 2
    root, cert, key, log = argv[1:5]

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_request(self, code="-", size="-"):
            with open(log, "a", encoding="ascii") as f:
                f.write("%s %s %s\n" % (clean(self.command), clean(self.path), clean(int(code) if isinstance(code, int) else code)))

        def log_message(self, fmt, *args):
            pass

        # A bound on each socket wait, so a client that never answers the
        # close_notify below cannot hold a thread forever.
        timeout = 60

        def finish(self):
            # End the connection with a TLS close_notify before the socket
            # is closed. Without it, apt with the OpenSSL TLS backend
            # (Ubuntu 26.04) fails with "unexpected eof while reading".
            super().finish()
            try:
                self.request.unwrap()
            except (OSError, ValueError):
                pass

    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 443), functools.partial(Handler, directory=root))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
