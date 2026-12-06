#!/usr/bin/env python3
"""Acceptance rig only: serve a folder as plain static files over HTTPS, the
way GitHub Pages serves the OxPanel repository: files only, no directory
listings, no logins, no redirects of ours. The folder may be a symbolic link
that the phases point at another repository state while the server runs."""
import argparse
import functools
import http.server
import ssl
import sys


class StaticOnly(http.server.SimpleHTTPRequestHandler):
    def list_directory(self, path):  # Pages lists no directories
        self.send_error(404, "Not Found")
        return None

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--port", type=int, default=9443)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    a = p.parse_args()
    handler = functools.partial(StaticOnly, directory=a.dir)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
