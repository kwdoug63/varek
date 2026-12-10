#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
intel_stub.py: a stand-in threat-intelligence service for the VAREK local
model demo. One IP address per connection, one line of synthetic answer
back. Its addresses are from the documentation ranges (RFC 5737).

  intel_stub.py [--socket /run/varek-llama-demo/intel.sock]
"""

import argparse
import json
import os
import socketserver
import stat

KNOWN = {
    "203.0.113.7": {"reputation": "malicious", "seen": "SSH scanning and exploit delivery since 2026-11-02",
                    "lists": ["synthetic-blocklist-1"]},
    "198.51.100.23": {"reputation": "internal", "seen": "the backup subnet's jump host", "lists": []},
}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        ip = self.rfile.readline(80).decode("ascii", "replace").strip()
        ans = KNOWN.get(ip, {"reputation": "unknown", "seen": "no record", "lists": []})
        self.wfile.write((json.dumps({"ip": ip, "synthetic": True, **ans}) + "\n").encode())


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", default="/run/varek-llama-demo/intel.sock")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.socket), 0o755, exist_ok=True)
    try:
        if stat.S_ISSOCK(os.lstat(a.socket).st_mode):
            os.unlink(a.socket)
    except FileNotFoundError:
        pass
    srv = Server(a.socket, Handler)
    os.chmod(a.socket, 0o666)
    srv.serve_forever()


if __name__ == "__main__":
    main()
