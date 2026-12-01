#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""varek_relay_bridge.py — v1.47 step 5c (docs/security/v1.47-approver-identity.md,
D6): the approval relay's bridge on a Kubernetes node.

On a cluster, one relay (varek_approval_relay.py) serves the chat and the
sign-ins, and each node runs a bridge, a container of the node agent's pod
(the Helm chart's). The bridge:

  1. takes the node's notify= posts (warden-notify runs in the node agent's
     own network namespace, the pod's: notify=http://127.0.0.1:8471/notify/
     TOKEN reaches the bridge on the pod's loopback), and forwards each
     to the relay (POST RELAY/bridge/notify/TOKEN), signed, naming its node
     and the address where it takes answers;
  2. takes the relay's answers for that node's runs (POST /answer on that
     address), each signed for its node and address, at most 300 s old, and
     taken once; writes it to the node agent's approvals' endpoint
     (/run/varek-approve/node.sock, `run RUN` its first line), and gives the
     relay the node agent's answer.

It decides nothing and holds no token: each answer still carries an IdP's ID
token, which the Warden verifies. The key it shares with the relay is read
from a file others may not read, never from the command line or the
environment. It refuses root.

  varek_relay_bridge.py --config FILE --node NAME --ip IP --port PORT

NAME is the node's (the Downward API's spec.nodeName), IP and PORT where it
listens for the relay's answers (the pod's address: status.podIP).

The configuration, one `KEY VALUE` a line (# comments):
  listen HOST:PORT          the node's notify= posts; default 127.0.0.1:8471
  relay_url URL             the relay, e.g. http://varek-relay.varek-system.svc:8471
  bridge_key_file FILE      the key it shares with the relay (32 characters or more)
  node_approvals PATH       the node agent's endpoint; default /run/varek-approve/node.sock
"""
import argparse
import http.server
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from varek_approval_relay import (BRIDGE_SKEW, MAX_BODY, NODE_RE, ConfigError, NoRedirect,  # noqa: E402
                                  bridge_addr, bridge_headers, bridge_verify, read_bridge_key)

RUN_LINE = re.compile(rb"run [0-9a-f]{32}\n")


def log(msg):
    sys.stderr.write("[varek-bridge] %s\n" % msg)
    sys.stderr.flush()


def load_config(path):
    keys = {"listen", "relay_url", "bridge_key_file", "node_approvals"}
    c = {"listen": "127.0.0.1:8471", "node_approvals": "/run/varek-approve/node.sock"}
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError as e:
        raise ConfigError("cannot read %s: %s" % (path, e.strerror))
    seen = set()
    for n, ln in enumerate(lines, 1):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        k, _, v = ln.partition(" ")
        v = v.strip()
        if k not in keys or not v:
            raise ConfigError("%s:%d: unknown key or no value: %r" % (path, n, ln))
        if k in seen:
            raise ConfigError("%s:%d: %s given twice" % (path, n, k))
        seen.add(k)
        c[k] = v
    miss = [k for k in ("relay_url", "bridge_key_file") if k not in c]
    if miss:
        raise ConfigError("%s: missing %s" % (path, ", ".join(miss)))
    host, _, port = c["listen"].rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ConfigError("listen: HOST:PORT, not %r" % c["listen"])
    c["listen_addr"] = (host.strip("[]"), int(port))
    u = urllib.parse.urlsplit(c["relay_url"])
    if u.scheme not in ("http", "https") or not u.hostname or u.path not in ("", "/") or u.query or u.fragment:
        raise ConfigError("relay_url: http(s)://HOST[:PORT], not %r" % c["relay_url"])
    c["relay_url"] = c["relay_url"].rstrip("/")
    if not os.path.isabs(c["node_approvals"]):
        raise ConfigError("node_approvals: an absolute path, not %r" % c["node_approvals"])
    c["bridge_key"] = read_bridge_key(c["bridge_key_file"])
    return c


class Bridge:
    def __init__(self, cfg, node, addr):
        self.c, self.node, self.addr = cfg, node, addr
        self.lock = threading.Lock()
        self.seen = {}                    # the answers' signatures taken, and when

    def forward(self, path, body):
        """a notify= post, to the relay, signed"""
        h = bridge_headers(self.c["bridge_key"], "notify", self.node, self.addr, body)
        h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.c["relay_url"] + "/bridge" + path, data=body, headers=h)
        # the relay is on the cluster's network: never through a proxy the environment names
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(req, timeout=15) as r:
                return r.status, r.read(4096)
        except urllib.error.HTTPError as e:
            return e.code, e.read(4096)
        except (OSError, urllib.error.URLError) as e:
            log("a notify= post not forwarded: the relay: %s" % getattr(e, "reason", e))
            return 502, b"the relay cannot be reached"

    def answer(self, headers, body):
        """the relay's answer for this node's run, to the node agent's endpoint"""
        try:
            node, addr = bridge_verify(self.c["bridge_key"], "answer", headers, body)
        except ValueError as e:
            return 403, "refused: %s" % e
        if node != self.node or addr != self.addr:
            return 403, "refused: signed for node %s at %s, not this bridge's" % (node, addr)
        sig = headers.get("X-Varek-Signature")
        now = time.time()
        with self.lock:
            for k in [k for k, t in self.seen.items() if t < now - 2 * BRIDGE_SKEW]:
                del self.seen[k]
            if sig in self.seen:
                return 403, "refused: an answer taken already"
            self.seen[sig] = now
        if not RUN_LINE.match(body):
            return 400, "refused: `run RUN` first"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(20)
                s.connect(self.c["node_approvals"])
                s.sendall(body)
                s.shutdown(socket.SHUT_WR)
                out = b""
                while len(out) < 4096:
                    b = s.recv(4096)
                    if not b:
                        break
                    out += b
        except OSError as e:
            return 502, "refused: the node agent's endpoint: %s" % e.strerror
        return 200, out.decode("utf-8", "replace").strip()[:600] or "refused: no answer"


def make_handler(bridge, kind):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "varek-bridge"
        sys_version = ""
        timeout = 30

        def log_message(self, *a):
            pass

        def _send(self, code, body):
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return self._send(413, "too long")
            body = self.rfile.read(n)
            path = urllib.parse.urlsplit(self.path).path
            if kind == "notify" and re.fullmatch(r"/notify/[A-Za-z0-9_-]{16,256}", path):
                return self._send(*bridge.forward(path, body))
            if kind == "answer" and path == "/answer":
                return self._send(*bridge.answer(self.headers, body))
            return self._send(404, "not found")

        def do_GET(self):
            if urllib.parse.urlsplit(self.path).path == "/health":
                return self._send(200, "ok")
            return self._send(404, "not found")
    return H


def serve(addr, handler):
    class Srv(http.server.ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
    srv = Srv(addr, handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description="VAREK's approval relay's bridge on a node (v1.47 step 5c)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--node", required=True, help="the node's name")
    ap.add_argument("--ip", required=True, help="the address where the relay's answers are taken (the node's)")
    ap.add_argument("--port", required=True, help="... and its port")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
        if not NODE_RE.fullmatch(a.node):
            raise ConfigError("--node: a node's name, not %r" % a.node)
        address = ("[%s]:%s" if ":" in a.ip else "%s:%s") % (a.ip, a.port)
        ha = bridge_addr(address)
        if not ha:
            raise ConfigError("--ip and --port: an IP address and a port, not %r and %r" % (a.ip, a.port))
    except ConfigError as e:
        log("refusing to start: %s" % e)
        return 2
    if os.geteuid() == 0:
        log("refusing to run as root: run it as its own user (its key file readable by its group)")
        return 2
    b = Bridge(cfg, a.node, address)
    try:
        serve(cfg["listen_addr"], make_handler(b, "notify"))
        serve(ha, make_handler(b, "answer"))
    except OSError as e:
        log("refusing to start: %s" % e)
        return 2
    log("node %s: notify= posts on %s:%d to %s; answers taken on %s for %s"
        % (a.node, cfg["listen_addr"][0], cfg["listen_addr"][1], cfg["relay_url"], address, cfg["node_approvals"]))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
