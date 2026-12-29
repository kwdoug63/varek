#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_standins.py — what the tests/v1600_*.py scripts share: the names in
their policies, one request as varek-extproc hands it over, and a stand-in for the host of Google's published
keys (HTTPS on localhost, a CA of its own), which signs the header Agent
Gateway sends."""
import http.server
import json
import os
import socket
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1560_standins import b64, tls_pair  # noqa: E402

GWN = "projects/acme-prod/locations/us-central1/agentGateways/egress-1"
HOST = "crm-mcp.example.com"
S1 = f"https://{HOST}/mcp"
S2 = "https://docs-mcp.example.com/v1/mcp"
U1 = f"https://{HOST}:443/mcp"
ISS = "https://cloud.google.com/iap-egress"
WHO = ("principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/210987654321/"
       "locations/us-central1/reasoningEngines/1234567890123456789")


class Keys:
    """Google's published keys: k1 and k2 at first; .published may change.
    keep: the private keys and the names published stay in files too, for a
    Keys.load in another process (the soak's run L)"""

    def __init__(self, d, keep=False):
        os.makedirs(d, exist_ok=True)
        self.keys = {k: ec.generate_private_key(ec.SECP256R1()) for k in ("k1", "k2", "k3", "rogue")}
        self.published = ["k1", "k2"]
        self.hits = 0
        self.code = 200
        me = self
        names = os.path.join(d, "published")
        if keep:
            for k, v in self.keys.items():
                with open(os.open(os.path.join(d, k + ".key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(v.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
            with open(names, "w") as f:
                f.write(" ".join(self.published))

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                me.hits += 1
                if keep:
                    with open(names) as f:
                        me.published = f.read().split()
                body = json.dumps({"keys": [me.jwk(k) for k in me.published]}).encode()
                self.send_response(me.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.srv.socket = tls_pair(d, "keys").wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"https://localhost:{self.srv.server_port}/iap/verify/public_key-jwk"
        self.conf = os.path.join(d, "conf")
        with open(self.conf, "w") as f:
            f.write(f"oidc_ca = {os.path.join(d, 'ca.pem')}\n")
        os.chmod(self.conf, 0o600)

    def jwk(self, k):
        p = self.keys[k].public_key().public_numbers()
        return {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": k,
                "x": b64(p.x.to_bytes(32, "big")), "y": b64(p.y.to_bytes(32, "big"))}

    @classmethod
    def load(cls, d):
        """to sign with the keys a Keys(d, keep=True) serves"""
        k = cls.__new__(cls)
        k.keys = {}
        for name in ("k1", "k2", "k3", "rogue"):
            with open(os.path.join(d, name + ".key"), "rb") as f:
                k.keys[name] = serialization.load_pem_private_key(f.read(), None)
        return k

    def sign(self, aud=S1, key="k1", kid=None, alg="ES256", drop=(), **kw):
        t = int(time.time())
        c = {"additional_claims": {}, "aud": aud, "azp": "agent", "exp": t + 600, "iam_principal": WHO, "iat": t,
             "iss": ISS, **kw}
        c = {k: v for k, v in c.items() if k not in drop}
        si = b64(json.dumps({"alg": alg, "kid": kid or key, "typ": "JWT"}).encode()) + "." + b64(json.dumps(c).encode())
        r, s = decode_dss_signature(self.keys[key].sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        return si + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def agw_ask(sock, body, host=HOST, path="/mcp", token="", head="content-type: application/json\r\n", gateway=GWN):
    """one POST, as varek-extproc hands it to the Warden (warden_hooks.h,
    WH_F_AGW): (status, JSON), or None: no answer"""
    t, a, q, h = token.encode(), host.encode(), path.encode(), head.encode()
    x = struct.pack("<6I16s328s", 0, len(t), len(a), len(q), len(h), 0, b"POST", gateway.encode()) + t + a + q + h + body
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect(sock)
        s.sendall(struct.pack("<IIQQ", 0x314B4857, 16, len(x), 0) + x)
        s.shutdown(socket.SHUT_WR)
        d = b""
        while c := s.recv(65536):
            d += c
    if len(d) < 4 or len(d) != 4 + struct.unpack("<I", d[:4])[0]:
        return None
    st, _, js = d[4:].decode().partition(" ")
    return int(st), json.loads(js)
