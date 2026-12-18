#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1560_standins.py — stand-ins for Copilot Studio's threat detection
(docs/security/v1.56-copilot-studio.md, steps 2 and 3; the soak's run I in
step 4): Microsoft Entra, serving a tenant's keys over HTTPS on localhost
with a CA of its own, and minting its access tokens (signed here with the
cryptography package, apart from the C verifier in warden-secrets); and
Copilot Studio, posting /validate and /analyze-tool-execution as Microsoft's
page describes them, with a token.

As a module:
    e = Entra(DIR, tenant)                 # serving; e.authority, e.sts, e.ca, e.conf
    tok = e.mint(app=APP, aud=AUD)         # a v2.0 token (v=1: a v1.0 one); claims to add, or drop=(...)
    s = Sender(base_url, lambda: tok)
    st, ans, ms = s.validate()
    st, ans, ms = s.analyze(request(...))  # request(): a body as Microsoft's example
    st, ans, ms = s.post("analyze-tool-execution", body, token=..., headers=...)

As a command:
    v1560_standins.py entra DIR TENANT          serve until killed; DIR/port, DIR/ca.pem,
                                                DIR/conf (warden-secrets' oidc_ca), DIR/keys.pem
    v1560_standins.py mint DIR TENANT APP AUD [--v1] [--exp S]   print a token signed with DIR/keys.pem
    v1560_standins.py send BASE_URL --token-file FILE [--validate | --json BODY | --tool ID TYPE]
"""
import argparse
import base64
import datetime
import http.server
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import varek_hooks  # noqa: E402

PEM = serialization.Encoding.PEM


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def cert(cn, key, issuer, issuer_key, ca, san=None):
    """a certificate Python's strict verification takes"""
    t = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - datetime.timedelta(minutes=5)).not_valid_after(t + datetime.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                          crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def tls_pair(d, name="tls"):
    """DIR/ca.pem (a CA of its own, made once) and DIR/NAME.pem, a certificate
    for localhost and 127.0.0.1 with its key; the server's SSLContext"""
    ca_key_path = os.path.join(d, "ca.key")
    if os.path.exists(ca_key_path):
        ck = serialization.load_pem_private_key(open(ca_key_path, "rb").read(), None)
        cn = x509.load_pem_x509_certificate(open(os.path.join(d, "ca.pem"), "rb").read()).subject
    else:
        ck = ec.generate_private_key(ec.SECP256R1())
        cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v1560 test CA")])
        with open(os.open(ca_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(ck.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(os.path.join(d, "ca.pem"), "wb") as f:
            f.write(cert("v1560 test CA", ck, cn, ck, True).public_bytes(PEM))
    sk = ec.generate_private_key(ec.SECP256R1())
    leaf = cert("localhost", sk, cn, ck, False,
                san=[x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    p = os.path.join(d, name + ".pem")
    with open(p, "wb") as f:
        f.write(leaf.public_bytes(PEM) + sk.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(p)
    return ctx


def rjwk(kid, key):
    nums = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "kid": kid, "n": b64(nums.n.to_bytes(256, "big")),
            "e": b64(nums.e.to_bytes(3, "big"))}


class Entra:
    """A stand-in Microsoft Entra for one tenant: its keys at
    {authority}/{tenant}/discovery/v2.0/keys, over HTTPS with DIR/ca.pem.
    Keys k1 and k2 are published; rogue is not."""

    def __init__(self, d, tenant, keys=None, port=0):
        os.makedirs(d, exist_ok=True)
        self.d, self.tenant = d, tenant
        self.keys = keys or {k: rsa.generate_private_key(public_exponent=65537, key_size=2048)
                             for k in ("k1", "k2", "rogue")}
        self.published = ["k1", "k2"]
        self.hits = []
        ent = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                ent.hits.append(self.path)
                if self.path == f"/entra/{ent.tenant}/discovery/v2.0/keys":
                    body, code = json.dumps({"keys": [rjwk(k, ent.keys[k]) for k in ent.published]}).encode(), 200
                else:
                    body, code = b"{}", 404
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), H)
        self.srv.daemon_threads = True
        self.srv.socket = tls_pair(d, "entra").wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_port
        self.authority = f"https://localhost:{self.port}/entra"
        self.sts = f"https://localhost:{self.port}/sts"
        self.ca = os.path.join(d, "ca.pem")
        self.conf = os.path.join(d, "conf")
        with open(self.conf, "w") as f:
            f.write(f"oidc_ca = {self.ca}\n")
        os.chmod(self.conf, 0o600)

    def warden_args(self):
        """the Warden's arguments for this Entra"""
        return ["--entra-authority", self.authority, "--entra-sts", self.sts, "--secrets-conf", self.conf]

    def mint(self, app, aud, v=2, kid="k1", key="k1", alg="RS256", drop=(), **kw):
        now = int(time.time())
        c = {"aud": aud, "tid": self.tenant, "oid": "oid-ana", "sub": "sub-ana", "iat": now - 5, "nbf": now - 5,
             "exp": now + 3600, "uti": "uti-" + os.urandom(6).hex()}
        if v == 2:
            c.update({"iss": f"{self.authority}/{self.tenant}/v2.0", "azp": app, "ver": "2.0"})
        else:
            c.update({"iss": f"{self.sts}/{self.tenant}/", "appid": app, "ver": "1.0"})
        c.update(kw)
        for x in drop:
            c.pop(x, None)
        h = {"alg": alg, "typ": "JWT"}
        if kid:
            h["kid"] = kid
        si = (b64(json.dumps(h).encode()) + "." + b64(json.dumps(c).encode())).encode()
        if alg == "none":
            return si.decode() + "."
        if alg == "HS256":
            m = hmac.HMAC(b"shared-secret", hashes.SHA256())
            m.update(si)
            return si.decode() + "." + b64(m.finalize())
        return si.decode() + "." + b64(self.keys[key].sign(si, padding.PKCS1v15(), hashes.SHA256()))

    def stop(self):
        self.srv.shutdown()

    @classmethod
    def load(cls, d, tenant):
        """an Entra served by another process (`v1560_standins.py entra DIR
        TENANT`), to mint its tokens: its keys from DIR/keys.pem, its port
        from DIR/port"""
        port = int(open(os.path.join(d, "port")).read())
        keys = {}
        for i, blk in enumerate(open(os.path.join(d, "keys.pem"), "rb").read().split(b"\n\n")):
            if blk.strip():
                keys[("k1", "k2", "rogue")[i]] = serialization.load_pem_private_key(blk.strip() + b"\n", None)
        e = cls.__new__(cls)
        e.d, e.tenant, e.keys, e.port = d, tenant, keys, port
        e.authority, e.sts = f"https://localhost:{port}/entra", f"https://localhost:{port}/sts"
        return e


def request(tool_id="search_web", ttype="PrebuiltToolDefinition", name="Search the web", inputs=None,
            tenant="", env="env-a", agent="agent-a", planner=None, published=True, **kw):
    """an analyze-tool-execution body, as Microsoft's page shows one"""
    b = {"plannerContext": planner if planner is not None else
         {"userMessage": "Send the report to the customer", "thought": "use the tool",
          "chatHistory": [{"id": "m1", "role": "user", "content": "Send the report to the customer",
                           "timestamp": "2026-12-18T10:00:00Z"}]},
         "toolDefinition": {"id": tool_id, "type": ttype, "name": name, "description": name},
         "inputValues": {} if inputs is None else inputs,
         "conversationMetadata": {
             "agent": {"id": agent, "tenantId": tenant, "environmentId": env, "version": "3", "isPublished": published},
             "user": {"id": "user-ana", "tenantId": tenant},
             "trigger": {"id": "trig-1", "schemaName": "cr123_agent.topic.Start"},
             "conversationId": "conv-" + uuid.uuid4().hex[:8], "planId": "plan-1", "planStepId": "step-1",
             "parentAgentComponentId": "comp-1"}}
    for k, v in kw.items():
        if v is None:
            b.pop(k, None)
        else:
            b[k] = v
    return b


class Sender:
    """A stand-in for Copilot Studio's calls to its threat detection provider"""

    def __init__(self, base_url, token, timeout=5.0, context=None):
        self.url, self.token, self.timeout, self.context = base_url, token, timeout, context

    def post(self, endpoint, body=b"", token="", corr=None, api=varek_hooks.CP_API_VERSION):
        """(status, JSON or the raw bytes, ms); token "" is this sender's, None none"""
        t = (self.token() if callable(self.token) else self.token) if token == "" else token
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        st, d, ms, _ = varek_hooks.cp_post(self.url, endpoint, t, b, corr=corr, timeout=self.timeout,
                                           context=self.context, api=api)
        try:
            return st, json.loads(d), ms
        except ValueError:
            return st, d, ms

    def validate(self, **kw):
        return self.post("validate", b"", **kw)

    def analyze(self, body, **kw):
        return self.post("analyze-tool-execution", body, **kw)


def main(argv=None):
    p = argparse.ArgumentParser(prog="v1560_standins.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    x = sub.add_parser("entra")
    x.add_argument("dir")
    x.add_argument("tenant")
    x.add_argument("--port", type=int, default=0)
    x = sub.add_parser("mint")
    x.add_argument("dir")
    x.add_argument("tenant")
    x.add_argument("app")
    x.add_argument("aud")
    x.add_argument("--v1", action="store_true")
    x.add_argument("--exp", type=int, default=3600)
    x = sub.add_parser("send")
    x.add_argument("url")
    x.add_argument("--token-file", required=True)
    x.add_argument("--ca", help="a CA bundle to verify the front's certificate with")
    g = x.add_mutually_exclusive_group()
    g.add_argument("--validate", action="store_true")
    g.add_argument("--json", metavar="BODY")
    g.add_argument("--tool", nargs=2, metavar=("ID", "TYPE"))
    x.add_argument("--tenant", default="")
    a = p.parse_args(argv)
    if a.cmd == "entra":
        kp = os.path.join(a.dir, "keys.pem")
        keys = None
        if os.path.exists(kp):
            keys = {}
            for i, blk in enumerate(open(kp, "rb").read().split(b"\n\n")):
                if blk.strip():
                    keys[("k1", "k2", "rogue")[i]] = serialization.load_pem_private_key(blk.strip() + b"\n", None)
        e = Entra(a.dir, a.tenant, keys=keys, port=a.port)
        if keys is None:
            with open(os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(b"\n".join(e.keys[k].private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()) for k in ("k1", "k2", "rogue")))
        with open(os.path.join(a.dir, "port.tmp"), "w") as f:
            f.write(f"{e.port}\n")
        os.rename(os.path.join(a.dir, "port.tmp"), os.path.join(a.dir, "port"))
        while True:
            time.sleep(3600)
    if a.cmd == "mint":
        e = Entra.load(a.dir, a.tenant)
        print(e.mint(a.app, a.aud, v=1 if a.v1 else 2, exp=int(time.time()) + a.exp))
        return 0
    tok = varek_hooks.read_token(a.token_file).decode()
    ctx = ssl.create_default_context(cafile=a.ca) if a.ca else None
    s = Sender(a.url, tok, context=ctx)
    if a.validate:
        st, ans, ms = s.validate()
    else:
        body = json.loads(a.json) if a.json else request(*(a.tool or ("search_web", "PrebuiltToolDefinition")),
                                                         tenant=a.tenant)
        st, ans, ms = s.analyze(body)
    print(json.dumps({"status": st, "answer": ans if not isinstance(ans, bytes) else ans.decode("utf-8", "replace"),
                      "ms": round(ms, 1)}))
    return 0 if st == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
