# SPDX-License-Identifier: MIT
"""v1570_standins.py: test_v1570.sh's stand-ins, shared by its sections
(docs/security/v1.57-chatgpt-enterprise.md, steps 2 to 4).

  Idp(DIR, CLIENT)       an OIDC provider: discovery and keys over HTTPS on
                         localhost, with a CA of its own (DIR/ca.pem, named in
                         DIR/conf as warden-secrets' oidc_ca); mint() signs a
                         token for a route
  ask(SOCK, TOKEN, ROUTE, SESSION)
                         the front's request on the Warden's socket, as
                         `varek hooks serve --platform chatgpt` sends it
  forward(FD, JS, BODY, SESSION)
                         the request written on the connection the Warden
                         hands back, as the front writes it; the answer read
  gw_certs(DIR)          the MCP server's certificate (omcp.example.com) from a
                         test CA, and the Warden's --trust-bundle with it
  pki(DIR)               the public name's certificate (varek.example.com), a
                         stand-in OpenAI Connectors CA and a client certificate
                         from it, and one from another CA
  dns_port()             a port for the DNS stand-in, free on UDP and TCP
  Rproxy(...)            a stand-in reverse proxy: TLS for the public name,
                         asking for a client certificate from that CA
  CloudRun(...)          v1.58 step 3: a stand-in for a Google Cloud Run
                         service that requires authentication

On the command line (soak run J, tests/soak_shared/soak_j.sh), each until
SIGTERM:

  v1570_standins.py idp DIR CLIENT        serve keys k1 and k2 (and keep a
      rogue one unserved), writing DIR/iss, DIR/conf, DIR/ca.pem and the keys
      (DIR/jwt-KEY.key, mode 600) that Idp.load(DIR, CLIENT) mints with
  v1570_standins.py dnsport               print a port for the DNS stand-in
  v1570_standins.py rproxy DIR TO_PORT    pki(DIR), then the reverse proxy to
      127.0.0.1:TO_PORT, its port in DIR/port, each handshake a line of
      DIR/rproxy.jsonl
  v1570_standins.py cloudrun DIR TO_PORT NAME
      v1.58 step 4 (soak run K): pki(DIR) for NAME too, then the stand-in
      Google Cloud Run service, its port in DIR/port, each request a line of
      DIR/door.jsonl; a Google ID token that may call it in DIR/agent.idt, and
      one of another Google customer in DIR/other.idt
  v1570_standins.py upstream DIR          gw_certs(DIR), then exits
"""
import base64
import datetime
import http.server
import json
import os
import re
import signal
import socket
import ssl
import struct
import sys
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # run with -I: tests/ for v1560_standins
from v1560_standins import cert, rjwk, tls_pair  # noqa: E402

PEM = serialization.Encoding.PEM

MAGIC = 0x314B4857
GPT = 4


def dns_port():
    """A free port of 127.0.0.1's for tests/dns_test_server.py, which answers
    over UDP and TCP: free on UDP alone, it could be taken on TCP (a closed
    connection holds its port for a minute), and the server died at once."""
    for _ in range(100):
        with socket.socket() as t, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            t.bind(("127.0.0.1", 0))
            try:
                u.bind(t.getsockname())
            except OSError:
                continue
            return t.getsockname()[1]
    raise SystemExit("no port of 127.0.0.1 is free on UDP and TCP")


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Idp:
    def __init__(self, d, client, served=("k1",)):
        self.client = client
        os.makedirs(d, exist_ok=True)
        self.keys = {k: rsa.generate_private_key(public_exponent=65537, key_size=2048)
                     for k in ("k1", "rogue", *served)}
        self.hits = []
        self.more = {}                           # v1.58 step 3: further members of the discovery document
        idp = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                idp.hits.append(self.path)
                if self.path == "/idp/.well-known/openid-configuration":
                    body, code = json.dumps({"issuer": idp.iss, "jwks_uri": idp.iss + "/jwks",
                                             "authorization_endpoint": idp.iss + "/authorize",
                                             "token_endpoint": idp.iss + "/token", **idp.more}).encode(), 200
                elif self.path == "/idp/jwks":
                    body, code = json.dumps({"keys": [rjwk(k, idp.keys[k]) for k in served]}).encode(), 200
                else:
                    body, code = b"{}", 404
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.srv.socket = tls_pair(d, "idp").wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_port
        self.iss = f"https://localhost:{self.port}/idp"
        self.conf = os.path.join(d, "conf")
        with open(self.conf, "w") as f:
            f.write(f"oidc_ca = {os.path.join(d, 'ca.pem')}\n")
        os.chmod(self.conf, 0o600)

    def save(self, d):
        """the issuer and the keys, for Idp.load in another process"""
        for k, key in self.keys.items():
            p = os.path.join(d, "jwt-" + k + ".key")
            with open(p, "wb") as f:
                f.write(key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            os.chmod(p, 0o600)
        with open(os.path.join(d, "iss"), "w") as f:
            f.write(self.iss + "\n")

    @classmethod
    def load(cls, d, client):
        """an Idp that only mints, with the keys a running one saved in d"""
        self = cls.__new__(cls)
        self.client = client
        self.iss = open(os.path.join(d, "iss")).read().strip()
        self.keys = {f[4:-4]: serialization.load_pem_private_key(open(os.path.join(d, f), "rb").read(), None)
                     for f in os.listdir(d) if f.startswith("jwt-") and f.endswith(".key")}
        return self

    def mint(self, aud, key="k1", kid="k1", drop=(), claim="aud", **kw):
        now = int(time.time())
        c = {"iss": self.iss, claim: aud, "sub": "user-ana", "azp": self.client, "email": "ana@example.com",
             "iat": now - 5, "nbf": now - 5, "exp": now + 3600, "jti": "jti-" + os.urandom(6).hex()}
        c.update(kw)                             # v1.58 step 2: a claim given as None is left out
        c = {k: v for k, v in c.items() if v is not None and k not in drop}
        h = {"alg": "RS256", "typ": "JWT", "kid": kid}
        si = (b64(json.dumps(h).encode()) + "." + b64(json.dumps(c).encode())).encode()
        return si.decode() + "." + b64(self.keys[key].sign(si, padding.PKCS1v15(), hashes.SHA256()))


def ask(sock, token, route, session="", deadline=0, flags=GPT, magic=MAGIC, raw=None, timeout=15):
    """the front's request: (status, json, fd or None), or None"""
    tk, rt = token.encode(), route.encode()
    meta = struct.pack("<II136s", len(tk), len(rt), session.encode())
    body = meta + tk + rt if raw is None else raw
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    fd = None
    try:
        s.connect(sock)
        s.sendall(struct.pack("<IIQQ", magic, flags, len(body), deadline) + body)
        h, anc, _, _ = s.recvmsg(4, socket.CMSG_LEN(struct.calcsize("i")))
        for lvl, typ, data in anc:
            if lvl == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                fd = struct.unpack("i", data[:4])[0]
        while 0 < len(h) < 4:
            c = s.recv(4 - len(h))
            if not c:
                break
            h += c
        if len(h) < 4:
            return None
        m = struct.unpack("<I", h)[0]
        d = b""
        while len(d) < m:
            c = s.recv(m - len(d))
            if not c:
                return None
            d += c
        st, _, js = d.decode().partition(" ")
        return int(st), json.loads(js), fd
    except (OSError, ValueError):
        if fd is not None:
            os.close(fd)
        return None
    finally:
        s.close()


def forward(fd, js, body, session="", headers=None, timeout=15):
    """the request on the Warden's connection ("POST PATH", "Host: HOST", no
    Authorization): (HTTP status or None, headers, body)"""
    c = socket.socket(fileno=fd)
    c.settimeout(timeout)
    out = b""
    try:
        hd = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
              "Content-Length": str(len(body)), "MCP-Protocol-Version": "2025-06-18"}
        if session:
            hd["Mcp-Session-Id"] = session
        hd.update(headers or {})
        c.sendall((f"POST {js['path']} HTTP/1.1\r\nHost: {js['host']}\r\n" +
                   "".join(f"{k}: {v}\r\n" for k, v in hd.items() if v is not None) +
                   "Connection: close\r\n\r\n").encode() + body)
        while True:
            try:
                b = c.recv(65536)
            except OSError:
                break
            if not b:
                break
            out += b
    finally:
        c.close()
    head, _, rest = out.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"HTTP/1\.[01] (\d{3})", lines[0]) if lines and lines[0] else None
    hs = {}
    for x in lines[1:]:
        k, _, v = x.partition(":")
        hs[k.strip().lower()] = v.strip()
    return int(m.group(1)) if m else None, hs, rest


def gw_certs(d):
    """the MCP server's certificate for omcp.example.com (d/s.pem, d/s.key)
    from a test CA, and the Warden's --trust-bundle (d/bundle.pem): the
    system's CAs and that one"""
    ck = ec.generate_private_key(ec.SECP256R1())
    cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VAREK v1.57 test root")])
    ca = cert("VAREK v1.57 test root", ck, cn, ck, True)
    sk = ec.generate_private_key(ec.SECP256R1())
    sc = cert("omcp.example.com", sk, cn, ck, False, san=[x509.DNSName("omcp.example.com")])
    with open(os.path.join(d, "s.pem"), "wb") as f:
        f.write(sc.public_bytes(PEM))
    with open(os.path.join(d, "s.key"), "wb") as f:
        f.write(sk.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(os.path.join(d, "s.key"), 0o600)
    with open(os.path.join(d, "bundle.pem"), "wb") as f:
        f.write(open(ssl.get_default_verify_paths().openssl_cafile, "rb").read() + ca.public_bytes(PEM))
    os.chmod(os.path.join(d, "bundle.pem"), 0o644)


def pki(d, *more):
    """the public name's CA and certificate (varek.example.com, and any more), and a
    stand-in OpenAI Connectors CA with a client certificate (its SAN
    mtls.prod.connectors.openai.com) and one from another CA"""
    os.makedirs(d, exist_ok=True)
    out = {}

    def ca(name):
        k = ec.generate_private_key(ec.SECP256R1())
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        return k, n, cert(name, k, n, k, True)

    def write(name, c, k):
        p = os.path.join(d, name)
        with open(p + ".pem", "wb") as f:
            f.write(c.public_bytes(PEM))
        with open(p + ".key", "wb") as f:
            f.write(k.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(p + ".key", 0o600)
        out[name] = (p + ".pem", p + ".key")

    def client(cn, ck, cname):
        k = ec.generate_private_key(ec.SECP256R1())
        t = datetime.datetime.now(datetime.timezone.utc)
        c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(cname).public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(t - datetime.timedelta(minutes=5)).not_valid_after(t + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
             .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
             .sign(ck, hashes.SHA256()))
        return c, k

    sk_, sn, sca = ca("VAREK v1.57 public-name test CA")
    k = ec.generate_private_key(ec.SECP256R1())
    write("server", cert("varek.example.com", k, sn, sk_, False,
                         san=[x509.DNSName(x) for x in ("varek.example.com", *more)]), k)
    with open(os.path.join(d, "server-ca.pem"), "wb") as f:
        f.write(sca.public_bytes(PEM))
    ok_, on, oca = ca("Stand-in OpenAI Connectors mTLS CA")
    with open(os.path.join(d, "openai-ca.pem"), "wb") as f:
        f.write(oca.public_bytes(PEM))
    write("openai-client", *client("mtls.prod.connectors.openai.com", ok_, on))
    xk, xn, _ = ca("Another CA")
    write("other-client", *client("mtls.prod.connectors.openai.com", xk, xn))
    return out, os.path.join(d, "server-ca.pem"), os.path.join(d, "openai-ca.pem")


class Rproxy:
    """a stand-in reverse proxy: TLS for varek.example.com, asking (or not)
    for a client certificate from the stand-in OpenAI CA, the bytes relayed
    to the front as they come"""

    def __init__(self, server, ca, to_port, mtls=True, log=None):
        self.log = log
        self.lock = threading.Lock()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(*server)
        if mtls:
            self.ctx.verify_mode = ssl.CERT_REQUIRED
            self.ctx.load_verify_locations(ca)
        self.to = to_port
        self.ls = socket.socket()
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(32)
        self.port = self.ls.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
        except (ssl.SSLError, OSError) as e:
            self.note(tls="refused", why=str(e)[:200])
            c.close()
            return
        pc = t.getpeercert() or {}
        self.note(tls="ok", client=next((v for x in pc.get("subject", ()) for k, v in x if k == "commonName"), None))
        try:
            b = socket.create_connection(("127.0.0.1", self.to))
        except OSError as e:
            self.note(tls="ok", relayed=False, why=str(e)[:200])
            t.close()
            return

        def pump(src, dst):
            try:
                while True:
                    x = src.recv(65536)
                    if not x:
                        break
                    dst.sendall(x)
            except OSError:
                pass
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        th = threading.Thread(target=pump, args=(b, t), daemon=True)
        th.start()
        pump(t, b)
        th.join(30)
        for x in (t, b):
            x.close()

    def note(self, **kw):
        if self.log:
            with self.lock, open(self.log, "a") as f:
                f.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    def stop(self):
        self.ls.close()


class CloudRun:
    """v1.58 step 3 (D4 (a)): a stand-in for a Google Cloud Run service at its
    default URL. A request whose X-Serverless-Authorization (or, without one,
    Authorization) isn't a bearer token of idtokens' callers is answered 403, or
    401 if it is another token, as Google does, and never relayed; else its ID
    token's signature is taken out and the request goes to to_port over HTTP.
    public: anyone may call (allUsers). callers: {ID token: may invoke}"""

    def __init__(self, server, to_port, callers, public=False, log=None):
        self.log, self.lock = log, threading.Lock()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_cert_chain(*server)
        self.to, self.callers, self.public = to_port, callers, public
        self.passed = self.refused = 0
        self.ls = socket.socket()
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(32)
        self.port = self.ls.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    @staticmethod
    def refusal(st, extra=""):
        b = (f"<html><head><title>{st}</title></head><body><h1>Error: {'Forbidden' if st == 403 else 'Unauthorized'}"
             "</h1><h2>Your client does not have permission to get URL from this server.</h2></body></html>").encode()
        return (f"HTTP/1.1 {st} Refused\r\nContent-Type: text/html; charset=UTF-8\r\nServer: Google Frontend\r\n{extra}"
                f"Content-Length: {len(b)}\r\nConnection: close\r\n\r\n").encode() + b

    def one(self, c):
        c.settimeout(30)
        t = b = th = None
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
            d = b""
            while b"\r\n\r\n" not in d:
                x = t.recv(65536)
                if not x:
                    return
                d += x
            head, _, rest = d.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            hs = {x.partition(":")[0].strip().lower(): x.partition(":")[2].strip() for x in lines[1:]}
            name = "x-serverless-authorization" if "x-serverless-authorization" in hs else "authorization"
            tk = hs.get(name, "")[7:] if hs.get(name, "").startswith("Bearer ") else None
            if not self.public and self.callers.get(tk) is not True:
                self.refused += 1
                self.note(door="refused", status=403 if tk is None or tk in self.callers else 401)
                n = int(hs.get("content-length") or 0) - len(rest)       # read, so that the answer is not reset
                while n > 0:
                    n -= len(t.recv(65536)) or n
                t.sendall(self.refusal(403) if tk is None or tk in self.callers else self.refusal(
                    401, 'WWW-Authenticate: Bearer error="invalid_token" error_description="The access token could '
                         'not be verified"\r\n'))
                return
            self.passed += 1
            self.note(door="passed")
            if tk in self.callers:
                lines = [x.replace(tk.rsplit(".", 1)[1], "SIGNATURE_REMOVED_BY_GOOGLE")
                         if x.lower().startswith(name + ":") else x for x in lines]
            b = socket.create_connection(("127.0.0.1", self.to), 10)
            b.settimeout(30)
            b.sendall("\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + rest)

            def up():
                try:
                    while True:
                        x = t.recv(65536)
                        if not x:
                            break
                        b.sendall(x)
                except OSError:
                    pass

            th = threading.Thread(target=up, daemon=True)
            th.start()
            while True:
                x = b.recv(65536)
                if not x:
                    break
                t.sendall(x)
        except (OSError, ValueError):
            pass
        finally:
            # shut down, and up() ended, before any is closed: a thread still
            # reading a closed socket reads whatever gets its number next (it
            # took the first bytes of a file this process then opened)
            for x in (t, b):
                try:
                    if x is not None:
                        x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if th is not None:
                th.join()
            for x in (t, b, c):
                if x is not None:
                    x.close()

    def note(self, **kw):
        if self.log:
            with self.lock, open(self.log, "a") as f:
                f.write(json.dumps({"t": round(time.time(), 3), **kw}, separators=(",", ":")) + "\n")

    def stop(self):
        self.ls.close()


def google_idtoken(aud, email):
    """a stand-in for a Google-signed ID token: its shape, with no real signature"""
    return ".".join(b64(json.dumps(x).encode()) for x in ({"alg": "RS256"}, {
        "iss": "https://accounts.google.com", "aud": aud, "email": email})) + "." + b64(os.urandom(256))


def main():
    """soak run J's stand-ins, each until SIGTERM (the module's docstring)"""
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    if sys.argv[1:] == ["dnsport"]:
        print(dns_port())
        return 0
    what, d = sys.argv[1], os.path.abspath(sys.argv[2])
    os.makedirs(d, exist_ok=True)
    if what == "idp":
        idp = Idp(d, sys.argv[3], served=("k1", "k2"))
        idp.save(d)
        print(f"v1570_standins: the provider {idp.iss}, keys k1 and k2", flush=True)
    elif what == "rproxy":
        certs, _, ca = pki(d)
        rp = Rproxy(certs["server"], ca, int(sys.argv[3]), log=os.path.join(d, "rproxy.jsonl"))
        with open(os.path.join(d, "port.tmp"), "w") as f:
            f.write(f"{rp.port}\n")
        os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
        print(f"v1570_standins: the reverse proxy on 127.0.0.1:{rp.port}, to 127.0.0.1:{sys.argv[3]}", flush=True)
    elif what == "cloudrun":
        name = sys.argv[4]
        certs, _, _ = pki(d, name)
        idt = {"agent": google_idtoken("https://" + name,
                                       "service-123456789012@gcp-sa-discoveryengine.iam.gserviceaccount.com"),
               "other": google_idtoken("https://" + name, "someone@another-customer.example")}
        for k, v in idt.items():
            with open(os.path.join(d, k + ".idt"), "w") as f:
                f.write(v + "\n")
            os.chmod(os.path.join(d, k + ".idt"), 0o600)
        cr = CloudRun(certs["server"], int(sys.argv[3]), {idt["agent"]: True, idt["other"]: False},
                      log=os.path.join(d, "door.jsonl"))
        with open(os.path.join(d, "port.tmp"), "w") as f:
            f.write(f"{cr.port}\n")
        os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
        print(f"v1570_standins: the Google Cloud Run stand-in on 127.0.0.1:{cr.port}, to 127.0.0.1:{sys.argv[3]}",
              flush=True)
    elif what == "upstream":
        gw_certs(d)
        return 0
    else:
        print(f"v1570_standins: idp, rproxy, cloudrun or upstream, not {what}", file=sys.stderr)
        return 2
    done.wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
