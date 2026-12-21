#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1570_chatgpt.py — test_v1570.sh sections 2 to 4: `warden POLICY
--decide-hooks SOCKET` with a `hook chatgpt` policy
(docs/security/v1.57-chatgpt-enterprise.md, step 2), driven as step 3's
front will drive it: struct wh_front_req with flags WH_F_GPT, then struct
wh_gpt_meta, the bearer token and the route, on the Warden's socket; its
answer a 4-byte little-endian length (with, on 200, one end of a connection
to warden-proxy by SCM_RIGHTS), then "STATUS JSON". On that connection this
script writes the request as the front will ("POST PATH", "Host: HOST", no
Authorization) and reads what comes back.

A stand-in OIDC provider serves its discovery document and keys over HTTPS
on localhost (a CA of its own, in warden-secrets' oidc_ca); tokens are
signed here with the cryptography package, apart from the C verifier in
warden-secrets. The MCP server is tests/v1430_omcp_server.py over TLS on
the host's address, named omcp.example.com by tests/dns_test_server.py, its
certificate from a test CA in --trust-bundle; it logs every request's
headers, and which of its tokens it was given.

  2. the start and the token (D3, D12)
  3. calls (D5 to D7): decided as gateway calls, forwarded with the
     credential and the user header, never the user's token; refusals
  4. records (D6, D10)

    v1570_chatgpt.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
"""
import base64
import hashlib
import http.server
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from v1560_standins import cert, rjwk, tls_pair  # noqa: E402

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
MAGIC = 0x314B4857
GPT = 4
SD = tempfile.mkdtemp(prefix="v1570s.")
os.chmod(SD, 0o711)
BASE = "https://varek.example.com"
CLIENT = "chatgpt-connector-1"

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}" if why else ""))


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# the stand-in OIDC provider: discovery and keys, over HTTPS with a CA of its own
class Idp:
    def __init__(self, d):
        os.makedirs(d, exist_ok=True)
        self.keys = {k: rsa.generate_private_key(public_exponent=65537, key_size=2048) for k in ("k1", "rogue")}
        self.hits = []
        idp = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                idp.hits.append(self.path)
                if self.path == "/idp/.well-known/openid-configuration":
                    body, code = json.dumps({"issuer": idp.iss, "jwks_uri": idp.iss + "/jwks",
                                             "authorization_endpoint": idp.iss + "/authorize",
                                             "token_endpoint": idp.iss + "/token"}).encode(), 200
                elif self.path == "/idp/jwks":
                    body, code = json.dumps({"keys": [rjwk("k1", idp.keys["k1"])]}).encode(), 200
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

    def mint(self, aud, key="k1", kid="k1", drop=(), claim="aud", **kw):
        now = int(time.time())
        c = {"iss": self.iss, claim: aud, "sub": "user-ana", "azp": CLIENT, "email": "ana@example.com",
             "iat": now - 5, "nbf": now - 5, "exp": now + 3600, "jti": "jti-" + os.urandom(6).hex()}
        c.update(kw)
        for x in drop:
            c.pop(x, None)
        h = {"alg": "RS256", "typ": "JWT", "kid": kid}
        si = (b64(json.dumps(h).encode()) + "." + b64(json.dumps(c).encode())).encode()
        return si.decode() + "." + b64(self.keys[key].sign(si, padding.PKCS1v15(), hashes.SHA256()))


IDP = Idp(os.path.join(OUT, "idp"))
ISS = IDP.iss

# ---------------------------------------------------------------------------
# the MCP server: TLS from a test CA (in --trust-bundle), on the host's address,
# named by the test DNS server
X = tempfile.mkdtemp(prefix="v1570x.", dir="/tmp")
os.chmod(X, 0o755)


def gw_certs():
    ck = ec.generate_private_key(ec.SECP256R1())
    cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VAREK v1.57 test root")])
    ca = cert("VAREK v1.57 test root", ck, cn, ck, True)
    sk = ec.generate_private_key(ec.SECP256R1())
    sc = cert("omcp.example.com", sk, cn, ck, False, san=[x509.DNSName("omcp.example.com")])
    pem = serialization.Encoding.PEM
    with open(os.path.join(X, "s.pem"), "wb") as f:
        f.write(sc.public_bytes(pem))
    with open(os.path.join(X, "s.key"), "wb") as f:
        f.write(sk.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(os.path.join(X, "bundle.pem"), "wb") as f:
        f.write(open(ssl.get_default_verify_paths().openssl_cafile, "rb").read() + ca.public_bytes(pem))
    os.chmod(os.path.join(X, "bundle.pem"), 0o644)


gw_certs()
HOSTIP = (lambda s: (s.connect(("10.255.255.255", 1)), s.getsockname()[0])[1])(
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
TOKV = "omcp-token-" + os.urandom(12).hex()
with open(os.path.join(X, "tok"), "w") as f:
    f.write(TOKV + "\n")
os.chmod(os.path.join(X, "tok"), 0o600)
PS = 0
with socket.socket() as s0:
    s0.bind((HOSTIP, 0))
    PS = s0.getsockname()[1]
GOT = os.path.join(OUT, "got.jsonl")
SRV = subprocess.Popen([sys.executable, os.path.join(HERE, "v1430_omcp_server.py"), "--host", HOSTIP, "--port", str(PS),
                        "--token", TOKV, "--log", GOT, "--path", "/mcp/app1",
                        "--tls", os.path.join(X, "s.pem"), os.path.join(X, "s.key")],
                       stdout=subprocess.DEVNULL, stderr=open(os.path.join(OUT, "srv.log"), "w"))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s0:
    s0.bind(("127.0.0.1", 0))
    DP = s0.getsockname()[1]
with open(os.path.join(OUT, "zone.json"), "w") as f:
    json.dump({"omcp.example.com": {"ttl": 30, "a": [HOSTIP]}}, f)
DNS = subprocess.Popen([sys.executable, os.path.join(HERE, "dns_test_server.py"), "--port", str(DP),
                        "--zone", os.path.join(OUT, "zone.json"), "--log", os.path.join(OUT, "q.log"),
                        "--ready", os.path.join(OUT, "dns.ready")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(100):
    try:
        if os.path.exists(os.path.join(OUT, "dns.ready")):
            socket.create_connection((HOSTIP, PS), 0.2).close()
            break
    except OSError:
        pass
    time.sleep(0.1)

GU = f"https://omcp.example.com:{PS}/mcp/app1"
ROUTE = f"{BASE}/omcp.example.com:{PS}/mcp/app1"
WARGS = ["--secrets-conf", IDP.conf, "--dns-server", f"127.0.0.1:{DP}", "--trust-bundle", os.path.join(X, "bundle.pem")]


def got():
    try:
        return [json.loads(x) for x in open(GOT)]
    except OSError:
        return []


# ---------------------------------------------------------------------------
def pol(name, rules, hook=None, version="1.57", head=""):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden {version}\n" +
                (hook if hook is not None else f"hook chatgpt issuer={ISS} base={BASE} clients={CLIENT},other "
                                               f"user-header=X-Varek-User\n") +
                head + f"credential tok from file:{X}/tok audience={GU} opaque\nmcp gateway {GU}\n" + rules)
    return path


STD = "".join(f"allow mcp {GU} {m} credential=tok\n" for m in
              ("initialize", "notifications/initialized", "tools/list",
               'tools/call search-osdk-todo-task arg /project_id in ["ENG","OPS"] arg /debug drop arg /lang set "en"')) + \
    f"allow mcp {GU} tools/call get-overdue-osdk-todo-tasks\n" \
    f"deny mcp {GU} tools/call delete-osdk-todo-task\n" \
    f"step_up mcp {GU} tools/call create-osdk-todo-task approvers=ops mode=grant\n" \
    f"step_up mcp {GU} tools/call modify-osdk-todo-task-status mode=hold timeout=30\n" \
    f"defer mcp {GU} tools/call archive-osdk-todo-task until=/run/varek/v1570-never\n"


def rpc(method, params=None, rid=1):
    b = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        b["id"] = rid
    if params is not None:
        b["params"] = params
    return json.dumps(b).encode()


def tcall(name, args=None, rid=1, meta=None):
    p = {"name": name, "arguments": args or {}}
    if meta:
        p["_meta"] = meta
    return rpc("tools/call", p, rid)


class Hooks:
    """One Warden deciding ChatGPT's calls, its stream in OUT/NAME.jsonl"""

    def __init__(self, name, policy, *args):
        self.name = name
        self.sock = os.path.join(SD, name + ".sock")
        self.log = os.path.join(OUT, name + ".jsonl")
        self.policy = policy
        self.args = WARGS + list(args)
        self.p = None
        self.start()

    def start(self):
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        self.p = subprocess.Popen([WARDEN, self.policy, "--decide-hooks", self.sock, *self.args],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(self.log, "w"))
        for _ in range(300):
            if self.ready():
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def ready(self):
        try:
            with open(self.log) as f:
                return "deciding and forwarding ChatGPT's calls" in f.read()
        except OSError:
            return False

    def ask(self, token=None, route=ROUTE, session="", deadline=0, flags=GPT, magic=MAGIC, raw=None, timeout=15):
        """the front's request: (status, json, fd or None), or None"""
        tk = (IDP.mint(ROUTE) if token is None else token).encode()
        rt = route.encode()
        meta = struct.pack("<II136s", len(tk), len(rt), session.encode())
        body = meta + tk + rt if raw is None else raw
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        fd = None
        try:
            s.connect(self.sock)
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

    def call(self, body, token=None, session="", headers=None, path=None, host=None, method="POST", raw=None,
             timeout=15, **kw):
        """one ChatGPT call, end to end: (front's status, front's json, HTTP status, headers, body)"""
        a = self.ask(token=token, session=session, **kw)
        if a is None:
            return None, None, None, {}, b""
        st, js, fd = a
        if fd is None:
            return st, js, None, {}, b""
        c = socket.socket(fileno=fd)
        c.settimeout(timeout)
        try:
            hd = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                  "Content-Length": str(len(body)), "MCP-Protocol-Version": "2025-06-18"}
            if session:
                hd["Mcp-Session-Id"] = session
            hd.update(headers or {})
            req = raw if raw is not None else (
                f"{method} {path if path is not None else js['path']} HTTP/1.1\r\n"
                f"Host: {host if host is not None else js['host']}\r\n" +
                "".join(f"{k}: {v}\r\n" for k, v in hd.items() if v is not None) +
                "Connection: close\r\n\r\n").encode() + body
            c.sendall(req)
            out = b""
            self.raw = out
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
        self.raw = out
        head, _, rest = out.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        m = re.match(r"HTTP/1\.[01] (\d{3})", lines[0]) if lines and lines[0] else None
        hs = {}
        for x in lines[1:]:
            k, _, v = x.partition(":")
            hs[k.strip().lower()] = v.strip()
        return st, js, int(m.group(1)) if m else None, hs, rest

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(15)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode if self.p else None

    def text(self):
        with open(self.log) as f:
            return f.read()

    def recs(self):
        return [json.loads(x) for x in self.text().splitlines() if x.startswith("{")]

    def reqs(self):
        return [r for r in self.recs() if r.get("event") == "chatgpt_request"]

    def calls(self):
        return [r for r in self.recs() if r.get("action") == "net.mcp"]


def body_json(b):
    """the JSON-RPC answer in a body: plain JSON, or the data of an event stream"""
    t = b.decode("utf-8", "replace").strip()
    if t.startswith("{"):
        return json.loads(t)
    for x in t.splitlines():
        if x.startswith("data:"):
            return json.loads(x[5:])
    return None


def last(lst):
    return lst[-1] if lst else {}


def main():
    if os.geteuid() != 0:
        print("  SKIP   sections 2 to 4 (need root)")
        return
    print("== 2. the start and the token ==")
    # refused at the start: what a chatgpt policy can't have under --decide-hooks
    for label, path, words in (
            ("a chatgpt policy with `proxy on` (its calls come from ChatGPT, not an agent)",
             pol("r1", STD, head="proxy on\n"), "proxy"),
            ("a chatgpt policy with a path rule (it decides only mcp rules)",
             pol("r2", STD + "allow path /tmp/**\n"), "a rule but an mcp rule")):
        p = subprocess.run([WARDEN, path, "--decide-hooks", os.path.join(SD, "r.sock"), *WARGS],
                           capture_output=True, text=True, timeout=60)
        check("refused at the start: " + label, p.returncode == 2 and words in p.stderr and
              '"event":"run_start"' not in p.stderr, f"rc {p.returncode}: {p.stderr.strip()[-300:]}")
    cl = os.path.join(OUT, "claude.txt")
    with open(cl, "w") as f:
        f.write("require warden 1.55\nhook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab\n"
                "allow mcp https://a.example.com/mcp tools/call x\n")
    p = subprocess.run([WARDEN, cl, "--decide-hooks", os.path.join(SD, "r.sock"), "--dns-server", f"127.0.0.1:{DP}"],
                       capture_output=True, text=True, timeout=60)
    check("--dns-server and --trust-bundle go with --decide-hooks only for a chatgpt policy",
          p.returncode == 2 and "only for a `hook chatgpt` policy" in p.stderr, p.stderr.strip()[-300:])

    h = Hooks("a", pol("a", STD))
    check("the Warden starts on a chatgpt policy, with its proxy, and decides on its socket", h.ready(),
          h.text()[-600:])
    rs = next((r for r in h.recs() if r.get("event") == "run_start"), {})
    check("run_start names the platform, the issuer, the base, the clients, the user header and each route (D10)",
          rs.get("mode") == "hooks" and rs.get("platform") == "chatgpt" and rs.get("issuer") == ISS and
          rs.get("base") == BASE and rs.get("clients") == f"{CLIENT},other" and
          rs.get("user_header") == "X-Varek-User" and rs.get("routes") == [{"route": ROUTE, "gateway": GU}] and
          rs.get("gateways") == [GU] and rs.get("proxy", {}).get("uid") not in (None, 0), json.dumps(rs)[:900])

    def up():
        return len(got())

    def tok_refused(label, token, words, route=ROUTE, status=401, err="invalid_token", ans="unauthorized",
                    rule="chatgpt_token", **kw):
        u0 = up()
        a = h.ask(token=token, route=route, **kw)
        q = last(h.reqs())
        ok = (a is not None and a[0] == status and a[1].get("error") == err and words in a[1].get("why", "") and
              a[2] is None and up() == u0 and q.get("answer") == ans and q.get("rule") == rule and
              q.get("chatgpt_request") == a[1].get("chatgpt_request") and "proxy_conn" not in q)
        if a is not None and a[2] is not None:
            os.close(a[2])
        check(label, ok, f"{a[:2] if a else a} / {q}")

    I = IDP.mint
    tok_refused("no bearer token: 401, nothing forwarded", "", "no bearer token")
    tok_refused("a bearer token with a space: 401", "abc def", "not a token")
    tok_refused("not a JWT: 401", "abc.def", "its token")
    tok_refused("a token for another route (aud): 401", I(ROUTE + "x"), "its token")
    tok_refused("a token for the MCP server itself, not its route: 401 (D3: the route is the audience)", I(GU),
                "its token")
    tok_refused("a token from another issuer: 401", I(ROUTE, iss="https://login.example.com"), "its token")
    tok_refused("a token signed by a key the issuer doesn't publish: 401", I(ROUTE, key="rogue", kid="rogue"),
                "its token")
    tok_refused("a token whose signature is not its key's: 401", I(ROUTE, key="rogue"), "its token")
    now = int(time.time())
    tok_refused("a token expired 400 s ago (past 300 s of skew): 401", I(ROUTE, exp=now - 400, iat=now - 4000,
                                                                        nbf=now - 4000), "its token")
    tok_refused("a token not valid for 400 s (nbf): 401", I(ROUTE, nbf=now + 400), "its token")
    tok_refused("a token with no sub: 401", I(ROUTE, drop=("sub",)), "sub")
    tok_refused("a token from a client not in clients=: 401", I(ROUTE, azp="someone-else"),
                "not one of the policy's clients=")
    tok_refused("a token naming no client, when the policy names its clients: 401", I(ROUTE, drop=("azp",)),
                "names no client")
    tok_refused("a route no gateway has: 404, the token not even checked", I(ROUTE), "no gateway",
                route=ROUTE + "/x", status=404, err="not_found", ans="not_found", rule="chatgpt_route")
    tok_refused("a route for the gateway under another base: 404", I(ROUTE), "no gateway",
                route=ROUTE.replace("varek.example.com", "varek.example.org"), status=404, err="not_found",
                ans="not_found", rule="chatgpt_route")
    tok_refused("a request past the front's deadline: 503 (could not be checked in time)", I(ROUTE), "in time",
                deadline=int(time.time() * 1000) - 1000, status=503, err="unavailable", ans="refused",
                rule="chatgpt_unavailable")

    INIT = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "openai-mcp", "version": "1"}})
    for label, t in (("a token for the route in its resource claim, its aud another's (D3)",
                      I("https://api.example.com", resource=ROUTE)),
                     ("a token expired 100 s ago (within 300 s of skew)", I(ROUTE, exp=now - 100)),
                     ("a token valid in 100 s (nbf, within the skew)", I(ROUTE, nbf=now + 100)),
                     ("a token naming its client in client_id (no azp)", I(ROUTE, drop=("azp",), client_id="other")),
                     ("a token with aud a list holding the route", I([ROUTE, "https://x.example.com"]))):
        r = h.call(INIT, token=t)
        check("taken: " + label, r[0] == 200 and r[2] == 200, f"{r[:3]} {r[1]}")
    a = h.ask(raw=b"\0" * 10)
    check("a request too short for its meta: no answer", a is None, str(a))
    a = h.ask(flags=GPT | 1)
    check("a request with other flags beside WH_F_GPT: no answer", a is None, str(a))
    a = h.ask(magic=0x12345678)
    check("a request with the wrong magic: no answer", a is None, str(a))

    print("== 3. calls ==")
    u0 = up()
    SESS = "sess-" + os.urandom(4).hex()
    tk = I(ROUTE)
    r = h.call(INIT, token=tk, session=SESS)
    g = got()[u0:]
    b = body_json(r[4]) or {}
    check("initialize: forwarded, and the server's answer relayed (200)",
          r[0] == 200 and r[2] == 200 and b.get("result", {}).get("serverInfo", {}).get("name") == "omcp-standin",
          f"{r[:3]} {r[4][:200]}")
    SRVS = r[3].get("mcp-session-id", "")
    check("... its Mcp-Session-Id header relayed to the front", re.fullmatch(r"[0-9a-f-]{8,}", SRVS) is not None,
          str(r[3]))
    gh = g[-1].get("headers", {}) if g else {}
    check("... with the credential its rule names, as the server's own token (D12)",
          len(g) == 1 and g[0].get("token") == 0, str(g))
    check("... and the user header with the verified sub (D3)", gh.get("X-Varek-User") == "user-ana", str(gh))
    check("... and never the user's token: no header and no byte of it reaches the server",
          tk not in open(GOT).read() and tk.split(".")[2] not in open(GOT).read() and
          all(k.lower() != "authorization" for k in gh), str(gh))
    q = last(h.reqs())
    check("chatgpt_request: forwarded, with the route, gateway, connection, claims and session (D10)",
          q.get("answer") == "forwarded" and q.get("rule") == "chatgpt_forwarded" and q.get("chatgpt_route") == ROUTE
          and q.get("mcp_gateway") == GU and q.get("proxy_conn") == r[1].get("proxy_conn") and
          q.get("chatgpt_iss") == ISS and q.get("chatgpt_sub") == "user-ana" and
          q.get("chatgpt_email") == "ana@example.com" and q.get("chatgpt_client") == CLIENT and
          q.get("chatgpt_token_sha256") == hashlib.sha256(tk.encode()).hexdigest() and
          q.get("mcp_session_id") == SESS and q.get("dry_run") is False, json.dumps(q))
    check("... the token's jti kept only as its SHA-256", re.fullmatch(r"[0-9a-f]{64}", q.get("chatgpt_jti_sha256", ""))
          is not None and "jti-" not in h.text(), json.dumps(q))
    check("... and the token never in the stream", tk not in h.text() and tk.split(".")[2] not in h.text())
    check("the credential's value is never in the stream", TOKV not in h.text())
    c = last(h.calls())
    check("net.mcp: decided as a gateway call, linked to its request (D5)",
          c.get("target") == f"{GU}#initialize#" and c.get("decision_final") == "ALLOW" and
          c.get("chatgpt_request") == q.get("chatgpt_request") and c.get("chatgpt_sub") == "user-ana" and
          c.get("credential") == "tok" and c.get("proxy_conn") == q.get("proxy_conn"), json.dumps(c))

    def tc(name, args=None, meta=None, rid=7, **kw):
        u = up()
        kw.setdefault("session", SRVS)
        rr = h.call(tcall(name, args, rid, meta), token=I(ROUTE), **kw)
        return rr, got()[u:], last(h.calls())

    r, g, c = tc("search-osdk-todo-task", {"project_id": "ENG", "debug": True, "lang": "fr"},
                 meta={"openai/subject": "oa-subj-1", "openai/session": "oa-sess-1",
                       "openai/userLocation": {"city": "Austin"}, "openai/userAgent": "ChatGPT/1"})
    b = body_json(r[4]) or {}
    check("tools/call on an allowed tool: forwarded, its result relayed",
          r[2] == 200 and "result" in b and not b["result"].get("isError") and len(g) == 1 and
          g[0].get("name") == "search-osdk-todo-task" and g[0].get("token") == 0, f"{r[2]} {r[4][:200]} {g}")
    check("... narrowed as its rule says (v1.48's drop and set, D5): the server got the narrowed arguments",
          g and g[0].get("arguments") == {"project_id": "ENG", "lang": "en"} and c.get("narrowed"),
          f"{g[0].get('arguments') if g else g} {json.dumps(c)[:500]}")
    pc = c.get("proxy_conn")
    raw1 = h.raw
    check("... its record has the tool, and _meta's openai/subject and openai/session (D6), not the location",
          c.get("target", "").startswith(f"{GU}#tools/call#search-osdk-todo-task") and
          c.get("openai_subject") == "oa-subj-1" and c.get("openai_session") == "oa-sess-1" and
          "Austin" not in json.dumps(c), json.dumps(c))

    def refused_call(label, name, args=None, words="", rule=None):
        rr, gg, cc = tc(name, args)
        bb = body_json(rr[4]) or {}
        res = bb.get("result", {})
        txt = (res.get("content") or [{}])[0].get("text", "")
        m = re.fullmatch(r"VAREK refused (\S+): (.+) \(varek:([0-9a-f]+):(\d+)\)", txt)
        ok = (rr[0] == 200 and rr[2] == 200 and bb.get("id") == 7 and res.get("isError") is True and m is not None and
              m.group(1) == name and words in m.group(2) and m.group(3) == cc.get("run") and
              int(m.group(4)) == cc.get("seq") and not gg and cc.get("decision_final") == "DENY" and
              (rule is None or cc.get("rule") == rule))
        check(label, ok, f"{rr[:3]} {rr[4][:300]} / {json.dumps(cc)[:400]} / {gg}")
        return cc

    refused_call("a denied tool: HTTP 200, the tool's error (isError) naming the tool, why and the record (D7); "
                 "nothing forwarded", "delete-osdk-todo-task", {"id": "t1"}, words="the policy denies it (line 10)")
    refused_call("a tool no rule names: refused the same way", "get-osdk-todo-task-history", {"id": "t1"},
                 words="no mcp rule allows it")
    refused_call("a tool whose name has a quote and a backslash: its refusal still valid JSON, the name as sent",
                 'x"y\\z', words="no mcp rule allows it")
    refused_call("an allowed tool, an argument outside its rule's: refused (D5, the arguments decided)",
                 "search-osdk-todo-task", {"project_id": "HR"}, words="no mcp rule allows it")
    t0 = time.monotonic()
    cc = refused_call("a step_up mode=hold tool: refused at once, not held (ChatGPT can't wait)",
                      "modify-osdk-todo-task-status", {"id": "t1", "status": "done"},
                      words="it needs a grant from root (policy line 12), now proposed")
    check("... in well under its timeout, and nothing held", time.monotonic() - t0 < 5 and
          "held" not in json.dumps(cc), f"{time.monotonic() - t0:.1f} s {json.dumps(cc)[:300]}")
    cc = refused_call("a step_up mode=grant tool: refused at once, as ChatGPT can't wait (D7)",
                      "create-osdk-todo-task", {"title": "x", "project_id": "ENG"},
                      words="it needs a grant from ops (policy line 11), now proposed; ask again once it is approved")
    check("... and its grant proposed", re.fullmatch(r"[0-9a-f-]{6,}", str(cc.get("step_up", ""))) is not None,
          json.dumps(cc))
    t0 = time.monotonic()
    cc = refused_call("a defer rule's tool, its marker absent: refused at once, ChatGPT can't wait",
                      "archive-osdk-todo-task", {"id": "t1"}, words="deferred by policy line 13, and ChatGPT can't wait")
    check("... recorded as not deferred, saying why", time.monotonic() - t0 < 5 and cc.get("defer") == "none" and
          "can't wait" in cc.get("defer_why", ""), json.dumps(cc)[:500])
    r, g, c = tc("get-overdue-osdk-todo-tasks", {"as_of": "2026-12-01"})
    check("an allowed tool whose rule names no credential: forwarded without one (the server's 401 relayed)",
          r[2] == 401 and len(g) == 1 and g[0].get("status") == 401 and c.get("decision_final") == "ALLOW" and
          "credential" not in c, f"{r[:3]} {g} {json.dumps(c)}")

    u = up()
    r = h.call(rpc("resources/list", {}, 9))
    b = body_json(r[4]) or {}
    check("another method no rule allows: 403 with the JSON-RPC error -32000 (D7)",
          r[2] == 403 and b.get("error", {}).get("code") == -32000 and b.get("id") == 9 and up() == u,
          f"{r[:3]} {r[4][:300]}")
    for label, kw in (
            ("an Authorization header written by the front", {"headers": {"Authorization": "Bearer " + I(ROUTE)}}),
            ("the user header written by the front", {"headers": {"X-Varek-User": "mallory"}}),
            ("the user header in another case", {"headers": {"x-varek-user": "mallory"}}),
            ("a path other than the gateway's", {"path": "/mcp/app2"}),
            ("a Host other than the gateway's", {"host": "other.example.com"}),
            ("a GET", {"method": "GET"})):
        u = up()
        r = h.call(INIT, **kw)
        check(f"refused, nothing forwarded: {label}", r[0] == 200 and r[2] in (400, 403, 502, None) and up() == u,
              f"{r[:3]} {r[4][:200]} {got()[u:]}")
    u = up()
    two = INIT + b""
    a = h.ask(token=I(ROUTE))
    cs = socket.socket(fileno=a[2])
    cs.settimeout(10)
    hd = (f"POST /mcp/app1 HTTP/1.1\r\nHost: omcp.example.com\r\nContent-Type: application/json\r\n"
          f"Content-Length: {len(two)}\r\n\r\n").encode() + two
    cs.sendall(hd + hd)
    out = b""
    try:
        while True:
            x = cs.recv(65536)
            if not x:
                break
            out += x
    except OSError:
        pass
    cs.close()
    check("a connection takes one request: the second on it is refused (one call, one record)",
          out.count(b"HTTP/1.1 ") <= 2 and up() - u == 1, f"{out[:400]} {got()[u:]}")

    print("== 4. records ==")
    time.sleep(0.5)
    recs = h.recs()
    reqs = [x for x in recs if x.get("event") == "chatgpt_request"]
    fwd = [x for x in reqs if x.get("answer") == "forwarded"]
    closes = {x.get("proxy_conn"): x for x in recs if x.get("event") == "proxy_close"}
    mcps = {}
    for x in recs:
        if x.get("action") == "net.mcp":
            mcps.setdefault(x.get("chatgpt_request"), []).append(x)
    check("every request is one chatgpt_request record, numbered in order",
          [x["chatgpt_request"] for x in reqs] == list(range(1, len(reqs) + 1)), str([x["chatgpt_request"] for x in reqs]))
    pxs = {x.get("proxy_conn"): x for x in recs if x.get("action") == "net.proxy"}
    bad = [x["chatgpt_request"] for x in fwd if pxs.get(x.get("proxy_conn"), {}).get("chatgpt_request") !=
           x["chatgpt_request"]]
    check("each forwarded request's connection is one net.proxy record naming the request",
          not bad and len(fwd) > 5, str(bad))
    bad = [x["chatgpt_request"] for x in fwd if pxs.get(x.get("proxy_conn"), {}).get("decision_final") == "ALLOW" and
           (x.get("proxy_conn") not in closes or closes[x["proxy_conn"]].get("chatgpt_request") != x["chatgpt_request"])]
    check("... and each one allowed closes on a proxy_close record naming it", not bad, str(bad))
    ok200 = [closes[x["proxy_conn"]] for x in fwd if x.get("proxy_conn") in closes and
             closes[x["proxy_conn"]].get("upstream_http_status")]
    check("... with the server's HTTP status and its answer's SHA-256 (D6)",
          ok200 and all(re.fullmatch(r"[0-9a-f]{64}", c.get("response_sha256", "")) for c in ok200) and
          {200, 401} <= {c.get("upstream_http_status") for c in ok200}, str(ok200[:2]))
    check("proxy_close's response_sha256 is the SHA-256 of the bytes the front was given",
          closes.get(pc, {}).get("response_sha256") == hashlib.sha256(raw1).hexdigest() and
          closes.get(pc, {}).get("upstream_http_status") == 200, f"{closes.get(pc)}")
    check("no request's record has a token, an email's token or the credential",
          not any(TOKV in json.dumps(x) for x in recs))
    rc = h.stop()
    end = next((x for x in h.recs() if x.get("event") == "run_end"), {})
    check("the Warden stops on SIGTERM, run_end counting its ChatGPT requests",
          rc == 0 and end.get("chatgpt_requests") == len(reqs), f"rc {rc} {json.dumps(end)[:300]}")

    # --dry-run (no credentials with it): a refusal is recorded, the call forwarded (D10)
    with open(os.path.join(OUT, "d.txt"), "w") as f:
        f.write(f"require warden 1.57\nhook chatgpt issuer={ISS} base={BASE}\nmcp gateway {GU}\n"
                f"allow mcp {GU} initialize\ndeny mcp {GU} tools/call delete-osdk-todo-task\n")
    h = Hooks("d", os.path.join(OUT, "d.txt"), "--dry-run")
    u = up()
    r, g, c = tc("delete-osdk-todo-task", {"id": "t1"})
    q = last(h.reqs())
    check("--dry-run: a denied tool is recorded as refused, and forwarded (the server's answer relayed)",
          len(g) == 1 and g[0].get("status") == 401 and r[2] == 401 and c.get("decision_raw") == "DENY" and
          q.get("dry_run") is True, f"{r[:3]} {g} {json.dumps(c)}")
    u = up()
    a = h.ask(token=I(ROUTE, exp=int(time.time()) - 400))
    check("... but a bad token still gets 401, nothing forwarded (a dry run doesn't open the door)",
          a is not None and a[0] == 401 and a[2] is None and up() == u, str(a))
    rc = h.stop()
    end = next((x for x in h.recs() if x.get("event") == "run_end"), {})
    check("... and run_end says it was a dry run", rc == 0 and end.get("dry_run") is True and
          end.get("chatgpt_requests") == 2, f"rc {rc} {json.dumps(end)[:300]}")


try:
    main()
finally:
    for p in (SRV, DNS):
        p.terminate()
    subprocess.run(["rm", "-rf", "--", X, SD])
print(f"v1570_chatgpt: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
