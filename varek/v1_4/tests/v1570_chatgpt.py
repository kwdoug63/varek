#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1570_chatgpt.py — test_v1570.sh sections 2 to 7: `warden POLICY
--decide-hooks SOCKET` with a `hook chatgpt` policy
(docs/security/v1.57-chatgpt-enterprise.md, step 2), driven as step 3's
front drives it: struct wh_front_req with flags WH_F_GPT, then struct
wh_gpt_meta, the bearer token and the route, on the Warden's socket; its
answer a 4-byte little-endian length (with, on 200, one end of a connection
to warden-proxy by SCM_RIGHTS), then "STATUS JSON". On that connection this
script writes the request as the front does ("POST PATH", "Host: HOST", no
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
  5. the front, step 3 (`varek hooks serve --platform chatgpt`): its routes,
     the protected-resource metadata, the 401 challenge, what it refuses
  6. calls through the front: the headers written on, the answer relayed
     byte for byte, D7's answers, the deadline and --upstream-timeout
  7. `varek hooks check --platform chatgpt`, through a stand-in reverse
     proxy asking for a client certificate from a stand-in OpenAI CA

    v1570_chatgpt.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
    v1570_chatgpt.py WARDEN WORKDIR gemini

v1.58 step 2 (docs/security/v1.58-gemini-enterprise.md): with `gemini`,
sections 2 to 4 again under a `hook gemini` policy (test_v1580.sh's 3 to 5): the
same calls and refusals, the front's flag WH_F_GEMINI and the records
gemini_*; and what differs, D3's checks (gemini_tokens below). Step 3: sections
5 and 6 again as `--platform gemini` (test_v1580.sh's 6 and 7), and its 8,
gemini_check below: the door and `varek hooks check --platform gemini`.
"""
import atexit
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from v1570_standins import (CloudRun, Idp, Rproxy, ask as gpt_ask, dns_port, google_idtoken,  # noqa: E402
                            gw_certs, pki)

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
PL = sys.argv[3] if len(sys.argv) > 3 else "chatgpt"       # v1.58 step 2: or gemini
WHO = {"chatgpt": "ChatGPT", "gemini": "Gemini"}[PL]
GEM = PL == "gemini"
MAGIC = 0x314B4857
GPT = 8 if GEM else 4           # WH_F_GEMINI, WH_F_GPT
SD = tempfile.mkdtemp(prefix="v1570s.")
os.chmod(SD, 0o711)
BASE = "https://varek.example.com"
CLIENT = f"{PL}-connector-1"

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    label = label.replace("ChatGPT", WHO).replace("chatgpt", PL)
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}" if why else ""))


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


IDP = Idp(os.path.join(OUT, "idp"), CLIENT)
ISS = IDP.iss

# ---------------------------------------------------------------------------
# the MCP server: TLS from a test CA (in --trust-bundle), on the host's address,
# named by the test DNS server
X = tempfile.mkdtemp(prefix="v1570x.", dir="/tmp")
os.chmod(X, 0o755)


gw_certs(X)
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
DP = dns_port()
with open(os.path.join(OUT, "zone.json"), "w") as f:
    json.dump({x: {"ttl": 30, "a": [HOSTIP]} for x in ("omcp.example.com", "omcp2.example.com")}, f)
DNS = subprocess.Popen([sys.executable, os.path.join(HERE, "dns_test_server.py"), "--port", str(DP),
                        "--zone", os.path.join(OUT, "zone.json"), "--log", os.path.join(OUT, "q.log"),
                        "--ready", os.path.join(OUT, "dns.ready")], stdout=subprocess.DEVNULL,
                       stderr=open(os.path.join(OUT, "dns.log"), "w"))
for _ in range(100):
    try:
        if os.path.exists(os.path.join(OUT, "dns.ready")):
            socket.create_connection((HOSTIP, PS), 0.2).close()
            break
    except OSError:
        pass
    time.sleep(0.1)
else:
    SRV.kill()
    DNS.kill()
    raise SystemExit(f"the MCP server or the DNS stand-in did not start ({OUT}/srv.log, {OUT}/dns.log): "
                     + open(os.path.join(OUT, "dns.log")).read()[-300:])

GU = f"https://omcp.example.com:{PS}/mcp/app1"
ROUTE = f"{BASE}/omcp.example.com:{PS}/mcp/app1"
WARGS = ["--secrets-conf", IDP.conf, "--dns-server", f"127.0.0.1:{DP}", "--trust-bundle", os.path.join(X, "bundle.pem")]


def got():
    try:
        return [json.loads(x) for x in open(GOT)]
    except OSError:
        return []


# ---------------------------------------------------------------------------
def pol(name, rules, hook=None, version="1.58" if GEM else "1.57", head=""):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden {version}\n" +
                (hook if hook is not None else f"hook {PL} issuer={ISS} base={BASE} clients={CLIENT},other "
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


LIVE = []     # every Warden and front started here, stopped at the end even if a check crashes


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
        LIVE.append(self.p)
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
                return f"deciding and forwarding {WHO}'s calls" in f.read()
        except OSError:
            return False

    def ask(self, token=None, route=ROUTE, session="", deadline=0, flags=GPT, magic=MAGIC, raw=None, timeout=15):
        """the front's request: (status, json, fd or None), or None"""
        return gpt_ask(self.sock, IDP.mint(ROUTE) if token is None else token, route, session, deadline, flags,
                       magic, raw, timeout)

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
        return [r for r in self.recs() if r.get("event") == PL + "_request"]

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


GINIT = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "gemini-enterprise", "version": "1"}})


def gemini_clients(h, tok_refused):
    """D3: the client, by whichever claim the identity provider names it in"""
    I = IDP.mint
    for label, claims in (("cid (Okta)", {"cid": CLIENT}), ("appid (Entra's v1.0 tokens)", {"appid": CLIENT}),
                          ("client_id (RFC 9068)", {"client_id": CLIENT}),
                          ("all four, alike", {k: CLIENT for k in ("azp", "client_id", "cid", "appid")})):
        r = h.call(GINIT, token=I(ROUTE, **{"azp": None, **claims}))
        q = last(h.reqs())
        check(f"taken: a token naming its client in {label}, recorded as gemini_client (D3)",
              r[0] == 200 and r[2] == 200 and q.get("gemini_client") == CLIENT, f"{r[:3]} {json.dumps(q)}")
    names = ("azp", "client_id", "cid", "appid")
    for i, x in enumerate(names):
        for y in names[i + 1:]:
            tok_refused(f"a token whose {x} and {y} differ: 401, though the policy names both clients",
                        I(ROUTE, **{"azp": None, x: CLIENT, y: "other"}), f"its {x} and its {y} name different clients")
    for label, v in (("a number", 7), ("empty", ""), ("a list", [CLIENT]), ("not printable ASCII", "caf\u00e9"),
                     ("256 bytes long", "c" * 256)):
        tok_refused(f"a token whose appid is {label}, its azp a client of the policy's: 401", I(ROUTE, appid=v),
                    "its client (appid) is malformed")
    tok_refused("a token whose cid is another client: 401", I(ROUTE, drop=("azp",), cid="someone-else"),
                "not one of the policy's clients=")
    tok_refused("a token whose client differs from the policy's in case: 401", I(ROUTE, azp=CLIENT.upper()),
                "not one of the policy's clients=")
    tok_refused("a token naming no client in any of the four: 401", I(ROUTE, drop=("azp",)),
                "names no client (azp, client_id, cid or appid)")


def gemini_audience(up):
    """D3: audience=, what the identity provider puts in every route's tokens"""
    I = IDP.mint
    aud = "api://default"
    gu2 = GU.replace("omcp.", "omcp2.")
    route2 = ROUTE.replace("omcp.", "omcp2.")
    h = Hooks("aud", pol("aud", STD + f"mcp gateway {gu2}\nallow mcp {gu2} initialize\n",
                         hook=f"hook gemini issuer={ISS} base={BASE} audience={aud} clients={CLIENT}\n"))
    rs = next((r for r in h.recs() if r.get("event") == "run_start"), {})
    check("audience=: the Warden starts, run_start naming it with both routes",
          h.ready() and rs.get("platform") == "gemini" and rs.get("audience") == aud and
          [x["route"] for x in rs.get("routes", [])] == [ROUTE, route2], f"{json.dumps(rs)[:700]} {h.text()[-300:]}")
    r = h.call(GINIT, token=I(aud))
    check("taken: a token whose aud is audience=, forwarded", r[0] == 200 and r[2] == 200, f"{r[:3]} {r[1]}")
    r = h.call(GINIT, token=I(["https://x.example.com", aud]))
    check("... or a list holding it", r[0] == 200 and r[2] == 200, f"{r[:3]} {r[1]}")
    a = h.ask(token=I(aud), route=route2)
    if a and a[2] is not None:
        os.close(a[2])
    q = last(h.reqs())
    check("... on the policy's other route as well (one audience for every route)",
          a is not None and a[0] == 200 and q.get("gemini_route") == route2 and q.get("mcp_gateway") == gu2, f"{a} {q}")
    for label, t in (("whose aud is the route: 401 (audience= is the audience)", I(ROUTE)),
                     ("with audience= in its resource claim alone: 401 (aud must hold it)", I(ROUTE, resource=aud)),
                     ("with no aud: 401", I(aud, drop=("aud",))),
                     ("whose aud differs from audience= in case: 401", I("API://default")),
                     ("whose aud begins with audience=: 401", I(aud + "/")),
                     ("whose aud is a list of others: 401", I([ROUTE, aud + "x"]))):
        u0 = up()
        a = h.ask(token=t)
        q = last(h.reqs())
        check(f"refused under audience=: a token {label}",
              a is not None and a[0] == 401 and a[2] is None and "its audience (aud) does not hold api://default" in
              a[1].get("why", "") and up() == u0 and q.get("answer") == "unauthorized" and
              q.get("rule") == "gemini_token" and "proxy_conn" not in q, f"{a} {q}")
    rc = h.stop()
    check("... and the Warden stops cleanly, no record of a gemini run naming another platform",
          rc == 0 and "chatgpt" not in h.text().lower(), f"rc {rc} " + str([x[:200] for x in h.text().splitlines()
                                                                         if "chatgpt" in x.lower()][:2]))


def main():
    if os.geteuid() != 0:
        print("  SKIP   sections 2 to 4 (need root)")
        return
    print(f"== {2 + GEM}. the start and the token ==")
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
          p.returncode == 2 and "only for a `hook chatgpt` or `hook gemini` policy" in p.stderr, p.stderr.strip()[-300:])

    h = Hooks("a", pol("a", STD))
    check("the Warden starts on a chatgpt policy, with its proxy, and decides on its socket", h.ready(),
          h.text()[-600:])
    rs = next((r for r in h.recs() if r.get("event") == "run_start"), {})
    check("run_start names the platform, the issuer, the base, the clients, the user header and each route (D10)",
          rs.get("mode") == "hooks" and rs.get("platform") == PL and rs.get("issuer") == ISS and
          rs.get("base") == BASE and rs.get("clients") == f"{CLIENT},other" and
          rs.get("user_header") == "X-Varek-User" and rs.get("routes") == [{"route": ROUTE, "gateway": GU}] and
          rs.get("gateways") == [GU] and rs.get("proxy", {}).get("uid") not in (None, 0), json.dumps(rs)[:900])

    def up():
        return len(got())

    def tok_refused(label, token, words, route=ROUTE, status=401, err="invalid_token", ans="unauthorized",
                    rule=PL + "_token", **kw):
        u0 = up()
        a = h.ask(token=token, route=route, **kw)
        q = last(h.reqs())
        ok = (a is not None and a[0] == status and a[1].get("error") == err and words in a[1].get("why", "") and
              a[2] is None and up() == u0 and q.get("answer") == ans and q.get("rule") == rule and
              q.get(PL + "_request") == a[1].get(PL + "_request") and "proxy_conn" not in q)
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
    if GEM:
        gemini_clients(h, tok_refused)
    else:
        tok_refused("a token naming its client only in cid, which a chatgpt line doesn't read: 401",
                    I(ROUTE, drop=("azp",), cid=CLIENT), "names no client (azp or client_id)")
    tok_refused("a route no gateway has: 404, the token not even checked", I(ROUTE), "no gateway",
                route=ROUTE + "/x", status=404, err="not_found", ans="not_found", rule=PL + "_route")
    tok_refused("a route for the gateway under another base: 404", I(ROUTE), "no gateway",
                route=ROUTE.replace("varek.example.com", "varek.example.org"), status=404, err="not_found",
                ans="not_found", rule=PL + "_route")
    tok_refused("a request past the front's deadline: 503 (could not be checked in time)", I(ROUTE), "in time",
                deadline=int(time.time() * 1000) - 1000, status=503, err="unavailable", ans="refused",
                rule=PL + "_unavailable")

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
    a = h.ask(flags=12 - GPT)
    check("a request from the other platform's front (ChatGPT's and Gemini's differ): no answer", a is None, str(a))
    a = h.ask(magic=0x12345678)
    check("a request with the wrong magic: no answer", a is None, str(a))

    print(f"== {3 + GEM}. calls ==")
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
          q.get("answer") == "forwarded" and q.get("rule") == PL + "_forwarded" and q.get(PL + "_route") == ROUTE
          and q.get("mcp_gateway") == GU and q.get("proxy_conn") == r[1].get("proxy_conn") and
          q.get(PL + "_iss") == ISS and q.get(PL + "_sub") == "user-ana" and
          q.get(PL + "_email") == "ana@example.com" and q.get(PL + "_client") == CLIENT and
          q.get(PL + "_token_sha256") == hashlib.sha256(tk.encode()).hexdigest() and
          q.get("mcp_session_id") == SESS and q.get("dry_run") is False, json.dumps(q))
    check("... the token's jti kept only as its SHA-256", re.fullmatch(r"[0-9a-f]{64}", q.get(PL + "_jti_sha256", ""))
          is not None and "jti-" not in h.text(), json.dumps(q))
    check("... and the token never in the stream", tk not in h.text() and tk.split(".")[2] not in h.text())
    check("the credential's value is never in the stream", TOKV not in h.text())
    c = last(h.calls())
    check("net.mcp: decided as a gateway call, linked to its request (D5)",
          c.get("target") == f"{GU}#initialize#" and c.get("decision_final") == "ALLOW" and
          c.get(PL + "_request") == q.get(PL + "_request") and c.get(PL + "_sub") == "user-ana" and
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
    if GEM:
        check("... its record has the tool, and nothing of its _meta (D6), which is passed on as sent",
              c.get("target", "").startswith(f"{GU}#tools/call#search-osdk-todo-task") and
              not any(w in h.text() for w in ("openai", "oa-subj-1", "oa-sess-1", "Austin")), json.dumps(c))
    else:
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
              m.group(1) == "".join(chr(x) if x < 0x7f else "?" for x in name.encode()) and words in m.group(2) and m.group(3) == cc.get("run") and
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
                      "archive-osdk-todo-task", {"id": "t1"}, words=f"deferred by policy line 13, and {WHO} can't wait")
    check("... recorded as not deferred, saying why", time.monotonic() - t0 < 5 and cc.get("defer") == "none" and
          "can't wait" in cc.get("defer_why", ""), json.dumps(cc)[:500])
    r, g, c = tc("get-overdue-osdk-todo-tasks", {"as_of": "2026-12-01"})
    check("an allowed tool whose rule names no credential: forwarded without one (the server's 401 relayed)",
          r[2] == 401 and len(g) == 1 and g[0].get("status") == 401 and c.get("decision_final") == "ALLOW" and
          "credential" not in c, f"{r[:3]} {g} {json.dumps(c)}")

    # v1.60: until then `varek_audit` refused a stream that held one (tests/v1570_audit.py reads this one)
    for nm in ("get-\u00e9t\u00e9", "get#all"):
        cc = refused_call(f"a tool whose name no rule can name ({nm!a})", nm, {}, words="")
        check("... recorded with its name, no object decided", (cc.get("mcp_name"), cc.get("resolved"), cc.get("rule")) ==
              (nm, "", "default_deny_unknown"), json.dumps(cc)[:500])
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

    print(f"== {4 + GEM}. records ==")
    time.sleep(0.5)
    recs = h.recs()
    reqs = [x for x in recs if x.get("event") == PL + "_request"]
    fwd = [x for x in reqs if x.get("answer") == "forwarded"]
    closes = {x.get("proxy_conn"): x for x in recs if x.get("event") == "proxy_close"}
    mcps = {}
    for x in recs:
        if x.get("action") == "net.mcp":
            mcps.setdefault(x.get(PL + "_request"), []).append(x)
    check("every request is one chatgpt_request record, numbered in order",
          [x[PL + "_request"] for x in reqs] == list(range(1, len(reqs) + 1)), str([x[PL + "_request"] for x in reqs]))
    pxs = {x.get("proxy_conn"): x for x in recs if x.get("action") == "net.proxy"}
    bad = [x[PL + "_request"] for x in fwd if pxs.get(x.get("proxy_conn"), {}).get(PL + "_request") !=
           x[PL + "_request"]]
    check("each forwarded request's connection is one net.proxy record naming the request",
          not bad and len(fwd) > 5, str(bad))
    bad = [x[PL + "_request"] for x in fwd if pxs.get(x.get("proxy_conn"), {}).get("decision_final") == "ALLOW" and
           (x.get("proxy_conn") not in closes or closes[x["proxy_conn"]].get(PL + "_request") != x[PL + "_request"])]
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
          rc == 0 and end.get(PL + "_requests") == len(reqs), f"rc {rc} {json.dumps(end)[:300]}")

    # --dry-run (no credentials with it): a refusal is recorded, the call forwarded (D10)
    with open(os.path.join(OUT, "d.txt"), "w") as f:
        f.write((f"require warden 1.58\nhook gemini issuer={ISS} base={BASE} clients={CLIENT}\n" if GEM else
                 f"require warden 1.57\nhook chatgpt issuer={ISS} base={BASE}\n") + f"mcp gateway {GU}\n"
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
          end.get(PL + "_requests") == 2, f"rc {rc} {json.dumps(end)[:300]}")
    if GEM:
        gemini_audience(up)

    # v1.58 step 4: connections handed to the front, and no request on them (OUT/u.jsonl, for tests/v1570_audit.py)
    h = Hooks("u", pol("u", STD))
    u = up()
    h.call(INIT)

    def unread():
        return [(r.get("proxy_conn"), r.get("why")) for r in h.recs() if r.get("event") == "proxy_unreadable"]

    fds = [h.ask()[2] for _ in range(4)]
    os.close(fds[0])                                     # the front gave up before it sent anything
    os.write(fds[1], b"POST /mcp/app1 HTTP/1.1\r\nHost: om")  # ... or half of a head
    os.close(fds[1])
    os.write(fds[2], b"\x00\x01 not HTTP\r\n\r\n")
    for _ in range(100):
        if len(unread()) == 3:
            break
        time.sleep(0.05)
    seen = unread()
    rc = h.stop()                                        # fds[3]: the Warden stops first
    end = [x for x in unread() if x not in seen]
    for fd in fds[2:]:
        os.close(fd)
    check("a front that closes the connection it was handed before sending, or in the middle of the head, or sends what "
          "is not HTTP: each a proxy_unreadable record, nothing sent on", len(seen) == 3 and up() == u + 1 and
          dict(seen).get(2) == "closed before sending" and dict(seen).get(3) == "closed before a whole request", f"{seen}")
    check("... and a connection still unused when the Warden stops: a proxy_unreadable record before run_end (v1.57.0 "
          "recorded nothing)", rc == 0 and end == [(5, "the run ended before its request was decided")] and
          h.recs()[-1].get("event") == "run_end", f"rc {rc} {end} {h.text()[-600:]}")

    # a DNS outage: the server's name does not resolve; the stream for tests/v1570_audit.py (OUT/n.jsonl)
    zone = os.path.join(OUT, "zone.json")
    with open(zone) as f:
        good = f.read()
    with open(zone, "w") as f:
        json.dump({"omcp.example.com": {"rcode": "servfail"}}, f)
    h = Hooks("n", pol("n", STD))
    u = up()
    got_ = [h.call(b)[2] for b in (INIT, tcall("search-osdk-todo-task", {"project_id": "ENG"}, rid=2))]
    rc = h.stop()
    with open(zone, "w") as f:
        f.write(good)
    px = [r for r in h.recs() if r.get("action") == "net.proxy"]
    check("the server's name does not resolve: each request's connection allowed by its route and then refused "
          "(resolution_failed), nothing sent on", rc == 0 and got_ == [403, 403] and up() == u and len(px) == 2 and
          all((r["decision_raw"], r["decision_final"], r["rule"]) == ("ALLOW", "DENY", "resolution_failed") for r in px),
          f"rc {rc} {got_} {px}")

    # v1.57 step 4: a signed run (--sign-key), its stream for tests/v1570_audit.py (OUT/s.jsonl, its key's
    # public half OUT/s.key.pub)
    kg = os.path.join(os.path.dirname(HERE), "tools", "varek_keygen")
    if not os.access(kg, os.X_OK):
        print("  SKIP   a signed run (tools/varek_keygen not built)")
        return
    key = os.path.join(OUT, "s.key")
    for x in (key, key + ".pub"):
        if os.path.exists(x):
            os.unlink(x)
    subprocess.run([kg, key], check=True, capture_output=True)
    h = Hooks("s", pol("s", STD), "--sign-key", key, "--checkpoint-every", "2")
    r = h.call(INIT)
    ss = r[3].get("mcp-session-id", "")
    got_ = [r[2]] + [h.call(b, session=ss)[2] for b in (
        tcall("search-osdk-todo-task", {"project_id": "ENG"}, rid=2), tcall("delete-osdk-todo-task", {"id": "t1"}, rid=3),
        rpc("resources/list", rid=4))]
    a = h.ask(token="")
    rc = h.stop()
    sigs = [r.get("event") for r in h.recs() if "sig" in r]
    check("a signed run (--sign-key): initialize, an allowed call, a refused tool, another method refused, no "
          "token; run_start, a checkpoint every 2 decisions and run_end signed", rc == 0 and
          got_ == [200, 200, 200, 403] and a is not None and a[0] == 401 and sigs[:1] == ["run_start"] and
          sigs[-1:] == ["run_end"] and sigs.count("checkpoint") >= 4, f"rc {rc} {got_} {a and a[:2]} {sigs}")


# ---------------------------------------------------------------------------
# sections 5 to 7: step 3, the front (varek hooks serve and check --platform
# chatgpt; v1.58 step 3: or gemini, numbered 6 to 8)
HOOKS = os.path.join(os.path.dirname(HERE), "tools", "varek_hooks.py")


def free_port():
    with socket.socket() as s0:
        s0.bind(("127.0.0.1", 0))
        return s0.getsockname()[1]


class FrontRun:
    """varek hooks serve --platform chatgpt (or gemini), its log in OUT/NAME.front.jsonl"""

    def __init__(self, name, *args, wait=True, sock=None):
        self.port = free_port()
        self.log = os.path.join(OUT, name + ".front.jsonl")
        self.streams = os.path.join(OUT, name + ".streams")
        subprocess.run(["rm", "-rf", "--", self.streams, self.log, self.log + ".err"])
        os.makedirs(self.streams)
        self.sock = sock or os.path.join(SD, name + ".fsock")
        self.p = subprocess.Popen([sys.executable, HOOKS, "serve", "--platform", PL, "--listen",
                                   f"127.0.0.1:{self.port}", "--warden-socket", self.sock, "--log", self.log,
                                   *[x.replace("@STREAMS", self.streams) for x in args]],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=open(self.log + ".err", "w"))
        LIVE.append(self.p)
        self.ok = not wait or self.wait()

    def wait(self):
        for _ in range(300):
            if self.p.poll() is not None:
                return False
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def req(self, method, path, body=None, headers=None, raw=None, timeout=20):
        """(status, headers lowercased, body)"""
        c = socket.create_connection(("127.0.0.1", self.port), timeout)
        try:
            if raw is None:
                h = {"Host": "varek.example.com", "Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"}
                if body is not None:
                    h["Content-Length"] = str(len(body))
                h.update(headers or {})
                raw = (f"{method} {path} HTTP/1.1\r\n" + "".join(
                    f"{k}: {v}\r\n" for k, vs in h.items() for v in (vs if isinstance(vs, list) else [vs])
                    if v is not None) + "Connection: close\r\n\r\n").encode() + (body or b"")
            try:
                c.sendall(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass                                    # answered before the body was all sent (a 413)
            out = b""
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
        return (int(m.group(1)) if m else None), hs, rest

    def flog(self):
        try:
            return [json.loads(x) for x in open(self.log) if x.startswith("{")]
        except OSError:
            return []

    def recs(self):
        out = []
        for f in sorted(os.listdir(self.streams)):
            if f.startswith("hooks.") and ".jsonl" in f:
                out += [json.loads(x) for x in open(os.path.join(self.streams, f)) if x.startswith("{")]
        return out

    def reqs(self):
        return [r for r in self.recs() if r.get("event") == PL + "_request"]

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(20)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode


def serve_refused(label, args, words):
    p = subprocess.run([sys.executable, HOOKS, "serve", "--platform", PL, "--warden-socket",
                        os.path.join(SD, "x.sock"), *args], capture_output=True, text=True, timeout=60)
    check("serve refuses " + label, p.returncode == 2 and words in p.stderr, f"rc {p.returncode}: {p.stderr[-300:]}")


class FakeWarden:
    """a Warden socket that answers as told: mode silent (never), none (200
    without a connection), stall (200 and a connection no one answers on),
    shut (200 and a connection closed at once)"""

    def __init__(self, mode):
        self.path = os.path.join(SD, "fake-" + mode + ".sock")
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.ls = socket.socket(socket.AF_UNIX)
        self.ls.bind(self.path)
        self.ls.listen(8)
        self.mode = mode
        self.keep = []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.ls.accept()
            except OSError:
                return
            c.settimeout(5)
            try:
                c.recv(65536)
            except OSError:
                pass
            if self.mode == "silent":
                self.keep.append(c)
                continue
            js = json.dumps({"proxy_conn": 1, PL + "_request": 1, "host": "omcp.example.com",
                             "path": "/mcp/app1"}).encode()
            d = b"200 " + js
            a, b = socket.socketpair()
            if self.mode == "shut":
                b.close()
            else:
                self.keep.append(b)
            if self.mode == "none":
                c.sendall(struct.pack("<I", len(d)) + d)
            else:
                socket.send_fds(c, [struct.pack("<I", len(d))], [a.fileno()])
                c.sendall(d)
            a.close()
            c.close()

    def stop(self):
        self.ls.close()
        for x in self.keep:
            x.close()


def front_main():
    print(f"== {5 + GEM}. the front: its routes, metadata and challenge ==")
    P = pol("f", STD)
    WA = ["--warden-arg=--dns-server", f"--warden-arg=127.0.0.1:{DP}", "--warden-arg=--trust-bundle",
          f"--warden-arg={os.path.join(X, 'bundle.pem')}", "--warden-arg=--secrets-conf", f"--warden-arg={IDP.conf}"]
    serve_refused("--secret (ChatGPT sends users' tokens, checked by the Warden)",
                  ["--secret", "/etc/x", "--routes-from", P], "takes no --secret")
    serve_refused("with neither --policy nor --routes-from", [], "give --policy POLICY")
    serve_refused("--policy and --routes-from both", ["--policy", P, "--routes-from", P, "--streams", OUT], "not both")
    serve_refused("a policy without a hook chatgpt line", ["--routes-from", os.path.join(OUT, "claude.txt")],
                  f"not a policy with a `hook {PL}` line")
    serve_refused("--path (its paths are the routes)", ["--routes-from", P, "--path", "/mcp"], "takes no --path")
    serve_refused("--upstream-timeout 0", ["--routes-from", P, "--upstream-timeout", "0"], "1 to 3600")
    serve_refused("--deadline-ms 5000", ["--routes-from", P, "--deadline-ms", "5000"], "100 to 3000")
    serve_refused("a listen address that isn't loopback", ["--routes-from", P, "--listen", "0.0.0.0:8550"],
                  "loopback only")
    p = subprocess.run([sys.executable, HOOKS, "serve", "--warden-socket", "/x", "--routes-from", P, "--secret", "/x"],
                       capture_output=True, text=True, timeout=60)
    check("--routes-from goes with --platform chatgpt only", p.returncode == 2 and "--platform chatgpt" in p.stderr,
          p.stderr[-300:])

    f = FrontRun("f", "--policy", P, "--streams", "@STREAMS", *WA)
    check("the front starts its Warden (--policy) and listens", f.ok, open(f.log + ".err").read()[-500:])
    li = next((x for x in f.flog() if x.get("event") == "listening"), {})
    check("its log names the platform, the issuer, the base, each route and the timeouts",
          li.get("platform") == PL and li.get("issuer") == ISS and li.get("base") == BASE and
          li.get("routes") == [ROUTE] and li.get("deadline_ms") == 1000 and li.get("upstream_timeout_s") == 60,
          json.dumps(li))
    RP = ROUTE[len(BASE):]
    MD = f"{BASE}/.well-known/oauth-protected-resource{RP}"
    st, hd, b = f.req("GET", "/.well-known/oauth-protected-resource" + RP)
    j = json.loads(b) if st == 200 else {}
    check("GET the route's protected-resource metadata (RFC 9728): the route, and the policy's issuer (D3)",
          st == 200 and j.get("resource") == ROUTE and j.get("authorization_servers") == [ISS] and
          j.get("bearer_methods_supported") == ["header"], f"{st} {b[:300]}")
    for label, path in (("another path's metadata", "/.well-known/oauth-protected-resource/other/mcp"),
                        ("the bare well-known path", "/.well-known/oauth-protected-resource"),
                        ("the metadata with a query", "/.well-known/oauth-protected-resource" + RP + "?x=1"),
                        ("the authorization server's metadata (that's the provider's)",
                         "/.well-known/oauth-authorization-server")):
        st, _, b = f.req("GET", path)
        check(f"GET {label}: 404", st == 404, f"{st} {b[:200]}")
    for m in ("GET", "DELETE", "PUT"):
        st, hd, _ = f.req(m, RP)
        check(f"{m} on a route: 405, Allow: POST (no stream of the server's own)",
              st == 405 and hd.get("allow") == "POST", f"{st} {hd}")
    n0 = len(f.reqs())
    st, hd, b = f.req("POST", RP, rpc("initialize", {}))
    q = last(f.reqs())
    check("POST with no token: 401 and the challenge naming the route's metadata, no error code (RFC 6750)",
          st == 401 and hd.get("www-authenticate") == f'Bearer resource_metadata="{MD}"', f"{st} {hd} {b[:200]}")
    check("... the Warden recorded it (unauthorized, no bearer token), and nothing was forwarded",
          len(f.reqs()) == n0 + 1 and q.get("answer") == "unauthorized" and "no bearer token" in q.get("why", ""),
          json.dumps(q))
    st, hd, b = f.req("POST", RP, rpc("initialize", {}),
                      {"Authorization": "Bearer " + IDP.mint(ROUTE, exp=int(time.time()) - 400)})
    q = last(f.reqs())
    wa = hd.get("www-authenticate", "")
    check("POST with an expired token: 401 invalid_token, the challenge naming the metadata",
          st == 401 and wa.startswith(f'Bearer resource_metadata="{MD}", error="invalid_token"'), f"{st} {wa}")
    check("... the reason kept in the Warden's record, the caller told only its number",
          f"({PL}_request {q.get(PL + '_request')})" in wa and "exp" not in wa.lower().replace("expired", "") and
          q.get("rule") == PL + "_token", f"{wa} / {json.dumps(q)[:300]}")
    n0 = len(f.reqs())
    st, hd, b = f.req("POST", RP, rpc("initialize", {}), {"Authorization": ["Bearer a", "Bearer b"]})
    check("two Authorization headers: 401 by the front, the Warden not asked",
          st == 401 and 'error="invalid_request"' in hd.get("www-authenticate", "") and len(f.reqs()) == n0,
          f"{st} {hd}")
    st, _, b = f.req("POST", RP + "x", rpc("initialize", {}), {"Authorization": "Bearer " + IDP.mint(ROUTE)})
    check("POST on a path that is no route: 404 by the front", st == 404 and len(f.reqs()) == n0, f"{st} {b[:200]}")
    st, _, b = f.req("POST", RP + "?a=1", rpc("initialize", {}), {"Authorization": "Bearer " + IDP.mint(ROUTE)})
    check("... or a route with a query: 404", st == 404 and len(f.reqs()) == n0, f"{st} {b[:200]}")
    big = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":"' + \
        b"a" * (1 << 20) + b'"}}}'
    st, _, b = f.req("POST", RP, big, {"Authorization": "Bearer " + IDP.mint(ROUTE)})
    check("a body over 1 MiB: 413 with a JSON-RPC error, unread, the Warden not asked (D6)",
          st == 413 and json.loads(b).get("error", {}).get("code") == -32000 and len(f.reqs()) == n0, f"{st} {b[:200]}")
    st, _, b = f.req("POST", RP, b"", {"Authorization": "Bearer " + IDP.mint(ROUTE)})
    check("a POST with no body: 400", st == 400 and len(f.reqs()) == n0, f"{st} {b[:200]}")
    st, _, b = f.req("POST", RP, rpc("initialize", {}), {"Authorization": "Bearer " + IDP.mint(ROUTE),
                                                          "Mcp-Session-Id": ["a", "b"]})
    check("two Mcp-Session-Id headers: 400", st == 400 and len(f.reqs()) == n0, f"{st} {b[:200]}")

    print(f"== {6 + GEM}. calls through the front ==")
    INIT = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "openai-mcp", "version": "1"}})
    u0 = len(got())
    tk = IDP.mint(ROUTE)
    st, hd, b = f.req("POST", RP, INIT, {"Authorization": "Bearer " + tk, "X-Varek-User": "mallory",
                                         "Cookie": "s=mallory", "X-Forwarded-For": "203.0.113.9"})
    g = got()[u0:]
    sess = hd.get("mcp-session-id", "")
    j = body_json(b) or {}
    check("initialize with a good token: forwarded, the server's answer and session relayed",
          st == 200 and j.get("result", {}).get("serverInfo", {}).get("name") == "omcp-standin" and sess and len(g) == 1,
          f"{st} {hd} {b[:200]} {g}")
    gh = g[0].get("headers", {}) if g else {}
    check("... the server got the credential and the verified user's header, not the caller's own",
          g and g[0].get("token") == 0 and gh.get("X-Varek-User") == "user-ana" and "mallory" not in json.dumps(g),
          json.dumps(gh))
    check("... and none of Authorization, Cookie or X-Forwarded-For (only the four MCP headers are written on)",
          not any(k.lower() in ("authorization", "cookie", "x-forwarded-for") for k in gh) and tk not in open(GOT).read(),
          json.dumps(gh))
    fl = [x for x in f.flog() if x.get("event") == "answered" and x.get("by") == "warden"]
    lf = last(fl)
    time.sleep(0.3)
    pc = next((x for x in f.recs() if x.get("event") == "proxy_close" and
               x.get(PL + "_request") == lf.get(PL + "_request")), {})
    check("the front's log: the request's number, its connection, and the SHA-256 of what it relayed, which is the "
          "proxy_close's", lf.get("status") == 200 and lf.get("response_sha256") == pc.get("response_sha256") and
          lf.get("response_sha256") == hashlib.sha256(f.raw).hexdigest() and lf.get("proxy_conn") == pc.get("proxy_conn"),
          f"{json.dumps(lf)} / {json.dumps(pc)[:300]}")
    check("... and never the token", tk not in open(f.log).read() and tk.split(".")[2] not in open(f.log).read())

    def call(body, **kw):
        h = {"Authorization": "Bearer " + IDP.mint(ROUTE), "Mcp-Session-Id": sess}
        h.update(kw.pop("headers", {}))
        return f.req("POST", RP, body, h, **kw)

    st, hd, b = call(tcall("search-osdk-todo-task", {"project_id": "OPS"}, 3))
    j = body_json(b) or {}
    check("an allowed tools/call: its result relayed", st == 200 and "result" in j and not j["result"].get("isError"),
          f"{st} {b[:300]}")
    st, hd, b = call(tcall("delete-osdk-todo-task", {"id": "t1"}, 4))
    j = body_json(b) or {}
    txt = ((j.get("result") or {}).get("content") or [{}])[0].get("text", "")
    check("a denied tools/call: 200, the tool's error naming why and the record (D7)",
          st == 200 and j.get("id") == 4 and j["result"].get("isError") is True and
          txt.startswith("VAREK refused delete-osdk-todo-task: the policy denies it"), f"{st} {b[:300]}")
    st, hd, b = call(rpc("resources/list", {}, 5))
    j = body_json(b) or {}
    check("another method no rule allows: 403, -32000", st == 403 and j.get("error", {}).get("code") == -32000,
          f"{st} {b[:300]}")
    body = tcall("search-osdk-todo-task", {"project_id": "ENG"}, 6)
    hx = "\r\n".join([f"POST {RP} HTTP/1.1", "Host: varek.example.com", "Content-Type: application/json",
                      "Accept: application/json, text/event-stream", "Authorization: Bearer " + IDP.mint(ROUTE),
                      "Mcp-Session-Id: " + sess, "Transfer-Encoding: chunked", "Connection: close"]) + "\r\n\r\n"
    ch = hx.encode() + b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 50]), body[i:i + 50])
                                for i in range(0, len(body), 50)) + b"0\r\n\r\n"
    st, hd, b = f.req(None, None, raw=ch)
    j = body_json(b) or {}
    check("a chunked request: read whole, written on with its Content-Length, answered",
          st == 200 and "result" in j and not j["result"].get("isError"), f"{st} {b[:300]}")
    st, hd, b = call(INIT, headers={"Content-Type": "text/plain"})
    check("a Content-Type the server refuses is written on as sent, the server's answer relayed",
          st is not None and st != 200 or (body_json(b) or {}).get("result"), f"{st} {b[:200]}")
    rc = f.stop()
    end = last([x for x in f.flog() if x.get("event") == "stopped"])
    check("SIGTERM stops the front and its Warden; the log counts what it did",
          rc == 0 and end.get("forwarded", 0) >= 5 and end.get("unauthorized", 0) >= 3 and end.get("metadata") == 1 and
          any(x.get("event") == "run_end" for x in f.recs()), f"rc {rc} {json.dumps(end)}")
    seg = [os.path.join(f.streams, x) for x in sorted(os.listdir(f.streams)) if x.startswith("hooks.")]
    r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(HOOKS), "varek"), "policy", "suggest",
                        seg[0]], capture_output=True, text=True, timeout=60)
    check("varek policy suggest reads the stream: a ChatGPT run, its check command, the method refused",
          r.returncode == 0 and WHO + "'s custom MCP servers, enforcing" in r.stdout and
          f"varek hooks serve --platform {PL} --dry-run" in r.stdout and
          re.search(r"^allow mcp https://omcp\.example\.com:\d+/mcp/app1 resources/list ", r.stdout, re.M),
          r.stdout[-600:] + r.stderr[-300:])
    r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(HOOKS), "varek"), "refusals", seg[0]],
                       capture_output=True, text=True, timeout=60)
    check("varek refusals: a refused tools/call as the tool's error, another method as a 403, each with its user",
          re.search(r"delete-osdk-todo-task .*\n.*" + WHO + r" got the tool's error \(reference varek:\w+:\d+; " + PL +
                    r"_request \d+, user \S+\)", r.stdout + r.stderr) and
          re.search(r"resources/list .*\n.*" + WHO + r" got a JSON-RPC error in a 403", r.stdout + r.stderr),
          (r.stdout + r.stderr)[-800:])

    # the front alone: no Warden, a slow one, a connection no one answers on, one closed
    for label, mode, args, want in (
            ("no Warden: 503 with a JSON-RPC error, the call not passed on", None, [], (503, "is not running")),
            ("a Warden that doesn't answer by --deadline-ms 300: 503 in time", "silent", ["--deadline-ms", "300"],
             (503, "could not decide in time")),
            ("a Warden's 200 without a connection: 503", "none", [], (503, "not one VAREK sends")),
            ("a connection no answer comes on by --upstream-timeout 1: 504", "stall", ["--upstream-timeout", "1"],
             (504, "did not answer within 1 s")),
            ("a connection closed with no answer: 502", "shut", [], (502, "the connection"))):
        fw = FakeWarden(mode) if mode else None
        sock = fw.path if fw else os.path.join(SD, "absent.sock")
        fx = FrontRun("k-" + (mode or "none"), "--routes-from", P, *args, sock=sock)
        t0 = time.monotonic()
        st, hd, b = fx.req("POST", RP, INIT, {"Authorization": "Bearer " + IDP.mint(ROUTE)})
        el = time.monotonic() - t0
        j = body_json(b) or {}
        check(label, st == want[0] and want[1] in j.get("error", {}).get("message", "") and el < 5,
              f"{st} {el:.1f} s {b[:300]}")
        fx.stop()
        if fw:
            fw.stop()

    return P


def chatgpt_check(P):
    """section 7"""
    print("== 7. varek hooks check --platform chatgpt ==")
    certs, sca, oca = pki(os.path.join(OUT, "pki"))
    # as the systemd units run them: the Warden started on its own, the front reading its policy's routes
    hw = Hooks("c-warden", P)
    f = FrontRun("c", "--routes-from", P, sock=hw.sock)
    check("a Warden started on its own, and a front with --routes-from on its socket",
          hw.p.poll() is None and f.ok, open(f.log + ".err").read()[-300:])
    rp = Rproxy(certs["server"], oca, f.port, mtls=True)
    rn = Rproxy(certs["server"], oca, f.port, mtls=False)
    tf = os.path.join(OUT, "user.tok")
    with open(tf, "w") as fh:
        fh.write(IDP.mint(ROUTE, exp=int(time.time()) + 3600) + "\n")
    os.chmod(tf, 0o600)

    def chk(*args):
        p = subprocess.run([sys.executable, HOOKS, "check", "--platform", "chatgpt", ROUTE, "--ca-file", sca, *args],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def lines(o, word):
        return [x for x in o.splitlines() if x.strip().startswith(word)]

    rc, o = chk("--connect", f"127.0.0.1:{rp.port}", "--client-cert", certs["openai-client"][0], "--client-key",
                certs["openai-client"][1], "--token", tf, "--issuer", ISS, "--front", f"http://127.0.0.1:{f.port}")
    check("check through a reverse proxy asking for OpenAI's certificate, with one, a token and --front: PASS",
          rc == 0 and "varek hooks check: PASS" in o and not lines(o, "FAIL") and len(lines(o, "PASS")) >= 11 and
          not lines(o, "SKIP"), o[-1500:])
    check("... it checked the refusal without a certificate, the certificate, the metadata, both challenges and a call",
          all(w in o for w in ("without OpenAI's client certificate, the connection is refused",
                               "valid for 14 days or more", "protected-resource metadata", "with no token, 401",
                               "401 invalid_token", "initialize is answered")), o[-1500:])
    rc, o = chk("--connect", f"127.0.0.1:{rp.port}")
    check("check with no client certificate and no --front: the refusal checked, the rest skipped, PASS",
          rc == 0 and len(lines(o, "PASS")) == 2 and len(lines(o, "SKIP")) == 1, o[-1200:])
    rc, o = chk("--connect", f"127.0.0.1:{rp.port}", "--client-cert", certs["other-client"][0], "--client-key",
                certs["other-client"][1])
    check("check with a client certificate from another CA: the reverse proxy refuses it, FAIL",
          rc == 1 and lines(o, "FAIL"), o[-1200:])
    rc, o = chk("--connect", f"127.0.0.1:{rn.port}", "--client-cert", certs["openai-client"][0], "--client-key",
                certs["openai-client"][1])
    check("check through a reverse proxy that asks for no client certificate: FAIL (D4), the rest passing",
          rc == 1 and len(lines(o, "FAIL")) == 1 and "the connection is refused" in lines(o, "FAIL")[0], o[-1200:])
    rc, o = chk("--connect", f"127.0.0.1:{rn.port}", "--no-mtls")
    check("... and PASS with --no-mtls (the Secure MCP Tunnel), the refusal skipped", rc == 0 and
          "--no-mtls" in o and not lines(o, "FAIL"), o[-1200:])
    rc, o = chk("--front", f"http://127.0.0.1:{f.port}", "--connect", f"127.0.0.1:{rp.port}", "--issuer",
                "https://login.example.com")
    check("check naming another issuer: the metadata FAILs", rc == 1 and any("metadata" in x for x in lines(o, "FAIL")),
          o[-1200:])
    rc, o = chk("--connect", f"127.0.0.1:{rp.port}", "--client-cert", certs["openai-client"][0])
    check("check with --client-cert but no key: refused (2)", rc == 2 and "together" in o, o[-300:])
    rc, o = chk("--front", f"https://127.0.0.1:{f.port}")
    check("check with an https --front: refused (2)", rc == 2 and "http://127.0.0.1:PORT" in o, o[-300:])
    p = subprocess.run([sys.executable, HOOKS, "check", ROUTE, "--front", "http://127.0.0.1:1", "--secret", "/x",
                        "--tenant", "x"], capture_output=True, text=True, timeout=60)
    check("--front goes with --platform chatgpt or gemini only", p.returncode == 2 and "--platform chatgpt or gemini only" in p.stderr,
          p.stderr[-300:])
    rp.stop()
    rn.stop()
    f.stop()
    hw.p.send_signal(signal.SIGTERM)
    check("... the Warden decided the check's calls: its stream has them",
          hw.p.wait(30) == 0 and any(r.get("answer") == "forwarded" for r in hw.reqs()), "")


class Nginx:
    """the machine's nginx with one configuration of the release's"""

    def __init__(self, name, conf, port):
        d = os.path.join(OUT, "nginx-" + name)
        os.makedirs(d, exist_ok=True)
        self.err = os.path.join(d, "error.log")
        self.port = port
        with open(os.path.join(d, "nginx.conf"), "w") as fh:
            fh.write(f"daemon off;\npid {d}/pid;\nerror_log {self.err} info;\nworker_processes 1;\nevents {{}}\nhttp {{\n" +
                     "".join(f"{x}_temp_path {d}/{x};\n" for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")) +
                     "access_log off;\n" + conf + "\n}\n")
        self.out = open(os.path.join(d, "stdout.log"), "w")
        self.p = subprocess.Popen(["nginx", "-c", os.path.join(d, "nginx.conf")], stdin=subprocess.DEVNULL,
                                  stdout=self.out, stderr=self.out)
        LIVE.append(self.p)
        self.ok = False
        for _ in range(100):
            if self.p.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                self.ok = True
                break
            except OSError:
                time.sleep(0.05)

    def why(self):
        return open(os.path.join(os.path.dirname(self.err), "stdout.log")).read()[-400:]

    def stop(self):
        self.p.terminate()
        self.p.wait(15)


class DoorImage(Nginx):
    """the door as it is deployed: tools/gemini-door's own Dockerfile, built with `cert` and run with docker, PORT and
    VAREK_ADDR given to it as Google Cloud Run gives them (VAREK_DOOR_IMAGE=1, in CI)"""

    def __init__(self, name, to, port, cert):
        d = os.path.join(OUT, "image-" + name)
        shutil.copytree(os.path.join(os.path.dirname(HERE), "tools", "gemini-door"), d)
        shutil.copy(cert, os.path.join(d, "varek-host.pem"))
        os.chmod(os.path.join(d, "varek-host.pem"), 0o644)
        self.err = os.path.join(d, "stdout.log")           # the image sends its error log there too
        self.port, self.ok = port, False
        self.name = f"varek-door-{os.getpid()}-{name}"
        for n in range(3):                                 # the base image may have to be pulled
            time.sleep(5 * n)
            r = subprocess.run(["docker", "build", "-q", "-t", self.name, d], capture_output=True, text=True, timeout=300)
            if r.returncode == 0:
                break
        self.out = open(self.err, "w")
        if r.returncode:
            self.out.write(r.stderr)
            self.out.flush()
        self.p = subprocess.Popen(["docker", "run", "--rm", "--network", "host", "--name", self.name, "-e",
                                   f"PORT={port}", "-e", f"VAREK_ADDR=127.0.0.1:{to}", self.name],
                                  stdin=subprocess.DEVNULL, stdout=self.out, stderr=self.out)
        LIVE.append(self.p)
        atexit.register(self.remove)
        for _ in range(300):
            if self.p.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                self.ok = True
                break
            except OSError:
                time.sleep(0.1)

    def remove(self):
        for c in (["rm", "-f"], ["rmi", "-f"]):
            subprocess.run(["docker", *c, self.name], capture_output=True, timeout=60)

    def version(self):
        """(nginx's version, the user it runs as), asked of the running container"""
        r = subprocess.run(["docker", "exec", self.name, "sh", "-c", "nginx -v 2>&1; id -u"], capture_output=True,
                           text=True, timeout=60)
        return (r.stdout.split() + ["?", "?"])[-4:-2] if r.returncode == 0 else ["no answer", "?"]

    def stop(self):
        self.remove()
        self.p.wait(30)


def swap(text, *pairs):
    """text with each old one, which must be there, as the new one"""
    for a, b in pairs:
        if a not in text:
            raise SystemExit(f"{a!r} is not in the configuration under test")
        text = text.replace(a, b)
    return text


def tls_echo(cert, seen):
    """a TLS server that keeps each request's head and answers 200: (port, stop)"""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(*cert)
    ls = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                x, _ = ls.accept()
            except OSError:
                return
            try:
                x.settimeout(10)
                t = c.wrap_socket(x, server_side=True)
                d = b""
                while b"\r\n\r\n" not in d:
                    y = t.recv(65536)
                    if not y:
                        break
                    d += y
                if d:
                    seen.append(d.partition(b"\r\n\r\n")[0].decode("latin-1"))
                t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                t.close()
            except OSError:
                x.close()

    threading.Thread(target=run, daemon=True).start()
    return ls.getsockname()[1], ls.close


def gemini_check(P):
    """section 8, v1.58 step 3: the door on Google Cloud Run (D4 (a): the
    release's own nginx configuration behind a stand-in that asks for a Google
    ID token), the reverse proxy (D4 (b)), and `varek hooks check --platform
    gemini`. Both of the guide's nginx configurations are run as it gives them."""
    print("== 8. the door, and varek hooks check --platform gemini ==")
    root = os.path.dirname(HERE)
    guide = open(os.path.join(root, "..", "..", "docs", "install", "gemini-enterprise.md")).read()
    host_conf, public_conf = re.findall(r"```nginx\n(.*?)```", guide, re.S)
    door_conf = open(os.path.join(root, "tools", "gemini-door", "door.conf.template")).read()
    DOOR = "varek-gemini-door-123456789012.us-central1.run.app"
    DBASE, AUD = "https://" + DOOR, "api://varek"
    DROUTE = ROUTE.replace(BASE, DBASE)
    DP_ = pol("door", STD, hook=f"hook gemini issuer={ISS} base={DBASE} audience={AUD} clients={CLIENT}\n")
    certs, sca, _ = pki(os.path.join(OUT, "pki"), DOOR)
    cab = os.path.join(OUT, "check-ca.pem")                 # the public name's CA and the provider's
    with open(cab, "w") as fh:
        fh.write(open(sca).read() + open(os.path.join(OUT, "idp", "ca.pem")).read())

    # as the systemd units run them, for each of the two policies
    hd, hp = Hooks("d-warden", DP_), Hooks("p-warden", P)
    fd, fp = FrontRun("d", "--routes-from", DP_, sock=hd.sock), FrontRun("p", "--routes-from", P, sock=hp.sock)
    check("a Gemini Warden and front for a .run.app base with audience=, and for a base of the organization's own",
          hd.p.poll() is None and hp.p.poll() is None and fd.ok and fp.ok, hd.text()[-300:])

    def secret(name, text):
        p = os.path.join(OUT, name)
        with open(p, "w") as fh:
            fh.write(text + "\n")
        os.chmod(p, 0o600)
        return p

    AGENT = google_idtoken(DBASE, "service-123456789012@gcp-sa-discoveryengine.iam.gserviceaccount.com")
    OTHER = google_idtoken(DBASE, "someone@another-customer.example")
    # a user's token as large as VAREK takes: over nginx's own 8 KiB a header
    BIG = IDP.mint(AUD, groups=["g" * 36] * 260)
    tf = secret("user.tok", IDP.mint(AUD, exp=int(time.time()) + 3600))
    idf, idx = secret("agent.idt", AGENT), secret("other.idt", OTHER)
    IDP.more = {"scopes_supported": ["openid", "offline_access"], "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"]}

    def chk(url, *args):
        p = subprocess.run([sys.executable, HOOKS, "check", "--platform", "gemini", url, "--ca-file", cab, *args],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    def lines(o, word):
        return [x for x in o.splitlines() if x.strip().startswith(word)]

    def value(o, k):
        return next((x.split(": ", 1)[1] for x in o.splitlines() if x.startswith(f"            {k}: ")), None)

    def post(port, name, path, body, headers):
        """one POST over TLS to 127.0.0.1:port as name: (status, headers, body)"""
        x = ssl.create_default_context(cafile=cab)
        x.minimum_version = ssl.TLSVersion.TLSv1_2
        c = x.wrap_socket(socket.create_connection(("127.0.0.1", port), 20), server_hostname=name)
        try:
            h = {"Host": name, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                 "Content-Length": str(len(body)), "Connection": "close", **headers}
            c.sendall((f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode() +
                      body)
            out = b""
            while True:
                try:
                    x = c.recv(65536)
                except OSError:
                    break
                if not x:
                    break
                out += x
        finally:
            c.close()
        head, _, rest = out.partition(b"\r\n\r\n")
        m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
        if b"transfer-encoding: chunked" in head.lower():
            d, rest = rest, b""
            while d:
                k, _, d = d.partition(b"\r\n")
                rest, d = rest + d[:int(k, 16)], d[int(k, 16) + 2:]
        return int(m.group(1)) if m else None, head.decode("latin-1").lower(), rest

    nginx = shutil.which("nginx") is not None
    if not nginx:
        print("  SKIP   the door's and the guide's nginx configurations (no nginx here: apt-get install nginx-light, or dnf install nginx)")
    if nginx:
        # VAREK's host: the guide's certificate command, and its listener on the private address
        cmd = re.search(r"^openssl req .*varek-host.*$", guide, re.M).group(0)
        hk, hc = os.path.join(OUT, "varek-host.key"), os.path.join(OUT, "varek-host.pem")
        r = subprocess.run(swap(cmd, ("/etc/varek/varek-host.key", hk), ("/etc/varek/varek-host.pem", hc)).split(),
                           capture_output=True, text=True, timeout=60)
        hport, dport = free_port(), free_port()
        paths = (("/etc/varek/varek-host.pem", hc), ("/etc/varek/varek-host.key", hk))
        nh = Nginx("host", swap(host_conf, ("10.0.0.5:8443", f"127.0.0.1:{hport}"), ("127.0.0.1:8553",
                                f"127.0.0.1:{fd.port}"), *paths), hport) if r.returncode == 0 else None
        check("the guide's certificate and nginx listener for VAREK's host start", nh is not None and nh.ok,
              r.stderr[-300:] if nh is None else nh.why())

        def door(name, to, port, cert=hc):
            if os.environ.get("VAREK_DOOR_IMAGE") == "1":
                return DoorImage(name, to, port, cert)
            return Nginx(name, swap(door_conf, ("${PORT}", str(port)), ("${VAREK_ADDR}", f"127.0.0.1:{to}"),
                                    ("/etc/nginx/varek-host.pem", cert)), port)

        nd = door("door", hport, dport)
        check("the door's configuration (tools/gemini-door) starts", nd.ok, nd.why())
        if isinstance(nd, DoorImage):
            v = nd.version()
            check(f"... in the image its Dockerfile builds, as an ordinary user: {v[0]}",
                  v[0].startswith("nginx/") and v[-1] == "101", v)
        cr = CloudRun(certs["server"], dport, {AGENT: True, OTHER: False})
        DP2 = DROUTE[len(DBASE):]
        INIT = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "gemini-enterprise", "version": "1"}})
        sa = {"X-Serverless-Authorization": "Bearer " + AGENT}
        u0, n0 = len(got()), len(hd.reqs())
        st, h, b = post(cr.port, DOOR, DP2, INIT, {**sa, "Authorization": "Bearer " + BIG})
        g = got()[u0:]
        check("a call from Gemini's service agent, its user's token over 8 KiB: through Google Cloud Run, the door, "
              "VAREK's host, the front and the Warden to the MCP server, its answer back",
              len(BIG) > 11000 and st == 200 and (body_json(b) or {}).get("result", {}).get("serverInfo") and len(g) == 1,
              f"{len(BIG)} {st} {h[:300]} {b[:200]}")
        check("... neither the ID token nor the user's token reached the MCP server",
              g and AGENT.split(".")[1] not in json.dumps(g) and BIG[:200] not in json.dumps(g), json.dumps(g)[:300])
        check("... and the Warden recorded it as forwarded, its audience the policy's",
              len(hd.reqs()) == n0 + 1 and last(hd.reqs()).get("answer") == "forwarded", json.dumps(last(hd.reqs())))
        # with no ID token header, Google checks Authorization, where a user's token is none of its own: 401
        for label, hx, want in (("no ID token", {}, 401), ("another Google customer's ID token",
                                {"X-Serverless-Authorization": "Bearer " + OTHER}, 403)):
            k0, n0 = cr.refused, len(hd.reqs())
            st, h, b = post(cr.port, DOOR, DP2, INIT, {**hx, "Authorization": "Bearer " + BIG})
            check(f"a call with a user's good token but {label}: {want} by Google Cloud Run, VAREK not asked (D4)",
                  st == want and cr.refused == k0 + 1 and len(hd.reqs()) == n0, f"{st} {h[:200]}")

        seen = []
        eport, estop = tls_echo((hc, hk), seen)
        e2, d2 = free_port(), None
        d2 = door("echo", eport, e2)
        cr2 = CloudRun(certs["server"], e2, {AGENT: True})
        st, h, b = post(cr2.port, DOOR, "/a.example.com:8443/x%2Fy/mcp", b"{}",
                        {**sa, "Authorization": "Bearer " + BIG, "Mcp-Session-Id": "s1"})
        q = seen[0].split("\r\n") if seen else [""]
        check("the door passes the path, the user's Authorization and the MCP headers on as they came, and stops the "
              "Google ID token", st == 200 and q[0] == "POST /a.example.com:8443/x%2Fy/mcp HTTP/1.1" and
              "Authorization: Bearer " + BIG in q and "Mcp-Session-Id: s1" in q and
              "serverless" not in seen[0].lower(), f"{st} {seen[0][:300] if seen else None}")
        for _ in range(100):                     # nginx logs a request just after it has answered it
            if "POST /a.example.com" in d2.why():
                break
            time.sleep(0.05)
        check("... and logs no header", BIG[:60] not in (d2.why() + open(d2.err).read()) and "POST /a.example.com" in
              d2.why(), d2.why())
        estop()
        # another host answering at VAREK's address
        eport, estop = tls_echo(certs["other-client"], seen)
        e3 = free_port()
        d3 = door("other", eport, e3)
        k0 = len(seen)
        cr3 = CloudRun(certs["server"], e3, {AGENT: True})
        st, h, b = post(cr3.port, DOOR, DP2, b"{}", {**sa, "Authorization": "Bearer " + BIG})
        check("a host with another certificate at VAREK's address: 502, the user's token never sent to it",
              st == 502 and len(seen) == k0, f"{st} {h[:200]}")
        estop()
        for x in (cr2, cr3, d2, d3):
            x.stop()

        # ---- varek hooks check, door (a)
        rc, o = chk(DROUTE, "--connect", f"127.0.0.1:{cr.port}", "--policy", DP_, "--id-token", idf, "--token", tf,
                    "--front", f"http://127.0.0.1:{fd.port}")
        check("check at the door with the policy, an ID token, a user's token and --front: PASS, nothing skipped",
              rc == 0 and "varek hooks check: PASS" in o and not lines(o, "FAIL") and not lines(o, "SKIP") and
              len(lines(o, "PASS")) >= 12, o[-2500:])
        check("... it checked both refusals by Google Cloud Run, then the route through the door and at the front",
              all(w in o for w in ("refuses a call with no Google ID token, before VAREK",
                                   "refuses a call with an ID token Google didn't sign, before VAREK",
                                   "the URL: the route's protected-resource metadata", "the URL: with no token, 401",
                                   "the front: with a token no one signed, 401", "the URL: with --token, initialize")),
              o[-2500:])
        rc, o = chk(DROUTE, "--connect", f"127.0.0.1:{cr.port}", "--issuer", ISS, "--audience", AUD)
        check("check from elsewhere, with neither: the door's refusals and the provider's document checked, the rest "
              "skipped, PASS", rc == 0 and len(lines(o, "PASS")) == 4 and len(lines(o, "SKIP")) == 1, o[-1500:])
        pub = CloudRun(certs["server"], dport, {AGENT: True}, public=True)
        rc, o = chk(DROUTE, "--connect", f"127.0.0.1:{pub.port}", "--policy", DP_)
        check("check at a service anyone may call: FAIL, both calls reached VAREK (D4)",
              rc == 1 and len(lines(o, "FAIL")) == 2 and o.count("the call reached VAREK, so anyone can") == 2, o[-1500:])
        pub.stop()
        rc, o = chk(DROUTE, "--connect", f"127.0.0.1:{cr.port}", "--policy", DP_, "--id-token", idx)
        check("check with the ID token of an account that may not invoke the service: FAIL",
              rc == 1 and lines(o, "FAIL"), o[-1500:])
        rc, o = chk(DROUTE, "--connect", f"127.0.0.1:{cr.port}", "--policy", DP_, "--id-token", idf, "--token",
                    secret("aud.tok", IDP.mint(DROUTE)))
        check("check with a user's token for the route, under a policy with audience=: its call FAILs, alone",
              rc == 1 and len(lines(o, "FAIL")) == 1 and "with --token" in lines(o, "FAIL")[0], o[-1500:])

        # ---- door (b), the guide's public reverse proxy
        pport = free_port()
        np_ = Nginx("public", swap(public_conf, ("listen 443", f"listen 127.0.0.1:{pport}"),
                                   ("/etc/letsencrypt/live/varek.example.com/fullchain.pem", certs["server"][0]),
                                   ("/etc/letsencrypt/live/varek.example.com/privkey.pem", certs["server"][1]),
                                   ("127.0.0.1:8553", f"127.0.0.1:{fp.port}")), pport)
        check("the guide's reverse proxy with a public certificate starts (D4 (b))", np_.ok, np_.why())
        rc, o = chk(ROUTE, "--connect", f"127.0.0.1:{pport}", "--policy", P, "--token",
                    secret("route.tok", IDP.mint(ROUTE)))
        check("check through it: no ID token to ask for (skipped, and said), the route, both 401s and a call: PASS",
              rc == 0 and len(lines(o, "SKIP")) == 1 and "the user's token is the only check" in o and
              "initialize is answered" in o and len(lines(o, "PASS")) == 7, o[-1800:])
        check("... with no audience= in the policy, the audience to enter is the route",
              (value(o, "Authorization URL Parameters") or "").startswith(f"&audience={ROUTE}   "), o[-1800:])
        for x in (np_, nd, nh, cr):
            x.stop()

    # ---- what needs no door: --front, on VAREK's host
    fr = ("--front", f"http://127.0.0.1:{fp.port}", "--connect", f"127.0.0.1:{free_port()}")
    rc, o = chk(DROUTE, *fr, "--policy", DP_)
    check("check with nothing answering at the URL: FAIL", rc == 1 and "the URL answered" in o, o[-900:])
    rp = Rproxy(certs["server"], None, fp.port, mtls=False)
    con = ("--connect", f"127.0.0.1:{rp.port}")
    rc, o = chk(ROUTE, *con, "--policy", P)
    vals = {k: value(o, k) for k in ("Server URL", "Authorization URL", "Token URL", "Client ID", "Scopes",
                                     "Enable PKCE Support", "Use HTTP Basic Authentication")}
    check("check prints the values to enter in Google's console (D9): the route, the provider's URLs, the policy's "
          "client, the scope, PKCE and Basic", rc == 0 and vals["Server URL"] == ROUTE and
          vals["Authorization URL"] == ISS + "/authorize" and vals["Token URL"] == ISS + "/token" and
          (vals["Client ID"] or "").startswith(f"{CLIENT} or other ") and
          (vals["Scopes"] or "").startswith("offline_access, and") and vals["Enable PKCE Support"] == "on" and
          vals["Use HTTP Basic Authentication"] == "on" and
          "https://vertexaisearch.cloud.google.com/oauth-redirect" in o and
          "must allow these domains: localhost, varek.example.com" in o, o[-1800:])
    IDP.more = {"authorization_endpoint": ISS + "/authorize?p=1", "scopes_supported": ["openid"],
                "token_endpoint_auth_methods_supported": ["client_secret_post"]}
    rc, o = chk(ROUTE, *con, "--issuer", ISS, "--audience", AUD)
    check("... a query in the provider's authorization URL goes in the parameters, which Google keeps apart; no S256 or "
          "Basic listed: off", value(o, "Authorization URL") == ISS + "/authorize" and
          (value(o, "Authorization URL Parameters") or "").startswith(f"&p=1&audience={AUD}   ") and
          (value(o, "Enable PKCE Support") or "").startswith("off") and
          value(o, "Use HTTP Basic Authentication") == "off" and "doesn't list it" in (value(o, "Scopes") or ""),
          o[-1800:])
    for label, more in (("names another issuer", {"issuer": ISS + "/"}),
                        ("has an http token URL", {"token_endpoint": "http://localhost/token"}),
                        ("has no authorization URL", {"authorization_endpoint": None})):
        IDP.more = more
        rc, o = chk(ROUTE, *con, "--policy", P)
        check(f"check when the provider's document {label}: FAIL, alone",
              rc == 1 and len(lines(o, "FAIL")) == 1 and "discovery document" in lines(o, "FAIL")[0], o[-1500:])
    IDP.more = {}
    rc, o = chk(ROUTE, *con, "--issuer", "https://localhost:1/idp")
    check("check when the provider can't be reached: FAIL", rc == 1 and any("discovery document is read" in x
                                                                           for x in lines(o, "FAIL")), o[-1500:])
    rc, o = chk(ROUTE, *con)
    check("check with neither --policy nor --issuer: the values it can't know skipped, and said",
          rc == 0 and "give --policy POLICY, or --issuer URL" in o and value(o, "Server URL") == ROUTE, o[-1200:])
    rc, o = chk(ROUTE, *con, "--policy", P, "--token", secret("opaque.tok", "ya29.a0AfB_byC-an-opaque-token"))
    check("check with an opaque token, as Google's own sign-in gives: FAIL, and why (D3)",
          rc == 1 and len(lines(o, "FAIL")) == 1 and "not a JWT" in lines(o, "FAIL")[0], o[-1200:])
    rp.stop()

    for label, args, words in (
            ("--client-cert (Gemini presents none)", [ROUTE, "--client-cert", "/x", "--client-key", "/x"],
             "--platform chatgpt only"),
            ("--no-mtls", [ROUTE, "--no-mtls"], "--platform chatgpt only"),
            ("--id-token for a URL that isn't a .run.app one", [ROUTE, "--id-token", idf], "goes with a .run.app URL"),
            ("--policy with --issuer", [ROUTE, "--policy", P, "--issuer", ISS], "leave --issuer and --audience out"),
            ("a URL that isn't a route of --policy", [ROUTE + "x", "--policy", P], "not a route of"),
            ("another platform's policy", [ROUTE, "--policy", pol("gpt", STD, version="1.57", hook=f"hook chatgpt issuer={ISS} "
                                                          f"base={BASE}\n")], "not a policy with a `hook gemini` line"),
            ("an ID token others can read", [DROUTE, "--id-token", cab], "readable by its owner only")):
        rc, o = chk(*args)
        check("check refuses " + label, rc == 2 and words in o and "Traceback" not in o, f"rc {rc} {o[-300:]}")
    p = subprocess.run([sys.executable, HOOKS, "check", "--platform", "chatgpt", ROUTE, "--id-token", idf],
                       capture_output=True, text=True, timeout=60)
    check("--id-token goes with --platform gemini only", p.returncode == 2 and "--platform gemini only" in p.stderr,
          p.stderr[-300:])
    p = subprocess.run([sys.executable, HOOKS, "serve", "--platform", "gemini", "--warden-socket", "/x",
                        "--routes-from", pol("gpt2", STD, version="1.57", hook=f"hook chatgpt issuer={ISS} base={BASE}\n")],
                       capture_output=True, text=True, timeout=60)
    check("serve --platform gemini refuses another platform's policy", p.returncode == 2 and
          "not a policy with a `hook gemini` line" in p.stderr, p.stderr[-300:])
    for x in (fd, fp):
        x.stop()
    check("... the Wardens stop, every record theirs a Gemini one",
          hd.stop() == 0 and hp.stop() == 0 and not any("chatgpt" in x for x in (hd.text(), hp.text())), "")

try:
    main()
    if os.geteuid() == 0:
        (gemini_check if GEM else chatgpt_check)(front_main())
finally:
    for p in LIVE:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
    for p in (SRV, DNS):
        p.terminate()
    subprocess.run(["rm", "-rf", "--", X, SD])
print(f"v1570_{PL}: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
