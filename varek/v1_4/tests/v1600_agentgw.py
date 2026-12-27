#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_agentgw.py — test_v1600.sh sections 2 to 5: `warden POLICY
--decide-hooks SOCKET` with a `hook agent-gateway` policy
(docs/security/v1.60-agent-gateway.md, step 1), driven as step 2's front will
drive it: struct wh_front_req with flags WH_F_AGW (warden_hooks.h), then
struct wh_agw_meta, Google's signed header, :authority, :path, the header
lines and the body, on the Warden's socket; its answer a 4-byte
little-endian length, then "STATUS JSON" ("0 {}": let the request go on).

A stand-in for www.gstatic.com serves the keys over HTTPS on localhost (a CA
of its own, in warden-secrets' oidc_ca); the header is signed here with the
cryptography package, apart from the C verifier in warden-secrets.

  2. the start, and which requests are the policy's (D4 to D7)
  3. the calls (D4, D7, D11, D12)
  4. the agent, from Google's signed header (D9)
  5. grants, dry runs and hostile fronts (D7, D10, D11)

    v1600_agentgw.py WARDEN WORKDIR      (as root; prints PASS / FAIL lines)
"""
import atexit
import hashlib
import http.server
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1560_standins import b64, tls_pair  # noqa: E402

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
MAGIC, AGW = 0x314B4857, 16
GWN = "projects/acme-prod/locations/us-central1/agentGateways/egress-1"
HOST = "crm-mcp.example.com"
S1 = f"https://{HOST}/mcp"
S2 = "https://docs-mcp.example.com/v1/mcp"
U1 = f"https://{HOST}:443/mcp"
ISS = "https://cloud.google.com/iap-egress"
WHO = ("principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/210987654321/"
       "locations/us-central1/reasoningEngines/1234567890123456789")
SD = tempfile.mkdtemp(prefix="v1600s.")
os.chmod(SD, 0o711)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {str(why)[:1500]}" if why else ""))


class Keys:
    """Google's published keys: k1 and k2 at first; .published may change"""

    def __init__(self, d):
        os.makedirs(d, exist_ok=True)
        self.keys = {k: ec.generate_private_key(ec.SECP256R1()) for k in ("k1", "k2", "k3", "rogue")}
        self.published = ["k1", "k2"]
        self.hits = 0
        self.code = 200
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                me.hits += 1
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

    def sign(self, aud=S1, key="k1", kid=None, alg="ES256", drop=(), **kw):
        t = int(time.time())
        c = {"additional_claims": {}, "aud": aud, "azp": "agent", "exp": t + 600, "iam_principal": WHO, "iat": t,
             "iss": ISS, **kw}
        c = {k: v for k, v in c.items() if k not in drop}
        si = b64(json.dumps({"alg": alg, "kid": kid or key, "typ": "JWT"}).encode()) + "." + b64(json.dumps(c).encode())
        r, s = decode_dss_signature(self.keys[key].sign(si.encode(), ec.ECDSA(hashes.SHA256())))
        return si + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


K = Keys(os.path.join(OUT, "keys"))


def pol(name, body, hook=f"hook agent-gateway gateway={GWN}\n", version="1.60"):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden {version}\n{hook}{body}")
    return path


def rpc(tool="get_contact", args=None, method="tools/call", rid=7, **kw):
    p = {"name": tool, "arguments": {} if args is None else args} if method == "tools/call" else {}
    b = {"jsonrpc": "2.0", "id": rid, "method": method, "params": {**p, **kw}}
    if rid is None:
        del b["id"]
    return b


CT = "content-type: application/json\r\n"


LIVE = []
atexit.register(lambda: [h_.stop() for h_ in LIVE])


class Hooks:
    """One Warden deciding Agent Gateway's requests, its stream in OUT/NAME.jsonl"""

    def __init__(self, name, policy, *args, keys=True):
        self.sock = os.path.join(SD, name + ".sock")
        self.log = os.path.join(OUT, name + ".jsonl")
        a = ["--iap-keys", K.url, "--secrets-conf", K.conf] if keys else []
        self.p = subprocess.Popen([WARDEN, policy, "--decide-hooks", self.sock, *a, *args],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(self.log, "w"),
                                  start_new_session=True)
        LIVE.append(self)
        for _ in range(200):
            if "deciding the calls of Agent Gateway" in self.text() or self.p.poll() is not None:
                break
            time.sleep(0.05)

    def raw(self, data, timeout=15):
        """bytes to the socket; (status, JSON), or None: no answer"""
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            try:
                s.connect(self.sock)
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)
                d = b""
                while True:
                    c = s.recv(65536)
                    if not c:
                        break
                    d += c
                if len(d) < 4 or len(d) != 4 + struct.unpack("<I", d[:4])[0]:
                    return None
                st, _, js = d[4:].decode().partition(" ")
                return int(st), json.loads(js)
            except (OSError, ValueError):
                return None

    def ask(self, body=None, auth=HOST, path="/mcp", token=None, head=CT, method="POST", gateway=GWN, over=False,
            deadline=0, flags=AGW, magic=MAGIC, lens=None, pad=0, mflags=None):
        b = body if isinstance(body, bytes) else json.dumps(rpc() if body is None else body).encode()
        if over:
            b = b""
        if token is None:
            token = K.sign(f"https://{auth.split(':')[0].lower()}{path}")
        t, a, q, h = token.encode(), auth.encode(), path.encode(), head if isinstance(head, bytes) else head.encode()
        ln = lens or (len(t), len(a), len(q), len(h))
        m = struct.pack("<6I16s328s", int(over) if mflags is None else mflags, *ln, pad, method.encode(),
                        gateway.encode())
        x = m + t + a + q + h + b
        return self.raw(struct.pack("<IIQQ", magic, flags, len(x), deadline) + x)

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(15)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode

    def text(self):
        with open(self.log, errors="replace") as f:
            return f.read()

    def recs(self):
        return [json.loads(x) for x in self.text().splitlines() if x.startswith("{")]

    def ev(self, name):
        return next((r for r in self.recs() if r.get("event") == name), {})

    def last(self):
        """the last request's record and its decision's ({} : none)"""
        r = self.recs()
        q = [x for x in r if x.get("event") == "agent_gateway_request"]
        q = q[-1] if q else {}
        d = next((x for x in r if "decision" in q and x.get("action") == "net.mcp" and x.get("seq") == q["decision"]), {})
        return q, d

    def helpers(self, name):
        """the Warden's helpers of that name: not its children (warden_secrets.c), but of its session"""
        out = []
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    st = open(f"/proc/{d}/stat").read()
                    arg = open(f"/proc/{d}/cmdline", "rb").read().split(b"\0")[0].decode(errors="replace")
                except OSError:
                    continue
                if arg == name and int(st[st.rindex(")") + 2:].split()[3]) == self.p.pid:
                    out.append(int(d))
        return out

    def apv(self, text):
        m = re.search(r"/run/varek-approve/[0-9a-f]+\.sock", self.text())
        if not m:
            return ""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(m.group(0))
            s.sendall(text.encode())
            s.shutdown(socket.SHUT_WR)
            out = b""
            while True:
                b = s.recv(65536)
                if not b:
                    return out.decode()
                out += b

    def pending(self):
        return [json.loads(x) for x in self.apv("pending").splitlines() if x.startswith("{") and '"id"' in x]


def refused(label, policy, words, *args):
    p = subprocess.run([WARDEN, policy, *args], capture_output=True, text=True, timeout=30)
    check(label, p.returncode != 0 and words in p.stderr and '"event":"run_start"' not in p.stderr,
          f"rc {p.returncode}: {p.stderr.strip()[-600:]}")


LET = (0, {})


def tool_err(a, words, rid=7):
    """a refused tools/call: HTTP 200, the tool's error"""
    try:
        t = a[1]["result"]["content"][0]["text"]
        return a[0] == 200 and a[1]["id"] == rid and a[1]["result"]["isError"] is True and words in t and "(varek:" in t
    except (TypeError, KeyError, IndexError):
        return False


def rpc_err(a, status, words, rid=None):
    """any other refusal: a JSON-RPC error"""
    try:
        return (a[0] == status and a[1]["id"] == rid and a[1]["error"]["code"] == -32000 and
                words in a[1]["error"]["message"] and "(varek:" in a[1]["error"]["message"])
    except (TypeError, KeyError):
        return False


BODY = f"""mcp gateway {S1}
mcp gateway {S2}
allow mcp {S1} initialize
allow mcp {S1} notifications/initialized
allow mcp {S1} tools/list
allow mcp {S1} tools/call get_* max_body=4096
allow mcp {S1} tools/call update_contact arg /region in ["EU","US"]
deny mcp {S1} tools/call delete_*
defer mcp {S1} tools/call archive until=/run/varek/v1600-never
step_up mcp {S1} tools/call pay approvers=root mode=grant timeout=60 single_use
allow mcp {S2} tools/call search arg /q prefix "public" record-args=hash
"""

# ---------------------------------------------------------------------------
print("== 2. the start, and which requests are the policy's (D4 to D7) ==")
M = pol("main", BODY)
x = os.path.join(SD, "x.sock")
for u in ("http://localhost/k", "https://localhost/k/", "https://localhost/k?a=b"):
    refused(f"--iap-keys {u} is refused", M, "--iap-keys takes an https URL", "--decide-hooks", x, "--iap-keys", u)
refused("--iap-keys without --decide-hooks is refused", M, "go with --decide-hooks", "--iap-keys", K.url, "--", "/bin/true")
refused("a Warden running an agent refuses the policy", M, "`hook agent-gateway` makes this a policy for the calls Google's "
        "Agent Gateway asks about, decided with no agent", "--", "/bin/true")
refused("... and one that checks a run's start", M, "refusing to start", "--check-startup")
refused("... a policy that turns the proxy on", pol("px", "proxy inspect\n" + BODY), "turns the egress proxy on",
        "--decide-hooks", x)
refused("... one with a path rule", pol("pa", BODY + "allow path /tmp/**\n"), "refusing to start", "--decide-hooks", x)

h = Hooks("main", M)
st = h.ev("run_start")
check("run_start names the platform, the gateway, the servers, and who signs the agent's name",
      st.get("mode") == "hooks" and st.get("platform") == "agent-gateway" and st.get("gateway") == GWN and
      st.get("mcp_gateways") == [U1, "https://docs-mcp.example.com:443/v1/mcp"] and st.get("agent_issuer") == ISS and
      st.get("agent_keys") == K.url, h.text()[-1500:])
a = h.ask()
q, d = h.last()
check("a call the policy allows goes on as it was sent", a == LET, a)
check("... its request record: allowed, by which rule, for which server, with its decision",
      q.get("answer") == "allowed" and q.get("status") == 0 and q.get("rule") == "mcp_allowed" and
      q.get("method") == "POST" and q.get("authority") == HOST and q.get("path") == "/mcp" and
      q.get("mcp_gateway") == U1 and q.get("dry_run") is False and q.get("agent_gateway_request") == 1 and
      q.get("latency_us", 0) > 0, q)
raw = json.dumps(rpc()).encode()
check("... its decision record: the object a gateway call has, the call, the body's digest",
      d.get("decision_final") == "ALLOW" and d.get("mcp_url") == U1 and d.get("mcp_method") == "tools/call" and
      d.get("mcp_name") == "get_contact" and d.get("rpc_id") == "7" and d.get("body_len") == len(raw) and
      d.get("body_sha256") == hashlib.sha256(raw).hexdigest() and d.get("max_body") == 4096 and
      d.get("hook") == "agent-gateway" and d.get("agent_gateway_request") == 1 and "cert" in str(d), d)
for au in (HOST.upper(), HOST + ":443", HOST + ":0443", "Crm-Mcp.Example.COM:0000443"):
    a = h.ask(auth=au)
    q, d = h.last()
    check(f"the server spelled {au} is the same server, the agent verified",
          a == LET and q.get("mcp_gateway") == U1 and q.get("authority") == au and d.get("agent") == WHO, f"{a} {q}")
for au, why in ((HOST + ":8443", "port is not 443"), (HOST + ":80", "port is not 443"), (HOST + ":", "port is empty"),
                (HOST + ":443:443", "not a host name"), (HOST + ".", "ends in a dot"), (HOST + ".:443", "ends in a dot"),
                ("user@" + HOST, "not a host name"), ("[::1]", "not a host name"), ("", "names no server"),
                ("crm-mcp.example.com%2e", "not a host name"), ("crm mcp.example.com", "holds a byte no address does"),
                (HOST + "\x00", "holds a byte no address does"), ("127.0.0.1", "not an address"),
                (HOST + ":+443", "not a host name"), ("a" * 300 + ".com", "not a host name")):
    a = h.ask(auth=au)
    q, d = h.last()
    check(f"a server of {au[:40]!r} is refused: {why}",
          rpc_err(a, 404, why) and q.get("rule") == "agent_gateway_address" and "decision" not in q, f"{a} {q}")
for pa, why in (("/mcp?x=1", "has a query"), ("/mcp#f", "no query, fragment"), ("mcp", "does not start with '/'"),
                ("", "does not start with '/'"), ("/mcp/../mcp", "'.' or '..'"), ("//mcp", "empty segment"),
                ("/%6dcp", "percent-encode"), ("/mcp;a", "';'"), ("/m cp", "holds a byte no address does"),
                ("/mcp\r\nx", "holds a byte no address does"), ("/" + "a" * 8000, "too long")):
    a = h.ask(path=pa)
    q, d = h.last()
    check(f"a path of {pa[:30]!r} is refused: {why}",
          rpc_err(a, 404, why) and q.get("rule") == "agent_gateway_address" and "decision" not in q, f"{a} {q}")
for au, pa in ((HOST, "/mcp/"), (HOST, "/MCP"), (HOST, "/"), ("other.example.com", "/mcp"), ("crm-mcp.example.com.evil.net", "/mcp"),
               ("docs-mcp.example.com", "/mcp"), ("127-0-0-1.example", "/mcp")):
    a = h.ask(auth=au, path=pa)
    q, d = h.last()
    check(f"{au}{pa} is no server of the policy's",
          rpc_err(a, 404, "names no MCP server at this address") and q.get("rule") == "agent_gateway_server" and
          "mcp_gateway" not in q, f"{a} {q}")
for me in ("GET", "DELETE", "PUT", "post", ""):
    a = h.ask(method=me)
    q, d = h.last()
    check(f"a {me or 'missing'} method is refused with 405", rpc_err(a, 405, "sent by POST only") and
          q.get("rule") == "agent_gateway_method" and q.get("method") == me, f"{a} {q}")
for g in (GWN + "0", GWN[:-1], GWN.upper(), "", "projects/evil/locations/us-central1/agentGateways/egress-1"):
    a = h.ask(gateway=g)
    q, d = h.last()
    check(f"another gateway's request ({g[:30] or 'no name'}) is refused",
          rpc_err(a, 403, "another gateway than the policy's") and q.get("rule") == "agent_gateway_name" and
          "mcp_gateway" not in q, f"{a} {q}")
a = h.ask(deadline=int(time.time() * 1000) - 5)
q, d = h.last()
check("a request past the front's deadline is refused, undecided", rpc_err(a, 503, "could not decide in time") and
      q.get("rule") == "agent_gateway_deadline" and "decision" not in q, f"{a} {q}")
check("... one within it is decided", h.ask(deadline=int(time.time() * 1000) + 900) == LET)

# ---------------------------------------------------------------------------
print("== 3. the calls (D4, D7, D11, D12) ==")
for m_ in ("initialize", "tools/list"):
    check(f"{m_} is allowed by its rule", h.ask(rpc(method=m_)) == LET, h.last())
a = h.ask(rpc(method="notifications/initialized", rid=None))
q, d = h.last()
check("a notification is allowed, and recorded as one", a == LET and d.get("notification") is True and "rpc_id" not in d, f"{a} {d}")
a = h.ask(rpc(method="resources/list"))
q, d = h.last()
check("a method no rule names: a JSON-RPC error with the call's id, HTTP 403",
      rpc_err(a, 403, "VAREK refused resources/list: no mcp rule allows it", 7) and q.get("answer") == "refused" and
      q.get("status") == 403 and d.get("decision_final") == "DENY", f"{a} {q}")
a = h.ask(rpc("make_coffee", rid="a\"b\\\u00e9"))
q, d = h.last()
check("a tool no rule names: HTTP 200, the tool's error, the call's id (a string, with escapes) repeated",
      tool_err(a, "VAREK refused make_coffee: no mcp rule allows it", "a\"b\\\u00e9") and q.get("status") == 200 and
      f"(varek:{st.get('run')}:{q.get('decision')})" in json.dumps(a[1]), f"{a} {q}")
a = h.ask(rpc("delete_contact"))
check("... one a deny line names, its line given", tool_err(a, "the policy denies it (policy line 10)"), a)
a = h.ask(rpc("archive"))
q, d = h.last()
check("... one a defer line names: Agent Gateway can't wait",
      tool_err(a, "deferred by policy line 11, and Agent Gateway can't wait") and "can't wait" in d.get("defer_why", ""), f"{a} {d}")
check("an argument in the rule's set is allowed", h.ask(rpc("update_contact", {"region": "EU"})) == LET, h.last())
for ar in ({"region": "CN"}, {}, {"region": ["EU"]}, {"Region": "EU"}):
    a = h.ask(rpc("update_contact", ar))
    check(f"... {ar} is not", tool_err(a, "VAREK refused update_contact"), a)
D2 = {"auth": "docs-mcp.example.com", "path": "/v1/mcp"}
a = h.ask(rpc("search", {"q": "public secret-zebra"}), **D2)
q, d = h.last()
check("the second server's rule, its arguments recorded as a digest only",
      a == LET and d.get("args_hashed") is True and len(d.get("args_sha256", "")) == 64 and "secret-zebra" not in h.text(), f"{a} {d}")
a = h.ask(rpc("get_contact"), **D2)
check("... which one server allows the other does not", tool_err(a, "no mcp rule allows it"), a)
big = rpc("get_contact", {"x": "y" * 5000})
a = h.ask(big)
q, d = h.last()
check("a body over the rule's max_body is refused", tool_err(a, "its body is over max_body=4096 (policy line 8)") and
      q.get("rule") == "max_body" and d.get("decision_final") == "DENY", f"{a} {q}")
a = h.ask(over=True)
q, d = h.last()
check("a body over 1 MiB, which the front does not send, is refused with 413",
      rpc_err(a, 413, "a body over 1048576 bytes") and q.get("rule") == "max_body" and "body_sha256" not in d, f"{a} {q} {d}")
near = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"a":"' + b"z" * ((1 << 20) - 64) + b'"}}'
near = near[:-3 - (len(near) - (1 << 20))] + b'"}}' if len(near) > (1 << 20) else near
t0 = time.time()
a = h.ask(near)
check(f"one of {len(near)} bytes is read and decided", len(near) > (1 << 20) - 64 and a == LET and time.time() - t0 < 2, a)
a = h.ask(near + b" " * ((1 << 20) + 1 - len(near)))
check("... and one of a byte over gets no answer (the front never sends it)", a is None, a)
for lab, hd, why in (
        ("no Content-Type", "", "Content-Type is not application/json"),
        ("text/plain", "content-type: text/plain\r\n", "Content-Type is not application/json"),
        ("another charset", "content-type: application/json; charset=utf-16\r\n", "Content-Type is not application/json"),
        ("two Content-Types", CT + CT, "Content-Type is not application/json"),
        ("a compressed body", CT + "content-encoding: gzip\r\n", "has a Content-Encoding"),
        ("another Mcp-Method", CT + "mcp-method: tools/list\r\n", "Mcp-Method header does not match"),
        ("another Mcp-Name", CT + "mcp-name: get_other\r\n", "Mcp-Name header does not match")):
    a = h.ask(head=hd)
    q, d = h.last()
    check(f"headers: {lab} is refused", rpc_err(a, 403, why) and q.get("rule") == "mcp_header_mismatch" and
          "decision" in q and d.get("decision_final") == "DENY", f"{a} {q}")
TR = "0af7651916cd43dd8448eb211c80319c"
a = h.ask(head="Content-Type: application/json; charset=UTF-8\r\ncontent-encoding: identity\r\nMcp-Method: tools/call\r\n"
               f"mcp-name: get_contact\r\ntraceparent: 00-{TR}-b7ad6b7169203331-01\r\nmcp-session-id: sess-42\r\n"
               "mcp-protocol-version: 2025-06-18\r\n")
q, d = h.last()
check("... the ones that match are allowed; the trace, session and protocol version recorded",
      a == LET and q.get("trace_id") == TR and d.get("trace_id") == TR and q.get("mcp_session_id") == "sess-42" and
      d.get("protocol_version") == "2025-06-18", f"{a} {q} {d}")
for lab, bd in (("not JSON", b"hello"), ("empty", b""), ("a batch", json.dumps([rpc()]).encode()),
                ("a duplicate method", b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"get_x"}}'),
                ("not UTF-8", b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_\xff"}}'),
                ("two values", json.dumps(rpc()).encode() * 2), ("an object with no method", b'{"jsonrpc":"2.0","id":1}'),
                ("gzip", b"\x1f\x8b\x08\x00abc")):
    a = h.ask(bd)
    q, d = h.last()
    check(f"a body that is {lab} is refused, its id not repeated",
          rpc_err(a, 403, "VAREK refused the request: not one JSON-RPC call") and q.get("rule") == "mcp_unreadable", f"{a} {q}")
a = h.ask(rpc("get_\u00e9t\u00e9"))
q, d = h.last()
check("a tool name outside what a rule can name is refused, and shown safely", a is not None and tool_err(a, "VAREK refused get_"), f"{a} {q}")

# ---------------------------------------------------------------------------
print("== 4. the agent, from Google's signed header (D9) ==")
a = h.ask()
q, d = h.last()
tk = K.sign()
check("a header Google signed for this server names the agent, in both records",
      a == LET and q.get("agent") == WHO and d.get("agent") == WHO and "agent_unverified" not in q, f"{q} {d}")
now = int(time.time())
for lab, tok, why in (
        ("signed by another key", K.sign(key="rogue", kid="k1"), "signature"),
        ("for another server", K.sign("https://other.example.com/mcp"), "aud"),
        ("for another path", K.sign(f"https://{HOST}/mcp2"), "aud"),
        ("for the server with its port", K.sign(f"https://{HOST}:443/mcp"), "aud"),
        ("for http", K.sign(f"http://{HOST}/mcp"), "aud"),
        ("from another issuer", K.sign(iss="https://cloud.google.com/iap"), "issuer"),
        ("expired two minutes ago", K.sign(iat=now - 720, exp=now - 120), "expired"),
        ("from the future", K.sign(iat=now + 200, exp=now + 800), "future"),
        ("with no expiry", K.sign(drop=("exp",)), "exp"),
        ("with no agent", K.sign(drop=("iam_principal",)), "names no agent"),
        ("with an agent over 255 bytes", K.sign(iam_principal="p" * 256), "names no agent"),
        ("with an agent of odd bytes", K.sign(iam_principal="pri\u00e9"), "not printable"),
        ("saying RS256", K.sign(alg="RS256"), "ES256"), ("saying none", K.sign(alg="none"), "algorithm"),
        ("cut short", tk[:-20], ""), ("not a token", "hello", ""), ("with a space", tk + " x", "not a token"),
        ("with a NUL", tk[:30] + "\0" + tk[30:], "not a token"), ("missing", "", "sent no signed header")):
    a = h.ask(token=tok)
    q, d = h.last()
    w = q.get("agent_unverified", "")
    check(f"one {lab}: the call is decided all the same, the agent not verified",
          a == LET and "agent" not in q and w and why in w and d.get("agent_unverified") == w and
          (("agent_header_sha256" in q) == bool(tok)), f"{a} {q}")
check("... its digest recorded, never the header", h.ask(token=tk) == LET and
      h.last()[0].get("agent_header_sha256") == hashlib.sha256(tk.encode()).hexdigest() and
      tk not in h.text() and tk.split(".")[2] not in h.text())
check("... one 45 s past its expiry is taken (60 s of skew)",
      h.ask(token=K.sign(iat=now - 645, exp=int(time.time()) - 45)) == LET and h.last()[0].get("agent") == WHO, h.last()[0])
a = h.ask(rpc("make_coffee"), token="")
check("a refusal does not depend on it either", tool_err(a, "no mcp rule allows it"), a)
hits = K.hits
check("no check fetched the keys: once, at the start", hits == 1, hits)
K.published = ["k3"]
ms = []
for _ in range(5):
    t0 = time.time()
    a = h.ask(token=K.sign(key="k3"))
    ms.append((time.time() - t0) * 1000)
q, d = h.last()
check("a key not among them: not verified, and the call never waits for a fetch",
      a == LET and "agent_unverified" in q and max(ms) < 200, f"{a} {q} {ms}")
ws = h.helpers("warden-secrets")
check("warden-secrets is stopped (SIGSTOP)", len(ws) == 1, ws)
os.kill(ws[0], signal.SIGSTOP)
t0 = time.time()
a = h.ask()
t1 = time.time() - t0
q, d = h.last()
check("one that does not answer is waited for a quarter of a second, once", a == LET and 0.2 < t1 < 0.6 and
      "did not answer in time" in q.get("agent_unverified", ""), f"{t1} {q}")
t0 = time.time()
a = h.ask()
check("... the next request does not wait", a == LET and time.time() - t0 < 0.15 and
      "did not answer in time" in h.last()[0].get("agent_unverified", ""), f"{time.time() - t0}")
os.kill(ws[0], signal.SIGCONT)
time.sleep(0.5)
h.ask()
check("... and once it answers again, agents are named again", h.last()[0].get("agent") == WHO, h.last()[0])
os.kill(ws[0], signal.SIGKILL)
time.sleep(0.5)
a = [h.ask(), h.ask(rpc("make_coffee"))]
q, d = h.last()
check("with warden-secrets killed the Warden goes on deciding, its records saying the agent wasn't verified",
      a[0] == LET and tool_err(a[1], "no mcp rule allows it") and "warden-secrets" in q.get("agent_unverified", ""), f"{a} {q}")
hp = h.helpers("warden-hooks")
check("warden-hooks runs beside it", len(hp) == 1, hp)
if hp:
    os.kill(hp[0], signal.SIGKILL)
time.sleep(0.2)
a = h.ask()
check("... killed, it is started again and the call decided", a == LET, f"{a} {h.text()[-800:]}")
rc = h.stop()
r = h.recs()
reqs = [x_ for x_ in r if x_.get("event") == "agent_gateway_request"]
end = h.ev("run_end")
check("run_end counts the requests, one record each, numbered in order",
      end.get("agent_gateway_requests") == len(reqs) and [x_["agent_gateway_request"] for x_ in reqs] == list(range(1, len(reqs) + 1)),
      f"{end} {len(reqs)}")
seqs = [x_["decision"] for x_ in reqs if "decision" in x_]
decs = {x_["seq"]: x_ for x_ in r if x_.get("action") == "net.mcp"}
check("... each decided call's record before it, each named by one request",
      len(set(seqs)) == len(seqs) and set(seqs) == set(decs) and
      all(decs[x_["decision"]]["agent_gateway_request"] == x_["agent_gateway_request"] for x_ in reqs if "decision" in x_) and
      all((x_["answer"] == "allowed") == (decs[x_["decision"]]["decision_final"] == "ALLOW") for x_ in reqs if "decision" in x_))

au = subprocess.run([sys.executable, os.path.join(os.path.dirname(WARDEN), "tools", "varek_audit.py"), "--policy", M,
                     "--checker", os.path.join(os.path.dirname(WARDEN), "tools", "vdp_cert_check"), h.log],
                    capture_output=True, text=True, timeout=60)
check("varek audit, which does not know these streams until step 3, fails this one rather than pass it",
      au.returncode != 0 and "varek_audit: FAIL" in au.stdout + au.stderr, (au.stdout + au.stderr)[-600:])

# ---------------------------------------------------------------------------
print("== 5. grants, dry runs and hostile fronts (D7, D10, D11) ==")
K.published = ["k1", "k2"]
h = Hooks("grants", M)
run = h.ev("run_start").get("run")
a = h.ask(rpc("pay", {"amount": 5}))
ps = h.pending()
check("a step_up call is refused, its grant proposed, the answer saying who may approve it",
      tool_err(a, "it needs a grant from root (policy line 12), now proposed; ask again once it is approved") and len(ps) == 1,
      f"{a} {ps}")
al = next((x_ for p_ in ps for x_ in p_["proposal"].split("\n") if x_.startswith("allow ")), "")
until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 40))
o = h.apv(f"approve {ps[0]['id'] if ps else ''}\ngrant\nstep_up line 12\n{al}\nfor run={run}\ncount 1\nuntil {until}\n")
check("... approved", o.startswith("approved"), o)
a = h.ask(rpc("pay", {"amount": 5}))
q, d = h.last()
check("... asking again is allowed under the grant, its one use certified",
      a == LET and d.get("cert_grant") and d.get("cert_grant_use") == 1, f"{a} {d}")
check("... and the next refused", tool_err(h.ask(rpc("pay", {"amount": 5})), "it needs a grant"))

good = struct.pack("<6I16s328s", 0, 0, len(HOST), 4, len(CT), 0, b"POST", GWN.encode())
rest = HOST.encode() + b"/mcp" + CT.encode() + json.dumps(rpc()).encode()


def frame(meta, tail, flags=AGW, magic=MAGIC, ln=None):
    x_ = meta + tail
    return struct.pack("<IIQQ", magic, flags, len(x_) if ln is None else ln, 0) + x_


check("a message built by hand is decided (the shape below is sound)", h.raw(frame(good, rest)) == LET)
for lab, msg in (
        ("flags of another platform (Copilot Studio's)", frame(good, rest, flags=2)),
        ("... of Claude Enterprise's", frame(good, rest, flags=0)), ("... of ChatGPT's", frame(good, rest, flags=4)),
        ("... of Gemini Enterprise's", frame(good, rest, flags=8)), ("two platforms' flags", frame(good, rest, flags=18)),
        ("another magic", frame(good, rest, magic=0x314B4357)),
        ("a length short of the first part", frame(good[:100], b"")),
        ("lengths past the message's", frame(struct.pack("<6I16s328s", 0, 0, 500, 4000, 100, 0, b"POST", GWN.encode()), rest)),
        ("a header length over its limit", frame(struct.pack("<6I16s328s", 0, 0, 19, 4, 70000, 0, b"POST", GWN.encode()),
                                                 b"x" * 80000)),
        ("a header's length that overflows", frame(struct.pack("<6I16s328s", 0, 0xffffffff, 19, 4, 32, 0, b"POST", GWN.encode()), rest)),
        ("an unknown flag", frame(struct.pack("<6I16s328s", 2, 0, len(HOST), 4, len(CT), 0, b"POST", GWN.encode()), rest)),
        ("a name with no end", frame(struct.pack("<6I16s328s", 0, 0, len(HOST), 4, len(CT), 0, b"POST", b"p" * 328), rest)),
        ("a body with the over-limit flag", frame(struct.pack("<6I16s328s", 1, 0, len(HOST), 4, len(CT), 0, b"POST", GWN.encode()), rest)),
        ("a message cut short", frame(good, rest, ln=len(good) + len(rest) + 50)), ("nothing", b"")):
    a = h.raw(msg)
    check(f"{lab}: no answer, so no permission", a is None, a)
nr = len([1 for x_ in h.recs() if x_.get("event") == "agent_gateway_request"])
check("... and the Warden goes on deciding, with no record of any of them", h.ask() == LET and
      h.last()[0].get("agent_gateway_request") == nr + 1 == 5, f"{nr}")
h.stop()

GEM = pol("claude", "allow mcp https://platform.hooks.invalid/ tools/call web_search\n",
          hook="hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab\n", version="1.55")
log = os.path.join(OUT, "claude.jsonl")
hc = subprocess.Popen([WARDEN, GEM, "--decide-hooks", os.path.join(SD, "cl.sock")], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=open(log, "w"))
for _ in range(100):
    if "deciding Claude Enterprise's" in open(log).read():
        break
    time.sleep(0.05)
hx = Hooks.__new__(Hooks)
hx.sock = os.path.join(SD, "cl.sock")
a = hx.ask()
check("a Claude Enterprise Warden gives Agent Gateway's request no answer", a is None, a)
hc.send_signal(signal.SIGTERM)
hc.wait(15)

h = Hooks("dry", M, "--dry-run")
a = [h.ask(rpc("delete_all")), h.ask(b"nope"), h.ask(auth="other.example.com"), h.ask(method="GET"),
     h.ask(auth=HOST + ":8443"), h.ask(over=True), h.ask(rpc("pay"))]
qs = [r_ for r_ in h.recs() if r_.get("event") == "agent_gateway_request"]
ds = [r_ for r_ in h.recs() if r_.get("action") == "net.mcp"]
check("D10: a dry run lets every request on", all(x_ == LET for x_ in a) and h.ev("run_start").get("dry_run") is True, a)
check("... its records saying what would have been refused, and why",
      len(qs) == 7 and all(x_["answer"] == "allowed" and x_["dry_run"] is True and x_["status"] == 0 and x_.get("why") for x_ in qs) and
      [x_["rule"] for x_ in qs][1:6] == ["mcp_unreadable", "agent_gateway_server", "agent_gateway_method",
                                         "agent_gateway_address", "max_body"] and
      len(ds) == 4 and all(x_["decision_final"] == "DENY" and x_.get("enforced") is False for x_ in ds), f"{qs} {ds}")
a = h.ask(gateway=GWN + "x")
check("... but not another gateway's", rpc_err(a, 403, "another gateway than the policy's") and h.last()[0].get("answer") == "refused", a)
h.stop()

K.code = 503
t0 = time.time()
h = Hooks("nokeys", M)
a = h.ask()
q, d = h.last()
check("Google's keys out of reach at the start: the Warden starts and decides, and says why no agent is named",
      a == LET and "Google's keys are not here" in q.get("agent_unverified", ""), f"{a} {q} {h.text()[-800:]}")
h.stop()

subprocess.run(["rm", "-rf", SD])
print(f"v1600_agentgw: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
