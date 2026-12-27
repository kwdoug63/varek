#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_extproc.py — test_v1600.sh sections 6 to 9: varek-extproc between a
real Envoy and a real Warden (docs/security/v1.60-agent-gateway.md, step 2,
D14). Envoy stands in for Google's Agent Gateway, with its ext_proc filter in
FULL_DUPLEX_STREAMED mode. Its metadata, its header list and the hosts it asks
about are read from the two files `varek hooks check` wrote for Google Cloud.
An MCP server on localhost notes every request that reaches it.

  6. varek hooks check --platform agent-gateway
  7. the calls, through Envoy
  8. failing closed (D7)
  9. a dry run

    v1600_extproc.py WARDEN EXTPROC ENVOY WORKDIR   (as root; prints PASS / FAIL lines)
"""
import atexit
import concurrent.futures
import gzip
import hashlib
import http.client
import http.server
import json
import os
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1560_standins import tls_pair  # noqa: E402
from v1600_standins import GWN, HOST, S1, S2, WHO, Keys  # noqa: E402

WARDEN, EXTPROC, ENVOY, OUT = (os.path.abspath(x) for x in sys.argv[1:5])
TOOLS = os.path.join(os.path.dirname(WARDEN), "tools")
SD = tempfile.mkdtemp(prefix="v1600x.")
os.chmod(SD, 0o711)
NAME = "varek.example.internal"

n = 0
failed = False
LIVE = {}


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {str(why)[:1500]}" if why else ""))


def start(name, args):
    LIVE[name] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=open(os.path.join(OUT, name + ".log"), "a"), start_new_session=True)
    return LIVE[name]


def stop(name, sig=signal.SIGTERM):
    p = LIVE.pop(name, None)
    if p and p.poll() is None:
        p.send_signal(sig)
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(15)


atexit.register(lambda: [stop(x) for x in list(LIVE)])


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ended(p, s=10):
    """its exit status, or None: still running"""
    try:
        return p.wait(s)
    except subprocess.TimeoutExpired:
        return None


def until(f, s=10):
    end = time.time() + s
    while time.time() < end:
        if f():
            return True
        time.sleep(0.05)
    return False


def up(p):
    try:
        socket.create_connection(("127.0.0.1", p), 1).close()
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- the MCP server

class Mcp(http.server.BaseHTTPRequestHandler):
    """Notes each request, and answers by the tool's name"""
    protocol_version = "HTTP/1.1"
    got = []

    def log_message(self, *a):
        pass

    def body(self):
        if "chunked" not in (self.headers.get("transfer-encoding") or "").lower():
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        b = b""
        while True:
            k = int(self.rfile.readline().split(b";")[0], 16)
            if not k:
                while self.rfile.readline().strip():
                    pass
                return b
            b += self.rfile.read(k)
            self.rfile.readline()

    def do_POST(self):
        b = self.body()
        self.got.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                         "len": len(b), "sha": hashlib.sha256(b).hexdigest()})
        try:
            tool = json.loads(b)["params"]["name"]
        except (ValueError, KeyError, TypeError):
            tool = ""
        if tool == "get_stream":
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for i in range(4):
                e = b"data: %d\n\n" % i
                self.wfile.write(b"%x\r\n%s\r\n" % (len(e), e))
                self.wfile.flush()
                time.sleep(0.3)
            self.wfile.write(b"0\r\n\r\n")
            return
        out = BIG if tool == "get_big" else json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}).encode()
        self.send_response(500 if tool == "get_error" else 200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_DELETE = do_PUT = do_POST


BIG = b'{"jsonrpc":"2.0","id":7,"result":"' + os.urandom(1500000).hex().encode() + b'"}'
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mcp)
srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---------------------------------------------------------------- the pieces

K = Keys(os.path.join(OUT, "keys"))
CERT = os.path.join(OUT, "keys", "gw.pem")
tls_pair(os.path.join(OUT, "keys"), "gw")
P = {x: port() for x in ("tls", "plain", "front")}
WS = os.path.join(SD, "w.sock")
SECRET = os.path.join(SD, "secret")
OLD = os.path.join(SD, "secret.old")
POLICY = os.path.join(OUT, "policy.txt")
FILES = os.path.join(OUT, "google")
WLOG = os.path.join(OUT, "warden.log")
CERTF = os.path.join(OUT, "front.pem")                  # the service's certificate, which it writes
FLOG = os.path.join(OUT, "front.jsonl")

with open(POLICY, "w") as f:
    f.write(f"""require warden 1.60
hook agent-gateway gateway={GWN}
mcp gateway {S1}
mcp gateway {S2}
allow mcp {S1} initialize
allow mcp {S1} tools/list
allow mcp {S1} tools/call get_* max_body=1048576
allow mcp {S1} tools/call update_contact arg /region in ["EU","US"]
deny mcp {S1} tools/call delete_*
allow mcp {S2} tools/call search
""")


def new_secret(path=SECRET):
    s = secrets.token_hex(32)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        fh.write(s + "\n")
    return s


def varek(*args):
    return subprocess.run([sys.executable, os.path.join(TOOLS, "varek"), "hooks", *args], capture_output=True, text=True,
                          timeout=90, check=False, env={**os.environ, "NO_COLOR": "1", "VAREK_CONFIG": "/nonexistent"})


def hooks_check(*more, connect=None):
    return varek("check", "--platform", "agent-gateway", NAME, "--policy", POLICY, "--secret", SECRET, "--extproc", EXTPROC,
                 "--ca-file", CERTF, "--connect", connect or f"127.0.0.1:{P['front']}", *more)


def warden(*more):
    stop("warden")
    at = os.path.getsize(WLOG) if os.path.exists(WLOG) else 0
    start("warden", [WARDEN, POLICY, "--decide-hooks", WS, "--iap-keys", K.url, "--secrets-conf", K.conf, *more])

    def ready():
        with open(WLOG) as fh:
            fh.seek(at)
            return "deciding the calls of Agent Gateway" in fh.read()
    return until(ready)


def records(event="agent_gateway_request"):
    with open(WLOG) as fh:
        out = []
        for line in fh:
            try:
                x = json.loads(line)
            except ValueError:
                continue
            if isinstance(x, dict) and (x.get("event") == event or x.get("action") == event):
                out.append(x)
        return out


def front(*more):
    stop("extproc")
    start("extproc", [EXTPROC, "-listen", f"127.0.0.1:{P['front']}", "-secret", SECRET, "-previous-secret", OLD,
                      "-warden-socket", WS, "-log", FLOG, "-write-cert", CERTF, *more])
    return until(lambda: up(P["front"]))


def envoy_config():
    """Envoy as Agent Gateway, from the files made for Google Cloud"""
    with open(os.path.join(FILES, "varek-extension.yaml")) as fh:
        ext = yaml.safe_load(fh)
    with open(os.path.join(FILES, "varek-policy.yaml")) as fh:
        pol = yaml.safe_load(fh)
    t = "type.googleapis.com/envoy.extensions."
    fl = t + "filters.http."
    ns = f"com.google.authz_extension.projects/acme-prod/locations/us-central1/authzExtensions/{ext['name']}"
    off = {"envoy.filters.http.ext_proc": {"@type": fl + "ext_proc.v3.ExtProcPerRoute", "disabled": True}}

    def cluster(name, p, tls=False):
        c = {"name": name, "type": "STATIC", "connect_timeout": "2s", "load_assignment": {"cluster_name": name, "endpoints": [
            {"lb_endpoints": [{"endpoint": {"address": {"socket_address": {"address": "127.0.0.1", "port_value": p}}}}]}]}}
        if tls:         # like Google's gateway, it doesn't check the certificate
            c["transport_socket"] = {"name": "tls", "typed_config": {
                "@type": t + "transport_sockets.tls.v3.UpstreamTlsContext", "sni": ext["service"]}}
            c["typed_extension_protocol_options"] = {"envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
                "@type": t + "upstreams.http.v3.HttpProtocolOptions",
                "explicit_http_config": {"http2_protocol_options": {}}}}
        return c

    to = {"cluster": "mcp", "timeout": "60s"}
    routes = [{"match": {"prefix": "/", "headers": [{"name": ":authority", "string_match": {
        "prefix": h["prefix"], "ignore_case": h["ignoreCase"]}}]}, "route": to}
        for h in pol["httpRules"][0]["to"]["operations"][0]["hosts"]]
    routes.append({"match": {"prefix": "/"}, "route": to, "typed_per_filter_config": off})
    proc = {"@type": fl + "ext_proc.v3.ExternalProcessor", "message_timeout": ext["timeout"],
            "failure_mode_allow": ext["failOpen"], "grpc_service": {"envoy_grpc": {"cluster_name": "front"}, "timeout": "60s"},
            "metadata_options": {"forwarding_namespaces": {"untyped": [ns]}},
            "forward_rules": {"allowed_headers": {"patterns": [{"exact": h} for h in ext["forwardHeaders"]]}},
            "processing_mode": {"request_header_mode": "SEND", "response_header_mode": "SEND",
                                "request_body_mode": "FULL_DUPLEX_STREAMED", "response_body_mode": "FULL_DUPLEX_STREAMED",
                                "request_trailer_mode": "SEND", "response_trailer_mode": "SEND"}}
    hcm = {"@type": t + "filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "in",
           "use_remote_address": True, "http_protocol_options": {"enable_trailers": True},
           "route_config": {"virtual_hosts": [{"name": "all", "domains": ["*"], "routes": routes}]},
           "http_filters": [
               {"name": "envoy.filters.http.set_metadata", "typed_config": {"@type": fl + "set_metadata.v3.Config", "metadata": [
                   {"metadata_namespace": ns, "value": ext["metadata"]}]}},
               {"name": "envoy.filters.http.ext_proc", "typed_config": proc},
               {"name": "envoy.filters.http.router", "typed_config": {"@type": fl + "router.v3.Router"}}]}

    def listener(name):
        ch = {"filters": [{"name": "hcm", "typed_config": hcm}]}
        if name == "tls":
            ch["transport_socket"] = {"name": "tls", "typed_config": {
                "@type": t + "transport_sockets.tls.v3.DownstreamTlsContext", "common_tls_context": {"tls_certificates": [
                    {"certificate_chain": {"filename": CERT}, "private_key": {"filename": CERT}}]}}}
        return {"name": name, "address": {"socket_address": {"address": "127.0.0.1", "port_value": P[name]}},
                "filter_chains": [ch]}
    return {"static_resources": {"listeners": [listener("tls"), listener("plain")],
                                 "clusters": [cluster("mcp", srv.server_port), cluster("front", P["front"], True)]}}


def envoy():
    stop("envoy")
    c = os.path.join(OUT, "envoy.json")
    with open(os.open(c, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(envoy_config(), fh)
    start("envoy", [ENVOY, "-c", c, "--use-dynamic-base-id", "--concurrency", "2", "-l", "warning"])
    return until(lambda: up(P["tls"]) and up(P["plain"]), 30)


CTX = ssl.create_default_context(cafile=os.path.join(OUT, "keys", "ca.pem"))
CTX.minimum_version = ssl.TLSVersion.TLSv1_2


def rpc(tool="get_contact", args=None, method="tools/call", rid=7):
    return json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": {
        "name": tool, "arguments": args or {}} if method == "tools/call" else {}}).encode()


class R:
    """one call as an agent makes it: status, the body, how many requests the server got"""

    def __init__(self, body=None, host=HOST, path="/mcp", method="POST", plain=False, headers=None, token=True, chunks=None):
        body = rpc() if body is None else body
        c = (http.client.HTTPConnection("127.0.0.1", P["plain"], timeout=30) if plain else
             http.client.HTTPSConnection("127.0.0.1", P["tls"], timeout=30, context=CTX))
        h = {"Host": host, "Content-Type": "application/json", "Authorization": "Bearer the-agents-own", **(headers or {})}
        if token is True:
            h["x-goog-iap-egress-jwt-assertion"] = K.sign(f"https://{host.split(':')[0].lower()}{path}")
        before = len(Mcp.got)
        t = time.time()
        try:
            c.request(method, path, body=iter(chunks) if chunks else body, headers=h, encode_chunked=bool(chunks))
            r = c.getresponse()
            self.status = r.status
            self.headers = dict(r.getheaders())
            self.parts = []
            while True:
                b = r.read1(65536)
                if not b:
                    break
                self.parts.append((time.time() - t, b))
            self.body = b"".join(b for _, b in self.parts)
        except (OSError, http.client.HTTPException) as e:
            self.status, self.body, self.parts, self.headers = 0, str(e).encode(), [], {}
        finally:
            c.close()
        self.ms = (time.time() - t) * 1000
        self.reached = len(Mcp.got) - before

    def refused(self, status, words, tool=False):
        try:
            j = json.loads(self.body)
            text = j["result"]["content"][0]["text"] if tool else j["error"]["message"]
            return (self.status == status and self.reached == 0 and words in text and "(varek:" in text and
                    (not tool or (j["result"]["isError"] is True and j["id"] == 7)) and
                    self.headers.get("content-type") == "application/json")
        except (ValueError, KeyError, TypeError, IndexError):
            return False

    def allowed(self):
        return self.status == 200 and self.reached == 1

    def failed(self):
        """the gateway's own error, and nothing at the server"""
        return self.status == 500 and self.reached == 0 and b"varek" not in self.body.lower()

    def __repr__(self):
        return f"status {self.status}, {self.reached} at the server, {self.body[:300]!r}"


# ---------------------------------------------------------------------------
print("== 6. varek hooks check --platform agent-gateway ==")
SEC = new_secret()
r = hooks_check()
check("before the service has written its certificate, the check asks for it", r.returncode == 2 and "-write-cert" in r.stderr, r.stdout + r.stderr)
OTHER = os.path.join(OUT, "keys", "gw.pem")
with open(OTHER) as f, open(CERTF, "w") as g:          # any certificate, for the checks that reach no service
    g.write(f.read())
r = hooks_check("--out", FILES, connect="127.0.0.1:1")
check("it writes both files for Google Cloud, and fails while no service answers", r.returncode == 1 and
      sorted(os.listdir(FILES)) == ["varek-extension.yaml", "varek-policy.yaml"] and "FAIL  the service answers" in r.stdout,
      r.stdout + r.stderr)
with open(os.path.join(FILES, "varek-extension.yaml")) as f:
    X = yaml.safe_load(f)
with open(os.path.join(FILES, "varek-policy.yaml")) as f:
    Y = yaml.safe_load(f)
check("the extension fails closed, in 2 s, with the secret and the gateway's name (D6, D7)", X["failOpen"] is False and
      X["timeout"] == "2s" and X["metadata"] == {"varek_gateway": GWN, "varek_secret": SEC} and X["service"] == NAME, X)
check("... asks for the headers VAREK reads, and for no token (D9)", {":authority", ":path", ":method", ":scheme"} <=
      set(X["forwardHeaders"]) and not {"authorization", "cookie"} & {h.lower() for h in X["forwardHeaders"]}, X)
check("the policy sends every host that starts with a server's name, and names no path (D5)", Y["httpRules"] == [
    {"to": {"operations": [{"hosts": [{"prefix": HOST, "ignoreCase": True}, {"prefix": "docs-mcp.example.com", "ignoreCase": True}]}]}}] and
      Y["policyProfile"] == "CONTENT_AUTHZ" and Y["action"] == "CUSTOM" and Y["target"] == {"resources": [GWN]} and
      Y["customProvider"]["authzExtension"]["resources"] == ["projects/acme-prod/locations/us-central1/authzExtensions/varek"], Y)
check("no one else can read them, and the secret is not in what is printed", all(
    os.stat(os.path.join(FILES, x)).st_mode & 0o777 == 0o600 for x in os.listdir(FILES)) and SEC not in r.stdout + r.stderr)


def many(k, name):
    p = os.path.join(OUT, name + ".txt")
    with open(p, "w") as fh:
        fh.write(f"require warden 1.60\nhook agent-gateway gateway={GWN}\n" +
                 "".join(f"mcp gateway https://s{i}.example.com/{x}\n" for i in range(k) for x in ("a", "b")[:1 + (i == 0)]) +
                 "allow mcp https://s0.example.com/a tools/list\n")
    return varek("check", "--platform", "agent-gateway", NAME, "--policy", p, "--secret", SECRET, "--extproc", EXTPROC,
                 "--ca-file", CERTF, "--connect", "127.0.0.1:1", "--out", os.path.join(OUT, name))


r = many(15, "many")
hs = []
for x in sorted(os.listdir(os.path.join(OUT, "many"))):
    if "policy" in x:
        with open(os.path.join(OUT, "many", x)) as f:
            hs.append([h["prefix"] for h in yaml.safe_load(f)["httpRules"][0]["to"]["operations"][0]["hosts"]])
check("15 hosts take two policies, since one of Google's takes 10, and each host is in one", sorted(map(len, hs)) == [5, 10] and
      len({h for x in hs for h in x}) == 15, hs)
for lab, args, words in (
        ("a URL in place of the service's name", ["check", "--platform", "agent-gateway", "https://" + NAME, "--policy", POLICY, "--secret", SECRET], "DNS name"),
        ("no --policy", ["check", "--platform", "agent-gateway", NAME, "--secret", SECRET], "--policy"),
        ("another platform's option", ["check", "--platform", "agent-gateway", NAME, "--policy", POLICY, "--secret", SECRET, "--issuer", "https://x"], "--issuer"),
        ("--out with another platform", ["check", "--platform", "copilot", "https://x.example.com", "--out", OUT], "--out"),
        ("serve, which names varek-extproc", ["serve", "--platform", "agent-gateway", "--warden-socket", WS], "varek-extproc")):
    r = varek(*args)
    check(f"refused: {lab}", r.returncode == 2 and words in r.stderr, r.stderr)
os.chmod(SECRET, 0o640)
r = hooks_check()
p1 = subprocess.run([EXTPROC, "-secret", SECRET, "-warden-socket", WS, "-listen", "127.0.0.1:0"], capture_output=True, text=True,
                    timeout=20, check=False)
os.chmod(SECRET, 0o600)
check("a secret others can read is refused, by the check and by the service", r.returncode == 2 and "others can read it" in r.stderr and
      p1.returncode == 2 and "others can read it" in p1.stderr, r.stderr + p1.stderr)

check("the Warden, the service and Envoy start", warden() and front() and envoy())
r = hooks_check()
check("with both running, the check passes: a stranger, another gateway and an unknown server are each refused",
      r.returncode == 0 and r.stdout.count("PASS  ") == 4 and "Identity-Aware Proxy" in r.stdout and SEC not in r.stdout, r.stdout + r.stderr)
r = hooks_check("--ca-file", OTHER)
check("... of what shows another certificate it fails, and the secret isn't sent", r.returncode == 1 and
      "it wasn't sent the secret" in r.stdout and "PASS  " not in r.stdout, r.stdout + r.stderr)
if os.geteuid() == 0:
    os.chown(SECRET, 65534, 65534)
    r = hooks_check()
    p1 = subprocess.run([EXTPROC, "-secret", SECRET, "-warden-socket", WS, "-listen", "127.0.0.1:0"], capture_output=True, text=True,
                        timeout=20, check=False)
    os.chown(SECRET, 0, 0)
    check("root checks with the secret of the service's user; the service takes only its own", r.returncode == 0 and
          p1.returncode == 2 and "not by this user" in p1.stderr, r.stdout + r.stderr + p1.stderr)
new_secret(os.path.join(SD, "wrong"))
r = varek("check", "--platform", "agent-gateway", NAME, "--policy", POLICY, "--secret", os.path.join(SD, "wrong"), "--extproc", EXTPROC,
          "--ca-file", CERTF, "--connect", f"127.0.0.1:{P['front']}")
check("... with another secret it fails, and says so", r.returncode == 1 and "another secret than the service's" in r.stdout, r.stdout)

# ---------------------------------------------------------------------------
print("\n== 7. the calls, through Envoy (D4, D8, D10, D11) ==")
r = R()
g = Mcp.got[-1] if Mcp.got else {}
q = records()[-1]
check("an allowed call reaches the server as it was sent, and its answer the agent", r.allowed() and
      json.loads(r.body)["result"] == {"ok": True} and g["sha"] == hashlib.sha256(rpc()).hexdigest(), r)
check("... with the agent's own sign-in to the server, which VAREK never saw", g["headers"].get("authorization") == "Bearer the-agents-own")
check("... its record naming the agent from Google's signed header, and the call allowed", q["answer"] == "allowed" and
      q.get("agent") == WHO and q["mcp_gateway"] == f"https://{HOST}:443/mcp", q)
for lab, kw in (("in capitals", {"host": HOST.upper()}), ("with :443", {"host": HOST + ":443"}), ("with :0443", {"host": HOST + ":0443"})):
    check(f"the server's name {lab} is the same server", R(**kw).allowed())
r = R(rpc("get_x", {"fill": "x" * 900000}))
check("a call of 900 KB reaches the server whole", r.allowed() and Mcp.got[-1]["len"] > 900000 and
      Mcp.got[-1]["sha"] == hashlib.sha256(rpc("get_x", {"fill": "x" * 900000})).hexdigest(), r)
b = rpc("get_x", {"fill": "y" * 200000})
r = R(chunks=[b[:10], b[10:150000], b[150000:]])
check("... one sent in pieces too", r.allowed() and Mcp.got[-1]["sha"] == hashlib.sha256(b).hexdigest(), r)
r = R(rpc("get_big"))
check("an answer of 3 MB comes back unchanged", r.allowed() and r.body == BIG, f"{r.status} {len(r.body)}")
r = R(rpc("get_stream"))
at = [t for t, b in r.parts if b.startswith(b"data")]
check("a stream's events come back one by one, not collected", r.allowed() and len(at) == 4 and at[3] - at[0] > 0.7, at)
r = R(rpc("get_error"))
check("the server's own error comes back as it is", r.status == 500 and r.reached == 1 and json.loads(r.body)["id"] == 7, r)

r = R(rpc("delete_all"))
check("a refused tools/call never reaches the server, and the agent gets the tool's error with status 200",
      r.refused(200, "the policy denies it", tool=True), r)
check("... an argument outside the rule's", R(rpc("update_contact", {"region": "CN"})).refused(200, "VAREK refused update_contact", tool=True))
check("... and one inside it is allowed", R(rpc("update_contact", {"region": "EU"})).allowed())
check("another method is refused with status 403", R(rpc(method="resources/list")).refused(403, "no mcp rule allows it"))
check("GET is refused with 405", R(b"", method="GET").refused(405, "POST only"))
check("another path of the server is refused with 404", R(path="/other").refused(404, "names no MCP server"))
check("... and a query", R(path="/mcp?a=1").refused(404, "query"))
check("a longer name that starts like the server's comes to VAREK and is refused", R(host=HOST + ".evil.example").refused(404, "names no MCP server"))
check("another port of the server is refused", R(host=HOST + ":8443").refused(404, "port is not 443"))
r = R(rpc("get_x", {"fill": "x" * (1 << 20)}))
check("a call over 1 MiB is refused with 413", r.refused(413, "over 1048576 bytes"), r)
check("a compressed body is refused", R(gzip.compress(rpc()), headers={"Content-Encoding": "gzip"}).refused(403, "Content-Encoding"))
check("a JSON-RPC batch is refused", R(b"[" + rpc() + b"," + rpc("delete_all") + b"]").refused(403, "not one JSON-RPC call"))
check("a header that names another tool than the body is refused", R(headers={"Mcp-Name": "get_other"}).refused(403, "Mcp-Name"))
r = R(plain=True)
q = records()[-1]
check("a call without TLS is refused: the service sees the scheme", r.refused(403, "not sent over TLS") and
      q["rule"] == "agent_gateway_scheme", f"{r} {q}")
r = R(plain=True, headers={"X-Forwarded-Proto": "https"})
check("... whatever the agent writes in X-Forwarded-Proto", r.refused(403, "not sent over TLS"), r)
r = R(host="other.example.com", token=False)
check("a host the policy doesn't name is not sent to VAREK at all: why IAP has to guard the gateway (D5)", r.allowed(), r)


def raw(data, plain=False):
    s = socket.create_connection(("127.0.0.1", P["plain" if plain else "tls"]), 20)
    if not plain:
        c = ssl.create_default_context(cafile=os.path.join(OUT, "keys", "ca.pem"))
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        s = c.wrap_socket(s, server_hostname="localhost")
    s.sendall(data)
    return s


def status_of(s):
    """the status line's code (0: the connection closed with none)"""
    d = b""
    try:
        while b"\r\n" not in d:
            b = s.recv(4096)
            if not b:
                break
            d += b
    except OSError:
        pass
    s.close()
    return int(d.split(b" ")[1]) if d.startswith(b"HTTP/") else 0


HEAD = f"POST /mcp HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".encode()


def piece(b):
    return b"%x\r\n%s\r\n" % (len(b), b)


k = len(Mcp.got)
st = status_of(raw(HEAD + piece(rpc()) + b"0\r\nx-more: 1\r\n\r\n"))
check("a call with trailers is refused", st == 403 and len(Mcp.got) == k and records()[-1]["rule"] == "agent_gateway_trailers",
      f"{st} {records()[-1]}")

k, before = len(Mcp.got), len(records())
with concurrent.futures.ThreadPoolExecutor(16) as ex:
    rs = list(ex.map(lambda i: (i, R(rpc("get_x" if i % 2 else "delete_x", rid=7), token=False)), range(200)))
bad = [(i, x) for i, x in rs if (x.status != 200 if i % 2 else b"isError" not in x.body)]
check("200 calls, 16 at a time: 100 reach the server, 100 are refused, each with its record", not bad and len(Mcp.got) - k == 100 and
      len(records()) - before == 200, f"{bad[:3]} {len(Mcp.got) - k} {len(records()) - before}")
ms = sorted(x.ms for _, x in rs)
one = sorted(R(token=False).ms for _ in range(20))
off = sorted(R(host="other.example.com", token=False).ms for _ in range(20))
print(f"  INFO   a call's time, median: {one[10]:.1f} ms with VAREK, {off[10]:.1f} ms without; 16 at a time {ms[100]:.1f} ms")
with open(FLOG) as f:
    log = f.read()
check("the service's log holds no secret, token, host or argument", all(x not in log for x in (
    SEC, "the-agents-own", "eyJ", "example.com", "contact")) and '"answer":"allowed"' in log and '"answer":"refused"' in log)

# ---------------------------------------------------------------------------
print("\n== 8. failing closed (D7) ==")


def held():
    """a call whose body is half sent, so that the service holds it"""
    b = rpc()
    s = raw(HEAD + piece(b[:20]))
    time.sleep(0.3)
    return s, piece(b[20:]) + b"0\r\n\r\n"


W, k = LIVE["warden"], len(Mcp.got)
W.send_signal(signal.SIGSTOP)
r = R()
W.send_signal(signal.SIGCONT)
check("a Warden that doesn't answer: an error within the service's own 1,000 ms, nothing at the server", r.failed() and
      900 < r.ms < 1900, f"{r} {r.ms:.0f} ms")
check("... and the late decision is a refusal in the record", until(lambda: records()[-1]["rule"] == "agent_gateway_deadline"), records()[-1])
check("... and the next call is decided", R().allowed())
stop("warden", signal.SIGKILL)
check("a Warden that was killed: an error, nothing at the server", R().failed())
check("... one started again is asked", warden() and R().allowed())
s, rest = held()
F = LIVE["extproc"]
F.kill()
F.wait()
st = status_of(s)
check("the service killed while it holds a call: an error, nothing at the server", st == 500 and len(Mcp.got) == k + 2, f"{st} {len(Mcp.got) - k}")
check("no service: an error, nothing at the server", R().failed())
check("... one started again is asked", front() and until(lambda: R().allowed()))
k = len(Mcp.got)
s, rest = held()
F = LIVE["extproc"]
F.send_signal(signal.SIGTERM)
time.sleep(0.3)
s.sendall(rest)
st = status_of(s)
check("the service told to stop while it holds a call: the call is still decided", st == 200 and len(Mcp.got) == k + 1, st)
check("... and then it ends", ended(F) == 0)
front()
until(lambda: R().allowed())
k = len(Mcp.got)
s, rest = held()
F = LIVE["extproc"]
F.send_signal(signal.SIGTERM)
t = time.time()
st = status_of(s)
check("... one that is never whole ends in an error, not a clean close", st == 500 and len(Mcp.got) == k and time.time() - t < 8, st)
ended(F)
front()
until(lambda: R().allowed())
k = len(Mcp.got)
s, rest = held()
s.close()
time.sleep(0.3)
check("an agent that hangs up before its call is whole: nothing at the server", len(Mcp.got) == k)

# D6: the secret, changed as the guide will say: the old one kept beside the new until Google Cloud has the new file
os.rename(SECRET, OLD)
SEC2 = new_secret()
LIVE["extproc"].send_signal(signal.SIGHUP)
with open(FLOG) as f:
    check("a rotation: after SIGHUP the old secret still counts", until(lambda: '"event":"reloaded"' in open(FLOG).read()) and R().allowed())
os.unlink(OLD)
LIVE["extproc"].send_signal(signal.SIGHUP)
check("... and without its file no more: an error, nothing at the server", until(lambda: R().status == 500) and R().failed())
check("... nor is it logged who called more than once a second", until(lambda: '"event":"not_the_gateway"' in open(FLOG).read()))
r = hooks_check("--out", FILES)
check("... with the new file, calls are decided again", r.returncode == 0 and envoy() and R().allowed(), r.stdout)

x = os.path.join(FILES, "varek-extension.yaml")
with open(x) as f:
    good = f.read()
with open(x, "w") as f:
    f.write(good.replace("egress-1", "egress-2"))
envoy()
r = R()
check("another gateway's name in the metadata: refused with 403", r.refused(403, "another gateway than the policy's"), r)
with open(x, "w") as f:
    f.write(good.replace('- ":authority"\n', ""))
envoy()
check("an extension that doesn't forward :authority: an error, nothing at the server", R().failed())
with open(x, "w") as f:
    f.write(good.replace('- ":scheme"\n', ""))
envoy()
r = R()
check("... that doesn't forward :scheme: refused, since VAREK can't tell a call with TLS from one without", r.refused(403, "not sent over TLS"), r)
with open(x, "w") as f:
    f.write(good)
envoy()

# ---------------------------------------------------------------------------
print("\n== 9. a dry run ==")
check("the Warden starts again with --dry-run", warden("--dry-run"))
b = rpc("delete_x", {"fill": "x" * (3 << 20)})
r = [R(rpc("delete_all")), R(path="/other"), R(plain=True), R(b)]
check("every call goes on, whole, one of 3 MB too", all(x.allowed() for x in r) and
      Mcp.got[-1]["sha"] == hashlib.sha256(b).hexdigest(), r)
q = records()[-4:]
check("... each with what VAREK would have done", [x["rule"] for x in q][1:] == ["agent_gateway_server", "agent_gateway_scheme", "max_body"] and
      all(x["dry_run"] and x["answer"] == "allowed" and x.get("why") for x in q), q)
r = hooks_check()
check("the check says that the Warden is in a dry run", r.returncode == 0 and "in a dry run" in r.stdout, r.stdout)

for x in list(LIVE):
    stop(x)
subprocess.run(["rm", "-rf", SD], check=False)
print(f"v1600_extproc: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
