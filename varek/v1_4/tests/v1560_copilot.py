#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1560_copilot.py — test_v1560.sh sections 2 to 4: `warden POLICY
--decide-hooks SOCKET` with a `hook copilot` policy
(docs/security/v1.56-copilot-studio.md, step 2), driven as step 3's front
will drive it: struct wh_front_req with flags WH_F_CP_VALIDATE or
WH_F_CP_ANALYZE (warden_hooks.h), then struct wh_cp_meta, the bearer token
and the body, on the Warden's socket; its answer a 4-byte little-endian
length, then "STATUS JSON".

A stand-in Entra serves the tenant's keys over HTTPS on localhost (a CA of
its own, in warden-secrets' oidc_ca); tokens are signed here with the
cryptography package, apart from the C verifier in warden-secrets.

  2. the start and the token (D1, D2)
  3. requests (D3 to D7): the mapping, arguments, scope, answers, the
     deadline, plannerContext, the parser
  4. grants and records (D6, D9, D10)

    v1560_copilot.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
"""
import base64
import datetime
import hashlib
import http.server
import ipaddress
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
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HELPER = os.path.join(os.path.dirname(WARDEN), "warden-hooks")
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
T2 = "ffffffff-ffff-ffff-ffff-ffffffffffff"
AP = "5d1a4c2e-0f3b-4e6a-8c9d-abcdefabcdef"
AP2 = "11111111-2222-3333-4444-555555555555"
AU = "https://varek.example.org/copilot"
MAGIC = 0x314B4857
VALIDATE, ANALYZE = 1, 2
REF_RE = re.compile(r"^varek:[A-Za-z0-9._:/-]{1,60}$")
PB = "https://prebuilt.copilot.invalid/"
CN = "https://connector.copilot.invalid/"
FL = "https://flow.copilot.invalid/"
SD = tempfile.mkdtemp(prefix="v1560s.")
os.chmod(SD, 0o711)
PC_SECRET = "planner-secret-7f3a: the user's own words"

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
# the stand-in Entra: the tenant's keys, over HTTPS with a CA of its own
def cert(cn, key, issuer, issuer_key, ca, san=None):
    t = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - datetime.timedelta(minutes=5)).not_valid_after(t + datetime.timedelta(days=1))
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


PEM = serialization.Encoding.PEM
ED = os.path.join(OUT, "entra")
os.makedirs(ED, exist_ok=True)
ck = ec.generate_private_key(ec.SECP256R1())
cn_ = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v1560 test CA")])
with open(os.path.join(ED, "ca.pem"), "wb") as f:
    f.write(cert("v1560 test CA", ck, cn_, ck, True).public_bytes(PEM))
sk = ec.generate_private_key(ec.SECP256R1())
leaf = cert("localhost", sk, cn_, ck, False,
            san=[x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
with open(os.path.join(ED, "tls.pem"), "wb") as f:
    f.write(leaf.public_bytes(PEM) + sk.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
KEYS = {k: rsa.generate_private_key(public_exponent=65537, key_size=2048) for k in ("k1", "k2", "rogue")}


def rjwk(kid, key):
    nums = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "kid": kid, "n": b64(nums.n.to_bytes(256, "big")),
            "e": b64(nums.e.to_bytes(3, "big"))}


JWKS = {"keys": [rjwk("k1", KEYS["k1"]), rjwk("k2", KEYS["k2"])]}
HITS = []


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        HITS.append(self.path)
        if self.path == f"/entra/{T}/discovery/v2.0/keys":
            body = json.dumps(JWKS).encode()
            self.send_response(200)
        else:
            body = b"{}"
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(os.path.join(ED, "tls.pem"))
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT = srv.server_port
AUTH = f"https://localhost:{PORT}/entra"
STS = f"https://localhost:{PORT}/sts"
CONF = os.path.join(ED, "conf")
with open(CONF, "w") as f:
    f.write(f"oidc_ca = {ED}/ca.pem\n")
os.chmod(CONF, 0o600)
ENTRA = ["--entra-authority", AUTH, "--entra-sts", STS, "--secrets-conf", CONF]


def mint(v=2, kid="k1", key="k1", alg="RS256", drop=(), **kw):
    now = int(time.time())
    c = {"aud": AU, "tid": T, "oid": "oid-ana", "sub": "sub-ana", "iat": now - 5, "nbf": now - 5,
         "exp": now + 3600, "uti": "uti-" + os.urandom(6).hex()}
    if v == 2:
        c.update({"iss": f"{AUTH}/{T}/v2.0", "azp": AP, "ver": "2.0"})
    else:
        c.update({"iss": f"{STS}/{T}/", "appid": AP, "ver": "1.0"})
    c.update(kw)
    for d in drop:
        c.pop(d, None)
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
    return si.decode() + "." + b64(KEYS[key].sign(si, padding.PKCS1v15(), hashes.SHA256()))


# ---------------------------------------------------------------------------
def pol(name, body, hook=None, version="1.56"):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden {version}\n" + (hook if hook is not None else
                                                 f"hook copilot tenant={T} app={AP} audience={AU}\n") + body)
    return path


def req(tid="id1", ttype="PrebuiltToolDefinition", name="Search the web", inp=None, tenant=T, env="env-a",
        agent="agent-a", pc=True, **kw):
    b = {"toolDefinition": {"id": tid, "type": ttype, "name": name},
         "inputValues": {} if inp is None else inp,
         "conversationMetadata": {
             "agent": {"id": agent, "tenantId": tenant, "environmentId": env, "version": "3",
                       "isPublished": True},
             "user": {"id": "user-ana", "tenantId": tenant},
             "trigger": {"id": "trig-1", "schemaName": "cr123_agent.topic.Start"},
             "conversationId": "conv-1", "planId": "plan-1", "planStepId": "step-1",
             "parentAgentComponentId": "comp-1"}}
    if pc:
        b["plannerContext"] = {"userMessage": PC_SECRET, "thought": "use the tool",
                               "chatHistory": [{"role": "user", "content": PC_SECRET}]}
    for k, v in kw.items():
        if v is None:
            b.pop(k, None)
        else:
            b[k] = v
    return b


class Hooks:
    """One Warden deciding Copilot Studio's requests, its stream in OUT/NAME.jsonl"""

    def __init__(self, name, policy, *args, entra=True):
        self.name = name
        self.sock = os.path.join(SD, name + ".sock")
        self.log = os.path.join(OUT, name + ".jsonl")
        self.policy = policy
        self.args = (ENTRA if entra else []) + list(args)
        self.p = None
        self.start()

    def start(self):
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        self.p = subprocess.Popen([WARDEN, self.policy, "--decide-hooks", self.sock, *self.args],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(self.log, "w"))
        for _ in range(200):
            if self.ready():
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def ready(self):
        try:
            with open(self.log) as f:
                return "deciding Copilot Studio's tool calls" in f.read()
        except OSError:
            return False

    def ask(self, body, kind=ANALYZE, token=None, raw=False, deadline=0, corr="corr-1", api="2025-05-01",
            flags=None, magic=MAGIC, timeout=15):
        b = body if raw else json.dumps(body).encode()
        tk = (mint() if token is None else token).encode()
        meta = struct.pack("<II72s40s", len(tk), 0, corr.encode(), api.encode())
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        try:
            s.connect(self.sock)
            s.sendall(struct.pack("<IIQQ", magic, kind if flags is None else flags, len(meta) + len(tk) + len(b),
                                  deadline) + meta + tk + b)
            h = b""
            while len(h) < 4:
                c = s.recv(4 - len(h))
                if not c:
                    return None
                h += c
            m = struct.unpack("<I", h)[0]
            d = b""
            while len(d) < m:
                c = s.recv(m - len(d))
                if not c:
                    return None
                d += c
            st, _, js = d.decode().partition(" ")
            return int(st), json.loads(js)
        except (OSError, ValueError):
            return None
        finally:
            s.close()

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

    def calls(self):
        return [r for r in self.recs() if r.get("action") == "net.mcp"]

    def frames(self):
        return [r for r in self.recs() if r.get("event") == "hook_frame"]

    def run(self):
        return next(r["run"] for r in self.recs() if r.get("event") == "run_start")

    def apv(self, text):
        m = re.search(r"/run/varek-approve/[0-9a-f]+\.sock", self.text())
        if not m:
            return ""
        s = socket.socket(socket.AF_UNIX)
        s.connect(m.group(0))
        s.sendall(text.encode())
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            b = s.recv(65536)
            if not b:
                break
            out += b
        s.close()
        return out.decode()

    def pending(self):
        return [json.loads(x) for x in self.apv("pending").splitlines() if x.startswith("{") and '"id"' in x]


def refused(label, policy, words, *args):
    p = subprocess.run([WARDEN, policy, *args], capture_output=True, text=True, timeout=30)
    ok = p.returncode != 0 and words in p.stderr and '"event":"run_start"' not in p.stderr
    check(label, ok, f"rc {p.returncode}: {p.stderr.strip().splitlines()[-1:] if p.stderr.strip() else ''}")


def last(lst):
    return lst[-1] if lst else {}


def blocked(a, code=None, words=None):
    return (a is not None and a[0] == 200 and a[1].get("blockAction") is True and
            (code is None or a[1].get("reasonCode") == code) and (words is None or words in a[1].get("reason", "")))


def diag_ref(a):
    try:
        return json.loads(a[1]["diagnostics"])["reference_id"]
    except (TypeError, KeyError, ValueError):
        return ""


ALLOW = (200, {"blockAction": False})

# ---------------------------------------------------------------------------
print("== 2. the start and the token (D1, D2) ==")
os.makedirs(OUT, exist_ok=True)
base = pol("base", f"allow mcp {PB} tools/call search_web\n")
x = os.path.join(SD, "x.sock")
refused("--entra-authority over http is refused", base, "--entra-authority takes an https URL",
        "--decide-hooks", x, "--entra-authority", "http://login.example.com")
refused("... with a trailing '/'", base, "--entra-authority takes an https URL",
        "--decide-hooks", x, "--entra-authority", AUTH + "/")
refused("--entra-sts with a query", base, "--entra-sts takes an https URL",
        "--decide-hooks", x, "--entra-sts", STS + "?x=1")
refused("--entra-authority without --decide-hooks", base, "go with --decide-hooks",
        "--entra-authority", AUTH, "--", "/bin/true")
refused("a copilot policy running an agent is still refused", base, "Copilot", "--", "/bin/true")
check("... and so is warden-secrets' --secrets-as unless with an agent or --decide-hooks, as before",
      subprocess.run([WARDEN, base, "--decide-hooks", x, "--secrets-as", "root"], capture_output=True,
                     text=True, timeout=30).returncode != 0)

h = Hooks("start", base)
st = next((r for r in h.recs() if r.get("event") == "run_start"), {})
check("the Warden starts for a copilot policy and says what it decides", h.ready(), h.text()[-400:])
check("run_start: platform copilot-studio, the tenant, app, audience, both Entra issuers and the keys' URL",
      st.get("mode") == "hooks" and st.get("platform") == "copilot-studio" and st.get("tenant") == T and
      st.get("app") == AP and st.get("audience") == AU and
      st.get("entra_issuers") == [f"{AUTH}/{T}/v2.0", f"{STS}/{T}/"] and
      st.get("entra_keys") == f"{AUTH}/{T}/discovery/v2.0/keys" and "environments" not in st, str(st))
check("warden-secrets fetched the tenant's keys from the stand-in Entra, over its CA",
      f"/entra/{T}/discovery/v2.0/keys" in HITS, str(HITS))

a = h.ask(b"", kind=VALIDATE, raw=True)
fr = last(h.frames())
check("D1: /validate with a good v2.0 token: 200 {isSuccessful, status OK}",
      a == (200, {"isSuccessful": True, "status": "OK"}), str(a))
check("... recorded (hook_validate), with the token's version, application, subject and SHA-256, the "
      "correlation ID and api-version", fr.get("type") == "validate" and fr.get("rule") == "hook_validate" and
      fr.get("answer") == "ok" and fr.get("copilot_token_version") == "2.0" and fr.get("copilot_token_app") == AP and
      fr.get("copilot_token_sub") == "sub-ana" and re.fullmatch(r"[0-9a-f]{64}", fr.get("copilot_token_sha256", ""))
      and fr.get("copilot_correlation_id") == "corr-1" and fr.get("copilot_api_version") == "2025-05-01", str(fr))
tk1 = mint(v=1)
a = h.ask(b"", kind=VALIDATE, raw=True, token=tk1)
fr = last(h.frames())
check("... and with a good v1.0 token (sts issuer, appid, ver 1.0)",
      a and a[0] == 200 and fr.get("copilot_token_version") == "1.0" and
      fr.get("copilot_token_sha256") == hashlib.sha256(tk1.encode()).hexdigest(), f"{a} / {fr}")
tk = mint(kid="k2", key="k2")
a = h.ask(req("search_web"), token=tk)
check("an analyze request with a token by the tenant's other key is decided (allowed)", a == ALLOW, str(a))

now = int(time.time())
BAD = [
    ("no token", "", "it has no bearer token"),
    ("a token with a space in it", "abc def", "its bearer token is not a token"),
    ("not a JWT", "abc.def", "three parts"),
    ("a bad signature (another key, the tenant's kid)", mint(key="rogue"), "signature"),
    ("a kid the tenant doesn't publish", mint(kid="zz", key="rogue"), "its key zz is not among the issuer's keys"),
    ("algorithm none", mint(alg="none"), "algorithm none is refused"),
    ("HS256", mint(alg="HS256"), "algorithm HS256 is refused"),
    ("another issuer (another tenant's)", mint(iss=f"{AUTH}/{T2}/v2.0"), "is not one the policy trusts"),
    ("Microsoft's issuer, not the one given", mint(iss=f"https://login.microsoftonline.com/{T}/v2.0"),
     "is not one the policy trusts"),
    ("another tenant (tid)", mint(tid=T2), f"its token is for another tenant (tid {T2})"),
    ("no tid", mint(drop=("tid",)), "it has no tenant (tid)"),
    ("another application (azp)", mint(azp=AP2), f"its token names another application (azp {AP2})"),
    ("another application (appid, v1.0)", mint(v=1, appid=AP2), f"another application (appid {AP2})"),
    ("a v1.0 token naming its application only as azp", mint(v=1, drop=("appid",), azp=AP),
     "it names no client application (appid)"),
    ("another audience", mint(aud="https://other.example.org/copilot"), "its audience (aud) does not hold"),
    ("no audience", mint(drop=("aud",)), "aud"),
    ("not yet valid (nbf in 10 minutes)", mint(nbf=now + 600), "not valid for"),
    ("issued in the future (iat in 10 minutes)", mint(iat=now + 600), "in the future (iat)"),
    ("expired", mint(exp=now - 1), "expired"),
    ("no expiry", mint(drop=("exp",)), "it has no expiry (exp)"),
    ("a v2.0 issuer with ver 1.0", mint(ver="1.0"), "its token's version (ver 1.0) is not its issuer's"),
    ("no ver", mint(drop=("ver",)), "it has no version (ver)"),
]
ncalls = len(h.calls())
bad_ok, bad_why = True, []
for label, tok, words in BAD:
    for kind in (VALIDATE, ANALYZE):
        a = h.ask(req("search_web") if kind == ANALYZE else b"", kind=kind, token=tok, raw=kind == VALIDATE)
        fr = last(h.frames())
        ok = (a is not None and a[0] == 401 and a[1].get("httpStatus") == 401 and
              a[1].get("errorCode") == "Unauthorized" and words in a[1].get("message", "") and
              fr.get("answer") == "unauthorized" and fr.get("rule") == "hook_token" and
              words in fr.get("deny_reason", "") and "copilot_token_sha256" not in fr and
              "copilot_tool_id" not in fr and REF_RE.match(diag_ref(a)) and
              diag_ref(a) == fr.get("reference_id"))
        if not ok:
            bad_ok = False
            bad_why.append(f"{label}/{kind}: {a} / {fr.get('deny_reason')}")
check(f"D2: each of {len(BAD)} bad tokens, on /validate and analyze: 401, its reason, recorded (hook_token) with "
      "the reference in diagnostics", bad_ok, "; ".join(bad_why)[:1500])
check("... none decided, and no analyze body read (no tool in the record, no decision)",
      len(h.calls()) == ncalls and all("copilot_tool_id" not in r for r in h.frames() if r["rule"] == "hook_token"))
check("... no token in the stream, good or bad", all(t[1] not in h.text() for t in BAD if len(t[1]) > 20) and
      tk not in h.text() and tk1 not in h.text())
rc = h.stop()
end = next((r for r in h.recs() if r.get("event") == "run_end"), {})
check("run_end counts the validates and the unauthorized requests",
      end.get("validates") == 2 and end.get("unauthorized") == 2 * len(BAD) and end.get("frames") == 3 + 2 * len(BAD),
      str({k: end.get(k) for k in ("validates", "unauthorized", "frames")}))

# no keys: the Entra authority answers 404, so every token is refused, and the Warden still starts
h = Hooks("nokeys", base, "--entra-authority", f"https://localhost:{PORT}/nowhere", "--entra-sts", STS,
          "--secrets-conf", CONF, entra=False)
a = h.ask(b"", kind=VALIDATE, raw=True, token=mint(iss=f"https://localhost:{PORT}/nowhere/{T}/v2.0"))
check("an authority whose keys can't be fetched: the Warden starts, and /validate answers 401 (so Copilot Studio's "
      "Save fails)", h.ready() and a and a[0] == 401 and "keys" in a[1].get("message", ""), str(a))
h.stop()

# ---------------------------------------------------------------------------
print("== 3. requests (D3 to D7) ==")
M = pol("map", "".join([
    f"allow mcp {PB} tools/call search_web\n",
    f"allow mcp {CN} tools/call send_mail arg /to glob \"*@contoso.com\" arg /bcc absent\n",
    f"deny mcp {CN} tools/call delete_all\n",
    f"allow mcp {FL} tools/call run_flow arg /n range 1..5\n",
    f"step_up mcp {FL} tools/call pay timeout=60 single_use\n",
]))
h = Hooks("map", M)
a = h.ask(req("search_web", name="Search the web", inp={"q": "weather"}), corr="corr-map-1")
c = last(h.calls())
fr = last(h.frames())
check("D3: an allowed call (PrebuiltToolDefinition, id search_web): blockAction false",
      a == ALLOW, str(a))
check("... decided as a tools/call of the id on the type's address, port 443",
      c.get("target") == "https://prebuilt.copilot.invalid:443/#tools/call#search_web" and
      c.get("decision_final") == "ALLOW" and c.get("check") == "ok", str(c)[:600])
check("... its record holding the request's copilot_* fields (tool, agent, environment, user, trigger, conversation, "
      "plan and step, correlation ID, token)",
      c.get("hook") == "copilot" and c.get("copilot_tool_id") == "search_web" and
      c.get("copilot_tool_type") == "PrebuiltToolDefinition" and c.get("copilot_tool_name") == "Search the web" and
      c.get("copilot_agent_id") == "agent-a" and c.get("copilot_agent_tenant") == T and
      c.get("copilot_environment") == "env-a" and c.get("copilot_agent_version") == "3" and
      c.get("copilot_published") is True and c.get("copilot_user_id") == "user-ana" and
      c.get("copilot_user_tenant") == T and c.get("copilot_trigger_id") == "trig-1" and
      c.get("copilot_trigger_schema") == "cr123_agent.topic.Start" and c.get("copilot_conversation_id") == "conv-1" and
      c.get("copilot_plan_id") == "plan-1" and c.get("copilot_plan_step_id") == "step-1" and
      c.get("copilot_parent_component_id") == "comp-1" and c.get("copilot_correlation_id") == "corr-map-1" and
      c.get("copilot_token_app") == AP, str(c)[:1500])
check("... and its hook_frame naming the one decision", fr.get("hook") == "copilot" and fr.get("answer") == "allow" and
      fr.get("rule") == "hook_allowed" and len(fr.get("decisions", [])) == 1 and fr.get("calls") == 1, str(fr))
pc_body = req("search_web")
pc_raw = json.dumps(pc_body["plannerContext"]).encode()
a = h.ask(pc_body)
c = last(h.calls())
check("D5: plannerContext is not in the stream; its size and SHA-256 are", PC_SECRET not in h.text() and
      c.get("copilot_planner_context_bytes") == len(pc_raw) and
      c.get("copilot_planner_context_sha256") == hashlib.sha256(pc_raw).hexdigest(), str(c)[:800])
a = h.ask(req("search_web", pc=False))
c = last(h.calls())
check("... and a request without it is decided, with neither", a == ALLOW and
      "copilot_planner_context_sha256" not in c, str(a))

a = h.ask(req("send_mail", ttype="ConnectorToolDefinition", inp={"to": "bo@contoso.com", "subject": "hi"}))
check("D3: a connector's call on its own address, its inputValues the arguments: allowed", a == ALLOW, str(a))
a = h.ask(req("send_mail", ttype="ConnectorToolDefinition", name="Send an email (V2)",
              inp={"to": "bo@contoso.com", "bcc": "x@evil.example"}))
c = last(h.calls())
check("... `arg /bcc absent` refuses one with a bcc (reasonCode 1), the reason naming the tool as the user sees it",
      blocked(a, 1, "VAREK refused Send an email (V2): no mcp rule allows it") and c.get("decision_final") == "DENY",
      str(a))
check("... its diagnostics the string {\"reference_id\": the call's record}",
      REF_RE.match(diag_ref(a)) and diag_ref(a) == last(h.frames()).get("reference_id") and
      isinstance(a[1].get("diagnostics"), str), str(a))
a = h.ask(req("send_mail", ttype="ConnectorToolDefinition", inp={"to": "bo@fabrikam.com"}))
check("... a glob's miss is refused too", blocked(a, 1), str(a))
a = h.ask(req("send_mail", ttype="FlowToolDefinition", inp={"to": "bo@contoso.com"}))
check("... and the connector's id on a flow's address is not the connector's (refused)", blocked(a, 1), str(a))
a = h.ask(req("delete_all", ttype="ConnectorToolDefinition"))
check("D6: a deny rule's call: reasonCode 2", blocked(a, 2, "the policy denies it"), str(a))
a = h.ask(req("run_flow", ttype="FlowToolDefinition", inp={"n": 3}))
b_ = h.ask(req("run_flow", ttype="FlowToolDefinition", inp={"n": 9}))
check("a range matcher: 3 allowed, 9 refused", a == ALLOW and blocked(b_, 1), f"{a} / {b_}")
a = h.ask(req("other_tool"))
check("a tool no rule names: reasonCode 1, \"no mcp rule allows it\"",
      blocked(a, 1, "no mcp rule allows it"), str(a))
a = h.ask(req("x", ttype="Weird-Type"))
fr = last(h.frames())
check("D3: a type that maps to no address: reasonCode 4, saying so", blocked(a, 4, "maps to no address"),
      f"{a} / {fr}")
a = h.ask(req("x", toolDefinition={"id": "x", "name": "X"}))
check("... no type at all: reasonCode 4", blocked(a, 4, "no type"), str(a))
a = h.ask(req("x", toolDefinition={"type": "PrebuiltToolDefinition", "name": "X"}))
check("... no id: reasonCode 4", blocked(a, 4, "no id"), str(a))
a = h.ask(req("other_tool", toolDefinition={"id": "other_tool", "type": "PrebuiltToolDefinition"}))
check("... and a refusal of a tool with no name names its id", blocked(a, 1, "VAREK refused other_tool:"), str(a))
a = h.ask(req("send_mail", ttype="ConnectorToolDefinition", inputValues="to=bo@contoso.com"))
check("... inputValues not an object, under a rule with matchers: refused (4), as a proxy's call would be",
      blocked(a, 4, "its arguments are not a JSON object"), str(a))
a = h.ask(b"{\"toolDefinition\":", raw=True)
fr = last(h.frames())
check("a body that isn't JSON: reasonCode 4, \"could not read the request\", recorded hook_unreadable",
      blocked(a, 4, "could not read the request") and fr.get("rule") == "hook_unreadable", f"{a} / {fr}")
a = h.ask(b"{\"a\":1,\"a\":2}", raw=True)
check("... nor one with a member twice (read strictly)", blocked(a, 4), str(a))
big = req("search_web", plannerContext={"userMessage": "x" * (1 << 20)})
nc = len(h.calls())
a = h.ask(big)
fr = last(h.frames())
check("D5: a body over 1 MiB: refused unread (reasonCode 4, hook_size), nothing decided",
      blocked(a, 4, "over 1 MiB") and fr.get("rule") == "hook_size" and len(h.calls()) == nc, f"{a} / {fr}")

# D4: tenant and scope
a = h.ask(req("search_web", tenant=T2))
c = last(h.calls())
check("D4: an agent in another tenant (the token good): reasonCode 5, refused before any rule (hook_tenant)",
      blocked(a, 5, "not in the tenant") and c.get("rule") == "hook_tenant", f"{a} / {c.get('rule')}")
body = req("search_web")
del body["conversationMetadata"]["agent"]["tenantId"]
a = h.ask(body)
check("... and one naming no tenant", blocked(a, 5), str(a))
a = h.ask(req("search_web", tenant=T.upper()))
check("... a tenant in capitals is the same tenant (GUIDs compared without case)", a == ALLOW, str(a))
h.stop()

S = pol("scope", f"allow mcp {PB} tools/call search_web\n",
        hook=f"hook copilot tenant={T} app={AP} audience={AP} environments=env-a,env-b agents=agent-a\n")
h = Hooks("scope", S)
st = next((r for r in h.recs() if r.get("event") == "run_start"), {})
check("run_start names environments= and agents=", st.get("environments") == "env-a,env-b" and
      st.get("agents") == "agent-a", str(st))
check("an audience that is a UUID: a token whose aud is it is good",
      h.ask(req("search_web", env="env-b"), token=mint(aud=AP)) == ALLOW)
a = h.ask(req("search_web", env="env-c"), token=mint(aud=AP))
c = last(h.calls())
check("D4: another environment: reasonCode 5, hook_scope", blocked(a, 5, "environments=") and
      c.get("rule") == "hook_scope", f"{a} / {c.get('rule')}")
a = h.ask(req("search_web", agent="agent-b"), token=mint(aud=AP))
check("... another agent: reasonCode 5, hook_scope", blocked(a, 5, "agents=") and
      last(h.calls()).get("rule") == "hook_scope", str(a))
body = req("search_web")
del body["conversationMetadata"]["agent"]["environmentId"]
a = h.ask(body, token=mint(aud=AP))
check("... no environment, under environments=: refused", blocked(a, 5), str(a))
a = h.ask(req("search_web", env="ENV-A"), token=mint(aud=AP))
check("... environments are compared byte for byte", blocked(a, 5), str(a))
h.stop()

# D7: the deadline
h = Hooks("deadline", M)
a = h.ask(req("search_web"), deadline=int(time.time() * 1000) - 50)
fr = last(h.frames())
check("D7: a request past its deadline: reasonCode 6, hook_deadline, nothing decided",
      blocked(a, 6, "could not decide in time") and fr.get("rule") == "hook_deadline" and not h.calls(),
      f"{a} / {fr}")
a = h.ask(b"", kind=VALIDATE, raw=True, deadline=int(time.time() * 1000) - 50)
check("... the token is still checked first: /validate past it answers by the token", a and a[0] == 200, str(a))
a = h.ask(req("search_web"), deadline=int(time.time() * 1000) + 5000)
check("... one within it is decided", a == ALLOW, str(a))
# the socket's framing
a = h.ask(req("search_web"), flags=0)
check("a Claude Enterprise frame (flags 0) to a Copilot Warden gets no answer", a is None, str(a))
a = h.ask(req("search_web"), flags=3)
check("... nor unknown flags", a is None, str(a))
a = h.ask(req("search_web"), magic=0x314B4357)
check("... nor another magic", a is None, str(a))
a = h.ask(req("search_web"))
check("... and the Warden goes on deciding", a == ALLOW, str(a))
CL = pol("claude", "allow mcp https://platform.hooks.invalid/ tools/call web_search\n",
         hook=f"hook claude tenant={T}\n", version="1.55")
hc = subprocess.Popen([WARDEN, CL, "--decide-hooks", os.path.join(SD, "cl.sock")], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=open(os.path.join(OUT, "cl.jsonl"), "w"))
for _ in range(100):
    if "deciding Claude Enterprise's" in open(os.path.join(OUT, "cl.jsonl")).read():
        break
    time.sleep(0.05)
hcx = Hooks.__new__(Hooks)
hcx.sock = os.path.join(SD, "cl.sock")
a = hcx.ask(req("search_web"))
check("... and a Copilot request to a Claude Enterprise Warden gets none", a is None, str(a))
hc.send_signal(signal.SIGTERM)
hc.wait(15)
check("... which needs no warden-secrets (no Entra issuer)",
      "credentials' helper" not in open(os.path.join(OUT, "cl.jsonl")).read())
h.stop()

# ---------------------------------------------------------------------------
print("== 4. grants and records (D6, D9, D10) ==")
h = Hooks("grants", M)
run = h.run()
a = h.ask(req("pay", ttype="FlowToolDefinition", inp={"amount": 5}))
c = last(h.calls())
ps = h.pending()
check("D6: a step_up call: reasonCode 3, its grant proposed, the reason saying ask again",
      blocked(a, 3, "now proposed; ask again once it is approved") and c.get("step_up") and len(ps) == 1,
      f"{a} / {ps}")
pid = ps[0]["id"] if ps else ""
al = next((x for p_ in ps if p_["id"] == pid for x in p_["proposal"].split("\n") if x.startswith("allow ")), "")
until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60))
o = h.apv(f"approve {pid}\ngrant\nstep_up line 7\n{al}\nfor run={run}\ncount 1\nuntil {until}\n")
check("... approved", o.startswith("approved"), o)
a = h.ask(req("pay", ttype="FlowToolDefinition", inp={"amount": 5}))
c = last(h.calls())
check("... so asking again is allowed under the grant (its one use, certified)",
      a == ALLOW and c.get("cert_grant") and c.get("cert_grant_use") == 1, f"{a} / {str(c)[:600]}")
a = h.ask(req("pay", ttype="FlowToolDefinition", inp={"amount": 5}))
check("... and the next refused, the grant spent, a new one proposed", blocked(a, 3) and
      last(h.calls()).get("step_up"), str(a))
h.stop()
D = pol("dry", f"allow mcp {PB} tools/call search_web\ndeny mcp {PB} tools/call delete_all\n")
h = Hooks("dry", D, "--dry-run")
st = next((r for r in h.recs() if r.get("event") == "run_start"), {})
a1 = h.ask(req("delete_all"))
c1 = last(h.calls())
a2 = h.ask(req("x", ttype="Weird-Type"))
a3 = h.ask(req("search_web", tenant=T2))
a4 = h.ask(b"nope", raw=True)
check("D10: a dry run answers blockAction false to every authenticated request (denied, unmapped, another "
      "tenant, unreadable)", all(x == ALLOW for x in (a1, a2, a3, a4)) and st.get("dry_run") is True,
      f"{a1} {a2} {a3} {a4}")
check("... recording what it would have refused", c1.get("decision_final") == "DENY" and c1.get("enforced") is False and
      any(f.get("rule") == "hook_unreadable" and f.get("enforced") is False for f in h.frames()), str(c1)[:600])
a = h.ask(req("delete_all"), token=mint(exp=int(time.time()) - 5))
check("... but a bad token still gets 401 (a dry run doesn't open the door)", a and a[0] == 401, str(a))
h.stop()
end = next((r for r in h.recs() if r.get("event") == "run_end"), {})
check("... and run_end counts what was not enforced", end.get("dry_run") is True and
      (end.get("not_enforced") or 0) >= 3, str(end))

subprocess.run(["rm", "-rf", SD])
print(f"v1560_copilot: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
