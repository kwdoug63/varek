#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1560_front.py — test_v1560.sh sections 5 to 7: `varek hooks serve
--platform copilot`, the front Copilot Studio's threat detection calls, and
`varek hooks check --platform copilot` (docs/security/v1.56-copilot-studio.md,
step 3), driven by the stand-in Copilot Studio (tests/v1560_standins.py)
over HTTP on loopback, with the stand-in Entra over TLS.

  5. the front (D1, D2, D5, D7): both endpoints under its path, the token
     handed to the Warden, the api-version and correlation ID, sizes,
     framing, the deadline and a missing Warden, its log, its refusals at
     the start
  6. `varek hooks check --platform copilot` (D8)
  7. a dry run (D10), `varek policy suggest` drafting its rules with each
     tool's name, and `varek refusals`

    v1560_front.py WARDEN WORKDIR      (as root; prints PASS / FAIL / SKIP lines)
"""
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
sys.path.insert(0, os.path.join(HERE, "tests"))
import varek_hooks  # noqa: E402
from v1560_standins import Entra, Sender, request  # noqa: E402

VAREK = [sys.executable, os.path.join(HERE, "tools", "varek")]
ENV = dict(os.environ, NO_COLOR="1", VAREK_CONFIG="/nonexistent")
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
AP = "5d1a4c2e-0f3b-4e6a-8c9d-abcdefabcdef"
AU = "https://varek.example.org/copilot"
PB = "https://prebuilt.copilot.invalid/"
CN = "https://connector.copilot.invalid/"
os.makedirs(OUT, exist_ok=True)
SD = tempfile.mkdtemp(prefix="v1560f.")
os.chmod(SD, 0o711)
E = Entra(os.path.join(OUT, "entra"), T)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}"[:700] if why else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pol(name, body):
    path = os.path.join(OUT, name + ".txt")
    with open(path, "w") as f:
        f.write(f"require warden 1.56\nhook copilot tenant={T} app={AP} audience={AU}\n" + body)
    return path


def tok(**kw):
    return E.mint(AP, AU, **kw)


def wargs():
    return [f"--warden-arg={x}" for x in E.warden_args()]


class Front:
    """`varek hooks serve --platform copilot`, started through the varek command"""

    def __init__(self, name, *args, sock=None, path="/copilot", policy=None, dry=False):
        self.name = name
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}{path}"
        self.log = os.path.join(OUT, name + ".front.jsonl")
        self.err = os.path.join(OUT, name + ".front.err")
        self.sock = sock or os.path.join(SD, name + ".sock")
        self.streams = os.path.join(OUT, name + ".streams")
        shutil.rmtree(self.streams, ignore_errors=True)
        os.makedirs(self.streams)
        for x in (self.log, self.err):
            if os.path.exists(x):
                os.unlink(x)
        extra = []
        if policy:
            extra = ["--policy", policy, "--streams", self.streams, "--warden", WARDEN] + wargs() + \
                    (["--dry-run"] if dry else [])
        self.cmd = VAREK + ["hooks", "serve", "--platform", "copilot", "--warden-socket", self.sock,
                            "--listen", f"127.0.0.1:{self.port}", "--path", path, "--log", self.log, *extra, *args]
        self.p = subprocess.Popen(self.cmd, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=open(self.err, "w"))
        self.up = False
        for _ in range(400):
            if self.p.poll() is not None:
                break
            if any(e.get("event") == "listening" for e in self.events()):
                self.up = True
                break
            time.sleep(0.05)
        self.s = Sender(self.base, lambda: tok())

    def events(self):
        try:
            with open(self.log) as f:
                return [json.loads(x) for x in f if x.startswith("{")]
        except OSError:
            return []

    def last(self, event=None):
        es = [e for e in self.events() if event is None or e.get("event") == event]
        return es[-1] if es else {}

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(20)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        return self.p.returncode

    def stream(self):
        rs = []
        for fn in sorted(os.listdir(self.streams)):
            with open(os.path.join(self.streams, fn)) as f:
                rs += [json.loads(x) for x in f if x.startswith("{")]
        return rs

    def frames(self):
        return [r for r in self.stream() if r.get("event") == "hook_frame"]

    def calls(self):
        return [r for r in self.stream() if r.get("action") == "net.mcp"]


def raw_http(port, data, timeout=15):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            out += c
        return out
    finally:
        s.close()


def status_json(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    try:
        st = int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return None, None
    try:
        return st, json.loads(body)
    except ValueError:
        return st, body


def blocked(r, code=None, words=None):
    st, a, _ = r
    return (st == 200 and isinstance(a, dict) and a.get("blockAction") is True and
            (code is None or a.get("reasonCode") == code) and (words is None or words in a.get("reason", "")))


def run(*args, timeout=60):
    return subprocess.run(VAREK + list(args), env=ENV, capture_output=True, text=True, timeout=timeout)


ALLOW = {"blockAction": False}
POLICY = pol("front", "".join([
    f"allow mcp {PB} tools/call search_web\n",
    f"allow mcp {CN} tools/call send_mail arg /bcc absent\n",
    f"deny mcp {CN} tools/call delete_all\n",
]))

# ======================================================================
print("== 5. the front ==")
r = run("hooks", "serve", "--platform", "copilot", "--secret", "/nonexistent", "--warden-socket", "/tmp/x.sock")
check("--platform copilot refuses --secret (Copilot Studio sends an Entra token, which the Warden checks)",
      r.returncode != 0 and "takes no --secret" in r.stderr, r.stderr)
r = run("hooks", "serve", "--platform", "copilot", "--deadline-ms", "950", "--warden-socket", "/tmp/x.sock")
check("... and a deadline of 950 ms (it must leave 300 ms of Copilot Studio's 1,000 for the network)",
      r.returncode != 0 and "100 to 900" in r.stderr, r.stderr)
r = run("hooks", "serve", "--platform", "copilot", "--listen", "0.0.0.0:8560", "--warden-socket", "/tmp/x.sock")
check("... and a listener off loopback", r.returncode != 0 and "loopback only" in r.stderr, r.stderr)
r = run("hooks", "serve", "--warden-socket", "/tmp/x.sock")
check("Claude Enterprise's front still requires --secret", r.returncode != 0 and "--secret FILE is required" in r.stderr,
      r.stderr)

f = Front("f", policy=POLICY)
lst = f.last("listening")
check("the front starts the Warden (with the stand-in Entra) and listens: platform copilot-studio, deadline 700 ms",
      f.up and lst.get("platform") == "copilot-studio" and lst.get("deadline_ms") == 700 and lst.get("keys") == 0,
      open(f.err).read()[-600:] + str(lst))
st, a, ms = f.s.validate(corr="11111111-aaaa-4bbb-8ccc-222222222222")
fr = f.frames()[-1] if f.frames() else {}
check("D1: POST {base}/validate with a good token: 200 {isSuccessful, status OK}",
      st == 200 and a == {"isSuccessful": True, "status": "OK"}, f"{st} {a}")
check("... the Warden recorded it with the request's correlation ID and api-version",
      fr.get("rule") == "hook_validate" and fr.get("copilot_correlation_id") == "11111111-aaaa-4bbb-8ccc-222222222222"
      and fr.get("copilot_api_version") == "2025-05-01", str(fr))
st, a, _ = f.s.validate(token=None)
ev = f.last("unauthorized")
check("/validate with no token: 401, Microsoft's error shape, from the Warden (recorded), logged by the front",
      st == 401 and a.get("errorCode") == "Unauthorized" and a.get("httpStatus") == 401 and
      "no bearer token" in a.get("message", "") and f.frames()[-1].get("rule") == "hook_token" and
      ev.get("by") == "warden" and ev.get("endpoint") == "validate", f"{st} {a} {ev}")
r1 = f.s.analyze(request("search_web", tenant=T, inputs={"q": "weather"}))
r2 = f.s.analyze(request("send_mail", "ConnectorToolDefinition", "Send an email (V2)", tenant=T,
                         inputs={"to": "bo@contoso.com", "bcc": "x@evil.example"}))
r3 = f.s.analyze(request("delete_all", "ConnectorToolDefinition", tenant=T))
check("D6: analyze-tool-execution: an allowed call {blockAction false}; a bcc refused (1); a deny rule's call (2)",
      r1[0] == 200 and r1[1] == ALLOW and blocked(r2, 1, "VAREK refused Send an email (V2):") and blocked(r3, 2),
      f"{r1} {r2} {r3}")
ev = f.last("answered")
check("... the front's log line: the endpoint, the block, its reasonCode, by the Warden, the correlation ID",
      ev.get("endpoint") == "analyze-tool-execution" and ev.get("block") is True and ev.get("reason_code") == 2 and
      ev.get("by") == "warden" and ev.get("correlation_id") and ev.get("status") == 200, str(ev))
check("... and each answered within Copilot Studio's 1,000 ms", max(r1[2], r2[2], r3[2]) < 1000,
      f"{r1[2]:.0f} {r2[2]:.0f} {r3[2]:.0f} ms")
nc = len(f.calls())
r4 = f.s.analyze(request("search_web", tenant=T), token=tok(exp=int(time.time()) - 5))
check("D2: an analyze request with an expired token: 401 (not a block), nothing decided",
      r4[0] == 401 and "expired" in r4[1].get("message", "") and len(f.calls()) == nc, str(r4))
r5 = f.s.post("analyze-tool-execution", json.dumps(request("search_web", tenant=T)).encode(), api="2099-01-01")
r6 = f.s.post("analyze-tool-execution", json.dumps(request("search_web", tenant=T)).encode(), api=None)
check("an api-version the front has never seen, and none: decided all the same (Microsoft asks that), and recorded",
      r5[1] == ALLOW and r6[1] == ALLOW and f.calls()[-2].get("copilot_api_version") == "2099-01-01" and
      "copilot_api_version" not in f.calls()[-1], f"{r5} {r6} {f.calls()[-1].get('copilot_api_version')}")

# the path, the method, the headers
raw = raw_http(f.port, f"POST /validate?api-version=2025-05-01 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {tok()}\r\n"
                       "Content-Length: 0\r\n\r\n".encode())
check("an endpoint outside the front's --path (/validate, not /copilot/validate): 404", status_json(raw)[0] == 404,
      raw[:200])
raw = raw_http(f.port, b"POST /copilot/analyze HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
check("... and another under it: 404", status_json(raw)[0] == 404, raw[:200])
raw = raw_http(f.port, b"GET /copilot/validate HTTP/1.1\r\nHost: x\r\n\r\n")
check("a GET: 405", status_json(raw)[0] == 405, raw[:200])
raw = raw_http(f.port, f"POST /copilot/validate HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {tok()}\r\n"
                       f"Authorization: Bearer {tok()}\r\nContent-Length: 0\r\n\r\n".encode())
st_, a_ = status_json(raw)
check("two Authorization headers: 401 from the front, the Warden never asked",
      st_ == 401 and "more than one Authorization header" in a_.get("message", "") and
      f.last("unauthorized").get("by") == "front", raw[:300])
raw = raw_http(f.port, b"POST /copilot/validate HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dTpw\r\nContent-Length: 0\r\n\r\n")
st_, a_ = status_json(raw)
check("a Basic Authorization: no bearer token, 401 from the Warden", st_ == 401 and
      "no bearer token" in a_.get("message", ""), raw[:300])
big = "a" * (varek_hooks.CP_TOKEN_MAX + 1)
raw = raw_http(f.port, f"POST /copilot/validate HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {big}\r\n"
                       "Content-Length: 0\r\n\r\n".encode())
st_, a_ = status_json(raw)
check("a token over 16 KiB: 401 from the front", st_ == 401 and "over 16384 bytes" in a_.get("message", ""), raw[:300])
check("lowercase \"bearer\" is a bearer token too",
      status_json(raw_http(f.port, f"POST /copilot/validate HTTP/1.1\r\nHost: x\r\nAuthorization: bearer {tok()}\r\n"
                                   "Content-Length: 0\r\n\r\n".encode()))[0] == 200)
body = json.dumps(request("search_web", tenant=T)).encode()
chunked = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 100]), body[i:i + 100]) for i in range(0, len(body), 100)) + \
    b"0\r\n\r\n"
raw = raw_http(f.port, f"POST /copilot/analyze-tool-execution HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {tok()}\r\n"
                       "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".encode() + chunked)
check("a chunked body is read and decided", status_json(raw) == (200, ALLOW), raw[:300])
raw = raw_http(f.port, f"POST /copilot/analyze-tool-execution HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {tok()}\r\n"
                       "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
check("Content-Length and Transfer-Encoding together: 400", status_json(raw)[0] == 400, raw[:200])
nc = len(f.calls())
huge = request("search_web", tenant=T, planner={"userMessage": "x" * (2 << 20)})
r7 = f.s.analyze(huge)
r8 = f.s.analyze(huge, token=None)
check("D5: a body over 1 MiB: blocked (4) by the Warden once the token is good, 401 without one; nothing decided",
      blocked(r7, 4, "over 1 MiB") and r8[0] == 401 and len(f.calls()) == nc and
      f.frames()[-2].get("rule") == "hook_size", f"{r7} {r8}")
check("no token is in the front's log or the Warden's stream",
      "eyJ" not in open(f.log).read() and "Bearer" not in open(f.log).read() and "eyJ" not in json.dumps(f.stream()))
check("... nor the planner's context, in either", "Send the report to the customer" not in open(f.log).read() and
      "Send the report to the customer" not in json.dumps(f.stream()))
f.stop()
ev = f.last("stopped")
check("stopped: the front's counts (answered, unauthorized, by the front)",
      ev.get("answered", 0) >= 9 and ev.get("unauthorized", 0) >= 5 and ev.get("by_front") == 0, str(ev))


# D7: a slow Warden, and none
class SlowWarden:
    """a socket that takes each request and never answers"""

    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        if os.path.exists(path):
            os.unlink(path)
        self.s.bind(path)
        self.s.listen(16)
        self.conns = []
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            self.conns.append(c)


sw_path = os.path.join(SD, "slow.sock")
sw = SlowWarden(sw_path)
f = Front("slow", sock=sw_path)
t0 = time.time()
r = f.s.analyze(request("search_web", tenant=T))
dt = (time.time() - t0) * 1000
check("D7: a Warden that doesn't answer: blockAction true, reasonCode 6, at the 700 ms deadline (under 1,000 ms)",
      blocked(r, 6, "could not decide in time") and 650 <= dt < 1000 and json.loads(r[1]["diagnostics"])
      ["reference_id"].startswith("varek:front:"), f"{r} {dt:.0f} ms")
r = f.s.validate()
check("... and /validate a 503 error, so Copilot Studio's Save fails rather than connecting it",
      r[0] == 503 and r[1].get("errorCode") == "ServiceUnavailable", str(r))
ev = [e for e in f.events() if e.get("event") == "answered"]
check("... both logged as answered by the front", len(ev) == 2 and all(e.get("by") == "front" for e in ev), str(ev))
f.stop()
f = Front("none", sock=os.path.join(SD, "nobody.sock"))
r = f.s.analyze(request("search_web", tenant=T))
r2 = f.s.validate()
check("no Warden at all: blocked (6, \"its Warden is not running\") at once, and /validate 503",
      blocked(r, 6, "its Warden is not running") and r[2] < 300 and r2[0] == 503, f"{r} {r2}")
f.stop()

# ======================================================================
print()
print("== 6. varek hooks check --platform copilot ==")
f = Front("c", policy=POLICY)


def hcheck(*args):
    return run("hooks", "check", "--platform", "copilot", *args)


r = hcheck(f.base, "--allow-http")
o = r.stdout + r.stderr
check("against the front: each check passes (exit 0); a request with no token or a bad one refused on each endpoint",
      f.up and r.returncode == 0 and "FAIL" not in o and o.count("PASS") >= 6 and o.count("is refused (401") == 4,
      o[-700:])
check("... without --token it says it skipped /validate with a real token, and what it can't see (D8)",
      "SKIP  /validate with a real token" in o and all(w in o for w in ("Block the query", "Additional threat detection",
                                                                         "Defender", "app=")), o)
tf = os.path.join(OUT, "tok")
with open(os.open(tf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
    fh.write(tok() + "\n")
r = hcheck(f.base, "--allow-http", "--token", tf)
o = r.stdout + r.stderr
check("with --token (the policy's tenant, app and audience): /validate answered 200 OK; PASS",
      r.returncode == 0 and "PASS  /validate with --token is answered 200 OK" in o, o)
with open(os.open(tf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
    fh.write(E.mint("11111111-2222-3333-4444-555555555555", AU) + "\n")
r = hcheck(f.base, "--allow-http", "--token", tf)
o = r.stdout + r.stderr
check("... with a token for another application: FAIL, the Warden's reason shown",
      r.returncode != 0 and "FAIL  /validate with --token" in o and "another application" in o, o)
os.chmod(tf, 0o644)
r = hcheck(f.base, "--allow-http", "--token", tf)
check("... a token file others can read: refused", r.returncode != 0 and "readable by its owner only" in r.stderr,
      r.stderr)
r = hcheck(f.base)
o = r.stdout + r.stderr
check("an http:// URL without --allow-http: FAIL", r.returncode != 0 and "FAIL  the URL is https" in o, o)
r = hcheck(f.base, "--allow-http", "--secret", "/nonexistent")
check("--platform copilot takes no --secret", r.returncode != 0 and "takes no --secret" in r.stderr, r.stderr)
f.stop()
f = Front("c2", sock=os.path.join(SD, "nobody2.sock"))
r = hcheck(f.base, "--allow-http")
o = r.stdout + r.stderr
check("against a front whose Warden is down: FAIL (/validate answers 503, not 401)",
      r.returncode != 0 and "FAIL  /validate with no token is refused" in o and "503" in o, o)
f.stop()

# ======================================================================
print()
print("== 7. a dry run, and its rules drafted ==")
f = Front("d", policy=POLICY, dry=True)
res = [f.s.analyze(request("search_web", tenant=T)),
       f.s.analyze(request("create_ticket", "ConnectorToolDefinition", "Create a ticket (Jira)", tenant=T,
                           inputs={"summary": "x"})),
       f.s.analyze(request("delete_all", "ConnectorToolDefinition", "Delete everything", tenant=T)),
       f.s.analyze(request("run_flow", "FlowToolDefinition", "Approve expense # 2", tenant=T, inputs={"n": 1}))]
check("--dry-run: every call with a good token allowed, those the policy refuses included",
      f.up and all(st == 200 and a == ALLOW for st, a, _ in res), str(res))
r = f.s.analyze(request("delete_all", "ConnectorToolDefinition", tenant=T), token=None)
check("... and one without a token still 401", r[0] == 401, str(r))
f.stop()
rs = f.stream()
rstart = [r for r in rs if r.get("event") == "run_start"]
nonenf = [r for r in rs if r.get("action") == "net.mcp" and r.get("enforced") is False]
check("... the stream says so: run_start dry_run on copilot-studio, each refused call marked not enforced",
      rstart and rstart[0].get("dry_run") is True and rstart[0].get("platform") == "copilot-studio" and
      len(nonenf) == 3, f"{rstart[:1]} {len(nonenf)}")
stream = [os.path.join(f.streams, x) for x in os.listdir(f.streams)][0]
draft = os.path.join(OUT, "d.draft.txt")
r = run("policy", "suggest", stream, "-o", draft, "--force")
txt = open(draft).read() if os.path.exists(draft) else r.stdout + r.stderr
check("`varek policy suggest` on the stream: a draft whose header names a Copilot Studio dry run, and how to check it",
      r.returncode == 0 and "Copilot Studio threat detection, dry run (not enforcing)" in txt and
      "varek hooks serve --platform copilot --dry-run" in txt, txt[:900])
check("... a rule for each refused call on its type's address, each tool's name as a comment (D10)",
      re.search(r"^allow mcp https://connector\.copilot\.invalid(:443)?/ tools/call create_ticket\b.*"
                r"Copilot Studio tool 'Create a ticket \(Jira\)'", txt, re.M) and
      re.search(r"^allow mcp https://connector\.copilot\.invalid(:443)?/ tools/call delete_all\b", txt, re.M) is None and
      re.search(r"^allow mcp https://flow\.copilot\.invalid(:443)?/ tools/call run_flow\b.*'Approve expense # 2'",
                txt, re.M), txt)
f = Front("e", policy=draft)
res = [f.s.analyze(request("create_ticket", "ConnectorToolDefinition", tenant=T, inputs={"summary": "y"})),
       f.s.analyze(request("run_flow", "FlowToolDefinition", tenant=T)),
       f.s.analyze(request("export_all", "ConnectorToolDefinition", "Export everything", tenant=T))]
check("the draft, enforcing: the calls the dry run saw are allowed, the deny rule kept, one it did not see blocked",
      f.up and res[0][1] == ALLOW and res[1][1] == ALLOW and blocked(res[2], 1) and
      blocked(f.s.analyze(request("delete_all", "ConnectorToolDefinition", tenant=T)), 2),
      str(res) + open(f.err).read()[-400:])
f.stop()
r = run("refusals", stream)
o = r.stdout + r.stderr
check("`varek refusals` on the dry run's stream: 3 calls let through, each by tool id, address and name",
      "3 call(s) the policy refuses were let through" in o and o.count("WOULD_REFUSE  net.mcp") == 3 and
      "tools/call create_ticket at https://connector.copilot.invalid:443/ ('Create a ticket (Jira)')" in o, o)
es = [os.path.join(f.streams, x) for x in os.listdir(f.streams)][0]
r = run("refusals", es)
o = r.stdout + r.stderr
ref = json.loads(res[2][1]["diagnostics"])["reference_id"]
check("... and on the enforcing run's: the block, and the reference Copilot Studio was given",
      "tools/call export_all at" in o and f"Copilot Studio was answered block (reference {ref};" in o and
      "agent agent-a in environment env-a" in o, o)

E.stop()
shutil.rmtree(SD, ignore_errors=True)
print(f"v1560_front: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
