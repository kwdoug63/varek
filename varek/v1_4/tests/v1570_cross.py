#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1570_cross.py — test_v1570.sh section 9: the cross-check
(docs/security/v1.57-chatgpt-enterprise.md, D5 and D10, step 4). The same
tools/call calls, with their arguments spelled byte for byte the same,
decided two ways under the same rules, on the same MCP server at the same
address:

  - by a run's proxy: tests/v1550_cross.py's run (gateway mode, a local
    agent calling a stand-in MCP server over TLS), its calls and rules saved
    for this (V1550_CROSS_CALLS), and
  - by `warden --decide-hooks` under a `hook chatgpt` line, each call a
    ChatGPT request as `varek hooks serve --platform chatgpt` hands it on: a
    token from a stand-in OIDC provider for the server's route, then the
    body, byte for byte the agent's, on the connection the Warden hands back.

A ChatGPT request is a gateway call (D5), so nothing is set aside: each
call's object (the server's address and the arguments read at the policy's
pointers, canonical), its verdict, its rule, the rule's text and its
arguments' SHA-256 under record-args=hash must be the same both ways, and
the server must be sent the same calls, byte for byte. Needs root, the
Warden, warden-proxy, warden-secrets, warden-hooks, openssl and the
cryptography package.

    v1570_cross.py WARDEN WORKDIR [gemini]

v1.58 step 4 (docs/security/v1.58-gemini-enterprise.md, D2 and D5;
test_v1580.sh's section 10): with `gemini`, each call a Gemini request, under
a `hook gemini` line.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
PL = sys.argv[3] if len(sys.argv) > 3 else "chatgpt"
WHO = {"chatgpt": "ChatGPT", "gemini": "Gemini"}[PL]
GEM = PL == "gemini"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.dirname(WARDEN)
BASE = "https://varek.example.com"
CLIENT = f"{PL}-connector-1"
os.makedirs(OUT, exist_ok=True)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    label = label.replace("ChatGPT", WHO)
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}"[:1500] if why else ""))


def finish():
    print(f"v1570_cross: {n} checks, {'FAILED' if failed else 'all passed'}")
    sys.exit(1 if failed else 0)


SEED = int(os.environ.get("SEED", str(int(time.time()))))
print(f"== {10 if GEM else 9}. the cross-check: {WHO}'s calls and a local agent's, decided alike (SEED={SEED}) ==")
need = [x for x in (WARDEN, *(os.path.join(BIN, b) for b in ("warden-proxy", "warden-secrets", "warden-hooks")))
        if not os.access(x, os.X_OK)]
try:
    import cryptography  # noqa: F401
    have_crypto = True
except ImportError:
    have_crypto = False
if os.geteuid() != 0 or need or not shutil.which("openssl") or not have_crypto:
    print(f"  SKIP   section {10 if GEM else 9} (needs root, the warden, warden-proxy, warden-secrets, warden-hooks, openssl and the "
          "cryptography package)")
    finish()
from v1570_standins import Idp, ask, dns_port, forward, gw_certs  # noqa: E402

# the proxy's run: v1.55's cross-check, its calls and rules saved
dump = os.path.join(OUT, "calls.json")
pout = os.path.join(OUT, "v1550")
shutil.rmtree(pout, ignore_errors=True)       # its server's log is appended to
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "tests", "v1550_cross.py"), WARDEN, pout],
                   env=dict(os.environ, SEED=str(SEED), V1550_CROSS_CALLS=dump), capture_output=True, text=True,
                   timeout=900)
ok = r.returncode == 0 and os.path.exists(dump) and "v1550_cross: 6 checks, all passed" in r.stdout
check("the proxy's run (tests/v1550_cross.py, the same seed): each call decided, and decided alike by Claude "
      "Enterprise's hook", ok, r.stdout[-1500:] + r.stderr[-500:])
if not ok:
    finish()
d = json.load(open(dump))
CALLS, RULES, U = d["calls"], d["rules"], d["url"]
PS = int(U.rsplit(":", 1)[1].rstrip("/"))
ROUTE = f"{BASE}/omcp.example.com:{PS}/"
prec = [json.loads(x) for x in open(os.path.join(pout, "cross-proxy.jsonl"), errors="replace") if x.startswith("{")]
pcalls = [x for x in prec if x.get("action") == "net.mcp" and x.get("mcp_method") == "tools/call"]
pby = {int(x["rpc_id"]): x for x in pcalls if str(x.get("rpc_id", "")).isdigit()}
DUP = [i for i, c in enumerate(CALLS) if c[0] == "search_dup"][0]

# the same server at the same address: tests/v1430_omcp_server.py over TLS, on
# the port the proxy's run used, its certificate from a test CA of this run's
X = tempfile.mkdtemp(prefix="varek_v1570x.", dir="/tmp")
os.chmod(X, 0o755)
SD = tempfile.mkdtemp(prefix="v1570c.")
os.chmod(SD, 0o711)
procs = []
idp = None


def stop_all():
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    if idp is not None:
        idp.srv.shutdown()
    shutil.rmtree(X, ignore_errors=True)
    shutil.rmtree(SD, ignore_errors=True)


answers = {}
GOT = os.path.join(OUT, "got.jsonl")
if os.path.exists(GOT):
    os.unlink(GOT)
clog = os.path.join(OUT, f"cross-{PL}.jsonl")
cpol = os.path.join(OUT, f"cross-{PL}.txt")
try:
    gw_certs(X)
    tok = "omcp-token-" + os.urandom(12).hex()
    with open(os.path.join(X, "tok"), "w") as f:
        f.write(tok + "\n")
    os.chmod(os.path.join(X, "tok"), 0o600)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s0:
        s0.connect(("10.255.255.255", 1))
        hostip = s0.getsockname()[0]
    procs.append(subprocess.Popen(
        [sys.executable, os.path.join(HERE, "tests", "v1430_omcp_server.py"), "--host", hostip, "--port", str(PS),
         "--path", "/", "--token", tok, "--log", GOT, "--tls", os.path.join(X, "s.pem"), os.path.join(X, "s.key")],
        stdout=subprocess.DEVNULL, stderr=open(os.path.join(OUT, "srv.log"), "w")))
    dp = dns_port()
    with open(os.path.join(OUT, "zone.json"), "w") as f:
        json.dump({"omcp.example.com": {"ttl": 30, "a": [hostip]}}, f)
    ready = os.path.join(OUT, "dns.ready")
    if os.path.exists(ready):
        os.unlink(ready)
    procs.append(subprocess.Popen(
        [sys.executable, os.path.join(HERE, "tests", "dns_test_server.py"), "--port", str(dp), "--zone",
         os.path.join(OUT, "zone.json"), "--ready", ready], stdout=subprocess.DEVNULL,
        stderr=open(os.path.join(OUT, "dns.log"), "w")))
    for _ in range(100):
        try:
            if os.path.exists(ready):
                socket.create_connection((hostip, PS), 0.2).close()
                break
        except OSError:
            pass
        time.sleep(0.1)
    else:
        raise SystemExit(f"the MCP server or the DNS stand-in did not start ({OUT}/srv.log, {OUT}/dns.log): "
                         + open(os.path.join(OUT, "dns.log")).read()[-300:])
    idp = Idp(os.path.join(OUT, "idp"), CLIENT)

    # the ChatGPT Warden's policy: the proxy's rules, the same credential on the same gateway
    with open(cpol, "w") as f:
        f.write((f"require warden 1.58\nhook gemini issuer={idp.iss} base={BASE} clients={CLIENT}\n" if GEM else
                 f"require warden 1.57\nhook chatgpt issuer={idp.iss} base={BASE}\n") +
                f"credential tok from file:{X}/tok audience={U} opaque\nmcp gateway {U}\n"
                f"allow mcp {U} initialize credential=tok\nallow mcp {U} notifications/initialized credential=tok\n")
        for r_ in RULES:
            f.write(r_.format(U=U) + (" credential=tok" if r_.startswith("allow") else "") + "\n")
    sock = os.path.join(SD, "c.sock")
    procs.append(subprocess.Popen(
        [WARDEN, cpol, "--decide-hooks", sock, "--secrets-conf", idp.conf, "--dns-server", f"127.0.0.1:{dp}",
         "--trust-bundle", os.path.join(X, "bundle.pem")],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(clog, "w")))
    for _ in range(300):
        if f"deciding and forwarding {WHO}'s calls" in open(clog, errors="replace").read() or \
                procs[-1].poll() is not None:
            break
        time.sleep(0.05)

    def gpt(tag, body, session=""):
        """one call, as the front hands it on: (front's status, HTTP status, headers, body)"""
        a = ask(sock, idp.mint(ROUTE), ROUTE, session, flags=8 if GEM else 4)      # WH_F_GEMINI, WH_F_GPT
        if a is None or a[2] is None:
            answers[tag] = (a and a[0], None, {}, b"")
            return answers[tag]
        st, js, fd = a
        answers[tag] = (st, *forward(fd, js, body, session))
        return answers[tag]

    # as tests/v1480_args_agent.py: initialize, then each call with the session, its id i+10
    hd = gpt("init", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "args-agent", "version": "1"}}}).encode())[2]
    session = hd.get("mcp-session-id", "")
    gpt("notify", b'{"jsonrpc":"2.0","method":"notifications/initialized"}', session)
    for i, (tag, tool, args) in enumerate(CALLS):
        body = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%s%s}}' % (
            i + 10, json.dumps(tool), "" if args is None else ',"arguments":' + args)
        gpt(tag, body.encode("utf-8"), session)
finally:
    stop_all()

crec = [json.loads(x) for x in open(clog, errors="replace") if x.startswith("{")]
ccalls = [x for x in crec if x.get("action") == "net.mcp" and x.get("mcp_method") == "tools/call"]
cby = {int(x["rpc_id"]): x for x in ccalls if str(x.get("rpc_id", "")).isdigit()}
creqs = [x for x in crec if x.get("event") == PL + "_request"]
check("the ChatGPT Warden's run: the session opened, each call a request forwarded with a token for the server's "
      "route, one record each",
      bool(session) and answers.get("init", (0, 0))[1] == 200 and len(creqs) == len(CALLS) + 2 and
      all(x.get(PL + "_request") is not None and x.get("answer") == "forwarded" for x in creqs) and
      all(a[0] == 200 for a in answers.values()) and len(ccalls) == len(CALLS) - 1 and DUP + 10 not in cby,
      f"session {session!r}, {len(creqs)} requests, {len(ccalls)} records, "
      f"{[(k, v[:2]) for k, v in answers.items() if v[0] != 200][:5]}\n" + open(clog, errors='replace').read()[-800:])
pd = [x for x in prec if x.get("rule") == "mcp_unreadable" and "given twice" in str(x.get("mcp_error"))]
cd = [x for x in crec if x.get("rule") == "mcp_unreadable" and "given twice" in str(x.get("mcp_error"))]
check("a call with a member named twice: refused unread both ways (mcp_unreadable), not sent on",
      len(pd) == 1 and len(cd) == 1 and answers.get("search_dup", (0, 0))[1] not in (200, None),
      f"{pd} {cd} {answers.get('search_dup')}")

plines = open(os.path.join(pout, "cross-proxy.txt")).read().splitlines()
clines = open(cpol).read().splitlines()


def rule_text(lines, rec):
    k = rec.get("policy_line")
    if type(k) is not int or k < 1 or k > len(lines):
        return None
    return lines[k - 1]


said = {}                                     # what the agent was answered: TAG -> its status line
for x in open(os.path.join(pout, "cross-agent.out"), errors="replace"):
    w = x.rstrip("\n").split(" ", 2)
    if len(w) == 3 and w[0] == "CALL":
        said[w[1]] = w[2].split(" | ")[0].strip()
diffs, n_allow, n_args = [], 0, 0
for i, (tag, tool, args) in enumerate(CALLS):
    if i == DUP:
        continue
    p, c = pby.get(i + 10, {}), cby.get(i + 10, {})
    pv = (p.get("resolved"), p.get("decision_final"), p.get("rule"), rule_text(plines, p), p.get("args_sha256"))
    cv = (c.get("resolved"), c.get("decision_final"), c.get("rule"), rule_text(clines, c), c.get("args_sha256"))
    if pv != cv or p.get("resolved") is None:
        diffs.append(f"{tag}:\n    proxy   {pv}\n    {PL} {cv}")
    n_allow += p.get("decision_final") == "ALLOW"
    n_args += "#/" in str(p.get("resolved"))
    hs, bd = answers.get(tag, (None, None, {}, b""))[1::2]
    try:
        bj = json.loads(bd)
    except ValueError:
        bj = {}
    res = bj.get("result") if isinstance(bj, dict) else None
    refused = isinstance(res, dict) and res.get("isError") is True and \
        str((res.get("content") or [{}])[0].get("text", "")).startswith("VAREK refused ")
    if c.get("decision_final") == "ALLOW" and said.get(tag) == "":
        # the stand-in server dropped the call (a task an earlier call removed): the agent got nothing either
        if hs is not None or bd:
            diffs.append(f"{tag}: answered HTTP {hs} {bd[:200]!r}, the agent nothing")
    elif hs != 200 or bj.get("id") != i + 10 or refused != (c.get("decision_final") != "ALLOW"):
        diffs.append(f"{tag}: answered HTTP {hs} {bd[:200]!r}, recorded {c.get('decision_final')}")
check(f"each of the {len(CALLS) - 1} other calls: the same object, byte for byte, the server's address and all "
      f"({n_args} with arguments read at the policy's pointers), the same verdict ({n_allow} allowed, answered by the "
      f"server as the agent was; the others answered `VAREK refused`), the same rule and rule text, the same arguments' SHA-256 under record-args=hash",
      not diffs and n_allow >= 5 and n_args >= 20, "\n".join(diffs))


def sent(path):
    try:
        g = [json.loads(x) for x in open(path)]
    except OSError:
        return None
    return sorted((x.get("name"), x.get("body_sha256")) for x in g if x.get("method") == "tools/call")


ps_, cs_ = sent(os.path.join(pout, "got.jsonl")), sent(GOT)
check(f"the server was sent the same calls both ways, byte for byte ({len(ps_ or [])} tools/call bodies of the same "
      f"SHA-256), and only the allowed ones",
      ps_ is not None and ps_ == cs_ and len(ps_) == n_allow, f"proxy {ps_}\n{PL} {cs_}")
rc = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_audit.py"), "--policy", cpol, "--checker",
                     os.path.join(HERE, "tools", "vdp_cert_check"), clog], capture_output=True, text=True)
check("the ChatGPT Warden's stream passes the audit, its record-args=hash calls recorded by their digest",
      rc.returncode == 0 and "varek_audit: PASS" in rc.stdout and
      all(cby.get(i + 10, {}).get("args_hashed") is True for i, c in enumerate(CALLS) if c[0].startswith("overdue")),
      rc.stdout[-1500:] + rc.stderr[-500:])
finish()
