#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1560_cross.py — test_v1560.sh section 9: the cross-check
(docs/security/v1.56-copilot-studio.md, D3 and D9, step 4). The same
tools/call calls, with their arguments spelled byte for byte the same,
decided two ways under the same rules:

  - by a run's proxy: tests/v1550_cross.py's run (gateway mode, an agent
    calling a stand-in MCP server over TLS), its calls and rules saved for
    this (V1550_CROSS_CALLS), and
  - by `warden --decide-hooks` under a `hook copilot` line, each call a
    Copilot Studio request for a connector's tool (ConnectorToolDefinition),
    its id the tool's name and its inputValues the call's arguments, with a
    token from the stand-in Entra.

The proxy decides each call on the server's address, the Copilot Warden on
https://connector.copilot.invalid:443/ (D3); with the address set aside,
each call's object (the arguments read at the policy's pointers, canonical),
its verdict, its rule, the rule's text and its arguments' SHA-256 under
record-args=hash must be the same both ways. Needs root, the Warden,
warden-proxy, warden-secrets, openssl and the cryptography package.

    v1560_cross.py WARDEN WORKDIR
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.dirname(WARDEN)
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
AP = "5d1a4c2e-0f3b-4e6a-8c9d-abcdefabcdef"
AU = "https://varek.example.org/copilot"
CU = "https://connector.copilot.invalid/"
CUC = "https://connector.copilot.invalid:443/"
os.makedirs(OUT, exist_ok=True)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}"[:1500] if why else ""))


def finish():
    print(f"v1560_cross: {n} checks, {'FAILED' if failed else 'all passed'}")
    sys.exit(1 if failed else 0)


SEED = int(os.environ.get("SEED", str(int(time.time()))))
print(f"== 9. the cross-check: Copilot Studio's calls and a proxy's, decided alike (SEED={SEED}) ==")
need = [x for x in (WARDEN, os.path.join(BIN, "warden-proxy"), os.path.join(BIN, "warden-secrets"))
        if not os.access(x, os.X_OK)]
try:
    import cryptography  # noqa: F401
    have_crypto = True
except ImportError:
    have_crypto = False
if os.geteuid() != 0 or need or not shutil.which("openssl") or not have_crypto:
    print("  SKIP   section 9 (needs root, the warden, warden-proxy, warden-secrets, openssl and the cryptography "
          "package)")
    finish()
from v1560_standins import Entra, request  # noqa: E402

# the proxy's run: v1.55's cross-check, its calls and rules saved
dump = os.path.join(OUT, "calls.json")
pout = os.path.join(OUT, "v1550")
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
prec = [json.loads(x) for x in open(os.path.join(pout, "cross-proxy.jsonl"), errors="replace") if x.startswith("{")]
pcalls = [x for x in prec if x.get("action") == "net.mcp" and x.get("mcp_method") == "tools/call"]
pby = {int(x["rpc_id"]): x for x in pcalls if str(x.get("rpc_id", "")).isdigit()}
DUP = [i for i, c in enumerate(CALLS) if c[0] == "search_dup"][0]

# the Copilot Warden's: the same rules on the connector's address, the same calls
X = tempfile.mkdtemp(prefix="varek_v1560x.")
os.chmod(X, 0o711)
E = Entra(os.path.join(OUT, "entra"), T)
cpol = os.path.join(OUT, "cross-copilot.txt")
with open(cpol, "w") as f:
    f.write(f"require warden 1.56\nhook copilot tenant={T} app={AP} audience={AU}\n")
    for r_ in RULES:
        f.write(r_.format(U=CU) + "\n")
sock = os.path.join(X, "c.sock")
clog = os.path.join(OUT, "cross-copilot.jsonl")
cp = subprocess.Popen([WARDEN, cpol, "--decide-hooks", sock, *E.warden_args()], stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=open(clog, "w"))
answers = {}
try:
    for _ in range(200):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    tok = E.mint(AP, AU).encode()
    for i, (tag, tool, args) in enumerate(CALLS):
        # the body's JSON with the call's arguments as the agent sent them, byte for byte
        if args is None:
            body = json.dumps(request(tool, "ConnectorToolDefinition", tag, tenant=T, inputValues=None)).encode()
        else:
            body = json.dumps(request(tool, "ConnectorToolDefinition", tag, tenant=T, inputs="@@ARGS@@")) \
                .replace('"@@ARGS@@"', args).encode()
        meta = struct.pack("<II72s40s", len(tok), 0, f"x{i}".encode(), b"2025-05-01")
        c = socket.socket(socket.AF_UNIX)
        c.settimeout(10)
        try:
            c.connect(sock)
            c.sendall(struct.pack("<IIQQ", 0x314B4857, 2, len(meta) + len(tok) + len(body), 0) + meta + tok + body)
            m = struct.unpack("<I", c.recv(4))[0]
            a = b""
            while len(a) < m:
                x = c.recv(m - len(a))
                if not x:
                    break
                a += x
            st, _, js = a.decode().partition(" ")
            answers[tag] = (int(st), json.loads(js))
        except (OSError, ValueError, struct.error) as e:
            answers[tag] = (None, str(e))
        finally:
            c.close()
finally:
    cp.terminate()
    try:
        cp.wait(10)
    except subprocess.TimeoutExpired:
        cp.kill()
    E.stop()
    shutil.rmtree(X, ignore_errors=True)

crec = [json.loads(x) for x in open(clog, errors="replace") if x.startswith("{")]
ccalls = [x for x in crec if x.get("action") == "net.mcp"]
cby = {x.get("copilot_correlation_id"): x for x in ccalls}
cfr = {x.get("copilot_correlation_id"): x for x in crec if x.get("event") == "hook_frame"}
check("the Copilot Warden's run: each call a request, one record each, answered 200",
      len(ccalls) == len(CALLS) - 1 and f"x{DUP}" not in cby and all(a[0] == 200 for a in answers.values()),
      f"{len(ccalls)} records {[(k, v) for k, v in answers.items() if v[0] != 200][:5]}")
pd = [x for x in prec if x.get("rule") == "mcp_unreadable" and "given twice" in str(x.get("mcp_error"))]
hd = cfr.get(f"x{DUP}", {})
check("a call with a member named twice: refused unread both ways (the proxy's mcp_unreadable, Copilot's request "
      "unreadable, blocked with reasonCode 4)",
      len(pd) == 1 and hd.get("rule") == "hook_unreadable" and "given twice" in str(hd.get("deny_reason")) and
      answers["search_dup"][1].get("blockAction") is True and answers["search_dup"][1].get("reasonCode") == 4,
      f"{pd} {hd} {answers.get('search_dup')}")

plines = open(os.path.join(pout, "cross-proxy.txt")).read().splitlines()
clines = open(cpol).read().splitlines()


def rule_text(lines, rec, url):
    k = rec.get("policy_line")
    if type(k) is not int or k < 1 or k > len(lines):
        return None
    return lines[k - 1].replace(" credential=tok", "").replace(url, "URL")


def unaddressed(obj, url):
    return obj[len(url):] if isinstance(obj, str) and obj.startswith(url) else ("!" + str(obj))


diffs, n_allow, n_args = [], 0, 0
for i, (tag, tool, args) in enumerate(CALLS):
    if i == DUP:
        continue
    p, c = pby.get(i + 10, {}), cby.get(f"x{i}", {})
    pv = (unaddressed(p.get("resolved"), U), p.get("decision_final"), p.get("rule"), rule_text(plines, p, U), p.get("args_sha256"))
    cv = (unaddressed(c.get("resolved"), CUC), c.get("decision_final"), c.get("rule"), rule_text(clines, c, CU),
          c.get("args_sha256"))
    if pv != cv:
        diffs.append(f"{tag}:\n    proxy   {pv}\n    copilot {cv}")
    n_allow += p.get("decision_final") == "ALLOW"
    n_args += "#/" in str(p.get("resolved"))
    a = answers.get(tag, (None, {}))[1]
    if not isinstance(a, dict) or a.get("blockAction") is not (c.get("decision_final") != "ALLOW"):
        diffs.append(f"{tag}: answered {a}, recorded {c.get('decision_final')}")
check(f"each of the {len(CALLS) - 1} other calls: the same object, byte for byte but for its address "
      f"({n_args} with arguments read at the policy's pointers), the same verdict ({n_allow} allowed), the same rule "
      f"and rule text, the same arguments' SHA-256 under record-args=hash", not diffs and n_allow >= 5 and n_args >= 20,
      "\n".join(diffs))
rc = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_audit.py"), "--policy", cpol, "--checker",
                     os.path.join(HERE, "tools", "vdp_cert_check"), clog], capture_output=True, text=True)
check("the Copilot Warden's stream passes the audit, its record-args=hash calls recorded by their digest",
      rc.returncode == 0 and "varek_audit: PASS" in rc.stdout and
      all(cby.get(f"x{i}", {}).get("args_hashed") is True for i, c in enumerate(CALLS) if c[0].startswith("overdue")),
      rc.stdout[-1500:] + rc.stderr[-500:])
finish()
