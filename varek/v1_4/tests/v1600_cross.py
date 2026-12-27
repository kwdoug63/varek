#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_cross.py — test_v1600.sh section 11: the cross-check
(docs/security/v1.60-agent-gateway.md, D4 and D12, step 3). The same
tools/call calls, spelled byte for byte the same, decided two ways under the
same rules, for the same MCP server at the same address (port 443, the only
one Agent Gateway's servers may have):

  - by a run's proxy: tests/v1550_cross.py's run (gateway mode, a local agent
    calling a stand-in MCP server over TLS), its calls and rules saved, and
  - by `warden --decide-hooks` under a `hook agent-gateway` line, each call a
    request as varek-extproc hands it over.

An Agent Gateway request is a gateway call (D4), so each call's object, its
verdict, its rule, the rule's text and its arguments' SHA-256 under
record-args=hash must be the same both ways; and the bodies let go on must be
those the proxy sent the server, byte for byte. One thing is set aside: the
proxy's rules name the credential VAREK adds, which Agent Gateway's can't
(the agent brings its own, D8). Needs what tests/v1550_cross.py does, and
port 443 of this host.

    v1600_cross.py WARDEN WORKDIR      (as root; SEED=N repeats one)
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1600_standins import GWN, Keys, agw_ask  # noqa: E402

WARDEN, OUT = (os.path.abspath(x) for x in sys.argv[1:3])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.makedirs(OUT, exist_ok=True)
SEED = int(os.environ.get("SEED", str(int(time.time()))))
HOST = "omcp.example.com"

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


def finish():
    print(f"v1600_cross: {n} checks, {'FAILED' if failed else 'all passed'}")
    sys.exit(1 if failed else 0)


print(f"== 11. the cross-check: Agent Gateway's calls and a local agent's, decided alike (SEED={SEED}) ==")
dump, pout = os.path.join(OUT, "calls.json"), os.path.join(OUT, "v1550")
shutil.rmtree(pout, ignore_errors=True)       # its server's log is appended to
r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "tests", "v1550_cross.py"), WARDEN, pout],
                   env=dict(os.environ, SEED=str(SEED), V1550_CROSS_CALLS=dump, V1550_CROSS_PORT="443"),
                   capture_output=True, text=True, timeout=300, check=False)
ok = r.returncode == 0 and os.path.exists(dump) and "v1550_cross: 6 checks, all passed" in r.stdout
check("the proxy's run (tests/v1550_cross.py, the same seed, the server on port 443)", ok, r.stdout[-1500:] + r.stderr[-500:])
if not ok:
    finish()
with open(dump) as f:
    d = json.load(f)
CALLS, RULES, U = d["calls"], d["rules"], d["url"]


def recs(path):
    with open(path, errors="replace") as fh:
        return [json.loads(x) for x in fh if x.startswith("{")]


prec = recs(os.path.join(pout, "cross-proxy.jsonl"))
K = Keys(os.path.join(OUT, "keys"))
pol, log = os.path.join(OUT, "agw.txt"), os.path.join(OUT, "agw.jsonl")
with open(pol, "w") as f:
    f.write(f"require warden 1.60\nhook agent-gateway gateway={GWN}\nmcp gateway {U}\n" +
            "".join(r_.format(U=U) + "\n" for r_ in RULES))
SD = tempfile.mkdtemp(prefix="v1600c.")
os.chmod(SD, 0o711)
sock = os.path.join(SD, "w.sock")
answers = []
with open(log, "w") as lf:
    p = subprocess.Popen([WARDEN, pol, "--decide-hooks", sock, "--iap-keys", K.url, "--secrets-conf", K.conf],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=lf)
try:
    for _ in range(300):
        with open(log, errors="replace") as fh:
            if "deciding the calls of Agent Gateway" in fh.read() or p.poll() is not None:
                break
        time.sleep(0.05)
    tok = K.sign(f"https://{HOST}/")
    for i, (_, tool, args) in enumerate(CALLS):          # as tests/v1480_args_agent.py spells them, its id i + 10
        body = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%s%s}}' % (
            i + 10, json.dumps(tool), "" if args is None else ',"arguments":' + args)
        answers.append(agw_ask(sock, body.encode(), HOST, "/", tok))
finally:
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
    p.wait(15)
    shutil.rmtree(SD, ignore_errors=True)

arec = recs(log)
acalls = [x for x in arec if x.get("action") == "net.mcp"]
check("the Agent Gateway Warden decided each call, one record each",
      len(acalls) == len(CALLS) and None not in answers, f"{len(acalls)} of {len(CALLS)}; {open(log).read()[-600:]}")
if failed:
    finish()


def by_id(rs):
    return {int(x["rpc_id"]): x for x in rs if x.get("mcp_method") == "tools/call" and str(x.get("rpc_id", "")).isdigit()}


def rule_text(path, rec):
    with open(path) as fh:
        lines = fh.read().splitlines()
    k = rec.get("policy_line")
    return lines[k - 1].replace(" credential=tok", "") if type(k) is int and 1 <= k <= len(lines) else None


pby, aby = by_id([x for x in prec if x.get("action") == "net.mcp"]), by_id(acalls)
dup = next(i for i, c in enumerate(CALLS) if c[0] == "search_dup")
check("a call with a member named twice: refused unread both ways (mcp_unreadable)",
      dup + 10 not in pby and dup + 10 not in aby and acalls[dup]["rule"] == "mcp_unreadable" and answers[dup][0] == 403 and
      any(x.get("rule") == "mcp_unreadable" and x.get("mcp_error") == acalls[dup]["mcp_error"] for x in prec), acalls[dup])
diffs, n_allow, n_args = [], 0, 0
for i, (tag, _, _) in enumerate(CALLS):
    if i == dup:
        continue
    a, b = ((x.get("resolved"), x.get("decision_final"), x.get("rule"), rule_text(pp, x), x.get("args_sha256"))
            for x, pp in ((pby.get(i + 10, {}), os.path.join(pout, "cross-proxy.txt")), (aby.get(i + 10, {}), pol)))
    if a != b or a[0] is None:
        diffs.append(f"{tag}:\n    proxy          {a}\n    agent-gateway  {b}")
    n_allow += a[1] == "ALLOW"
    n_args += "#/" in str(a[0])
    st, js = answers[i]
    if (st, js) != (0, {}) if b[1] == "ALLOW" else \
            not (st == 200 and js.get("id") == i + 10 and js["result"]["isError"] is True):
        diffs.append(f"{tag}: answered {st} {js}, recorded {b[1]}")
check(f"each of the {len(CALLS) - 1} other calls: the same object, byte for byte ({n_args} with arguments read at the "
      f"policy's pointers), the same verdict ({n_allow} allowed, the others answered as the tool's error), the same rule and "
      f"rule text, the same arguments' SHA-256 under record-args=hash", not diffs and n_allow >= 5 and n_args >= 20,
      "\n".join(diffs))
got = sorted(x.get("body_sha256") for x in recs(os.path.join(pout, "got.jsonl")) if x.get("method") == "tools/call")
let = sorted(x["body_sha256"] for x in acalls if x["decision_final"] == "ALLOW")
check(f"the {len(let)} bodies let go on are the ones the proxy sent the server, byte for byte", got == let and let, (got, let))
r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_audit.py"), "--policy", pol, "--checker",
                    os.path.join(HERE, "tools", "vdp_cert_check"), log], capture_output=True, text=True, check=False)
check("the Agent Gateway stream passes the audit, its record-args=hash calls recorded by their digest",
      r.returncode == 0 and "varek_audit: PASS" in r.stdout and any(x.get("args_hashed") for x in acalls),
      r.stdout[-1500:] + r.stderr[-500:])
finish()
