#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1600_audit.py — test_v1600.sh section 10: `varek_audit` and the OCSF
export on Agent Gateway's streams (docs/security/v1.60-agent-gateway.md, D12,
step 3): those tests/v1600_agentgw.py wrote (sections 2 to 5), then forged
copies, each edited as someone holding the log would edit it and its hash
chain made to agree again (tests/log_rechain.py), so that only the audit's
reading of the records, or a signature under a pinned key, can stop it.

    v1600_audit.py AGENTGW_DIR WORKDIR
      AGENTGW_DIR: tests/v1600_agentgw.py's WORKDIR
"""
import concurrent.futures
import json
import os
import re
import subprocess
import sys

AGW, OUT = (os.path.abspath(x) for x in sys.argv[1:3])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT = os.path.join(HERE, "tools", "vdp_cert_check")
OCSF = os.path.join(HERE, "tools", "varek_ocsf.py")
POL = os.path.join(AGW, "main.txt")
REQ = "agent_gateway_request"
os.makedirs(OUT, exist_ok=True)
S = {k: os.path.join(AGW, k + ".jsonl") for k in ("main", "grants", "dry", "flags", "nokeys", "signed")}

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {str(why)[:1200]}" if why else ""))


def run(*cmd):
    r = subprocess.run([sys.executable, *cmd], capture_output=True, text=True, timeout=120, check=False)
    return r.returncode, r.stdout + r.stderr


def audit(log, pubkey=None):
    return run(os.path.join(HERE, "tools", "varek_audit.py"), "--policy", POL, "--checker", CERT,
               *(["--pubkey", pubkey] if pubkey else []), log)


def recs(path):
    with open(path) as f:
        return [json.loads(x) for x in f if x.startswith("{")]


def forge(src, name, edit):
    raw, dst = (os.path.join(OUT, name + x) for x in (".edited.jsonl", ".jsonl"))
    with open(raw, "w") as f:
        for r in edit(recs(src)):
            r.pop("chain", None)
            sig = r.pop("sig", None)
            r["chain"] = "0" * 96
            if sig is not None:
                r["sig"] = sig
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open(dst, "w") as f:
        subprocess.run([sys.executable, os.path.join(HERE, "tests", "log_rechain.py"), raw], stdout=f, check=True)
    return dst


print("== 10. the audit and the OCSF export (D12) ==")
with concurrent.futures.ThreadPoolExecutor(3) as ex:
    o = dict(zip(S, ex.map(lambda p: audit(p) if os.path.exists(p) else (None, "no stream"), S.values())))
m = re.search(r"(\d+) call records for (\d+) requests \((\d+) answered go on, (\d+) refused\), (\d+) calls allowed, (\d+) "
              r"certificates re-checked, (\d+) refusals asked", o["main"][1])
c = [int(x) for x in m.groups()] if m else [0] * 7
check("the calls' stream passes: each request and its call checked against each other, each allowed call's certificate "
      "and each refusal asked of the policy again", o["main"][0] == 0 and "varek_audit: PASS" in o["main"][1] and
      c[1] > c[0] >= 60 and c[2] == c[4] >= 40 and c[3] >= 60 and c[5] >= 40 and c[6] >= 10, o["main"][1])
check("... among them a call of a tool no rule can name (get_\u00e9t\u00e9), which the audit used to refuse",
      any(r.get("mcp_name") == "get_\u00e9t\u00e9" and r.get("resolved") == "" for r in recs(S["main"])))
check("... it says how many agents were verified, and that the keys were not Google's (the test's)",
      re.search(r"1 agent\(s\) verified, \d+ request\(s\) whose agent was not", o["main"][1]) and
      "NOTE the agents' names were checked with the keys at https://localhost" in o["main"][1], o["main"][1])
check("a run with a step_up call approved passes, the grant's one use re-checked", o["grants"][0] == 0, o["grants"][1])
check("requests refused before their call was read pass", o["flags"][0] == 0 and "0 call records for 2" in o["flags"][1],
      o["flags"][1])
check("a run that couldn't get Google's keys passes, its agent unverified",
      o["nokeys"][0] == 0 and "0 agent(s) verified, 1 request(s)" in o["nokeys"][1], o["nokeys"][1])
check("a dry run is verified as one, not enforced (exit 3), with what it let through counted",
      o["dry"][0] == 3 and "DRY RUN, NOT ENFORCED (4 call(s) the policy refuses were let through, and 5 request(s) refused "
      "unread)" in o["dry"][1], o["dry"][1])
PUB = os.path.join(AGW, "signed.key.pub")
SIGNED = os.path.exists(PUB)
if SIGNED:
    rc, x = audit(S["signed"], PUB)
    check("a signed run passes under its pinned key", rc == 0 and "integrity: signed\n" in x, x)
else:
    print("  SKIP   a signed run (tools/varek_keygen was not built)")


# --- the export
def ocsf(name):
    ev = os.path.join(OUT, name + ".ocsf")
    with open(ev, "w") as f:
        r = subprocess.run([sys.executable, OCSF, "--log", S[name], "--policy", POL, "--checker", CERT], stdout=f,
                           stderr=subprocess.PIPE, text=True, timeout=120, check=False)
    v = run(os.path.join(HERE, "tests", "ocsf_validate.py"), ev)
    w = run(OCSF, "--verify", ev, "--log", S[name], "--policy", POL, "--checker", CERT)
    with open(ev) as f:
        return (r.returncode, v[0], w[0]) == (0, 0, 0), r.stderr + v[1] + w[1], f.read()


for name in ("main", "dry", "nokeys"):
    good, why, text = ocsf(name)
    evs = [json.loads(x) for x in text.splitlines()]
    calls = {r["seq"]: r for r in recs(S[name]) if r.get("action") == "net.mcp"}
    reqs = {r[REQ]: r for r in recs(S[name]) if r.get("event") == REQ}
    api = {e["unmapped"]["varek"]["seq"]: e for e in evs if e["class_uid"] == 6003}
    rev = {e["unmapped"]["varek"]["agent_gateway"][REQ]: e for e in evs if e["unmapped"]["varek"].get("event") == REQ}
    bad = [] if good and set(api) == set(calls) and set(rev) == set(reqs) else ["not each record's event"]
    for r, e in [(calls[k], e) for k, e in api.items()] + [(reqs[k], e) for k, e in rev.items()]:
        ok = r.get("decision_final") == "ALLOW" or (r.get("answer") == "allowed" and r["rule"] == "mcp_allowed")
        through = r.get("enforced") is False or (r.get("dry_run") is True and r["answer"] == "allowed")
        if e["action"] != ("Allowed" if ok else "Denied") or \
                e["disposition"] != ("Allowed" if ok else "Detected" if through else "Blocked") or \
                e["actor"] != {"app_name": "Agent Gateway", "app_uid": recs(S[name])[0]["gateway"],
                               **({"session": {"uid": r["mcp_session_id"]}} if r.get("mcp_session_id") else {})} or \
                e["ai_agent"].get("uid") != r.get("agent") or \
                ("dst_endpoint" in e and e["dst_endpoint"]["hostname"] != r["mcp_url"].split("/")[2].split(":")[0]):
            bad.append(json.dumps(e)[:600])
    if re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ", text):
        bad.append("a signed header in the export")
    check({"main": "the OCSF export: each call an API Activity event and each request one of its own, the verified agent "
                   "the AI agent, the gateway the application; no signed header; valid OCSF 1.9.0, and --verify finds "
                   "them the stream's", "dry": "... a dry run's: detected, not blocked",
           "nokeys": "... and one whose agent wasn't verified names none"}[name], not bad, why + "\n".join(bad))

# --- the parser for Google SecOps (v1.59) reads the new platform's events; Google's own engine is asked in step 4,
#     with a sample added to integrations/secops/parser then
sys.path.insert(0, os.path.join(HERE, "tests"))
import secops_cbn as cbn  # noqa: E402

prog, lines = cbn.program(), []
for name in ("main", "dry", "nokeys"):
    with open(os.path.join(OUT, name + ".ocsf")) as f:
        lines += f.read().splitlines()
bad = [(x[:300], d[:2]) for x in lines if (d := cbn.compare(prog, x))]
check(f"the Google SecOps parser makes of each of the {len(lines)} events what `varek export --format secops` sends",
      lines and not bad, bad[:2])


# --- the CLI on these streams
def cli(*a):
    r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek"), *a], capture_output=True, text=True, timeout=60,
                       check=False, env={**os.environ, "NO_COLOR": "1", "VAREK_CONFIG": "/nonexistent"})
    return r.stdout + r.stderr


x = cli("refusals", "-n", "500", S["main"])
want = {200: "the tool's error"}
bad = []
for q in (r for r in recs(S["main"]) if r.get("event") == REQ and r["answer"] == "refused"):
    got = re.findall(r"the agent got (.*?) \((?:reference varek:\w+:(\d+); )?" + f"{REQ} {q[REQ]}, agent (.*)\\)", x)
    if got != [(want.get(q["status"], f"a JSON-RPC error in a {q['status']}"), str(q.get("decision", "")),
                q.get("agent") or "not verified: " + q["agent_unverified"])]:
        bad.append((q, got))
check("varek refusals: each refused request, decided or not, with what the agent got, its record and the agent",
      f"{c[3]} refused action(s)" in x and not bad, f"{bad[:2]} {x[-600:]}")
x = cli("refusals", S["dry"])
check("... a dry run's as let through, but another gateway's request, refused all the same",
      "10 refused action(s)" in x and "(9 not enforced)" in x and x.count("WOULD_REFUSE  ") == 9 and
      re.search(r"REFUSED +agent gateway .*\n.*another gateway than the policy's; the agent got a JSON-RPC error in a 403", x), x)
x = cli("policy", "suggest", S["dry"])
check("varek policy suggest reads the dry run, and overrules no deny",
      "Google's Agent Gateway, dry run (not enforcing)" in x and "tools/call delete_all    # NOT SUGGESTED" in x, x[-900:])

# --- the guide's own policy and coverage table
root = os.path.join(HERE, "..", "..", "docs")
with open(os.path.join(root, "install", "agent-gateway.md")) as f:
    guide = f.read()
with open(os.path.join(root, "security", "v1.60-agent-gateway.md")) as f:
    table = re.search(r"\| \| Decided by VAREK \|\n(?:\|.*\n)+", f.read()).group()
p = os.path.join(OUT, "guide.txt")
with open(p, "w") as f:
    f.write(re.search(r"```\n(require warden 1\.60\n.*?)```", guide, re.S).group(1))
r = subprocess.run([os.path.join(HERE, "tools", "vdp_check"), p, "lint"], capture_output=True, text=True, timeout=60, check=False)
q = subprocess.run([CERT, p, "hook"], capture_output=True, text=True, timeout=60, check=False)
check("the setup guide's policy loads, with nothing for lint to say, and its table is the design's (D15)",
      r.returncode == 0 and q.returncode == 0 and q.stdout.startswith("hook agent-gateway ") and table in guide and
      "7 rules, 0 can never fire" in r.stdout and len(r.stdout.splitlines()) == 2, r.stdout + r.stderr + q.stdout + q.stderr)


# --- forged streams
def of(rs, pred=lambda c, q: True):
    """a call's record and its request's"""
    q = {r["decision"]: r for r in rs if r.get("event") == REQ and "decision" in r}
    return next((r, q[r["seq"]]) for r in rs if r.get("action") == "net.mcp" and pred(r, q[r["seq"]]))


def ev(rs, name="run_start", **kw):
    return next(r for r in rs if r.get("event") == name and all(r.get(k) == v for k, v in kw.items()))


def denied(c, q):
    return c["rule"] == "policy_match" and c["mcp_name"].startswith("delete_")


def allowed(c, q):
    return c["rule"] == "mcp_allowed" and c.get("mcp_method") == "tools/call"


FORGED = []


def forged(label, *words, source="main"):
    def add(edit):
        def e(rs):
            r = edit(rs)
            return rs if r is None else r
        FORGED.append((label, words, source, edit.__name__, e))
        return edit
    return add


@forged("a call the policy denies, rewritten as allowed", "without an accepted certificate")
def f_allowed(rs):
    c_, q = of(rs, denied)
    c_.update(decision_raw="ALLOW", decision_final="ALLOW", rule="mcp_allowed", kernel_verdict="ALLOW", errno=0)
    q.update(answer="allowed", status=0, rule="mcp_allowed")
    q.pop("why")


@forged("a refused call whose request says it was let go on", "answered 'allowed' with status 0 by 'policy_match'")
def f_answer(rs):
    of(rs, denied)[1].update(answer="allowed", status=0)


@forged("an allowed call whose request says it was refused", "not allowed")
def f_refused(rs):
    of(rs, allowed)[1].update(answer="refused", status=403)


@forged("a refused call's deny line changed", "refused by policy line")
def f_line(rs):
    of(rs, denied)[0]["policy_line"] = 3


@forged("a request moved to the policy's other server", "not its own (https://docs-mcp.example.com:443/v1/mcp)")
def f_server(rs):
    of(rs, allowed)[1].update(authority="docs-mcp.example.com", path="/v1/mcp")


@forged("a call moved to a server the policy doesn't name", "which is no `mcp gateway` server of the policy")
def f_url(rs):
    c_, q = of(rs, allowed)
    c_["mcp_url"] = q["mcp_gateway"] = "https://evil.example.com:443/mcp"
    q["authority"] = "evil.example.com"


@forged("a call's agent changed", "is not its call's")
def f_agent(rs):
    of(rs, lambda c_, q: "agent" in c_)[0]["agent"] = "principal://someone-else"


@forged("an agent named in a request that came with no signed header", "no signed header came with it")
def f_nohdr(rs):
    c_, q = of(rs, lambda c_, q: "agent_header_sha256" not in q)
    for r in (c_, q):
        r.pop("agent_unverified")
        r["agent"] = "principal://someone"


@forged("the signed header itself written into a record", "otherwise than as a SHA-256 (D12)")
def f_header(rs):
    of(rs)[1]["agent_header_sha256"] = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ4In0.c2ln"


@forged("a request's record removed", "a request is missing or repeated")
def f_gone(rs):
    q = ev(rs, REQ, rule="agent_gateway_server")
    ev(rs, "run_end")["agent_gateway_requests"] -= 1
    return [r for r in rs if r is not q]


@forged("a request that names no decision, though its call has one", "names no decision, but the stream holds")
def f_nodec(rs):
    of(rs, denied)[1].pop("decision")


@forged("a request that names another's decision", "names the decision")
def f_dec(rs):
    of(rs, denied)[1]["decision"] += 1


@forged("a request for a server of the policy's, refused as for none", "refused as for no server of the policy")
def f_none(rs):
    q = ev(rs, REQ, rule="agent_gateway_server")
    q.update(authority="crm-mcp.example.com", path="/mcp")


@forged("a POST refused as another method", "a POST refused by agent_gateway_method")
def f_method(rs):
    ev(rs, REQ, rule="agent_gateway_method")["method"] = "POST"


@forged("a refusal's status changed", "answered 'refused' with status 200 by 'agent_gateway_address'")
def f_status(rs):
    ev(rs, REQ, rule="agent_gateway_address")["status"] = 200


@forged("a refusal the Warden doesn't write", "which the Warden does not write")
def f_rule(rs):
    ev(rs, REQ, rule="agent_gateway_address")["rule"] = "agent_gateway_busy"


@forged("a refusal in a run that enforces, marked as let through", "a refusal in a run that enforces marked enforced")
def f_enforced(rs):
    of(rs, denied)[0]["enforced"] = False


@forged("a refused call's object taken out, though a rule can name it", "with no object decided")
def f_object(rs):
    of(rs, lambda c_, q: c_["rule"] == "default_deny_unknown" and c_["resolved"])[0]["resolved"] = ""


@forged("... or its name replaced as well, its target left", "with no object decided")
def f_object2(rs):
    of(rs, lambda c_, q: c_["rule"] == "default_deny_unknown" and c_["resolved"])[0].update(resolved="", mcp_name="\u00e9")


@forged("a call's name changed", "is not its method's and name's")
def f_name(rs):
    of(rs, allowed)[0]["mcp_name"] = "get_other"


@forged("the arguments a rule decides on taken out", "the arguments")
def f_args(rs):
    c_ = of(rs, lambda c_, q: "#/region" in c_["resolved"])[0]
    c_["resolved"] = c_["target"]


@forged("why an unread call was refused, changed", "its call for")
def f_why(rs):
    of(rs, lambda c_, q: c_["rule"] == "mcp_unreadable")[1]["why"] = "something else"


@forged("a body over its rule's limit, in an allowed call", "over its rule's max_body")
def f_body(rs):
    of(rs, lambda c_, q: allowed(c_, q) and c_["max_body"] == 4096)[0]["body_len"] = 5000


@forged("a credential in a record", "which an Agent Gateway run's records do not")
def f_cred(rs):
    of(rs, allowed)[0]["credential"] = "crm"


@forged("an agent's system call among the decisions", "which decides only the calls Agent Gateway asks about")
def f_open(rs):
    of(rs, denied)[0]["action"] = "file.open"


@forged("run_start naming another gateway", "run_start's gateway")
def f_gateway(rs):
    ev(rs)["gateway"] = ev(rs)["gateway"].replace("egress-1", "egress-2")


@forged("... other servers", "run_start's mcp_gateways")
def f_servers(rs):
    ev(rs)["mcp_gateways"].pop()


@forged("... another issuer of the agents' names", "is not Google's (https://cloud.google.com/iap-egress)")
def f_issuer(rs):
    ev(rs)["agent_issuer"] = "https://accounts.example.com"


@forged("... another platform", "the policy has no `hook gemini` line", source="flags")
def f_platform(rs):
    ev(rs)["platform"] = "gemini"


@forged("run_end counting another number of requests", "run_end counts")
def f_count(rs):
    ev(rs, "run_end")["agent_gateway_requests"] += 1


@forged("a dry run's refusal not marked as let through", "not marked as let through", source="dry")
def f_dry(rs):
    of(rs)[0].pop("enforced")


@forged("... another gateway's request let go on", "by 'agent_gateway_name'", source="dry")
def f_dryname(rs):
    ev(rs, REQ, rule="agent_gateway_name").update(answer="allowed", status=0)


@forged("a dry run made to look as if it enforced", "in a run that is not a dry run", source="dry")
def f_undry(rs):
    ev(rs).pop("dry_run")


def one(f):
    label, words, source, name, edit = f
    rc_, x_ = audit(forge(S[source], name, edit))
    return "forged, refused: " + label, rc_ == 1 and all(w in x_ for w in words), x_


with concurrent.futures.ThreadPoolExecutor(3) as ex:
    for r in ex.map(one, FORGED):
        check(*r)

if SIGNED:
    def f_who(rs):
        for r in rs:
            if "agent" in r:
                r["agent"] = "principal://someone-else"
        return rs

    rc, x = audit(forge(S["signed"], "f_who", f_who), PUB)
    check("forged, refused: every record's agent changed alike, which only the signatures show",
          rc == 1 and "signature does not verify" in x, x)

print(f"v1600_audit: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
