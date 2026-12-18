#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1560_audit.py — test_v1560.sh section 8: `varek_audit` on Copilot
Studio's streams (docs/security/v1.56-copilot-studio.md, D9, step 4). It
audits the streams sections 2 to 7 wrote (the Warden's --decide-hooks on
Copilot requests, through its socket and through the front), a signed run
of its own, and forged copies: each edited as someone holding the log would
edit it, the hash chain made to agree again (tests/log_rechain.py), so only
the audit's reading of the records, or the signatures under a pinned key,
can stop it.

    v1560_audit.py COPILOT_DIR FRONT_DIR WORKDIR WARDEN   (as root)
      COPILOT_DIR: tests/v1560_copilot.py's WORKDIR; FRONT_DIR: tests/v1560_front.py's
"""
import glob
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from v1560_standins import Entra, request  # noqa: E402

CP, FRONT, OUT = (os.path.abspath(x) for x in sys.argv[1:4])
WARDEN = os.path.abspath(sys.argv[4])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT = os.path.join(HERE, "tools", "varek_audit.py")
CERT = os.path.join(HERE, "tools", "vdp_cert_check")
KEYGEN = os.path.join(HERE, "tools", "varek_keygen")
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
AP = "5d1a4c2e-0f3b-4e6a-8c9d-abcdefabcdef"
AU = "https://varek.example.org/copilot"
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
        print(f"  FAIL   {label}" + (f": {why}"[:900] if why else ""))


def audit(policy, *logs, pubkey=None):
    cmd = [sys.executable, AUDIT, "--policy", policy, "--checker", CERT] + \
          (["--pubkey", pubkey] if pubkey else []) + list(logs)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return r.returncode, r.stdout + r.stderr


def lines(path):
    with open(path) as f:
        return f.read().splitlines()


def recs(path):
    return [json.loads(x) for x in lines(path) if x.startswith("{")]


def forge(src, name, edit):
    """src's records, edited by edit(list of dicts) -> list of dicts, written
    back and the chain made to agree again"""
    out = edit(recs(src))
    raw = os.path.join(OUT, name + ".edited.jsonl")
    with open(raw, "w") as f:
        for r in out:
            r = dict(r)
            r.pop("chain", None)
            sig = r.pop("sig", None)
            r["chain"] = "0" * 96
            if sig is not None:
                r["sig"] = sig
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    dst = os.path.join(OUT, name + ".jsonl")
    with open(dst, "w") as f:
        subprocess.run([sys.executable, os.path.join(HERE, "tests", "log_rechain.py"), raw], stdout=f, check=True,
                       cwd=os.path.join(HERE, "tests"))
    return dst


def stream(d):
    s = sorted(glob.glob(os.path.join(FRONT, d, "hooks.*.jsonl")))
    return s[0] if s else None


print("== 8. the audit ==")
P = {k: os.path.join(CP, k + ".txt") for k in ("map", "scope", "dry", "base")}
S = {k: os.path.join(CP, k + ".jsonl") for k in ("map", "scope", "grants", "dry", "deadline", "start")}
rc, o = audit(P["map"], S["map"])
check("a Copilot Studio stream passes: each call on its type's address by its id, read again from its record (D3); "
      "allowed, refused by rule, by no rule, by its arguments; unmapped, unreadable and another tenant's requests; "
      "a body over 1 MiB",
      rc == 0 and "Copilot Studio hooks, complete" in o and "6 certificates re-checked" in o and
      "MCP arguments:" in o and "varek_audit: PASS" in o, o)
check("... two decisions of one correlation ID and plan step reported, not refused (D7)",
      "plan step(s) decided more than once" in o and "corr-1 plan-1/step-1" in o, o)
rc, o = audit(P["scope"], S["scope"])
check("the scope's stream passes: environments= and agents= in run_start as in the policy, the calls outside them "
      "refused before any rule (D4)", rc == 0 and "environments env-a,env-b, agents agent-a" in o, o)
rc, o = audit(P["map"], S["grants"])
check("the grants' stream passes: a step_up's grant proposed, approved, used once, then proposed again",
      rc == 0 and "varek_audit: PASS" in o, o)
rc, o = audit(P["map"], S["deadline"])
check("the deadline's stream passes: a request past the front's deadline refused unread (hook_deadline), a "
      "validation", rc == 0 and "1 validations" in o, o)
rc, o = audit(P["base"], S["start"])
check("the tokens' stream passes: 44 requests refused for their token, nothing read of them (D2); /validate "
      "answered ok with a good one (D1); run_end's counts", rc == 0 and "2 validations, 44 unauthorized" in o, o)
rc, o = audit(P["dry"], S["dry"])
check("a dry run's stream: verified, not enforced (exit 3), its refusals let through counted",
      rc == 3 and "VERIFIED: DRY RUN, NOT ENFORCED (3 call(s)" in o, o)
fp = os.path.join(FRONT, "front.txt")
for d, want in (("f.streams", 0), ("d.streams", 3)):
    s = stream(d)
    rc, o = audit(fp, s) if s else (None, f"no stream in {d}")
    check(f"the front's run {'(enforcing)' if want == 0 else '(dry run)'} passes", rc == want, o)
s = stream("e.streams")
rc, o = audit(os.path.join(FRONT, "d.draft.txt"), s) if s else (None, "no stream in e.streams")
check("... and the draft's, enforcing what the dry run suggested", rc == 0, o)
rc, o = audit(os.path.join(FRONT, "front.txt"), S["map"])
check("a stream audited under another policy than the one it ran with: refused",
      rc == 1 and "the Warden ran with" in o, o)


# the OCSF export (D9): each call an API Activity event, the Entra user its
# actor, the agent as ai_agent with Microsoft as its provider
def ocsf(name, policy):
    ev = os.path.join(OUT, name + ".ocsf")
    with open(ev, "w") as f:
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_ocsf.py"), "--log", S[name],
                            "--policy", policy, "--checker", CERT], stdout=f, stderr=subprocess.PIPE, text=True,
                           timeout=300)
    v = subprocess.run([sys.executable, os.path.join(HERE, "tests", "ocsf_validate.py"), ev], capture_output=True,
                       text=True)
    w = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_ocsf.py"), "--verify", ev, "--log",
                        S[name], "--policy", policy, "--checker", CERT], capture_output=True, text=True, timeout=300)
    return (r.returncode, v.returncode, w.returncode, r.stderr + v.stdout + v.stderr + w.stdout + w.stderr,
            [json.loads(x) for x in lines(ev) if x.startswith("{")])


for name, policy in (("map", P["map"]), ("dry", P["dry"]), ("start", P["base"])):
    erc, vrc, wrc, eo, evs = ocsf(name, policy)
    calls = [r for r in recs(S[name]) if r.get("hook") == "copilot" and "decision_final" in r]
    frames = [r for r in recs(S[name]) if r.get("event") == "hook_frame"]
    api = [e for e in evs if e.get("class_uid") == 6003]
    fev = [e for e in evs if e.get("unmapped", {}).get("varek", {}).get("event") == "hook_frame"]
    by = {e["unmapped"]["varek"]["record"].get("seq"): e for e in api}
    good = erc == 0 and vrc == 0 and wrc == 0 and len(api) == len(calls) and len(fev) == len(frames)
    why = [] if good else [f"{erc} {vrc} {wrc} {len(api)}/{len(calls)} {len(fev)}/{len(frames)}"]
    for r in calls:
        e = by.get(r["seq"]) or {}
        actor, ag = e.get("actor") or {}, e.get("ai_agent") or {}
        addr = r["target"].split("#tools/call#")[0]
        ok = (e.get("api", {}).get("operation") == "tools/call"
              and e["api"].get("service", {}).get("name") == (addr if addr != "-" else r.get("copilot_tool_type",
                                                                                              "unknown"))
              and e.get("resources") == [dict({"name": r.get("copilot_tool_name") or r.get("copilot_tool_id", ""),
                                               "type": "tool"}, **({"uid": r["copilot_tool_id"]}
                                                                   if r.get("copilot_tool_id") else {}))]
              and "process" not in actor
              and actor.get("user", {}).get("uid") == r.get("copilot_user_id")
              and actor.get("app_uid") == r.get("copilot_token_app")
              and actor.get("session", {}).get("uid") == r.get("copilot_conversation_id")
              and ag.get("uid") == r.get("copilot_agent_id") and ag.get("ai_model", {}).get("ai_provider") == "Microsoft"
              and e["api"].get("request", {}).get("uid") == f"{r.get('copilot_correlation_id') or '-'}#{r['hook_frame']}"
              and e.get("action") == ("Allowed" if r["decision_final"] == "ALLOW" else "Denied")
              and (r["decision_final"] == "ALLOW" or name != "dry" or e.get("disposition") == "Detected")
              and not any(w in json.dumps(e) for w in ("planner-secret", "userMessage", "chatHistory")))
        if not ok:
            good = False
            why.append(json.dumps(e)[:700])
    for e, r in zip(fev, frames):
        allow = r.get("rule") in ("hook_allowed", "hook_validate")
        if e.get("action") != ("Allowed" if allow else "Denied") or \
                (not allow and r.get("answer") != "unauthorized" and
                 e.get("disposition") != ("Detected" if name == "dry" else "Blocked")) or \
                e["unmapped"]["varek"]["hook_frame"].get("reference_id") != r.get("reference_id"):
            good = False
            why.append(json.dumps(e)[:700])
    label = {"map": "the OCSF export: each call an API Activity event, tools/call of the tool's id at its type's "
                    "address, its name; the Entra user its actor, with the conversation and the token's application; "
                    "the agent as ai_agent, Microsoft its provider; each request's answer an event; nothing of the "
                    "planner's context; valid OCSF 1.9.0, and --verify finds them the stream's",
             "dry": "... a dry run's: its refusals detected, not blocked",
             "start": "... requests refused for their token and validations: an event each, the 401s denied"}[name]
    check(label, good, eo + "\n".join(why))


# a signed run of its own, through the socket, with the stand-in Entra
def ask(sock, token, body, kind=2, corr="corr-s"):
    tk = token.encode()
    b = b"" if body is None else json.dumps(body).encode()
    meta = struct.pack("<II72s40s", len(tk), 0, corr.encode(), b"2025-05-01")
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(15)
    try:
        s.connect(sock)
        s.sendall(struct.pack("<IIQQ", 0x314B4857, kind, len(meta) + len(tk) + len(b), 0) + meta + tk + b)
        m = struct.unpack("<I", s.recv(4))[0]
        d = b""
        while len(d) < m:
            c = s.recv(m - len(d))
            if not c:
                break
            d += c
        st, _, js = d.decode().partition(" ")
        return int(st), json.loads(js)
    except (OSError, ValueError, struct.error):
        return None
    finally:
        s.close()


def signed_run():
    if not os.access(KEYGEN, os.X_OK):
        return None
    d = os.path.join(OUT, "signed")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "streams"))
    sd = tempfile.mkdtemp(prefix="v1560a.")
    os.chmod(sd, 0o711)
    e = Entra(os.path.join(d, "entra"), T)
    pol = os.path.join(d, "signed.txt")
    with open(pol, "w") as f:
        f.write(f"require warden 1.56\nhook copilot tenant={T} app={AP} audience={AU}\n"
                "allow mcp https://prebuilt.copilot.invalid/ tools/call search_web\n"
                "allow mcp https://connector.copilot.invalid/ tools/call send_mail arg /bcc absent\n")
    key = os.path.join(d, "s.key")
    subprocess.run([KEYGEN, key], check=True, capture_output=True)
    sock = os.path.join(sd, "s.sock")
    p = subprocess.Popen([WARDEN, pol, "--decide-hooks", sock, "--hooks-streams", os.path.join(d, "streams"),
                          "--sign-key", key, "--checkpoint-every", "2", *e.warden_args()],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(os.path.join(d, "err"), "w"))
    answers = []
    try:
        for _ in range(200):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        good = e.mint(AP, AU)
        answers.append(ask(sock, good, None, kind=1))
        answers.append(ask(sock, good, request("search_web", "PrebuiltToolDefinition", "Search the web", tenant=T)))
        answers.append(ask(sock, good, request("send_mail", "ConnectorToolDefinition", "Send an email (V2)",
                                               inputs={"to": "bo@contoso.com", "bcc": "x@evil.example"}, tenant=T)))
        answers.append(ask(sock, e.mint(AP, AU, exp=int(time.time()) - 60), request("search_web", "PrebuiltToolDefinition", "S", tenant=T)))
        answers.append(ask(sock, good, request("send_mail", "ConnectorToolDefinition", "Send an email (V2)",
                                               inputs={"to": "bo@contoso.com"}, tenant=T)))
    finally:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        e.stop()
        shutil.rmtree(sd, ignore_errors=True)
    segs = sorted(glob.glob(os.path.join(d, "streams", "hooks.*.jsonl")))
    return pol, key + ".pub", segs[0] if segs else None, answers


r = signed_run()
if r is None:
    print("  SKIP   a signed Copilot stream (varek_keygen not built)")
    SP = SS = PUB = None
else:
    SP, PUB, SS, answers = r
    rc, o = audit(SP, SS, pubkey=PUB) if SS else (None, "no stream")
    check("a signed Copilot stream (--sign-key, --hooks-streams), under the pinned key: integrity signed, PASS; a "
          "validation, an allowed call, a block, an expired token, an allowed call",
          [a and a[0] for a in answers] == [200, 200, 200, 401, 200] and
          answers[2][1].get("blockAction") is True and rc == 0 and "integrity: signed\n" in o and
          "5 requests (2 answered allow, 1 block, 1 validations, 1 unauthorized)" in o, f"{answers} {o}")

# forgeries, each refused
src, pol = S["map"], P["map"]


def first(rs, pred):
    return next(r for r in rs if pred(r))


def f_answer(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("answer") == "block" and r.get("decisions"))
    fr.update(answer="allow", rule="hook_allowed")
    fr.pop("deny_reason")
    fr.pop("reference_id")
    return rs


rc, o = audit(pol, forge(src, "answer", f_answer))
check("forged: a request's answer changed from block to allow: refused (its call calls for block, D6)",
      rc == 1 and "but its call says" in o and "calls for block" in o, o)


def f_type(rs):
    c = first(rs, lambda r: r.get("decision_final") == "ALLOW")
    c["copilot_tool_type"] = "FlowToolDefinition"
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("decisions") == [c["seq"]])
    fr["copilot_tool_type"] = "FlowToolDefinition"
    return rs


rc, o = audit(pol, forge(src, "type", f_type))
check("forged: an allowed call's tool type changed in its records (a connector passed off as a flow): refused, "
      "its address read again from its type (D3)", rc == 1 and "its type's address and its id, D3" in o, o)


def f_id(rs):
    c = first(rs, lambda r: r.get("decision_final") == "ALLOW")
    c["copilot_tool_id"] = "delete_all"
    return rs


rc, o = audit(pol, forge(src, "id", f_id))
check("forged: an allowed call's tool id changed in its record: refused (not its object's, nor its request's)",
      rc == 1 and "its type's address and its id" in o and "copilot_tool_id" in o, o)


def f_removed(rs):
    c = first(rs, lambda r: r.get("decision_final") == "DENY" and r.get("rule") == "policy_match")
    gone = c["seq"]
    out = []
    for r in rs:
        if r is c:
            continue
        if isinstance(r.get("seq"), int) and "decision_final" in r and r["seq"] > gone:
            r["seq"] -= 1
        if r.get("event") == "run_end":
            r["records"] -= 1
        if r.get("event") == "hook_frame" and r.get("decisions") and r["decisions"][0] > gone:
            r["decisions"] = [x - 1 for x in r["decisions"]]
        out.append(r)
    return out


rc, o = audit(pol, forge(src, "removed", f_removed))
check("forged: a refused call's record removed (later seqs and run_end made to agree): refused (its request "
      "lists it)", rc == 1 and "but the stream holds" in o, o)


def f_dry(rs):
    first(rs, lambda r: r.get("decision_final") == "DENY" and r.get("rule") == "default_deny_unknown")["enforced"] = False
    return rs


rc, o = audit(pol, forge(src, "dry", f_dry))
check("forged: a refusal in a run that enforces marked as let through: refused",
      rc == 1 and "in a run that enforces, marked enforced False" in o, o)


def f_tenant(rs):
    first(rs, lambda r: r.get("event") == "run_start")["tenant"] = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    return rs


rc, o = audit(pol, forge(src, "tenant", f_tenant))
check("forged: run_start naming another tenant: refused (not the policy's, D4)",
      rc == 1 and "run_start's tenant" in o and "is not the policy's" in o, o)


def f_agent_tenant(rs):
    c = first(rs, lambda r: r.get("decision_final") == "ALLOW")
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("decisions") == [c["seq"]])
    for x in (c, fr):
        x["copilot_agent_tenant"] = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    return rs


rc, o = audit(pol, forge(src, "agent_tenant", f_agent_tenant))
check("forged: an allowed call's agent moved to another tenant: refused (decided under the policy, D4)",
      rc == 1 and "agent's tenant" in o and "is not the policy's (D4)" in o, o)


def f_scope(rs):
    c = first(rs, lambda r: r.get("rule") == "hook_scope")
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("decisions") == [c["seq"]])
    for x in (c, fr):
        x["copilot_environment"], x["copilot_agent_id"] = "env-a", "agent-a"
    return rs


rc, o = audit(P["scope"], forge(S["scope"], "scope", f_scope))
check("forged: a call refused as out of scope, its environment and agent rewritten to listed ones: refused",
      rc == 1 and "refused as out of scope, but its agent and environment are in the policy's lists" in o, o)


def f_app(rs):
    c = first(rs, lambda r: r.get("decision_final") == "ALLOW")
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("decisions") == [c["seq"]])
    for x in (c, fr):
        x["copilot_token_app"] = "11111111-2222-3333-4444-555555555555"
    return rs


rc, o = audit(pol, forge(src, "app", f_app))
check("forged: an allowed call's token rewritten as another application's: refused (D2)",
      rc == 1 and "under a token of the application" in o, o)


def f_unauth(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("rule") == "hook_token")
    fr["copilot_tool_id"] = "search_web"
    return rs


rc, o = audit(P["base"], forge(S["start"], "unauth", f_unauth))
check("forged: a request refused for its token, with something of its body in its record: refused (a request "
      "whose token fails is not read, D2)", rc == 1 and "a request whose token fails is not read" in o, o)


def f_validate(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("type") == "validate" and
               r.get("rule") == "hook_token")
    fr.update(answer="ok", rule="hook_validate")
    fr.pop("deny_reason")
    fr.pop("reference_id")
    for r in rs:
        if r.get("event") == "run_end":
            r["validates"] += 1
            r["unauthorized"] -= 1
    return rs


rc, o = audit(P["base"], forge(S["start"], "validate", f_validate))
check("forged: a /validate with a bad token recorded as answered ok (run_end made to agree): refused (D1: ok only "
      "with a good token)", rc == 1 and "decided without its token's SHA-256" in o, o)


def f_planner(rs):
    first(rs, lambda r: r.get("decision_final") == "ALLOW")["userMessage"] = "the user's own words"
    return rs


rc, o = audit(pol, forge(src, "planner", f_planner))
check("forged: the planner's context written into a call's record: refused (D5)",
      rc == 1 and "holds the planner's context" in o, o)


def f_reason(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("answer") == "block" and r.get("decisions"))
    fr["deny_reason"] = "VAREK refused Something else: no mcp rule allows it"
    return rs


rc, o = audit(pol, forge(src, "reason", f_reason))
check("forged: a block's reason naming another tool: refused (D6)",
      rc == 1 and "its reason does not name its tool" in o, o)


def f_ref(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("answer") == "block" and r.get("decisions"))
    fr["reference_id"] = fr["reference_id"].rsplit(":", 1)[0] + ":0"
    return rs


rc, o = audit(pol, forge(src, "ref", f_ref))
check("forged: a block's reference pointing at another record: refused (D6)",
      rc == 1 and "its reference" in o and "is not its call's record" in o, o)


def f_dropped(rs):
    fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("rule") == "hook_size")
    for r in rs:
        if r.get("event") == "run_end":
            r["frames"] -= 1
    return [r for r in rs if r is not fr]


rc, o = audit(pol, forge(src, "dropped", f_dropped))
check("forged: a refused request's record removed (run_end made to agree): refused (the requests are numbered; "
      "renumbering them too is what the signatures stop)", rc == 1 and "a request is missing or repeated" in o, o)

if SS:
    def f_user(rs):
        c = first(rs, lambda r: r.get("decision_final") == "ALLOW")
        fr = first(rs, lambda r: r.get("event") == "hook_frame" and r.get("decisions") == [c["seq"]])
        for x in (c, fr):
            x["copilot_user_id"] = "user-someone-else"
        return rs

    fs = forge(SS, "signed", f_user)
    rc, o = audit(SP, fs)
    check("forged: who asked (a call's user) changed and re-chained, a change no record's reading shows: refused by "
          "the signatures the editor could not make again", rc == 1 and "signature does not verify" in o, o)
    try:
        import cryptography  # noqa: F401
        key = os.path.join(OUT, "other.key")
        if not os.path.exists(key):
            subprocess.run([KEYGEN, key], check=True, capture_output=True)
        rs_ = os.path.join(OUT, "resigned.jsonl")
        with open(rs_, "w") as f:
            subprocess.run([sys.executable, os.path.join(HERE, "tests", "log_rechain.py"), "--resign", key, fs],
                           stdout=f, check=True, cwd=os.path.join(HERE, "tests"))
        rc0, o0 = audit(SP, rs_)
        rc, o = audit(SP, rs_, pubkey=PUB)
        check("... signed again with the editor's own key: passes only as 'key not pinned'; under the pinned key, "
              "refused", rc0 == 0 and "key not pinned" in o0 and rc == 1, o0 + o)
    except ImportError:
        print("  SKIP   ... signed again with the editor's own key (Python's cryptography package not installed)")

print(f"v1560_audit: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
