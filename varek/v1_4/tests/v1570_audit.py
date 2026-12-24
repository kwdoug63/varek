#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1570_audit.py — test_v1570.sh section 8: `varek_audit` on ChatGPT's
streams (docs/security/v1.57-chatgpt-enterprise.md, D10, step 4). It audits
the streams tests/v1570_chatgpt.py wrote (sections 2 to 7: the Warden's
--decide-hooks on ChatGPT's requests, through its socket and through the
front, a dry run, one in a DNS outage and a signed run), then forged copies: each edited as
someone holding the log would edit it, the hash chain made to agree again
(tests/log_rechain.py), so only the audit's reading of the records, or the
signatures under a pinned key, can stop it.

    v1570_audit.py CHATGPT_DIR WORKDIR [gemini]
      CHATGPT_DIR: tests/v1570_chatgpt.py's WORKDIR

v1.58 step 4 (docs/security/v1.58-gemini-enterprise.md, D10; test_v1580.sh's
section 9): with `gemini`, the same on that script's Gemini streams, their
records gemini_*, and what differs: the policy's audience=, and no field of a
call's _meta (D6).
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

GPT, OUT = (os.path.abspath(x) for x in sys.argv[1:3])
PL = sys.argv[3] if len(sys.argv) > 3 else "chatgpt"
WHO, MAKER = {"chatgpt": ("ChatGPT", "OpenAI"), "gemini": ("Gemini", "Google")}[PL]
GEM = PL == "gemini"
OTHER = "chatgpt" if GEM else "gemini"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT = os.path.join(HERE, "tools", "varek_audit.py")
CERT = os.path.join(HERE, "tools", "vdp_cert_check")
os.makedirs(OUT, exist_ok=True)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if GEM:
        label = label.replace("ChatGPT", WHO).replace("OpenAI", MAKER)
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


def recs(path):
    with open(path) as f:
        return [json.loads(x) for x in f.read().splitlines() if x.startswith("{")]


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


def first(rs, pred):
    return next(r for r in rs if pred(r))


def counts(o):
    m = re.search(r"for (\d+) requests \((\d+) forwarded, (\d+) unauthorized, (\d+) on no route, (\d+) unavailable\), "
                  r"(\d+) calls \((\d+) allowed\)", o)
    return [int(x) for x in m.groups()] if m else None


print(f"== {9 if GEM else 8}. the audit ==")
P = {k: os.path.join(GPT, k + ".txt") for k in ("a", "d", "f", "n", "s", "u", "aud")}
S = {k: os.path.join(GPT, k + ".jsonl") for k in ("a", "d", "n", "s", "u", "aud", "c-warden")}
if not all(os.path.exists(P[k]) for k in ("a", "d", "f", "n", "s", "u")) or not os.path.exists(S["a"]):
    print(f"  SKIP   section {9 if GEM else 8} (tests/v1570_chatgpt.py's streams are not there: it needs root)")
    print(f"v1570_audit: {n} checks, all passed")
    sys.exit(0)

rc, o = audit(P["a"], S["a"])
c = counts(o)
check("the calls' stream passes: requests refused for 13 kinds of bad token (no claims, nothing handed on), on no "
      "route, unavailable; forwarded ones, each connection dialed to its route's gateway by the gateway line, its "
      "call decided as a gateway call (allowed, narrowed, refused by rule and by none, step_up and defer refused at "
      "once, unreadable), refused off its route, closed with the server's status and the answer's SHA-256",
      rc == 0 and f"{WHO} hooks, complete" in o and c is not None and c[2] >= 13 and c[3] >= 2 and c[4] >= 1 and
      c[1] >= 20 and c[6] >= 5 and "narrowed by their rule's drops and sets" in o and "MCP arguments:" in o and
      "varek_audit: PASS" in o, o)
check("... the issuer, base, clients and user header the policy's, read again from the checker",
      f"clients {PL}-connector-1,other, user header X-Varek-User; 1 route(s), 1 user(s)" in o, o)
rc, o = audit(P["d"], S["d"])
check("a dry run's stream: verified, not enforced (exit 3), its refusal let through counted",
      rc == 3 and "VERIFIED: DRY RUN, NOT ENFORCED (1 call(s)" in o and "DRY RUN, complete" in o, o)
fs = sorted(glob.glob(os.path.join(GPT, "f.streams", "hooks.*.jsonl")))
rc, o = audit(P["f"], *fs[:1]) if fs else (None, "no stream in f.streams")
check("the front's run (varek hooks serve --policy, --hooks-streams) passes", rc == 0 and "varek_audit: PASS" in o, o)
if GEM:
    dpol = os.path.join(GPT, "door.txt")
    if os.path.getsize(os.path.join(GPT, "d-warden.jsonl")):
        rc, o = audit(dpol, os.path.join(GPT, "d-warden.jsonl"))
        check("the Warden behind the Google Cloud Run door passes: varek hooks check's calls",
              rc == 0 and "varek_audit: PASS" in o, o)
    rc, o = audit(P["aud"], S["aud"])
    c = counts(o)
    check("a policy with audience= passes: two routes, one audience, the audience the policy's, read again from the "
          "checker; tokens of any other audience refused", rc == 0 and "varek_audit: PASS" in o and c is not None and
          c[1] == 3 and c[2] >= 6 and "audience api://default, clients gemini-connector-1; 2 route(s)" in o, o)
else:
    rc, o = audit(P["f"], S["c-warden"]) if os.path.exists(S["c-warden"]) else (None, "no c-warden stream")
    check("the Warden started on its own (the front with --routes-from) passes: varek hooks check's calls",
          rc == 0 and "varek_audit: PASS" in o, o)
rc, o = audit(P["n"], S["n"])
c = counts(o)
check("a run in a DNS outage passes: its requests forwarded, each connection refused when the server's name did not "
      "resolve", rc == 0 and "varek_audit: PASS" in o and c is not None and c[1] == 2 and c[5] == 0, o)
rc, o = audit(P["u"], S["u"])
c = counts(o)
check("a run whose front sent no request on four connections it was handed (one closed at once, one in the middle of "
      "the head, one not HTTP, one open when the Warden stopped) passes, the four counted (v1.57.0's audit refused "
      "it)", rc == 0 and "varek_audit: PASS" in o and c is not None and c[1] == 5 and c[5] == 1 and
      "4 connection(s) ended before a request was read" in o, o)
PUB = os.path.join(GPT, "s.key.pub")
have_signed = os.path.exists(S["s"]) and os.path.exists(PUB)
if have_signed:
    rc, o = audit(P["s"], S["s"], pubkey=PUB)
    check("the signed run, under its pinned key: integrity signed, PASS",
          rc == 0 and "integrity: signed\n" in o and "varek_audit: PASS" in o, o)
else:
    print("  SKIP   the signed run (tools/varek_keygen was not built)")
rc, o = audit(P["d"], S["a"])
check("a stream audited under another policy than the one it ran with: refused",
      rc == 1 and "the Warden ran with" in o, o)



# the OCSF export (D10): each call an API Activity event, the user the token names its actor (the issuer its idp,
# the token's SHA-256 the delegation), ChatGPT the client, the upstream the destination; each request an event
def ocsf(name):
    ev = os.path.join(OUT, name + ".ocsf")
    with open(ev, "w") as f:
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_ocsf.py"), "--log", S[name],
                            "--policy", P[name], "--checker", CERT], stdout=f, stderr=subprocess.PIPE, text=True,
                           timeout=300)
    v = subprocess.run([sys.executable, os.path.join(HERE, "tests", "ocsf_validate.py"), ev], capture_output=True,
                       text=True)
    w = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_ocsf.py"), "--verify", ev, "--log",
                        S[name], "--policy", P[name], "--checker", CERT], capture_output=True, text=True, timeout=300)
    with open(ev) as f:
        text = f.read()
    return (r.returncode, v.returncode, w.returncode, r.stderr + v.stdout + v.stderr + w.stdout + w.stderr,
            [json.loads(x) for x in text.splitlines() if x.startswith("{")], text)


for name in ("a", "d", "n", "u") + (("s",) if have_signed else ()) + (("aud",) if GEM else ()):
    erc, vrc, wrc, eo, evs, text = ocsf(name)
    rs = recs(S[name])
    reqs = {r[PL + "_request"]: r for r in rs if r.get("event") == PL + "_request"}
    calls = [r for r in rs if r.get("action") == "net.mcp"]
    api = {e["unmapped"]["varek"]["record"].get("seq"): e for e in evs if e.get("class_uid") == 6003}
    rev = [e for e in evs if e.get("unmapped", {}).get("varek", {}).get("event") == PL + "_request"]
    good = erc == 0 and vrc == 0 and wrc == 0 and len(api) == len(calls) and len(rev) == len(reqs)
    why = [] if good else [f"{erc} {vrc} {wrc} {len(api)}/{len(calls)} {len(rev)}/{len(reqs)}"]
    for c in calls:
        e, q = api.get(c["seq"]) or {}, reqs.get(c.get(PL + "_request")) or {}
        actor, user = e.get("actor") or {}, (e.get("actor") or {}).get("user") or {}
        u = re.fullmatch(r"https://([^/:]+):(\d+)/.*", c.get("mcp_url", ""))
        ok = (user.get("uid") == q.get(PL + "_sub") == c.get(PL + "_sub") and
              user.get("email_addr") == q.get(PL + "_email") and actor.get("app_name") == WHO and
              actor.get("app_uid") == q.get(PL + "_client") and actor.get("idp", {}).get("uid") == q.get(PL + "_iss")
              and "process" not in actor and e.get("delegation", {}).get("uid") == q.get(PL + "_token_sha256") and
              e.get("src_endpoint", {}).get("name") == WHO and
              e.get("ai_agent", {}).get("ai_model", {}).get("ai_provider") == MAKER and
              e.get("api", {}).get("service", {}).get("name") == c.get("mcp_url") and u is not None and
              e.get("dst_endpoint", {}).get("hostname") == u.group(1) and
              e.get("dst_endpoint", {}).get("port") == int(u.group(2)) and
              e.get("action") == ("Allowed" if c["decision_final"] == "ALLOW" else "Denied") and
              (c["decision_final"] == "ALLOW" or e.get("disposition") == ("Detected" if name == "d" else "Blocked")))
        if not ok:
            good = False
            why.append(json.dumps(e)[:700])
    for e in rev:
        q = reqs.get(e["unmapped"]["varek"].get(PL, {}).get("request")) or {}
        fw = q.get("answer") == "forwarded"
        if e.get("action") != ("Allowed" if fw else "Denied") or \
                (fw and (e.get("actor") or {}).get("user", {}).get("uid") != q.get(PL + "_sub")) or \
                (not fw and "user" in (e.get("actor") or {})):
            good = False
            why.append(json.dumps(e)[:700])
    if re.search(r"eyJ[A-Za-z0-9_-]+\.eyJ", text) or "Austin" in text or "ChatGPT/1" in text:
        good = False
        why.append("a token, or the user's location or agent, in the export")
    if OTHER in text.lower() or (GEM and "openai" in text.lower()):
        good = False
        why.append(f"{OTHER} named in the export of a {PL} run")
    for r in rs:                                 # a connection no request was read on: its user, to its server
        if r.get("event") == "proxy_unreadable":
            q = first(rs, lambda x: x.get("answer") == "forwarded" and x.get("proxy_conn") == r["proxy_conn"])
            e = [x for x in evs if x["unmapped"]["varek"].get("event") == "proxy_unreadable" and
                 x["unmapped"]["varek"].get("proxy_conn") == r["proxy_conn"]]
            if len(e) != 1 or e[0]["actor"].get("user", {}).get("uid") != q[PL + "_sub"] or \
                    e[0]["src_endpoint"].get("name") != WHO or e[0].get("action") != "Denied" or \
                    e[0]["dst_endpoint"].get("hostname") != q["mcp_gateway"].split("/")[2].split(":")[0]:
                good = False
                why.append(json.dumps(e)[:900])
    label = {"a": "the OCSF export: each call an API Activity event, the user its token names the actor (the issuer "
                  "its idp, the token's SHA-256 the delegation, ChatGPT the client application), the upstream the "
                  "destination, OpenAI the agent's provider; each request an event of its own, the refused ones with "
                  "no user; no token, nor the user's location or agent; valid OCSF 1.9.0, and --verify finds them "
                  "the stream's",
             "d": "... a dry run's: its refusal detected, not blocked",
             "n": "... an outage's: its requests exported, with no call",
             "u": "... that of a front that sent nothing: each connection refused, its request's user to its server",
             "aud": "... that of a policy with audience=",
             "s": "... a signed run's"}[name]
    check(label, good, eo + "\n".join(why))

# forgeries, each refused
src, pol = S["a"], P["a"]


def fwd(rs, pred=lambda r: True):
    """a forwarded request whose call was recorded, and that call"""
    for q in rs:
        if q.get("event") == PL + "_request" and q.get("answer") == "forwarded":
            m = [r for r in rs if r.get("action") == "net.mcp" and r.get("proxy_conn") == q.get("proxy_conn")]
            if m and pred(m[0]):
                return q, m[0]
    raise LookupError


def forged(name, edit, label, *words, policy=None, source=None, pubkey=None):
    rc, o = audit(policy or pol, forge(source or src, name, edit), pubkey=pubkey)
    check("forged: " + label, rc == 1 and all(w in o for w in words), o)


def f_route(rs):
    q, _ = fwd(rs)
    q[PL + "_route"] = q[PL + "_route"].replace("varek.example.com", "varek.example.org")
    return rs


forged("route", f_route, "a forwarded request moved to a route no gateway of the policy has: refused (D12)",
       "which is no route of the policy (D12)")


def f_gateway(rs):
    q, _ = fwd(rs)
    p = first(rs, lambda r: r.get("action") == "net.proxy" and r.get("proxy_conn") == q["proxy_conn"])
    p["target"] = p["resolved"] = "other.example.com:443"
    return rs


forged("gateway", f_gateway, "a forwarded request's connection rewritten as dialed to another host: refused (not "
       "its route's gateway)", "not on its route's gateway")


def f_issuer(rs):
    fwd(rs)[0][PL + "_iss"] = "https://login.example.com"
    return rs


forged("issuer", f_issuer, "a forwarded request's token rewritten as another issuer's: refused (D3)",
       "not the policy's", "(D3)")


def f_client(rs):
    fwd(rs)[0][PL + "_client"] = "someone-else"
    return rs


forged("client", f_client, "a forwarded request's token rewritten as another client's: refused (D3, clients=)",
       "of the client 'someone-else', not one of the policy's")


def f_expired(rs):
    q = fwd(rs)[0]
    q[PL + "_token_exp"] = q["timestamp_ns"] // 10**9 - 1000
    return rs


forged("expired", f_expired, "a forwarded request's token rewritten as expired 1,000 s before it: refused (past "
       "the skew, D3)", "with a token that expired at")


def f_token(rs):
    q = fwd(rs)[0]
    q[PL + "_token_sha256"] = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyLWFuYSJ9.c2lnbmF0dXJlLWJ5dGVz"
    return rs


forged("token", f_token, "a user's token written into a request's record: refused (only its SHA-256 is kept, D10)",
       "a token value in the stream", "otherwise than as a SHA-256")


def f_unauth_claims(rs):
    q = first(rs, lambda r: r.get("event") == PL + "_request" and r.get("answer") == "unauthorized")
    q[PL + "_sub"] = "user-ana"
    return rs


forged("unauth_claims", f_unauth_claims, "a request refused for its token, given a user: refused (a token that "
       "failed has no claims, D3)", "has no claims (D3)")


def f_unauth_conn(rs):
    q = first(rs, lambda r: r.get("event") == PL + "_request" and r.get("answer") == "unauthorized")
    q["proxy_conn"] = 999
    return rs


forged("unauth_conn", f_unauth_conn, "a request refused for its token, given a connection: refused (only a "
       "forwarded request is handed one)", "only a forwarded request is")


def f_sub(rs):
    fwd(rs)[1][PL + "_sub"] = "user-someone-else"
    return rs


forged("sub", f_sub, "a call's user changed in its record: refused (not its request's user)",
       "not its request's user")


def f_conn(rs):
    q, m = fwd(rs)
    m[PL + "_request"] = q[PL + "_request"] + 1
    return rs


forged("conn", f_conn, "a call attributed to another request: refused (not its connection's)",
       "not its connection's")


def f_allowed(rs):
    _, m = fwd(rs, lambda r: r.get("rule") == "policy_match")
    m.update(decision_raw="ALLOW", decision_final="ALLOW", rule="mcp_allowed", kernel_verdict="ALLOW", errno=0)
    return rs


forged("allowed", f_allowed, "a call the policy denies rewritten as allowed: refused (no accepted certificate)",
       "without an accepted certificate")


def f_lettrough(rs):
    fwd(rs, lambda r: r.get("rule") == "default_deny_unknown")[1]["enforced"] = False
    return rs


forged("lettrough", f_lettrough, "a refusal in a run that enforces marked as let through: refused",
       "a refusal in a run that enforces marked enforced False")


def f_dropped(rs):
    q, _ = fwd(rs)
    k = q[PL + "_request"]
    out = []
    for r in rs:
        if r is q:
            continue
        if r.get("event") == PL + "_request" and r[PL + "_request"] > k:
            r[PL + "_request"] -= 1
        elif type(r.get(PL + "_request")) is int and r[PL + "_request"] > k:
            r[PL + "_request"] -= 1
        if r.get("event") == "run_end":
            r[PL + "_requests"] -= 1
        out.append(r)
    return out


forged("dropped", f_dropped, "a forwarded request's record removed, the later ones and run_end renumbered: refused "
       "(its connection's decisions were handed to no request)", f"which no forwarded {WHO} request was handed")


def f_missing(rs):
    q = first(rs, lambda r: r.get("event") == PL + "_request" and r.get("answer") == "unauthorized")
    for r in rs:
        if r.get("event") == "run_end":
            r[PL + "_requests"] -= 1
    return [r for r in rs if r is not q]


forged("missing", f_missing, "a refused request's record removed (run_end made to agree): refused (the requests "
       "are numbered; renumbering them too is what the signatures stop)", "a request is missing or repeated")


def f_response(rs):
    c = first(rs, lambda r: r.get("event") == "proxy_close" and r.get("bytes_down"))
    c["response_sha256"] = hashlib.sha256(b"").hexdigest()
    return rs


forged("response", f_response, "an answer's SHA-256 rewritten as nothing's, its bytes relayed: refused (D6)",
       "with the SHA-256 of nothing")


def f_status(rs):
    first(rs, lambda r: r.get("event") == "proxy_close" and r.get("bytes_down")).pop("upstream_http_status")
    return rs


forged("status", f_status, "a close without the server's HTTP status: refused (D6)",
       "without the server's HTTP status")


def f_location(rs):
    fwd(rs, lambda r: GEM or "openai_subject" in r)[1]["openai/userLocation"] = {"city": "Austin"}
    return rs


forged("location", f_location, "the user's location written into a call's record: refused (dropped, D6)",
       "holds openai/userLocation, which a Gemini run's records do not" if GEM else
       "which is dropped from the record (D6)")


def f_foreign(rs):
    fwd(rs)[1][OTHER + "_sub"] = "user-ana"
    return rs


forged("foreign", f_foreign, "a field of the other platform's written into a call's record: refused",
       f"holds {OTHER}_sub, which a {WHO} run's records do not")


def f_platform(rs):
    first(rs, lambda r: r.get("event") == "run_start")["platform"] = OTHER
    return rs


forged("platform", f_platform, "run_start naming the other platform: refused",
       f"the policy has no `hook {OTHER}` line", policy=P["n"], source=S["n"])


def f_base(rs):
    first(rs, lambda r: r.get("event") == "run_start")["base"] = "https://varek.example.org"
    return rs


forged("base", f_base, "run_start naming another base: refused (not the policy's)", "run_start's base",
       "is not the policy's")


def f_routes(rs):
    s_ = first(rs, lambda r: r.get("event") == "run_start")
    s_["routes"][0]["gateway"] = "https://evil.example.com:443/mcp"
    return rs


forged("routes", f_routes, "run_start mapping the route to another server: refused (D12)", "run_start's routes")


def f_unread(rs):
    first(rs, lambda r: r.get("action") == "net.proxy" and r.get("rule") == "resolution_failed").pop("inspected")
    return rs


forged("unread", f_unread, "a connection refused in an outage, its inspected mark taken off: refused",
       "a gateway's connection not recorded as inspected", policy=P["n"], source=S["n"])


def f_unread_gone(rs):
    x = first(rs, lambda r: r.get("event") == "proxy_unreadable")
    return [r for r in rs if r is not x]


forged("unread_gone", f_unread_gone, "the record of a connection no request was read on removed: refused",
       "forwarded, never decided", policy=P["u"], source=S["u"])


def f_unread_twice(rs):
    x = first(rs, lambda r: r.get("event") == "proxy_unreadable")
    c = first(rs, lambda r: r.get("action") == "net.proxy")["proxy_conn"]
    out = []
    for r in rs:
        if r.get("event") == "run_end":
            out.append(dict(x, proxy_conn=c))
        out.append(r)
    return out


forged("unread_twice", f_unread_twice, "a connection decided and said to be unread as well: refused",
       "was decided already", policy=P["u"], source=S["u"])

if GEM:
    def f_audience(rs):
        first(rs, lambda r: r.get("event") == "run_start")["audience"] = "api://other"
        return rs

    forged("audience", f_audience, "run_start naming another audience: refused (D3, D10)",
           "run_start's audience 'api://other' is not the policy's (api://default)", policy=P["aud"], source=S["aud"])

    def f_no_audience(rs):
        first(rs, lambda r: r.get("event") == "run_start").pop("audience")
        return rs

    forged("no_audience", f_no_audience, "... or none: refused", "run_start's audience None is not the policy's",
           policy=P["aud"], source=S["aud"])


def f_count(rs):
    first(rs, lambda r: r.get("event") == "run_end")[PL + "_requests"] += 1
    return rs


forged("count", f_count, "run_end counting a request the stream doesn't hold: refused", "run_end counts")

if have_signed:
    def f_user(rs):
        q, m = fwd(rs)
        q[PL + "_sub"] = m[PL + "_sub"] = "user-someone-else"
        return rs

    fsig = forge(S["s"], "signed", f_user)
    rc, o = audit(P["s"], fsig)
    check("forged: who called (a request's and its call's user) changed and re-chained, a change no record's reading "
          "shows: refused by the signatures the editor could not make again", rc == 1 and
          "signature does not verify" in o, o)
    try:
        import cryptography  # noqa: F401
        kg = os.path.join(HERE, "tools", "varek_keygen")
        key = os.path.join(OUT, "other.key")
        if not os.path.exists(key):
            subprocess.run([kg, key], check=True, capture_output=True)
        rs_ = os.path.join(OUT, "resigned.jsonl")
        with open(rs_, "w") as f:
            subprocess.run([sys.executable, os.path.join(HERE, "tests", "log_rechain.py"), "--resign", key, fsig],
                           stdout=f, check=True, cwd=os.path.join(HERE, "tests"))
        rc0, o0 = audit(P["s"], rs_)
        rc, o = audit(P["s"], rs_, pubkey=PUB)
        check("... signed again with the editor's own key: passes only as 'key not pinned'; under the pinned key, "
              "refused", rc0 == 0 and "key not pinned" in o0 and rc == 1, o0 + o)
    except ImportError:
        print("  SKIP   ... signed again with the editor's own key (Python's cryptography package not installed)")

print(f"v1570_audit: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
