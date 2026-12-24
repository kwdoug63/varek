#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check_j.py — judges run J of the shared soak (v1.57.0,
docs/security/v1.57-chatgpt-enterprise.md, D14), each point read from the
Warden's stream, the front's log, the reverse proxy's log, what the MCP
server was sent and the sender's own log (agent_j.py) separately:

  1. it lasted: the turns asked; one run_start (mode hooks, platform
     chatgpt, the provider's issuer, the base, the clients, the user header,
     the route, the policy's hash), a run_end; a segment for each UTC day
     the run touched, each beginning with the checkpoint that chains it to
     the one before; the stream signed;
  2. each answer against its record: each post that reached the Warden one
     chatgpt_request, none the sender didn't send; a forwarded one's answer
     the bytes the front relayed (the same SHA-256 in its log), its call
     record its JSON-RPC id's; allowed exactly when the answer is the
     server's, which the proxy_close hashed alike; a refusal's text names the
     tool and its record (varek:RUN:SEQ), by the rule the sender expected,
     the server sent nothing;
  3. tokens (D3): each bad token 401, its request unauthorized for its
     reason, with no claims and no connection; run_end's counts the
     sender's;
  4. the upstream (D5, D6): no user's token ever reached it (each request it
     was sent carried the credential, and no token is anywhere in what it
     logged); it was sent exactly the allowed calls, in order, each with the
     verified user's header, the dropped argument dropped;
  5. step-up: each step_up call refused and its grant proposed, approved
     (one proposal, one approval, one grant), the call then allowed under
     it, each grant used once;
  6. the reverse proxy (D4): a client certificate from another CA, or none,
     refused at its handshake, so the front and the Warden never saw them;
     a path that is no route 404 by the front, the Warden not asked;
  7. users and keys: each forwarded request's user the token's, its client
     and issuer the policy's; tokens signed by each of the provider's two
     keys answered throughout;
  8. time (D8): each decision under the deadline (1,000 ms), no answer the
     front's; p50 and p99 reported;
  9. the audit passes the stream, its segments together, signed under its
     key; the OCSF export followed the whole run, matches it (--verify),
     is valid OCSF 1.9.0, each call an API Activity event with the user as
     its actor and OpenAI's ChatGPT as its client;
 10. memory (rss.tsv, soak_memory.py; judged from v1.58.0): the Warden's
     rises by no more than 1 MB between the end of the first quarter and
     the end of the run.

v1.58.0: run K, Gemini's custom MCP servers, is judged here as well
(soak_check_k.py, which lists what differs).

As a module, soak_check.py calls check_j(a, say, problems, D) on D/j. On
its own (a trial of run J alone, soak_j.sh's DIR):

    soak_check_j.py --dir DIR [--hours 0.1] [--interval 3] [--pubkey KEY.pub]
"""
import argparse
import calendar
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import soak_memory  # noqa: E402
from soak_check_h import load, pct, segments  # noqa: E402

V14 = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(V14, "tools")
# by platform: the run's letter, its version, the client application and its maker, base=, clients=, audience=
RUNS = {"chatgpt": ("J", "v1.57.0", "ChatGPT", "OpenAI", "https://varek.example.com", "chatgpt-connector-1", None),
        "gemini": ("K", "v1.58.0", "Gemini", "Google",
                   "https://varek-gemini-door-123456789012.us-central1.run.app", "gemini-connector-1",
                   "api://varek-soak")}
USER_HEADER = "X-Varek-User"
DEADLINE_US = 1000 * 1000
EMPTY = hashlib.sha256(b"").hexdigest()
TOKEN_WHY = {"expired": "expired", "other_route": "audience", "other_client": "not one of the policy's clients",
             "unserved_key": "not among the issuer's keys", "none": "no bearer token"}
GEMINI_WHY = {"expired": "expired", "other_audience": "its audience (aud) does not hold api://varek-soak",
              "the_route": "its audience (aud) does not hold api://varek-soak",
              "other_client": "not one of the policy's clients", "two_clients": "name different clients",
              "unserved_key": "not among the issuer's keys", "none": "no bearer token"}
THROUGH = ("rotation", "step_up", "granted", "init", "initialized", "unreadable")   # posts the Warden forwards


def check_j(a, say, problems, D, pubkey=None, plat="chatgpt"):
    L = RUNS[plat][0]
    W = os.path.join(D, L.lower())
    if not os.path.isdir(W):
        problems.append(f"{L}: no run {L} ({L.lower()}/)")
        return
    judge(a, say, problems, W, pubkey, plat)


def judge(a, say, problems, W, pubkey=None, plat="chatgpt"):
    P = problems.append
    PL = plat
    L, version, WHO, MAKER, BASE, CLIENT, AUDIENCE = RUNS[plat]
    gem = plat == "gemini"
    why_of = GEMINI_WHY if gem else TOKEN_WHY
    segs = segments(W)
    recs = [r for s in segs for r in load(s)]
    agent = load(os.path.join(W, "agent.jsonl"))
    front = load(os.path.join(W, "front.jsonl"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    got = load(os.path.join(W, "got.jsonl"))
    rpx = load(os.path.join(W, "rp", "door.jsonl" if gem else "rproxy.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    re_ = next((r for r in recs if r.get("event") == "run_end"), {})
    say(f"{L} ({version}): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records in "
        f"{len(segs)} segment(s)" + ("" if re_ else " (no run_end)"))
    if not rs:
        P(f"{L}: no run_start (see {L.lower()}/streams/, {L.lower()}/front.err)")
        return
    policy = os.path.join(W, "policy.txt")
    pub = pubkey or (os.path.join(W, L.lower() + ".key.pub") if
                     os.path.exists(os.path.join(W, L.lower() + ".key.pub")) else None)
    try:
        iss = open(os.path.join(W, "idp", "iss")).read().strip()
    except OSError:
        iss = None
        P(f"{L}: no {L.lower()}/idp/iss")
    gws = rs.get("gateways") or []
    route = (rs.get("routes") or [{}])[0].get("route")

    # ---- 1. it lasted --------------------------------------------------------
    turns = [r for r in agent if r.get("kind") == "turn_end"]
    want = int(a.hours * 3600 / a.interval)
    end = next((r for r in agent if r.get("end")), {})
    say(f"  1. turns: {len(turns)} (about {want} expected); run_start mode {rs.get('mode')}, platform "
        f"{rs.get('platform')}, issuer {rs.get('issuer')}, route {route}; signed: {bool(rs.get('log_pubkey'))}")
    if len(turns) < 0.9 * want:
        P(f"{L}: only {len(turns)} turns of about {want}")
    if not end.get("end"):
        P(f"{L}: the sender did not finish (no end line in {L.lower()}/agent.jsonl)")
    if sum(1 for r in recs if r.get("event") == "run_start") != 1:
        P(f"{L}: not one run_start")
    if rs.get("mode") != "hooks" or rs.get("platform") != PL or rs.get("issuer") != iss or \
            rs.get("base") != BASE or rs.get("clients") != CLIENT or \
            rs.get("audience") != AUDIENCE or rs.get("user_header") != USER_HEADER or \
            len(gws) != 1 or rs.get("routes") != [{"route": route, "gateway": gws[0] if gws else None}] or \
            not str(route).startswith(BASE + "/"):
        P(f"{L}: run_start says mode {rs.get('mode')}, platform {rs.get('platform')}, issuer {rs.get('issuer')}, "
          f"base {rs.get('base')}, audience {rs.get('audience')}, clients {rs.get('clients')}, user header {rs.get('user_header')}, routes "
          f"{rs.get('routes')}")
    try:
        if rs.get("policy_sha256") != hashlib.sha256(open(policy, "rb").read()).hexdigest():
            P(f"{L}: run_start's policy_sha256 is not the policy's")
    except OSError:
        P(f"{L}: no {L.lower()}/policy.txt")
    if not re_:
        P(f"{L}: the stream has no run_end")
    elif re_.get("mode") != "hooks":
        P(f"{L}: run_end's mode is {re_.get('mode')}")
    if not rs.get("log_pubkey"):
        P(f"{L}: the stream is not signed")
    ts = [r["timestamp_ns"] for r in recs if isinstance(r.get("timestamp_ns"), int)]
    days = 0
    if ts:
        d0, d1 = (calendar.timegm(time.gmtime(t // 10 ** 9)[:3] + (0, 0, 0)) for t in (min(ts), max(ts)))
        days = (d1 - d0) // 86400 + 1
    say(f"     the stream spans {days} UTC day(s): {len(segs)} segment(s)")
    if days and len(segs) != days:
        P(f"{L}: the run touched {days} UTC day(s) but its stream has {len(segs)} segment(s)")
    for k, s in enumerate(segs[1:], 2):
        first = load(s)[:1]
        if not first or first[0].get("event") != "checkpoint" or first[0].get("segment") != k:
            P(f"{L}: segment {k} ({os.path.basename(s)}) does not begin with its checkpoint")

    # the stream's records, by request, connection and JSON-RPC id
    reqs = {r.get(PL + "_request"): r for r in recs if r.get("event") == PL + "_request"}
    calls = [r for r in recs if r.get("action") == "net.mcp"]
    by_conn = {}
    for c in calls:
        by_conn.setdefault(c.get("proxy_conn"), []).append(c)
    closes = {r.get("proxy_conn"): r for r in recs if r.get("event") == "proxy_close"}
    fans = {}
    for x in front:
        if x.get("event") in ("answered", "unauthorized") and isinstance(x.get(PL + "_request"), int):
            fans.setdefault(x[PL + "_request"], []).append(x)
    posts = [r for r in agent if "want" in r]
    n_run = re_.get(PL + "_requests")
    seen = set()
    taken = set()

    def request_of(p):
        """the post's chatgpt_request: a 401 names it; a forwarded one's answer
        is the bytes the front relayed (its log's response_sha256)"""
        if isinstance(p.get(PL + "_request"), int):
            return p[PL + "_request"]
        ns = [(n, x) for n, xs in fans.items() for x in xs if x.get("response_sha256") == p.get("response_sha256")]
        if len(ns) > 1:
            # the same bytes answered more than once (an unreadable body's error carries id null):
            # the request the front answered within a second or two of the post, and not one taken already
            def at(x):
                try:
                    return calendar.timegm(time.strptime(x.get("time", ""), "%Y-%m-%dT%H:%M:%SZ"))
                except ValueError:
                    return None
            ns = [(n, x) for n, x in ns if n not in taken and at(x) is not None and -1 <= at(x) - int(p["t"]) <= 2]
        if len(ns) != 1:
            return None
        taken.add(ns[0][0])
        return ns[0][0]

    # ---- 2. each answer against its record ---------------------------------------
    through = [p for p in posts if p["kind"] in THROUGH]
    bad = []
    n_allow = n_ref = 0
    for p in through:
        n = request_of(p)
        q = reqs.get(n)
        if q is None:
            bad.append(f"{p['kind']} (turn {p['turn']}, rpc {p.get('rpc_id')}): no {PL}_request its answer names "
                       f"({p.get('status')}, {p.get('error') or ''})")
            continue
        seen.add(n)
        cid = q.get("proxy_conn")
        cl = closes.get(cid, {})
        cs = by_conn.get(cid, [])
        if q.get("answer") != "forwarded" or len(cs) != 1 or not cl:
            bad.append(f"{p['kind']} (turn {p['turn']}): request {n} {q.get('answer')}, {len(cs)} call records, "
                       f"{'a' if cl else 'no'} close")
            continue
        c = cs[0]
        # the server's answer: hashed by the proxy as it came; a refusal is VAREK's own, the server sent nothing
        if c.get("decision_final") == "ALLOW":
            if cl.get("response_sha256") != p.get("response_sha256") or not cl.get("upstream_http_status"):
                bad.append(f"{p['kind']} (turn {p['turn']}): its close's SHA-256 {str(cl.get('response_sha256'))[:12]} "
                           f"(status {cl.get('upstream_http_status')}), the answer's {str(p.get('response_sha256'))[:12]}")
        elif cl.get("response_sha256") != EMPTY or cl.get("upstream_http_status") != 0:
            bad.append(f"{p['kind']} (turn {p['turn']}): refused, but its close names the server's answer "
                       f"({cl.get('upstream_http_status')})")
        if p.get("rpc_id") is not None and p["kind"] != "unreadable" and str(c.get("rpc_id")) != str(p["rpc_id"]):
            bad.append(f"{p['kind']} (turn {p['turn']}): its call record is rpc {c.get('rpc_id')}, not {p['rpc_id']}")
        allowed = c.get("decision_final") == "ALLOW"
        w = p["want"]
        answered = p.get("status") == 202 if w.get("notify") else (p.get("status") == 200 and p.get("result") is True)
        if allowed != w["allow"] or (allowed and not answered) or (not allowed and answered):
            bad.append(f"{p['kind']} {p.get('tool')} (turn {p['turn']}): recorded {c.get('decision_final')} "
                       f"({c.get('rule')}), wanted allow {w['allow']}, answered {p.get('status')} "
                       f"{(p.get('refused') or p.get('rpc_error') or '')[:120]}")
            continue
        if w.get("rule") and c.get("rule") != w["rule"]:
            bad.append(f"{p['kind']} {p.get('tool')} (turn {p['turn']}): refused by {c.get('rule')}, not {w['rule']}")
        n_allow += allowed
        if not allowed and w.get("rule") != "mcp_unreadable":
            n_ref += 1
            if not str(p.get("refused", "")).startswith(f"VAREK refused {p.get('tool')}: ") or \
                    p.get("ref_run") != rs.get("run") or p.get("ref_seq") != c.get("seq"):
                bad.append(f"{p['kind']} (turn {p['turn']}): the refusal {p.get('refused')!r} does not name its tool "
                           f"and its record (seq {c.get('seq')})")
        if w.get("rule") == "mcp_unreadable" and (p.get("status") in (200, None) or not p.get("rpc_error") or
                                                  "rpc_id" in c):        # refused unread: no id read from it
            bad.append(f"unreadable (turn {p['turn']}): answered {p.get('status')}, not a JSON-RPC error")
    for b in bad[:12]:
        P(f"{L}: " + b)
    if len(bad) > 12:
        P(f"{L}: and {len(bad) - 12} more answers that do not match their records")
    rot = [p for p in posts if p["kind"] == "rotation"]
    nrot = {k: sum(1 for p in rot if p["want"]["rot"] == k) for k in range(5)}
    say(f"  2. answers: {len(through)} forwarded posts matched to their records by the answer's SHA-256 in the front's log "
        f"({n_allow} allowed, {n_ref} refused by name, {len(bad)} that do not match); rotation "
        f"{', '.join(f'{k}: {v}' for k, v in nrot.items())}")
    if len(turns) >= 5 and not all(nrot.values()):
        P(f"{L}: not every call of the rotation was sent ({nrot})")

    # ---- 3. tokens ---------------------------------------------------------------------
    bt = [p for p in posts if p["kind"] == "bad_token"]
    tbad = []
    for p in bt:
        q = reqs.get(p.get(PL + "_request"))
        if p.get("status") != 401 or q is None:
            tbad.append(f"turn {p['turn']}'s {p['want']['why']} token: {p.get('status')}, request "
                        f"{p.get(PL + '_request')}")
            continue
        seen.add(p[PL + "_request"])
        if q.get("answer") != "unauthorized" or q.get("rule") != PL + "_token" or "proxy_conn" in q or \
                any(k in q for k in (PL + "_sub", PL + "_email", PL + "_client", PL + "_token_sha256")):
            tbad.append(f"turn {p['turn']}'s {p['want']['why']} token: recorded {q.get('answer')} {q.get('rule')}, "
                        f"or with claims or a connection")
        elif why_of[p["want"]["why"]] not in str(q.get("why")):
            tbad.append(f"turn {p['turn']}'s {p['want']['why']} token refused for another reason ({q.get('why')})")
    for b in tbad[:8]:
        P(f"{L}: " + b)
    whys = {k: sum(1 for p in bt if p["want"]["why"] == k) for k in why_of}
    say(f"  3. tokens: {sum(1 for p in bt if p.get('status') == 401)}/{len(bt)} bad tokens refused (401) "
        f"({', '.join(f'{k} {n}' for k, n in whys.items())}), none forwarded; run_end counts "
        f"{n_run} requests")
    extra = sorted(set(reqs) - seen)
    if extra:
        P(f"{L}: {len(extra)} {PL}_request records no post of the sender's explains (e.g. {extra[:5]})")
    if re_ and re_.get(PL + "_requests") != len(reqs):
        P(f"{L}: run_end counts {n_run} requests, the stream has {len(reqs)}")
    if len(turns) >= len(why_of) and not all(whys.values()):
        P(f"{L}: not every bad token was sent ({whys})")

    # ---- 4. the upstream -----------------------------------------------------------------
    sent = [p for p in through if p["want"]["allow"]]
    ubad = []
    if len(got) != len(sent):
        ubad.append(f"the MCP server was sent {len(got)} requests, the allowed posts were {len(sent)}")
    for p, g in zip(sent, got):
        h = g.get("headers") or {}
        if g.get("token") != 0 or g.get("status") == 401:
            ubad.append(f"turn {p['turn']}'s {p['kind']}: the server got another token than the credential")
        if h.get(USER_HEADER) != p.get("user"):
            ubad.append(f"turn {p['turn']}'s {p['kind']}: {USER_HEADER} {h.get(USER_HEADER)!r}, the user "
                        f"{p.get('user')!r}")
        if p["want"].get("dropped"):
            if p["want"]["dropped"] in (g.get("arguments") or {}):
                ubad.append(f"turn {p['turn']}: the argument {p['want']['dropped']} was sent on")
        elif g.get("body_sha256") != p.get("request_sha256"):
            ubad.append(f"turn {p['turn']}'s {p['kind']}: the body the server got is not the one sent")
    leaks, metas = [], []
    for name, paths in (("what the server was sent", [os.path.join(W, "got.jsonl")]), ("the stream", segs),
                        ("the front's log", [os.path.join(W, "front.jsonl")]),
                        ("the OCSF events", [os.path.join(W, "events.jsonl")])):
        for path in paths:
            try:
                text = open(path, errors="replace").read()
            except OSError:
                continue
            if re.search(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ", text) or "Bearer " in text:
                leaks.append(name)
            if gem and name != "what the server was sent" and "soak-meta" in text:
                metas.append(name)
    for b in ubad[:8]:
        P(f"{L}: " + b)
    if leaks:
        P(f"{L}: a user's token is in {', '.join(sorted(set(leaks)))}")
    if metas:
        P(f"{L}: a call's _meta is in {', '.join(sorted(set(metas)))} (D6: none of it is recorded)")
    if gem:
        n_meta = sum(1 for p, g in zip(sent, got) if p.get("meta") and g.get("meta") == p["meta"])
        w_meta = sum(1 for p in sent if p.get("meta"))
        say(f"     _meta: {n_meta} of {w_meta} allowed calls' reached the server unchanged; in "
            f"{', '.join(sorted(set(metas))) or 'none of the stream, the front log, the events'}")
        if n_meta != w_meta or not w_meta:
            P(f"{L}: the server was sent {n_meta} of {w_meta} allowed calls' _meta as Gemini sent it")
    say(f"  4. the upstream: sent {len(got)} requests for {len(sent)} allowed posts, "
        f"{sum(1 for g in got if g.get('token') == 0)} with the credential, "
        f"{sum(1 for p, g in zip(sent, got) if (g.get('headers') or {}).get(USER_HEADER) == p.get('user'))} with "
        f"the user's header; a token in {', '.join(sorted(set(leaks))) or 'none of what it got, the stream, the front log, the events'}")

    # ---- 5. step-up ----------------------------------------------------------------------
    props = [r for r in recs if r.get("event") == "step_up"]
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    grants = [r for r in recs if r.get("event") == "grant"]
    approved = sum(1 for r in apv if str(r.get("answer", "")).startswith("approved"))
    su = [p for p in posts if p["kind"] == "step_up"]
    gr = [p for p in posts if p["kind"] == "granted"]
    say(f"  5. step-up: {len(su)} step_up calls, {len(props)} proposals, {approved} approvals, {len(grants)} grants, "
        f"endings {ends}; {sum(1 for p in gr if p.get('result'))}/{len(gr)} calls allowed under their grant")
    if not (len(su) == len(props) == approved == len(grants) == ends.get("approved", 0) == len(gr)):
        P(f"{L}: {len(su)} step_up calls, {len(props)} proposals, {approved} approvals, {len(grants)} grants, "
          f"{ends.get('approved', 0)} approved endings, {len(gr)} calls under the grant")
    if ends.get("denied") or ends.get("timeout") or ends.get("abandoned"):
        P(f"{L}: proposals not approved: {ends}")
    for p in su:
        if "now proposed" not in str(p.get("refused")):
            P(f"{L}: turn {p['turn']}'s step_up call: {p.get('refused')!r}, not a grant proposed")
    gids = {g.get("id") for g in grants}
    for g in grants:
        uses = [c for c in calls if c.get("cert_grant") == g.get("id") and c.get("decision_final") == "ALLOW"]
        if len(uses) != 1:
            P(f"{L}: grant {str(g.get('id'))[:16]} used {len(uses)} times, not once")
    for p in gr:
        q = reqs.get(request_of(p)) or {}
        cs = by_conn.get(q.get("proxy_conn"), [])
        if len(cs) != 1 or cs[0].get("cert_grant") not in gids:
            P(f"{L}: turn {p['turn']}'s call under its grant is not allowed under a grant of this run")

    # ---- 6. the reverse proxy, or (run K) the Google Cloud Run door ----------------------------
    tls = [p for p in posts if p["kind"] in ("other_ca", "no_cert", "other_google", "no_google")]
    nr = [p for p in posts if p["kind"] == "no_route"]
    passed = [p for p in posts if p not in tls]
    refused_hs = [x for x in rpx if (x.get("door") if gem else x.get("tls")) == "refused"]
    ok_hs = [x for x in rpx if (x.get("door") == "passed" if gem else x.get("tls") == "ok")]
    front_name, what, theirs = (("the Google Cloud Run door", "requests", "the organization's Google ID token") if gem
                                else ("the reverse proxy", "handshakes", "OpenAI's certificate"))
    flog = [x for x in front if x.get("event") in ("answered", "unauthorized", "refused")]
    say(f"  6. {front_name}: {len(refused_hs)} {what} refused for {len(tls)} posts without {theirs}, "
        f"{len(ok_hs)} accepted for {len(passed)} with it; the front logged {len(flog)} requests; "
        f"{sum(1 for p in nr if p.get('status') == 404)}/{len(nr)} paths that are no route 404")
    if any(p.get("status") != p["want"].get("door") for p in tls) or len(refused_hs) != len(tls) or \
            len(ok_hs) != len(passed):
        P(f"{L}: {front_name} refused {len(refused_hs)} {what} and accepted {len(ok_hs)}; the sender's posts "
          f"without {theirs} were {len(tls)}, with it {len(passed)}")
    if len(flog) != len(passed):
        P(f"{L}: the front logged {len(flog)} requests, the sender's posts through {front_name} were {len(passed)}")
    rf = [x for x in front if x.get("event") == "refused"]
    if any(p.get("status") != 404 for p in nr) or len(rf) != len(nr) or any(x.get("status") != 404 for x in rf):
        P(f"{L}: paths that are no route: {[p.get('status') for p in nr]}, the front refused {len(rf)}")
    if len(turns) >= 1 and (not tls or not nr):
        P(f"{L}: no post without {theirs}, or to no route, was sent")

    # ---- 7. users and keys ---------------------------------------------------------------------
    fwd = [q for q in reqs.values() if q.get("answer") == "forwarded"]
    kbad = [p for p in through if (reqs.get(request_of(p)) or {}).get(PL + "_sub") not in (None, p.get("user"))]
    if kbad:
        P(f"{L}: {len(kbad)} requests recorded with another user than their token's (e.g. turn {kbad[0]['turn']})")
    if any(q.get(PL + "_client") != CLIENT or q.get(PL + "_iss") != iss for q in fwd):
        P(f"{L}: a forwarded request with another client or issuer than the policy's")
    k1 = [p for p in rot if p.get("key") == "k1"]
    k2 = [p for p in rot if p.get("key") == "k2"]
    users = sorted({q.get(PL + "_sub") for q in fwd})
    say(f"  7. users and keys: {len(fwd)} requests forwarded for {', '.join(map(str, users))}; "
        f"{sum(1 for p in k1 if p.get('status') == 200)}/{len(k1)} calls with k1's tokens answered, "
        f"{sum(1 for p in k2 if p.get('status') == 200)}/{len(k2)} with k2's")
    if len(turns) >= 2 and not (k1 and k2) or any(p.get("status") != 200 for p in k1 + k2):
        P(f"{L}: tokens by one of the provider's two keys were not answered throughout")
    if len(turns) >= 4 and len(users) < 2:
        P(f"{L}: only {users} made calls")

    # ---- 8. time -----------------------------------------------------------------------------------
    lat = [q["latency_us"] for q in reqs.values() if isinstance(q.get("latency_us"), int)]
    by_front = [x for x in front if x.get("event") in ("answered", "unauthorized") and x.get("by") == "front"]
    ms = [x["ms"] for x in front if x.get("event") in ("answered", "unauthorized") and
          isinstance(x.get("ms"), (int, float))]
    smax = max([r.get("secs", 0) for r in turns] or [0])
    say(f"  8. time: the Warden's decision p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us, at most {max(lat or [0])} "
        f"us; front to answer p50 {pct(ms, .5)} ms, p99 {pct(ms, .99)} ms; {len(by_front)} answers by the front; a "
        f"turn's posts at most {smax} s")
    if lat and max(lat) >= DEADLINE_US:
        P(f"{L}: a decision took {max(lat)} us, past the deadline ({DEADLINE_US} us)")
    if by_front:
        P(f"{L}: {len(by_front)} answers were the front's, not the Warden's (e.g. {by_front[0].get('why')})")

    # ---- 9. the audit and the OCSF export ---------------------------------------------------
    ev = os.path.join(W, "events.jsonl")
    cmd = [sys.executable, os.path.join(TOOLS, "varek_audit.py"), "--policy", policy, "--checker",
           os.path.join(TOOLS, "vdp_cert_check")] + (["--pubkey", pub] if pub else []) + segs
    p = subprocess.run(cmd, capture_output=True, text=True)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[:300]
    for ln in p.stdout.splitlines():
        if ln.startswith(("varek_audit: integrity:", "varek_audit: run ", "hooks:", "varek_audit: NOTE")):
            say("     " + ln)
    say(f"  9. audit: {last} (exit {p.returncode})")
    if p.returncode != 0:
        P(f"{L}: the audit exited %d: %s" % (p.returncode, "; ".join(
            ln.strip() for ln in p.stdout.splitlines() if "PROBLEM" in ln)[:600] or last))
    if pub and "integrity: signed" not in p.stdout:
        P(f"{L}: the audit did not find the stream signed under its key")
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as cat:
        for s in segs:
            cat.write(open(s, errors="surrogateescape").read())
    try:
        v1 = subprocess.run([sys.executable, os.path.join(TOOLS, "varek_ocsf.py"), "--verify", ev, "--log", cat.name,
                             "--policy", policy, "--checker", os.path.join(TOOLS, "vdp_cert_check")],
                            capture_output=True, text=True)
        v2 = subprocess.run([sys.executable, os.path.join(V14, "tests", "ocsf_validate.py"), ev], capture_output=True,
                            text=True)
    finally:
        os.unlink(cat.name)
    say(f"     OCSF: {(v1.stdout + v1.stderr).strip().splitlines()[-1][:200] if (v1.stdout + v1.stderr).strip() else '?'}"
        f"; {(v2.stdout + v2.stderr).strip().splitlines()[-1][:120] if (v2.stdout + v2.stderr).strip() else '?'}")
    if v1.returncode != 0:
        P(f"{L}: the OCSF events do not match the stream: {(v1.stdout + v1.stderr)[-400:]}")
    if v2.returncode != 0:
        P(f"{L}: the OCSF events are not valid OCSF 1.9.0: {(v2.stdout + v2.stderr)[-400:]}")
    api = [e for e in load(ev) if e.get("class_uid") == 6003]
    if len(api) != len(calls):
        P(f"{L}: {len(api)} API Activity events for {len(calls)} calls")
    elif any((e.get("ai_agent") or {}).get("ai_model", {}).get("ai_provider") != MAKER or
             ((e.get("actor") or {}).get("user") or {}).get("uid") not in ("user-ana", "user-bo") or
             (e.get("actor") or {}).get("app_name") != WHO for e in api):
        P(f"{L}: an API Activity event without the provider's user as its actor, or {WHO} ({MAKER}) as its client")

    # ---- 10. memory -----------------------------------------------------------------------------
    soak_memory.judge(os.path.join(W, "rss.tsv"), say, problems, L, [f"warden_{L.lower()}"], a.hours, a.interval,
                      "  10. ")


def main(plat="chatgpt"):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="soak_j.sh's DIR")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--pubkey")
    ap.add_argument("--platform", choices=tuple(RUNS), default=plat)
    a = ap.parse_args()
    out, problems = [], []
    judge(a, out.append, problems, a.dir, a.pubkey, a.platform)
    out.append("")
    for p in problems[:80]:
        out.append(f"  PROBLEM {p}")
    out.append(f"soak_check_{RUNS[a.platform][0].lower()}: {'PASS' if not problems else 'FAIL'}")
    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(a.dir, "report.txt"), "w") as fh:
        fh.write(text)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
