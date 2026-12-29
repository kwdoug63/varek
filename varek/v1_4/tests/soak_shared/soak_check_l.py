#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check_l.py: judges run L of the shared soak (v1.60.0,
docs/security/v1.60-agent-gateway.md, D14), the calls Google's Agent Gateway
asks about. Each point is read from the Warden's stream, varek-extproc's log,
what reached the MCP server and the agent's own log (agent_l.py) separately:

  1. it lasted: the turns asked; one run_start (mode hooks, platform
     agent-gateway, the policy's gateway, servers and hash), a run_end; a
     segment for each UTC day the run touched, each beginning with the
     checkpoint that chains it to the one before; the stream signed;
  2. each answer against its record: each request VAREK was asked about has
     one agent_gateway_request, and none is there that the agent or `varek
     hooks check` didn't send; allowed exactly when the server got the same
     bytes and the agent got the server's; a refusal by the rule expected,
     naming its record (varek:RUN:N, or rN for a request whose call was not read), the server getting nothing;
  3. the agent (D9): named when Google's signed header is good; when it
     isn't, not named, for that header's own reason, and the call decided all
     the same;
  4. what the server got: exactly the allowed calls and those to a host the
     policy doesn't name (D5), each with the agent's own sign-in; no token,
     secret or argument in the stream, varek-extproc's log or the events;
  5. step-up: each step_up call refused and its grant proposed, approved,
     the call then allowed under it, each grant used once;
  6. failing closed (D7): an agent that hangs up before its body is whole,
     and, once the secret has changed, the gateway that has the old one:
     nothing at the server, no record, an error;
  7. the changes half-way: the secret's (the service saying 2 secrets, then
     1, that the old one still comes while it does and not after, and no
     good call failing), and Google's keys' (k3's agents named
     within 90 s of its first call);
  8. time: each decision under the deadline (1,000 ms), none late; the
     Warden's and varek-extproc's p50 and p99 reported;
  9. the audit passes the stream, its segments together, signed under its
     key; the OCSF export followed the whole run, matches it (--verify), is
     valid OCSF 1.9.0, each call an API Activity event naming its agent;
 10. memory (rss.tsv, soak_memory.py): the Warden's rises by no more than
     1 MB between the end of the first quarter and the end of the run.

As a module, soak_check.py calls check_l(a, say, problems, D) on D/l. On its
own (a trial of run L alone, soak_l.sh's DIR):

    soak_check_l.py --dir DIR [--hours 0.1] [--interval 3] [--pubkey KEY.pub]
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
# tests/v1600_standins.py's names, written here again: this script needs no package
GWN = "projects/acme-prod/locations/us-central1/agentGateways/egress-1"
SERVERS = ["https://crm-mcp.example.com:443/mcp", "https://docs-mcp.example.com:443/v1/mcp"]
WHO = ("principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/210987654321/"
       "locations/us-central1/reasoningEngines/1234567890123456789")
CHECK = "varek-hooks-check.invalid"
DEADLINE_US = 1000 * 1000
WHY = {"expired": "expired", "other_server": "aud", "other_issuer": "issuer", "signature": "signature",
       "unserved_key": "not among", "none": "sent no signed header"}
CALLS = ("rotation", "bad_header", "step_up", "granted", "burst", "init", "unreadable", "too_big")   # a call's record too
ASKED = CALLS + ("plain", "other_path", "get", "longer_name")                                      # VAREK is asked
UNASKED = ("hang_up", "old_secret", "not_asked")


def check_l(a, say, problems, D, pubkey=None):
    W = os.path.join(D, "l")
    if not os.path.isdir(W):
        problems.append("L: no run L (l/)")
        return
    judge(a, say, problems, W, pubkey)


def few(P, bad, what):
    for b in bad[:10]:
        P("L: " + b)
    if len(bad) > 10:
        P(f"L: and {len(bad) - 10} more {what}")


def judge(a, say, problems, W, pubkey=None):
    P = problems.append
    segs = segments(W)
    recs = [r for s in segs for r in load(s)]
    agent = load(os.path.join(W, "agent.jsonl"))
    front = load(os.path.join(W, "front.jsonl"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    got = load(os.path.join(W, "up", "got.jsonl"))
    steps = {r.get("event"): r.get("t") for r in load(os.path.join(W, "rotation.jsonl"))}
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    re_ = next((r for r in recs if r.get("event") == "run_end"), {})
    say(f"L (v1.60.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records in "
        f"{len(segs)} segment(s)" + ("" if re_ else " (no run_end)"))
    if not rs:
        P("L: no run_start (see l/streams/, l/warden.out, l.out)")
        return
    policy = os.path.join(W, "policy.txt")
    pub = pubkey or (os.path.join(W, "l.key.pub") if os.path.exists(os.path.join(W, "l.key.pub")) else None)

    # ---- 1. it lasted --------------------------------------------------------
    turns = [r for r in agent if r.get("kind") == "turn_end"]
    want = int(a.hours * 3600 / a.interval)
    say(f"  1. turns: {len(turns)} (about {want} expected); run_start mode {rs.get('mode')}, platform {rs.get('platform')}, "
        f"{len(rs.get('mcp_gateways') or [])} servers; signed: {bool(rs.get('log_pubkey'))}")
    if len(turns) < 0.9 * want:
        P(f"L: only {len(turns)} turns of about {want}")
    if not any(r.get("end") for r in agent):
        P("L: the agent did not finish (no end line in l/agent.jsonl)")
    if sum(1 for r in recs if r.get("event") == "run_start") != 1:
        P("L: not one run_start")
    if (rs.get("mode"), rs.get("platform"), rs.get("gateway"), rs.get("mcp_gateways")) != \
            ("hooks", "agent-gateway", GWN, SERVERS) or rs.get("dry_run"):
        P(f"L: run_start says mode {rs.get('mode')}, platform {rs.get('platform')}, gateway {rs.get('gateway')}, servers "
          f"{rs.get('mcp_gateways')}, dry run {rs.get('dry_run')}")
    try:
        with open(policy, "rb") as f:
            if rs.get("policy_sha256") != hashlib.sha256(f.read()).hexdigest():
                P("L: run_start's policy_sha256 is not the policy's")
    except OSError:
        P("L: no l/policy.txt")
    if not re_:
        P("L: the stream has no run_end")
    if not rs.get("log_pubkey"):
        P("L: the stream is not signed")
    ts = [r["timestamp_ns"] for r in recs if isinstance(r.get("timestamp_ns"), int)]
    d0, d1 = (calendar.timegm(time.gmtime(t // 10 ** 9)[:3] + (0, 0, 0)) for t in (min(ts), max(ts)))
    days = (d1 - d0) // 86400 + 1
    say(f"     the stream spans {days} UTC day(s): {len(segs)} segment(s)")
    if len(segs) != days:
        P(f"L: the run touched {days} UTC day(s) but its stream has {len(segs)} segment(s)")
    for k, s in enumerate(segs[1:], 2):
        first = load(s)[:1]
        if not first or first[0].get("event") != "checkpoint" or first[0].get("segment") != k:
            P(f"L: segment {k} ({os.path.basename(s)}) does not begin with its checkpoint")

    reqs = [r for r in recs if r.get("event") == "agent_gateway_request"]
    calls = [r for r in recs if r.get("action") == "net.mcp"]
    by_seq = {c.get("seq"): c for c in calls}
    ours = [q for q in reqs if q.get("authority") == CHECK]
    posts = [r for r in agent if "want" in r]
    asked = [p for p in posts if p["kind"] in ASKED]

    # each request found by the SHA-256 of its signed header, which is never the same twice; one with none, by its body's
    by_hdr, by_body, reached = {}, {}, {}
    for q in reqs:
        if q.get("agent_header_sha256"):
            by_hdr.setdefault(q["agent_header_sha256"], []).append(q)
        elif by_seq.get(q.get("decision"), {}).get("body_sha256"):
            by_body.setdefault(by_seq[q["decision"]]["body_sha256"], []).append(q)
    for g in got:
        reached.setdefault((g.get("sha"), g.get("path")), []).append(g)

    # ---- 2. each answer against its record -------------------------------------
    bad, seen, found = [], set(), {}
    n_yes = n_no = 0
    for p in asked:
        lab = f"{p['kind']} {p.get('tool') or ''} (turn {p['turn']})"
        qs = by_hdr.get(p["header_sha256"], []) if p.get("header_sha256") else by_body.get(p["request_sha256"], [])
        if len(qs) != 1:
            bad.append(f"{lab}: {len(qs)} records of it ({p.get('status')} {p.get('error') or ''})")
            continue
        q, w = qs[0], p["want"]
        found[id(p)] = q
        seen.add(id(q))
        c = by_seq.get(q.get("decision")) if "decision" in q else None
        at = reached.get((p["request_sha256"], "/v1/mcp" if p.get("tool") == "search" else "/mcp"), [])
        if (c is not None) != (p["kind"] in CALLS) or (c and c.get("agent_gateway_request") != q.get("agent_gateway_request")):
            bad.append(f"{lab}: its record names decision {q.get('decision')}, {'which is there' if c else 'which is not there'}")
        if c and c.get("body_sha256") != p["request_sha256"] and p["kind"] != "too_big":
            bad.append(f"{lab}: decided on other bytes than the agent sent")
        if (q.get("answer") == "allowed") != w["allow"] or (c and (c.get("decision_final") == "ALLOW") != w["allow"]):
            bad.append(f"{lab}: recorded {q.get('answer')} ({q.get('rule')}: {q.get('why')}), wanted allow {w['allow']}")
            continue
        if w["allow"]:
            n_yes += 1
            if len(at) != 1 or p.get("status") != 200 or p.get("answer_sha256") != at[0].get("answer_sha"):
                bad.append(f"{lab}: allowed, {len(at)} at the server, answered {p.get('status')} {p.get('error') or ''}"
                           f"{'' if len(at) != 1 else ', not the bytes the server sent'}")
            continue
        n_no += 1
        text = str(p.get("refused") or p.get("rpc_error") or "")
        status = w.get("status", 200)
        if at or p.get("status") != status or q.get("status") != status:
            bad.append(f"{lab}: refused, {len(at)} at the server, answered {p.get('status')}, recorded {q.get('status')}, "
                       f"wanted {status}")
        if w.get("rule") and q.get("rule") != w["rule"]:
            bad.append(f"{lab}: refused by {q.get('rule')}, not {w['rule']}")
        ref = str(c.get("seq")) if c else f"r{q.get('agent_gateway_request')}"         # a request with no call: rN
        if p.get("ref_run") != rs.get("run") or ref != p.get("ref") or \
                (status == 200 and not text.startswith(f"VAREK refused {p.get('tool')}: ")):
            bad.append(f"{lab}: the refusal {text!r} does not name its tool and its record")
    few(P, bad, "answers that do not match their records")
    rot = {k: sum(1 for p in posts if p["kind"] == "rotation" and p["want"]["rot"] == k) for k in range(5)}
    say(f"  2. answers: {len(asked)} requests VAREK was asked about, each found by its signed header's SHA-256 ({n_yes} allowed, "
        f"{n_no} refused, {len(bad)} that do not match); rotation {', '.join(f'{k}: {v}' for k, v in rot.items())}")
    extra = [q for q in reqs if id(q) not in seen and q not in ours]
    if extra:
        P(f"L: {len(extra)} records no request of the agent's explains (e.g. {extra[0].get('agent_gateway_request')}: "
          f"{extra[0].get('rule')})")
    if len(ours) != 4 or any(q.get("answer") != "refused" for q in ours):
        P(f"L: {len(ours)} records of `varek hooks check`, not two refusals from each of its two runs")
    if re_ and re_.get("agent_gateway_requests") != len(reqs):
        P(f"L: run_end counts {re_.get('agent_gateway_requests')} requests, the stream has {len(reqs)}")
    kinds = {k: sum(1 for p in posts if p["kind"] == k) for k in ASKED + UNASKED}
    need = [k for k in kinds if not kinds[k]]
    if len(turns) >= 5 and (not all(rot.values()) or need):
        P(f"L: not every kind of request was sent (rotation {rot}; none of {', '.join(need) or 'the rotation'})")

    # ---- 3. the agent ------------------------------------------------------------
    k3 = [p for p in asked if p.get("key") == "k3"]
    t3 = min([p["t"] for p in k3] or [0])
    bad, named, late = [], 0, 0
    whys = dict.fromkeys(WHY, 0)
    for p in asked:
        q = found.get(id(p))
        if not q:
            continue
        c = by_seq.get(q.get("decision"), {}) if "decision" in q else {}
        lab = f"{p['kind']} (turn {p['turn']})"
        who, why = q.get("agent"), str(q.get("agent_unverified") or "")
        if c and (c.get("agent"), str(c.get("agent_unverified") or "")) != (who, why):
            bad.append(f"{lab}: the request and its call name different agents")
        if p["want"].get("why"):
            whys[p["want"]["why"]] += 1
            if who or WHY[p["want"]["why"]] not in why:
                bad.append(f"{lab}: a header that is {p['want']['why']}: agent {who}, {why!r}")
        elif who == WHO:
            named += 1
        elif p.get("key") == "k3" and not who and "not among" in why and p["t"] - t3 <= 90:
            late += 1                                     # the keys are fetched again within a minute (point 7)
        else:
            bad.append(f"{lab}: its header is good, but its agent is {who}, {why!r}")
    few(P, bad, "agents not as their signed header says")
    say(f"  3. the agent: {named} requests name the agent of their signed header; {sum(whys.values())} with a bad one don't, "
        f"each for its own reason ({', '.join(f'{k} {n}' for k, n in whys.items())}), and their calls were allowed all the same")
    if len(turns) >= len(WHY) and not all(whys.values()):
        P(f"L: not every bad header was sent ({whys})")

    # ---- 4. what the server got ----------------------------------------------------
    na = [p for p in posts if p["kind"] == "not_asked"]
    good = {}
    for p in posts:
        if p["want"].get("allow") or p["want"].get("passes"):
            good[p["request_sha256"]] = good.get(p["request_sha256"], 0) + 1
    was = {}
    for g in got:
        was[g.get("sha")] = was.get(g.get("sha"), 0) + 1
    if was != good:
        P(f"L: the MCP server got {len(got)} requests, {sum(1 for k in was if k not in good)} of them none the agent may have "
          f"there; {sum(1 for k in good if was.get(k) != good[k])} it should have got once are missing or repeated")
    if any(p.get("status") != 200 for p in na):
        P("L: a call to a host the policy doesn't name was not passed on as Envoy passes it (D5)")
    nosign = sum(1 for g in got if not g.get("signed_in"))
    if nosign:
        P(f"L: {nosign} requests reached the server without the agent's own sign-in")
    leaks = []
    for name, paths in (("the stream", segs), ("varek-extproc's log", [os.path.join(W, "front.jsonl")]),
                        ("the OCSF events", [os.path.join(W, "events.jsonl")])):
        for path in paths:
            try:
                with open(path, errors="replace") as f:
                    text = f.read()
            except OSError:
                P(f"L: no {name} ({path})")
                continue
            if re.search(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ|Bearer |the-agents-own|varek_secret|xxxxxxxx", text):
                leaks.append(name)
    if leaks:
        P(f"L: a token, a secret or a call's filling is in {', '.join(sorted(set(leaks)))}")
    say(f"  4. the server: {len(got)} requests, the {n_yes} allowed calls and {len(na)} to a host the policy doesn't name, "
        f"{len(got) - nosign} with the agent's own sign-in; a token in "
        f"{', '.join(sorted(set(leaks))) or 'none of the stream, the log, the events'}")

    # ---- 5. step-up ------------------------------------------------------------------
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
        f"endings {ends}; {sum(1 for p in gr if p.get('status') == 200)}/{len(gr)} calls allowed under their grant")
    if not (len(su) == len(props) == approved == len(grants) == ends.get("approved", 0) == len(gr)) or set(ends) - {"approved"}:
        P(f"L: {len(su)} step_up calls, {len(props)} proposals, {approved} approvals, {len(grants)} grants, endings {ends}, "
          f"{len(gr)} calls under the grant")
    for p in su:
        if "now proposed" not in str(p.get("refused")):
            P(f"L: turn {p['turn']}'s step_up call: {p.get('refused')!r}, not a grant proposed")
    uses = {}
    for c in calls:
        if c.get("cert_grant") and c.get("decision_final") == "ALLOW":
            uses[c["cert_grant"]] = uses.get(c["cert_grant"], 0) + 1
    if uses != {g.get("id"): 1 for g in grants}:
        P(f"L: {len(grants)} grants, used {sorted(uses.values())[-5:]} times at most, not once each")
    for p in gr:
        if not by_seq.get((found.get(id(p)) or {}).get("decision"), {}).get("cert_grant"):
            P(f"L: turn {p['turn']}'s call under its grant is not allowed under a grant")

    # ---- 6. failing closed -------------------------------------------------------------
    hu = [p for p in posts if p["kind"] == "hang_up"]
    old = [p for p in posts if p["kind"] == "old_secret"]
    lost = [p for p in hu + old if p["request_sha256"] in was or by_hdr.get(p["header_sha256"])]
    errs = [x for x in front if x.get("event") == "request" and x.get("answer") == "error"]
    strangers = sum(x.get("calls", 0) for x in front if x.get("event") == "not_the_gateway")
    say(f"  6. failing closed: {len(hu)} agents that hung up, {len(errs)} calls the service gave up; "
        f"{sum(1 for p in old if p.get('status') == 500)}/{len(old)} calls through the gateway with the old secret an error; "
        f"{len(lost)} of them at the server or in the stream")
    if lost:
        P(f"L: {len(lost)} calls that had to fail reached the server or the stream (e.g. {lost[0]['kind']}, turn {lost[0]['turn']})")
    if any(p.get("status") != 500 for p in old):
        P(f"L: the gateway with the old secret answered {sorted({str(p.get('status')) for p in old})}, not 500")
    if len(errs) > len(hu):
        P(f"L: varek-extproc gave up {len(errs)} calls, but only {len(hu)} agents hung up (e.g. {errs[-1].get('why')})")
    if strangers < len(old) + 2:                          # and one from each `varek hooks check`
        P(f"L: varek-extproc counted {strangers} calls without the secret, not {len(old) + 2}")
    odd = sorted({x.get("event") for x in front} - {"listening", "request", "not_the_gateway", "reloaded", "old_secret", "stopped"})
    if odd:
        P(f"L: varek-extproc's log has {', '.join(map(str, odd))}")

    # ---- 7. the changes half-way -----------------------------------------------------------
    sec = [x.get("secrets") for x in front if x.get("event") == "reloaded"]
    after = [p for p in asked if steps.get("new_only") and p["t"] > steps["new_only"]]
    say(f"  7. half-way: the service's secrets went from 1 to {', then '.join(map(str, sec))}; {len(after)} requests asked about "
        f"after the old one was gone; {len(k3)} signed by Google's new key, {late} of them before the Warden had it")
    if sec != [2, 1] or set(steps) != {"both", "new_gateway", "new_only"} or not after:
        P(f"L: the secret's change did not run to its end (reloads {sec}, steps {sorted(map(str, steps))}, {len(after)} requests after)")
    still = [i for i, x in enumerate(front) if x.get("event") == "old_secret"]
    both = [i for i, x in enumerate(front) if x.get("event") == "reloaded"]
    if len(both) == 2 and any(not both[0] < i < both[1] for i in still):
        P("L: varek-extproc says the old secret still came when it did not take it")
    # each request asked about before the second gateway was used sent the old secret (0.1 s: the switch itself)
    if not still and any(steps.get("both", 9e99) <= p["t"] - p.get("ms", 0) / 1e3 and p["t"] < steps.get("new_gateway", 0) - 0.1
                         for p in asked):
        P("L: the gateway still sent the old secret, and varek-extproc did not say so")
    if not k3 or late == len(k3):
        P(f"L: no call by Google's new key had its agent named ({len(k3)} sent)")

    # ---- 8. time -----------------------------------------------------------------------------
    lat = [q["latency_us"] for q in reqs if isinstance(q.get("latency_us"), int)]
    fr = [x for x in front if x.get("event") == "request" and x.get("answer") in ("allowed", "refused")]
    ms = [x.get("warden_ms", 0) for x in fr]
    smax = max([r.get("secs", 0) for r in turns] or [0])
    say(f"  8. time: the Warden's decision p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us, at most {max(lat or [0])} us; "
        f"varek-extproc waited p50 {pct(ms, .5)} ms, p99 {pct(ms, .99)} ms, at most {max(ms or [0])} ms; "
        f"a turn's requests at most {smax} s")
    if lat and max(lat) >= DEADLINE_US or any(q.get("rule") == "agent_gateway_deadline" for q in reqs):
        P(f"L: a decision took {max(lat)} us, or came too late (the deadline is {DEADLINE_US} us)")
    if len(fr) != len(reqs):
        P(f"L: varek-extproc logged {len(fr)} answers of the Warden's, the stream has {len(reqs)} requests")

    # ---- 9. the audit and the OCSF export ---------------------------------------------------
    ev = os.path.join(W, "events.jsonl")
    cmd = [sys.executable, os.path.join(TOOLS, "varek_audit.py"), "--policy", policy, "--checker",
           os.path.join(TOOLS, "vdp_cert_check")] + (["--pubkey", pub] if pub else []) + segs
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[:300]
    for ln in p.stdout.splitlines():
        if ln.startswith(("varek_audit: integrity:", "varek_audit: run ", "hooks:", "varek_audit: NOTE")):
            say("     " + ln)
    say(f"  9. audit: {last} (exit {p.returncode})")
    if p.returncode != 0:
        P(f"L: the audit exited {p.returncode}: " + ("; ".join(
            ln.strip() for ln in p.stdout.splitlines() if "PROBLEM" in ln)[:600] or last))
    if pub and "integrity: signed" not in p.stdout:
        P("L: the audit did not find the stream signed under its key")
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, errors="surrogateescape") as cat:
        for s in segs:
            with open(s, errors="surrogateescape") as f:
                cat.write(f.read())
    try:
        v1 = subprocess.run([sys.executable, os.path.join(TOOLS, "varek_ocsf.py"), "--verify", ev, "--log", cat.name,
                             "--policy", policy, "--checker", os.path.join(TOOLS, "vdp_cert_check")],
                            capture_output=True, text=True, check=False)
        v2 = subprocess.run([sys.executable, os.path.join(V14, "tests", "ocsf_validate.py"), ev], capture_output=True,
                            text=True, check=False)
    finally:
        os.unlink(cat.name)
    o1, o2 = ((v.stdout + v.stderr).strip() or "?" for v in (v1, v2))
    say(f"     OCSF: {o1.splitlines()[-1][:200]}; {o2.splitlines()[-1][:120]}")
    if v1.returncode != 0:
        P(f"L: the OCSF events do not match the stream: {o1[-400:]}")
    if v2.returncode != 0:
        P(f"L: the OCSF events are not valid OCSF 1.9.0: {o2[-400:]}")
    api = [e for e in load(ev) if e.get("class_uid") == 6003]
    if len(api) != len(calls):
        P(f"L: {len(api)} API Activity events for {len(calls)} calls")
    n_ev = sum(1 for e in api if WHO in str(e.get("ai_agent")))
    if n_ev != sum(1 for c in calls if c.get("agent") == WHO) or \
            any((e.get("actor") or {}).get("app_name") != "Agent Gateway" for e in api):
        P(f"L: {n_ev} API Activity events name the agent, or one doesn't have Agent Gateway as its application")

    # ---- 10. memory -----------------------------------------------------------------------------
    soak_memory.judge(os.path.join(W, "rss.tsv"), say, problems, "L", ["warden_l"], a.hours, a.interval, "  10. ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="soak_l.sh's DIR")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--pubkey")
    a = ap.parse_args()
    out, problems = [], []
    judge(a, out.append, problems, a.dir, a.pubkey)
    out.append("")
    for p in problems[:80]:
        out.append(f"  PROBLEM {p}")
    out.append(f"soak_check_l: {'PASS' if not problems else 'FAIL'}")
    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(a.dir, "report.txt"), "w") as fh:
        fh.write(text)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
