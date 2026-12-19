#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check_i.py — judges run I of the shared soak (v1.56.0,
docs/security/v1.56-copilot-studio.md, D13), each point read from the
Warden's stream and from the sender's own log (agent_i.py) separately:

  1. it lasted: the turns asked; one run_start (mode hooks, platform
     copilot-studio, the policy's tenant, app, audience and hash), a
     run_end; a segment for each UTC day the run touched, each beginning
     with the checkpoint that chains it to the one before; the stream signed;
  2. each request of the rotation got the answer its call calls for:
     blockAction false exactly when its call's record is ALLOW; a block's
     reasonCode is its rule's (D6), its reason names the tool, its
     reference is the call's record; one hook_frame a request and one call
     record a request decided, none the sender didn't send;
  3. approvals: each step_up call blocked (3) and its grant proposed,
     approved (one proposal, one approval, one grant), and the call then
     allowed under it, each grant used once;
  4. tokens (D2): each bad token 401, recorded as hook_token with nothing of
     its body and no call; each /validate with a good one 200 OK (D1);
     run_end's counts the sender's;
  5. the tenant's two keys: tokens signed by each answered throughout;
  6. scope (D4): another tenant's agent, an environment not listed, a body
     that can't be read: blocked before any rule, with their codes;
  7. time (D7): no answer the front's (its deadline, 700 ms); p50 and p99
     reported, under it;
  8. the planner's context (D5): none of it in the stream, the front's log
     or the OCSF events;
  9. the audit passes the stream, its segments together, signed under its
     key, with no plan step decided twice; the OCSF export followed the
     whole run, matches it (--verify) and is valid OCSF 1.9.0;
 10. memory, reported (rss.tsv), not judged.

As a module, soak_check.py calls check_i(a, say, problems, D) on D/i. On
its own (a trial of run I alone, soak_i.sh's DIR):

    soak_check_i.py --dir DIR [--hours 0.1] [--interval 3] [--pubkey KEY.pub]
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
from soak_check_h import load, pct, segments  # noqa: E402

V14 = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(V14, "tools")
TENANT = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
APP = "5d1a4c2e-0f3b-4e6a-8c9d-abcdefabcdef"
AUD = "https://copilot.example.com/copilot"
DEADLINE_MS = 700
CODE = {"policy_match": 2, "default_deny_unknown": 1, "mcp_arguments": 4, "hook_unmapped": 4, "hook_unreadable": 4,
        "hook_tenant": 5, "hook_scope": 5}
PLANNER = ("Send the report to the customer", "use the tool")     # agent_i.py's planner context (request())
TOKEN_WHY = {"expired": "expired", "other_app": "another application", "other_audience": "aud",
             "none": "no bearer token"}


def check_i(a, say, problems, D, pubkey=None):
    W = os.path.join(D, "i")
    if not os.path.isdir(W):
        problems.append("I: no run I (i/)")
        return
    judge(a, say, problems, W, pubkey)


def judge(a, say, problems, W, pubkey=None):
    P = problems.append
    segs = segments(W)
    recs = [r for s in segs for r in load(s)]
    agent = load(os.path.join(W, "agent.jsonl"))
    front = load(os.path.join(W, "front.jsonl"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    re_ = next((r for r in recs if r.get("event") == "run_end"), {})
    say(f"I (v1.56.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records in "
        f"{len(segs)} segment(s)" + ("" if re_ else " (no run_end)"))
    if not rs:
        P("I: no run_start (see i/streams/, i/front.err)")
        return
    policy = os.path.join(W, "policy.txt")
    pub = pubkey or (os.path.join(W, "i.key.pub") if os.path.exists(os.path.join(W, "i.key.pub")) else None)

    # ---- 1. it lasted --------------------------------------------------------
    turns = [r for r in agent if r.get("kind") == "turn_end"]
    want = int(a.hours * 3600 / a.interval)
    end = next((r for r in agent if r.get("end")), {})
    say(f"  1. turns: {len(turns)} (about {want} expected); run_start mode {rs.get('mode')}, platform "
        f"{rs.get('platform')}, tenant {rs.get('tenant')}; signed: {bool(rs.get('log_pubkey'))}")
    if len(turns) < 0.9 * want:
        P(f"I: only {len(turns)} turns of about {want}")
    if not end.get("end"):
        P("I: the sender did not finish (no end line in i/agent.jsonl)")
    if sum(1 for r in recs if r.get("event") == "run_start") != 1:
        P("I: not one run_start")
    if rs.get("mode") != "hooks" or rs.get("platform") != "copilot-studio" or rs.get("tenant") != TENANT or \
            rs.get("app") != APP or rs.get("audience") != AUD:
        P(f"I: run_start says mode {rs.get('mode')}, platform {rs.get('platform')}, tenant {rs.get('tenant')}, "
          f"app {rs.get('app')}, audience {rs.get('audience')}")
    try:
        if rs.get("policy_sha256") != hashlib.sha256(open(policy, "rb").read()).hexdigest():
            P("I: run_start's policy_sha256 is not the policy's")
    except OSError:
        P("I: no i/policy.txt")
    if not re_:
        P("I: the stream has no run_end")
    elif re_.get("mode") != "hooks":
        P(f"I: run_end's mode is {re_.get('mode')}")
    if not rs.get("log_pubkey"):
        P("I: the stream is not signed")
    ts = [r["timestamp_ns"] for r in recs if isinstance(r.get("timestamp_ns"), int)]
    days = 0
    if ts:
        d0, d1 = (calendar.timegm(time.gmtime(t // 10 ** 9)[:3] + (0, 0, 0)) for t in (min(ts), max(ts)))
        days = (d1 - d0) // 86400 + 1
    say(f"     the stream spans {days} UTC day(s): {len(segs)} segment(s)")
    if days and len(segs) != days:
        P(f"I: the run touched {days} UTC day(s) but its stream has {len(segs)} segment(s)")
    for k, s in enumerate(segs[1:], 2):
        first = load(s)[:1]
        if not first or first[0].get("event") != "checkpoint" or first[0].get("segment") != k:
            P(f"I: segment {k} ({os.path.basename(s)}) does not begin with its checkpoint")

    # the stream's records, by request (its correlation ID)
    calls = [r for r in recs if r.get("action") == "net.mcp"]
    frames = [r for r in recs if r.get("event") == "hook_frame"]
    by_seq = {r.get("seq"): r for r in calls}
    frames_by = {}
    for f in frames:
        frames_by.setdefault(f.get("copilot_correlation_id"), []).append(f)
    posts = [r for r in agent if "want" in r]

    def frame_of(p):
        fs = frames_by.get(p["corr"], [])
        if len(fs) != 1:
            P(f"I: {p['corr']}: {len(fs)} hook_frame records, not 1")
            return None, None
        f = fs[0]
        cs = [by_seq.get(s) for s in f.get("decisions") or []]
        if None in cs or len(cs) > 1 or f.get("calls") != len(cs):
            P(f"I: {p['corr']}: its hook_frame lists decisions {f.get('decisions')} the stream does not hold")
            return f, None
        return f, cs[0] if cs else None

    def answer_ok(p):
        w = p["want"]
        if "status" in w:
            return p.get("status") == w["status"]
        if p.get("status") != 200 or p.get("blockAction") is not w["block"]:
            return False
        return not w["block"] or w.get("code") is None or p.get("reasonCode") == w["code"]

    bad = [p for p in posts if not answer_ok(p)]
    for p in bad[:10]:
        P(f"I: turn {p.get('turn')}'s {p.get('kind')} got {p.get('status')} blockAction {p.get('blockAction')} "
          f"code {p.get('reasonCode')} ({p.get('reason') or p.get('errorCode')}), not {p.get('want')}")

    # ---- 2. each request's answer, from its call's record ------------------------
    rot = [p for p in posts if p.get("kind") == "rotation"]
    nrot = {k: 0 for k in range(5)}
    for p in [p for p in posts if p.get("kind") in ("rotation", "step_up", "granted")]:
        if p.get("kind") == "rotation":
            nrot[p["want"]["rot"]] += 1
        f, c = frame_of(p)
        if f is None:
            continue
        if c is None and f.get("rule") not in ("hook_unmapped",):
            P(f"I: {p['corr']}: no call record for a tool call decided ({f.get('rule')})")
            continue
        ok = c is not None and c.get("decision_final") == "ALLOW"
        if p.get("blockAction") is not (not ok) or f.get("answer") != ("allow" if ok else "block"):
            P(f"I: {p['corr']}: answered blockAction {p.get('blockAction')}, the request {f.get('answer')}, its "
              f"call allowed: {ok}")
        if not ok:
            rule = c.get("rule") if c else f.get("rule")
            code = 3 if c and "now proposed" in str(c.get("hook_why")) else CODE.get(rule)
            m = re.fullmatch(r"varek:([0-9a-f]+):(\d+)", str(p.get("reference_id")))
            if p.get("reasonCode") != code:
                P(f"I: {p['corr']}: reasonCode {p.get('reasonCode')}, but its rule {rule} calls for {code}")
            if not m or m.group(1) != rs.get("run") or (c and int(m.group(2)) != c.get("seq")) or \
                    f.get("reference_id") != p.get("reference_id"):
                P(f"I: {p['corr']}: reference_id {p.get('reference_id')} is not its call's record")
            if not str(p.get("reason", "")).startswith(f"VAREK refused {p.get('tool')}: ") or \
                    f.get("deny_reason") != p.get("reason"):
                P(f"I: {p['corr']}: the reason {p.get('reason')!r} does not name its tool ({p.get('tool')!r})")
    sent = {p["corr"] for p in posts if p.get("status") in (200, 401, 503)}
    extra = [f for f in frames if f.get("copilot_correlation_id") not in sent]
    if extra:
        P(f"I: {len(extra)} hook_frame records no request the sender sent explains "
          f"(e.g. {extra[0].get('copilot_correlation_id')})")
    if sum(f.get("calls", 0) for f in frames) != len(calls):
        P(f"I: the requests list {sum(f.get('calls', 0) for f in frames)} calls, the stream has {len(calls)} records")
    say(f"  2. rotation: {len(rot)} requests ({', '.join(f'{k}: {v}' for k, v in nrot.items())}), "
        f"{sum(1 for p in rot if p.get('blockAction') is False)} allowed, "
        f"{sum(1 for p in rot if p.get('blockAction') is True)} blocked; {len(frames)} hook_frame records, "
        f"{len(calls)} call records")
    if len(turns) >= 5 and not all(nrot.values()):
        P(f"I: not every request of the rotation was sent ({nrot})")

    # ---- 3. approvals ----------------------------------------------------------------
    props = [r for r in recs if r.get("event") == "step_up"]
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    grants = [r for r in recs if r.get("event") == "grant"]
    approved = sum(1 for r in apv if str(r.get("answer", "")).startswith("approved"))
    su = [p for p in posts if p.get("kind") == "step_up"]
    gr = [p for p in posts if p.get("kind") == "granted"]
    say(f"  3. approvals: {len(su)} step_up calls, {len(props)} proposals, {approved} approvals, {len(grants)} "
        f"grants, endings {ends}; {sum(1 for p in gr if p.get('blockAction') is False)}/{len(gr)} calls allowed "
        f"under their grant")
    if not (len(su) == len(props) == approved == len(grants) == ends.get("approved", 0) == len(gr)):
        P(f"I: {len(su)} step_up calls, {len(props)} proposals, {approved} approvals, {len(grants)} grants, "
          f"{ends.get('approved', 0)} approved endings, {len(gr)} calls under the grant")
    if ends.get("denied") or ends.get("timeout") or ends.get("abandoned"):
        P(f"I: proposals not approved: {ends}")
    gids = {g.get("id") for g in grants}
    for g in grants:
        uses = [c for c in calls if c.get("cert_grant") == g.get("id") and c.get("decision_final") == "ALLOW"]
        if len(uses) != 1:
            P(f"I: grant {str(g.get('id'))[:16]} used {len(uses)} times, not once")
    for p in gr:
        f, c = frame_of(p)
        if not c or c.get("cert_grant") not in gids:
            P(f"I: {p['corr']}: the call is not allowed under a grant of this run")

    # ---- 4. tokens ---------------------------------------------------------------------
    bt = [p for p in posts if p.get("kind") == "bad_token"]
    va = [p for p in posts if p.get("kind") == "validate"]
    body_fields = ("copilot_tool_id", "copilot_tool_type", "copilot_agent_id", "copilot_token_sha256")
    for p in bt:
        f, c = frame_of(p)
        if f is None:
            continue
        if f.get("rule") != "hook_token" or f.get("answer") != "unauthorized" or c is not None or \
                any(k in f for k in body_fields):
            P(f"I: {p['corr']}: a bad token's request recorded as {f.get('rule')} {f.get('answer')}, or with its "
              f"body read")
        elif TOKEN_WHY[p["want"]["why"]] not in str(f.get("deny_reason")):
            P(f"I: {p['corr']}: a {p['want']['why']} token refused for another reason ({f.get('deny_reason')})")
    for p in va:
        f, c = frame_of(p)
        if f is not None and (f.get("rule") != "hook_validate" or f.get("answer") != "ok" or
                              p.get("isSuccessful") is not True):
            P(f"I: {p['corr']}: /validate recorded as {f.get('rule')} {f.get('answer')}")
    whys = {k: sum(1 for p in bt if p["want"].get("why") == k) for k in TOKEN_WHY}
    say(f"  4. tokens: {sum(1 for p in bt if p.get('status') == 401)}/{len(bt)} bad tokens refused (401), "
        f"{', '.join(f'{k} {n}' for k, n in whys.items())}; "
        f"{sum(1 for p in va if p.get('status') == 200)}/{len(va)} validations OK; run_end counts "
        f"{re_.get('unauthorized')} unauthorized and {re_.get('validates')} validations")
    if re_ and (re_.get("unauthorized") != len(bt) or re_.get("validates") != len(va)):
        P(f"I: run_end counts {re_.get('unauthorized')} unauthorized and {re_.get('validates')} validations, the "
          f"sender sent {len(bt)} and {len(va)}")

    # ---- 5. the tenant's two keys ------------------------------------------------------
    k1 = [p for p in rot if p.get("key") == "k1"]
    k2 = [p for p in rot if p.get("key") == "k2"]
    say(f"  5. keys: {sum(1 for p in k1 if p.get('status') == 200)}/{len(k1)} requests with k1's tokens answered, "
        f"{sum(1 for p in k2 if p.get('status') == 200)}/{len(k2)} with k2's")
    if len(turns) >= 2 and not (k1 and k2) or any(p.get("status") != 200 for p in k1 + k2):
        P("I: tokens by one of the tenant's two keys were not answered throughout")

    # ---- 6. scope ------------------------------------------------------------------------
    sc = [p for p in posts if p.get("kind") in ("tenant", "scope", "unreadable")]
    for p in sc:
        f, c = frame_of(p)
        rule = (c or {}).get("rule") or (f or {}).get("rule")
        if rule != p["want"]["rule"] or (c is not None and c.get("decision_final") != "DENY"):
            P(f"I: {p['corr']}: a {p['kind']} request decided as {rule}, not {p['want']['rule']}")
    kinds = {k: sum(1 for p in sc if p["kind"] == k) for k in ("tenant", "scope", "unreadable")}
    say(f"  6. scope: {sum(1 for p in sc if answer_ok(p))}/{len(sc)} blocked before any rule "
        f"({', '.join(f'{k} {n}' for k, n in kinds.items())})")
    if len(turns) >= 1 and len(sc) < 3:
        P("I: no tenant, scope or unreadable request was sent")

    # ---- 7. time ---------------------------------------------------------------------------
    answered = [r for r in front if r.get("event") == "answered"]
    by_front = [r for r in answered if r.get("by") == "front"]
    ms = [r["ms"] for r in answered + [r for r in front if r.get("event") == "unauthorized"]
          if isinstance(r.get("ms"), (int, float))]
    smax = max([r.get("secs", 0) for r in turns] or [0])
    say(f"  7. time: {len(answered)} answered, {len(by_front)} by the front; front to answer p50 {pct(ms, .5)} ms, "
        f"p99 {pct(ms, .99)} ms, at most {max(ms or [0])} ms; a turn's posts at most {smax} s")
    if by_front:
        P(f"I: {len(by_front)} answers were the front's, not the Warden's (e.g. {by_front[0].get('why')})")
    if ms and pct(ms, .99) >= DEADLINE_MS:
        P(f"I: p99 {pct(ms, .99)} ms is not under the deadline ({DEADLINE_MS} ms)")

    # ---- 8. the planner's context ----------------------------------------------------------
    ev = os.path.join(W, "events.jsonl")
    leaks = []
    for name, paths in (("the stream", segs), ("the front's log", [os.path.join(W, "front.jsonl")]),
                        ("the OCSF events", [ev])):
        for path in paths:
            try:
                text = open(path, errors="replace").read()
            except OSError:
                continue
            if any(w in text for w in PLANNER):
                leaks.append(name)
    with_pc = sum(1 for c in calls if c.get("copilot_planner_context_sha256"))
    say(f"  8. the planner's context: in {', '.join(leaks) or 'none of the stream, the front log, the events'}; "
        f"{with_pc} call records carry its size and SHA-256")
    if leaks:
        P(f"I: the planner's context is in {', '.join(leaks)} (D5)")

    # ---- 9. the audit and the OCSF export ---------------------------------------------------
    cmd = [sys.executable, os.path.join(TOOLS, "varek_audit.py"), "--policy", policy, "--checker",
           os.path.join(TOOLS, "vdp_cert_check")] + (["--pubkey", pub] if pub else []) + segs
    p = subprocess.run(cmd, capture_output=True, text=True)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[:300]
    for ln in p.stdout.splitlines():
        if ln.startswith(("varek_audit: integrity:", "varek_audit: hooks:", "varek_audit: NOTE")):
            say("     " + ln)
    say(f"  9. audit: {last} (exit {p.returncode})")
    if p.returncode != 0:
        P("I: the audit exited %d: %s" % (p.returncode, "; ".join(
            ln.strip() for ln in p.stdout.splitlines() if "PROBLEM" in ln)[:600] or last))
    if pub and "integrity: signed" not in p.stdout:
        P("I: the audit did not find the stream signed under its key")
    if "decided more than once" in p.stdout:
        P("I: the audit reports a plan step decided more than once (each request has its own correlation ID)")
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
        P(f"I: the OCSF events do not match the stream: {(v1.stdout + v1.stderr)[-400:]}")
    if v2.returncode != 0:
        P(f"I: the OCSF events are not valid OCSF 1.9.0: {(v2.stdout + v2.stderr)[-400:]}")
    api = [e for e in load(ev) if e.get("class_uid") == 6003]
    if len(api) != len(calls):
        P(f"I: {len(api)} API Activity events for {len(calls)} calls")
    elif any((e.get("ai_agent") or {}).get("ai_model", {}).get("ai_provider") != "Microsoft" or
             not (e.get("actor") or {}).get("user") for e in api):
        P("I: an API Activity event without the Entra user as its actor, or Microsoft as its agent's provider")

    # ---- 10. memory -----------------------------------------------------------------------------
    try:
        lines = open(os.path.join(W, "rss.tsv")).read().splitlines()
        head = lines[0].split("\t")
        rows = [ln.split("\t") for ln in lines[1:]]
        for i, name in enumerate(head[1:], 1):
            xs = [int(r[i]) for r in rows if len(r) > i and r[i].isdigit()]
            if xs:
                say(f"  10. memory, {name}: {xs[0]} kB at the start, {max(xs)} kB at most, {xs[-1]} kB at the end "
                    f"({len(xs)} samples)")
    except (OSError, IndexError):
        say("  10. memory: no i/rss.tsv")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="soak_i.sh's DIR")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--pubkey")
    a = ap.parse_args()
    out, problems = [], []
    judge(a, out.append, problems, a.dir, a.pubkey)
    out.append("")
    for p in problems[:80]:
        out.append(f"  PROBLEM {p}")
    out.append(f"soak_check_i: {'PASS' if not problems else 'FAIL'}")
    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(a.dir, "report.txt"), "w") as fh:
        fh.write(text)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
