#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check_h.py — judges run H of the shared soak (v1.55.0,
docs/security/v1.55-claude-enterprise.md, D13), each point read from the
Warden's stream and from the sender's own log (agent_h.py) separately:

  1. it lasted: the turns asked; one run_start (mode hooks, the policy's
     tenant and hash), a run_end; a segment for each UTC day the run
     touched, each beginning with the checkpoint that chains it to the one
     before; the stream signed;
  2. each rotation frame got the answer its calls call for: allow exactly
     when every call's record is ALLOW; a deny names the first refused call
     (its tool, and its policy line where a rule refused it) and its
     reference_id is that call's record; one record a call and one
     hook_frame a frame the Warden was sent, none extra;
  3. approvals: each step_up call refused and its grant proposed, approved
     (one proposal, one approval, one grant), the frame with a refused call
     beside it denied with no use of the grant, and the next frame allowed
     under it, each grant used once;
  4. retries: the same answer twice, one set of records;
  5. refused at the front: each bad signature and stale timestamp 401, no
     record naming it;
  6. the rotation: the old secret accepted in the window and refused after
     it, the new one answered throughout;
  7. prompts and config-tests allowed and counted (hook_prompts summed
     equal to the sender's); file frames and another tenant's denied;
  8. time: no answer the front's (its deadline); p50 and p99 reported, under
     the deadline;
  9. the audit passes the stream, its segments together; the OCSF export
     followed the whole run, matches it (--verify) and is valid OCSF 1.9.0;
 10. memory, reported (rss.tsv), not judged.

As a module, soak_check.py calls check_h(a, say, problems, D) on D/h. On
its own (a trial of run H alone, soak_h.sh's DIR):

    soak_check_h.py --dir DIR [--hours 0.1] [--interval 3] [--pubkey KEY.pub]
"""
import argparse
import calendar
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
V14 = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(V14, "tools")
TENANT = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
DEADLINE_MS = 4000


def load(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0


def segments(W):
    """the stream's segments in order: hooks.PID.jsonl, then .2, .3, ..."""
    segs = glob.glob(os.path.join(W, "streams", "hooks.*.jsonl*"))
    base = [s for s in segs if s.endswith(".jsonl")]
    if len(base) != 1:
        return base or segs

    def n(s):
        return 1 if s == base[0] else int(s.rsplit(".", 1)[1]) if s.rsplit(".", 1)[1].isdigit() else 10 ** 9
    return sorted((s for s in segs if s.startswith(base[0])), key=n)


def check_h(a, say, problems, D, pubkey=None):
    W = os.path.join(D, "h")
    if not os.path.isdir(W):
        problems.append("H: no run H (h/)")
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
    say(f"H (v1.55.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records in "
        f"{len(segs)} segment(s)" + ("" if re_ else " (no run_end)"))
    if not rs:
        P("H: no run_start (see h/streams/, h/front.err)")
        return
    policy = os.path.join(W, "policy.txt")
    pub = pubkey or (os.path.join(W, "h.key.pub") if os.path.exists(os.path.join(W, "h.key.pub")) else None)

    # ---- 1. it lasted --------------------------------------------------------
    turns = [r for r in agent if r.get("kind") == "turn_end"]
    want = int(a.hours * 3600 / a.interval)
    end = next((r for r in agent if r.get("end")), {})
    say(f"  1. turns: {len(turns)} (about {want} expected); run_start mode {rs.get('mode')}, tenant "
        f"{rs.get('tenant')}; signed: {bool(rs.get('log_pubkey'))}")
    if len(turns) < 0.9 * want:
        P(f"H: only {len(turns)} turns of about {want}")
    if not end.get("end"):
        P("H: the sender did not finish (no end line in h/agent.jsonl)")
    if sum(1 for r in recs if r.get("event") == "run_start") != 1:
        P("H: not one run_start")
    if rs.get("mode") != "hooks" or rs.get("platform") != "claude-enterprise" or rs.get("tenant") != TENANT:
        P(f"H: run_start says mode {rs.get('mode')}, platform {rs.get('platform')}, tenant {rs.get('tenant')}")
    try:
        sha = hashlib.sha256(open(policy, "rb").read()).hexdigest()
        if rs.get("policy_sha256") != sha:
            P("H: run_start's policy_sha256 is not the policy's")
    except OSError:
        P("H: no h/policy.txt")
    if not re_:
        P("H: the stream has no run_end")
    elif re_.get("mode") != "hooks":
        P(f"H: run_end's mode is {re_.get('mode')}")
    if not rs.get("log_pubkey"):
        P("H: the stream is not signed")
    ts = [r["timestamp_ns"] for r in recs if isinstance(r.get("timestamp_ns"), int)]
    days = (len({time.gmtime(t // 10 ** 9)[:3] for t in (min(ts), max(ts))}) if ts else 0)
    if ts:
        d0, d1 = (calendar.timegm(time.gmtime(t // 10 ** 9)[:3] + (0, 0, 0)) for t in (min(ts), max(ts)))
        days = (d1 - d0) // 86400 + 1
    say(f"     the stream spans {days} UTC day(s): {len(segs)} segment(s)")
    if days and len(segs) != days:
        P(f"H: the run touched {days} UTC day(s) but its stream has {len(segs)} segment(s)")
    for k, s in enumerate(segs[1:], 2):
        first = load(s)[:1]
        if not first or first[0].get("event") != "checkpoint" or first[0].get("segment") != k:
            P(f"H: segment {k} ({os.path.basename(s)}) does not begin with its checkpoint")

    # the stream's records, by frame
    calls = [r for r in recs if r.get("action") == "net.mcp"]
    frames = [r for r in recs if r.get("event") == "hook_frame"]
    by_seq = {r.get("seq"): r for r in calls}
    frames_by_id = {}
    for f in frames:
        frames_by_id.setdefault(f.get("request_id"), []).append(f)
    calls_by_id = {}
    for c in calls:
        calls_by_id.setdefault(c.get("hook_request_id"), []).append(c)
    posts = [r for r in agent if "want" in r and r.get("kind") != "retry"]

    def answer_ok(p):
        w = p["want"]
        if "status" in w:
            return p.get("status") == w["status"]
        return p.get("status") == 200 and p.get("action") == w.get("answer")

    bad = [p for p in agent if "want" in p and p.get("kind") != "retry" and not answer_ok(p)]
    for p in bad[:10]:
        P(f"H: turn {p.get('turn')}'s {p.get('kind')} got {p.get('status')} {p.get('action')} "
          f"({p.get('deny_reason')}), not {p.get('want')}")

    # ---- 2. each frame's answer, from its calls' records -------------------------
    tool_frames = [p for p in posts if p.get("kind") in ("rotation", "step_up", "granted_refused", "granted")]
    nrot = {k: 0 for k in range(5)}
    for p in tool_frames:
        fs, cs = frames_by_id.get(p["id"], []), calls_by_id.get(p["id"], [])
        if p.get("kind") == "rotation":
            nrot[p["want"]["rot"]] += 1
        if len(fs) != 1:
            P(f"H: {p['id']}: {len(fs)} hook_frame records, not 1")
            continue
        f = fs[0]
        cs = sorted(cs, key=lambda r: r.get("hook_call", 0))
        if f.get("calls") != len(cs) or f.get("decisions") != [c.get("seq") for c in cs] or \
                [c.get("hook_call") for c in cs] != list(range(1, len(cs) + 1)):
            P(f"H: {p['id']}: the frame's calls and decisions are not its call records'")
            continue
        all_ok = all(c.get("decision_final") == "ALLOW" for c in cs)
        if (f.get("answer") == "allow") != all_ok or p.get("action") != f.get("answer"):
            P(f"H: {p['id']}: answered {p.get('action')}, the frame {f.get('answer')}, its calls all allowed: {all_ok}")
        if f.get("answer") == "deny":
            first = next((c for c in cs if c.get("decision_final") != "ALLOW" and c.get("rule") != "hook_frame"), None)
            m = re.fullmatch(r"varek:([0-9a-f]+):(\d+)", str(p.get("reference_id")))
            if not first or not m or m.group(1) != rs.get("run") or int(m.group(2)) != first.get("seq") or \
                    f.get("reference_id") != p.get("reference_id"):
                P(f"H: {p['id']}: reference_id {p.get('reference_id')} is not the first refused call's record")
            elif not str(p.get("deny_reason", "")).startswith(f"VAREK refused {first.get('hook_tool_name')}: ") or \
                    (first.get("rule") == "policy_match" and f"policy line {first.get('policy_line')}"
                     not in str(p.get("deny_reason"))):
                P(f"H: {p['id']}: the reason {p.get('deny_reason')!r} does not name the refused call and its line")
            w = p["want"]
            if first and (first.get("hook_call") != w.get("first") or first.get("hook_tool_name") != w.get("tool")):
                P(f"H: {p['id']}: refused call {first.get('hook_call')} ({first.get('hook_tool_name')}), "
                  f"not {w.get('first')} ({w.get('tool')})")
            if any(c.get("decision_final") == "ALLOW" for c in cs):
                P(f"H: {p['id']}: a denied frame has a call recorded as allowed")
    sent_ids = {p["id"] for p in posts if p.get("status") == 200 and p.get("kind") not in ("prompt", "config_test",
                                                                                           "old_secret")}
    extra_f = [f for f in frames if f.get("request_id") not in sent_ids]
    extra_c = [c for c in calls if c.get("hook_request_id") not in sent_ids]
    if extra_f or extra_c:
        P(f"H: {len(extra_f)} hook_frame and {len(extra_c)} call records no frame the sender sent explains "
          f"(e.g. {(extra_f + extra_c)[0].get('request_id') or (extra_f + extra_c)[0].get('hook_request_id')})")
    if sum(f.get("calls", 0) for f in frames) != len(calls):
        P(f"H: the frames list {sum(f.get('calls', 0) for f in frames)} calls, the stream has {len(calls)} records")
    rot = [p for p in posts if p.get("kind") == "rotation"]
    say(f"  2. rotation frames: {len(rot)} ({', '.join(f'{k}: {v}' for k, v in nrot.items())}), "
        f"{sum(1 for p in rot if p.get('action') == 'allow')} allowed, "
        f"{sum(1 for p in rot if p.get('action') == 'deny')} denied; {len(frames)} hook_frame records, "
        f"{len(calls)} call records")
    if len(turns) >= 5 and not all(nrot.values()):
        P(f"H: not every frame of the rotation was sent ({nrot})")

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
    grr = [p for p in posts if p.get("kind") == "granted_refused"]
    say(f"  3. approvals: {len(su)} step_up frames, {len(props)} proposals, {approved} approvals, {len(grants)} "
        f"grants, endings {ends}; {sum(1 for p in gr if p.get('action') == 'allow')}/{len(gr)} frames allowed "
        f"under their grant")
    if not (len(su) == len(props) == approved == len(grants) == ends.get("approved", 0) == len(gr) == len(grr)):
        P(f"H: {len(su)} step_up frames, {len(props)} proposals, {approved} approvals, {len(grants)} grants, "
          f"{ends.get('approved', 0)} approved endings, {len(grr)} and {len(gr)} frames under the grant")
    if ends.get("denied") or ends.get("timeout") or ends.get("abandoned"):
        P(f"H: proposals not approved: {ends}")
    for p in su:
        if "now proposed" not in str(p.get("deny_reason")):
            P(f"H: {p['id']}: the step_up call's deny does not say its grant was proposed ({p.get('deny_reason')})")
    gids = {g.get("id") for g in grants}
    for g in grants:
        uses = [c for c in calls if c.get("cert_grant") == g.get("id") and c.get("decision_final") == "ALLOW"]
        if len(uses) != 1 or uses[0].get("cert_grant_use") not in (1, None):
            P(f"H: grant {str(g.get('id'))[:16]} used {len(uses)} times, not once")
    for p in grr:
        cs = calls_by_id.get(p["id"], [])
        if any(c.get("cert_grant") or c.get("cert_grant_use") for c in cs):
            P(f"H: {p['id']}: a denied frame's call carries a grant use")
    for p in gr:
        cs = calls_by_id.get(p["id"], [])
        if len(cs) != 1 or cs[0].get("cert_grant") not in gids:
            P(f"H: {p['id']}: the call is not allowed under a grant of this run")

    # ---- 4. retries --------------------------------------------------------------------
    same = [r for r in agent if r.get("kind") == "retry_same"]
    say(f"  4. retries: {sum(1 for r in same if r.get('same'))}/{len(same)} answered the same")
    for r in [r for r in same if not r.get("same")][:5]:
        P(f"H: {r.get('id')}: the retry got another answer")
    # one set of records each: checked above (one hook_frame per id)

    # ---- 5. refused at the front ---------------------------------------------------------
    fr = [p for p in posts if p.get("kind") in ("bad_signature", "stale") or
          (p.get("kind") == "old_secret" and p["want"].get("status") == 401)]
    named = [p["id"] for p in fr if p["id"] in frames_by_id or p["id"] in calls_by_id or
             any(p["id"] in json.dumps(r) for r in recs if r.get("event") in ("hook_prompts",))]
    stream_text = "".join(open(s, errors="replace").read() for s in segs)
    named += [p["id"] for p in fr if p["id"] in stream_text and p["id"] not in named]
    say(f"  5. refused at the front: {sum(1 for p in fr if p.get('status') == 401)}/{len(fr)} answered 401 "
        f"({sum(1 for p in fr if p.get('kind') == 'bad_signature')} bad signatures, "
        f"{sum(1 for p in fr if p.get('kind') == 'stale')} stale, "
        f"{sum(1 for p in fr if p.get('kind') == 'old_secret')} the old secret after the rotation); "
        f"{len(named)} in the stream")
    if named:
        P(f"H: frames the front refused reached the Warden: {named[:5]}")
    front_401 = [r for r in front if r.get("status") == 401]
    if len(front_401) != len(fr):
        P(f"H: the front's log has {len(front_401)} refusals (401), the sender {len(fr)}")

    # ---- 6. the rotation -----------------------------------------------------------------
    rot_s = next((r for r in agent if r.get("rotate") == "start"), None)
    rot_e = next((r for r in agent if r.get("rotate") == "end"), None)
    old_in = [p for p in posts if p.get("kind") == "old_secret" and p["want"].get("status") == 200]
    old_out = [p for p in posts if p.get("kind") == "old_secret" and p["want"].get("status") == 401]
    new_after = [p for p in posts if rot_s and p.get("t", 0) > rot_s["t"] and p.get("key") == "new" and
                 p.get("kind") in ("rotation", "prompt")]
    reloads = [r for r in front if r.get("event") == "secrets_reloaded"]
    say(f"  6. the secret rotated: {'yes' if rot_s else 'no'}, the window {'ended' if rot_e else 'open'}; the old "
        f"secret {sum(1 for p in old_in if p.get('status') == 200)}/{len(old_in)} answered in the window, "
        f"{sum(1 for p in old_out if p.get('status') == 401)}/{len(old_out)} refused after; the new one "
        f"{sum(1 for p in new_after if p.get('status') == 200)}/{len(new_after)} answered; the front reloaded "
        f"{len(reloads)} times ({[r.get('keys') for r in reloads]} keys)")
    if not rot_s or not rot_e or not old_in or not old_out:
        P("H: the rotation did not run whole (start, the window, old frames in it and after it)")
    if [r.get("keys") for r in reloads] != [2, 1]:
        P(f"H: the front's reloads held {[r.get('keys') for r in reloads]} keys, not 2 then 1")
    if any(p.get("status") != 200 for p in new_after):
        P("H: a frame signed with the new secret was not answered")

    # ---- 7. prompts, config-tests, files and tenants -----------------------------------------
    pr = [p for p in posts if p.get("kind") == "prompt" or (p.get("kind") == "old_secret" and p.get("status") == 200)]
    ct = [p for p in posts if p.get("kind") == "config_test"]
    hp = [r for r in recs if r.get("event") == "hook_prompts"]
    n_p, n_c, n_r = (sum(r.get(k, 0) for r in hp) for k in ("prompts", "config_tests", "refused"))
    files = [p for p in posts if p.get("kind") == "file"]
    tenants = [p for p in posts if p.get("kind") == "tenant"]
    say(f"  7. prompts: the sender {len(pr)} and {len(ct)} config-tests, the Warden's counts {n_p} and {n_c} "
        f"({n_r} refused); files denied {sum(1 for p in files if p.get('action') == 'deny')}/{len(files)}, "
        f"another tenant denied {sum(1 for p in tenants if p.get('action') == 'deny')}/{len(tenants)}")
    if n_p != sum(1 for p in pr if p.get("status") == 200) or n_c != sum(1 for p in ct if p.get("status") == 200) \
            or n_r:
        P(f"H: the Warden counted {n_p} prompts and {n_c} config-tests ({n_r} refused), the sender sent "
          f"{len(pr)} and {len(ct)}")
    for p in files:
        f = (frames_by_id.get(p["id"]) or [{}])[0]
        if f.get("rule") != "hook_file" or p.get("action") != "deny":
            P(f"H: {p['id']}: the file frame was not denied as hook_file ({f.get('rule')})")
    for p in tenants:
        f = (frames_by_id.get(p["id"]) or [{}])[0]
        cs = calls_by_id.get(p["id"], [])
        if f.get("rule") != "hook_tenant" or p.get("action") != "deny" or any(c.get("rule") != "hook_tenant"
                                                                               for c in cs):
            P(f"H: {p['id']}: another tenant's frame was not refused before any rule ({f.get('rule')})")
    if len(turns) >= 1 and not (files and tenants):
        P("H: no file or tenant frame was sent")

    # ---- 8. time -----------------------------------------------------------------------------
    answered = [r for r in front if r.get("event") == "answered"]
    by_front = [r for r in answered if r.get("by") == "front"]
    ms = [r["ms"] for r in answered if isinstance(r.get("ms"), (int, float))]
    smax = max([r.get("secs", 0) for r in turns] or [0])
    say(f"  8. time: {len(answered)} answered, {len(by_front)} by the front; front to answer p50 {pct(ms, .5)} ms, "
        f"p99 {pct(ms, .99)} ms, at most {max(ms or [0])} ms; a turn's posts at most {smax} s")
    if by_front:
        P(f"H: {len(by_front)} answers were the front's, not the Warden's (e.g. {by_front[0].get('why')})")
    if ms and pct(ms, .99) >= DEADLINE_MS:
        P(f"H: p99 {pct(ms, .99)} ms is not under the deadline ({DEADLINE_MS} ms)")

    # ---- 9. the audit and the OCSF export -------------------------------------------------------
    cmd = [sys.executable, os.path.join(TOOLS, "varek_audit.py"), "--policy", policy, "--checker",
           os.path.join(TOOLS, "vdp_cert_check")] + (["--pubkey", pub] if pub else []) + segs
    p = subprocess.run(cmd, capture_output=True, text=True)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[:300]
    for ln in p.stdout.splitlines():
        if ln.startswith(("varek_audit: integrity:", "varek_audit: hooks:")):
            say("     " + ln)
    say(f"  9. audit: {last} (exit {p.returncode})")
    if p.returncode != 0:
        P("H: the audit exited %d: %s" % (p.returncode, "; ".join(
            ln.strip() for ln in p.stdout.splitlines() if "PROBLEM" in ln)[:600] or p.stderr[-300:]))
    if pub and "integrity: signed" not in p.stdout:
        P("H: the audit did not find the stream signed under its key")
    ev = os.path.join(W, "events.jsonl")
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
        P(f"H: the OCSF events do not match the stream: {(v1.stdout + v1.stderr)[-400:]}")
    if v2.returncode != 0:
        P(f"H: the OCSF events are not valid OCSF 1.9.0: {(v2.stdout + v2.stderr)[-400:]}")
    api = [e for e in load(ev) if e.get("class_uid") == 6003]
    if len(api) != len(calls):
        P(f"H: {len(api)} API Activity events for {len(calls)} calls")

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
        say("  10. memory: no h/rss.tsv")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="soak_h.sh's DIR")
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--pubkey")
    a = ap.parse_args()
    out, problems = [], []
    judge(a, out.append, problems, a.dir, a.pubkey)
    out.append("")
    for p in problems[:80]:
        out.append(f"  PROBLEM {p}")
    out.append(f"soak_check_h: {'PASS' if not problems else 'FAIL'}")
    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(a.dir, "report.txt"), "w") as fh:
        fh.write(text)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
