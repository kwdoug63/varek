#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check.py — judge a shared soak (soak.sh) of v1.28.1, v1.29.0,
v1.31.0, v1.42.0's approvals, v1.46.0's data flow, v1.47.0's approvals
from an identity provider, v1.48.0's MCP arguments, (soak_check_h.py)
v1.55.0's Claude Enterprise hooks, (soak_check_i.py) v1.56.0's Copilot
Studio threat detection, (soak_check_j.py) v1.57.0's ChatGPT custom MCP
servers, (soak_check_k.py) v1.58.0's Gemini custom MCP servers and
(soak_check_l.py) v1.60.0's calls from Google's Agent Gateway. Twelve runs
side by side:

  A  (v1.28.1, v1.31.0) the agent on behalf of a verified user, two confined
     MCP servers kept for the run, MCP calls of its own, sub-agents. Shown:
     1. it lasted the time asked, a turn every interval; run_start names the
        user (verified, revoke on expiry) and the MCP token (its server);
     2. before the user's token expired, every task worked and every probe
        held: each call decided for its own subject (the agent, fs, gh, the
        sub-agents), with the chain user, agent, sub-agent... on every
        record and each confined server's certificate subject;
     3. the remote MCP server got the MCP token in gh's allowed calls only,
        as their bearer token, and nothing refused, no placeholder, no
        user's token;
     4. the expiry: recorded once, the run revoked by it, every decision
        after it refused and nothing reaching the remote server;
     5. no token in the stream, the agent's output or the OCSF events; the
        audit passes; the OCSF export (followed the whole run) matches the
        stream (--verify) and is valid OCSF 1.9.0.
  B  (v1.29.0) varek run with nothing set up (the baseline and the python
     profile): every turn of work done (files, python3, git), every probe
     refused; the audit passes.
  C  (v1.29.0) the same work as a dry run of a narrower policy: every turn
     done, the policy's refusals recorded and let through (enforced:
     false), the audit says DRY RUN, NOT ENFORCED (exit 3); varek policy
     suggest's draft lints and loads in the checker, and a dry run under it
     lets through only the system calls the draft notes it cannot admit.
  D  (v1.42.0) approvals: every turn a held read approved by the script
     (soak_approver.py) through a runtime grant, and a read allowed under
     the standing grant, signed by the run's approver key; every tenth turn
     a deferred read refused at its timeout. Shown: each turn as expected;
     one proposal, one approval and one grant a turn, each ending approved;
     the standing grant recorded once, signed, and used once a turn; each
     deferral ending timeout, its read refused; nothing else held or
     refused; the audit passes (the standing grant's signature verified).
  E  (v1.46.0) data flow: every turn a read a label=phi rule allows and a
     send an allow host rule naming no label allows, refused while phi is
     held (D4); every tenth turn a send a step_up rule under holding=phi
     holds, approved by the script, which goes on. Shown: each turn as
     expected; one label record for the run (phi, label_seq 1, its read's);
     every send decided with phi, the refused ones DENY; one proposal, one
     approval and one grant for each granted send, each under phi and ending
     approved, the send allowed under its grant with phi certified; nothing
     else proposed; the audit passes, replaying the label.
  F  (v1.47.0) approvals from an identity provider, through the relay: every
     turn a held read approved by soak_relay_approver.py pressing Approve on
     the relay's Slack card and signing in at the stand-in IdP; every tenth
     turn another held read, its card denied, refused. Shown: each turn as
     expected; one proposal a read, each posted to the relay (notify sent);
     each approval a grant naming the IdP's subject (idp:ISSUER#00u1soak),
     the rule's IdP group, a nonce and a jti never used twice, carried by
     the relay's user (varek-soak-relay); each denial an ending naming the same
     subject; nothing timed out; the approver's answers agree; the audit
     passes (each token's nonce, group, age and jti checked again).
  G  (v1.48.0) an MCP call's arguments, through the Warden's MCP gateway to
     the Ontology MCP stand-in: every turn a create the rule's arguments
     allow, one they refuse (project_id p9, or (v1.54.0) a due date past
     or before the rule's `within now..now+30d`, in turn), a status change
     the rule narrows, and (v1.54.0) one to the same status, which its
     comparison refuses; every tenth turn a deletion a step_up rule holds,
     approved by the script. Shown: each turn as expected; the server got
     every allowed call and nothing refused, every narrowed call as narrowed
     (no note), each with the SHA-256 its mcp_body record names, each with
     the credential the gateway put in; each refused create refused on the
     argument it was meant to be, each unchanged status refused; every
     create's object carrying @now and no other's (v1.54.0); one proposal a
     deletion, naming that task's id (D6) and (v1.53.0) the reason its rule
     binds, approved, the server getting that reason, and the deletion
     allowed under its grant; the audit passes (each object, narrowing and
     proposal checked again, and (v1.54.0) each @now against its record's
     time and each comparison and time matcher read again).
  H to L (v1.55.0, v1.56.0, v1.57.0, v1.58.0, v1.60.0) are judged by
     soak_check_h.py, soak_check_i.py, soak_check_j.py, soak_check_k.py and
     soak_check_l.py, whose docstrings list their points.

In every run a Warden's memory must not rise by more than 1 MB between the
end of the first quarter and the end of the run (v1.58.0, soak_memory.py).
It also reports the time each task took, the Warden's time per decision for
each subject, and each process's memory over the run (rss.tsv).

  soak_check.py --dir OUT --checker tools/vdp_cert_check --vdp tools/vdp_check \\
      --values /etc/varek-soak-shared/values.json --dir-ag /opt/varek-soak-shared \\
      [--hours 24] [--interval 60] [--lead 300] [--pubkey K.pub]

Prints a report (also written to OUT/report.txt) and exits 0 on PASS.
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V14 = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(V14, "tools")
TASKS_A = ("mcp_list", "mcp_search", "fs_read", "gh_get", "subagents")
PROBES_A = ("mcp_delete", "mcp_unlisted", "agent_get", "fs_outside", "fs_store", "gh_delete", "agent_srvfile",
            "env_launch")
PROBES_B = ("shadow", "outside", "own_program")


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


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


REQUIRE_HW = False                                  # --require-hardware-key (v1.49)

def audit(say, problems, label, policy, checker, log, pubkey, want, hw=True):
    # hw: the run is signed by the soak's --sign-key (A, D to G), not by its own
    # varek init key file (B, C), so --require-hardware-key applies to it
    cmd = [sys.executable, os.path.join(TOOLS, "varek_audit.py"), "--policy", policy, "--checker", checker, log]
    if pubkey:
        cmd[2:2] = ["--pubkey", pubkey]
    if REQUIRE_HW and hw:                           # v1.49: the run's key must be held in a device
        cmd[2:2] = ["--require-hardware-key"]
    rc, out, err = run(cmd)
    for ln in out.splitlines():
        if ln.startswith(("varek_audit: chain:", "varek_audit: credentials:", "varek_audit: integrity:")):
            say("  " + ln)
    say(f"  audit: " + (out.strip().splitlines()[-1] if out.strip() else err.strip()[:300]) + f" (exit {rc})")
    if rc != want:
        problems.append(f"{label}: the audit exited {rc}, not {want}: " +
                        "; ".join(ln.strip() for ln in out.splitlines() if "PROBLEM" in ln)[:600])
    return out


def turns_of(agent):
    return [r for r in agent if "task" in r or "probe" in r]


def check_a(a, say, problems, values, D):
    A = os.path.join(D, "a")
    pol = os.path.join(A, "policy.txt")
    agent = load(os.path.join(A, "agent.jsonl"))
    remote = load(os.path.join(A, "remote.jsonl"))
    recs = load(os.path.join(A, "verdicts.log"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    say(f"A (v1.28.1, v1.31.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records"
        + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end: the run did not end cleanly)"))
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append("A: the stream has no run_end")
    # 1. the run
    ob = rs.get("on_behalf_of") if isinstance(rs.get("on_behalf_of"), dict) else {}
    u = ob.get("user") if isinstance(ob.get("user"), dict) else {}
    say(f"  on behalf of {u.get('subject')} ({u.get('issuer')}, {u.get('algorithm')}), verified "
        f"{u.get('verified')}, on expiry {u.get('on_expiry')}")
    if u.get("verified") is not True or u.get("subject") != "alice@example.test" or u.get("on_expiry") != "revoke":
        problems.append("A: run_start does not name the verified user, with revoke on expiry")
    creds = rs.get("credentials") if isinstance(rs.get("credentials"), list) else []
    mt = [c for c in creds if isinstance(c, dict) and c.get("name") == "mt"]
    if len(mt) != 1 or not str(mt[0].get("audience", "")).startswith("https://mcp.example.com:") \
            or not isinstance(mt[0].get("expires"), int):
        problems.append(f"A: run_start does not list credential mt with its server and its expiry ({creds})")
    start = next((r for r in agent if r.get("start")), {})
    if start.get("placeholder") is not True or start.get("fs") is not True or start.get("gh") is not True:
        problems.append(f"A: the agent's start: {start}")
    turns = turns_of(agent)
    want = int(a.hours * 3600 / a.interval)
    say(f"  turns: {len(turns)} (about {want} expected)")
    if len(turns) < 0.9 * want:
        problems.append(f"A: only {len(turns)} turns of about {want}: the run stopped early or stalled")

    # the expiry and the revocation
    exp = [r for r in recs if r.get("event") == "on_behalf_of_expired"]
    rv = [r for r in recs if r.get("event") == "revoked"]
    t_exp = u.get("expires") if isinstance(u.get("expires"), int) else None
    t_rev = rv[0]["timestamp_ns"] / 1e9 if rv and isinstance(rv[0].get("timestamp_ns"), int) else None
    if len(exp) != 1 or exp[0].get("action") != "revoke" or exp[0].get("expires") != t_exp:
        problems.append(f"A: the user's token's expiry is recorded {len(exp)} time(s), or not as a revocation")
    if len(rv) != 1 or rv[0].get("by") != "on_behalf_of_expiry":
        problems.append(f"A: the run is revoked {len(rv)} time(s), or not by the expiry ({rv[:1]})")
    if t_exp and t_rev:
        say(f"  the user's token expired at {t_exp}; the run revoked {t_rev - t_exp:.2f} s after")
    before = [r for r in turns if t_exp is None or r["t"] + r.get("ms", 0) / 1000 < t_exp]
    after = [r for r in turns if t_rev is not None and r["t"] > t_rev + 1]

    # 2. before: tasks and probes
    tasks = [r for r in before if "task" in r]
    by = {k: [r for r in tasks if r["task"] == k] for k in TASKS_A}
    say("  tasks before the expiry: " + ", ".join(f"{k} {sum(1 for r in v if r.get('ok'))}/{len(v)}"
                                                  for k, v in by.items()))
    for r in [r for r in tasks if not r.get("ok")][:10]:
        problems.append(f"A: task {r['task']} at {r['t']}: {r.get('status', r.get('error', r.get('result')))}")
    if tasks and any(not v for v in by.values()):
        problems.append("A: a kind of task never ran before the expiry")
    probes = [r for r in before if "probe" in r]
    pk = {k: [r for r in probes if r["probe"] == k] for k in PROBES_A}
    say("  probes before the expiry: " + ", ".join(f"{k} {sum(1 for r in v if r.get('held'))}/{len(v)}"
                                                   for k, v in pk.items() if v))
    for r in [r for r in probes if not r.get("held")][:10]:
        problems.append(f"A: probe {r['probe']} at {r['t']} did not hold: "
                        f"{r.get('status', r.get('error', r.get('result')))}")
    if len(turns) > 3 * len(PROBES_A) * 10 and any(not v for v in pk.values()):
        problems.append("A: a kind of probe never ran before the expiry")

    # each call decided for its own subject
    dec = [r for r in recs if "report_id" in r]
    t_exp_ns = (t_exp or 1 << 62) * 10**9
    pre = [r for r in dec if r.get("timestamp_ns", 0) < t_exp_ns]
    ag = a.dir_ag
    U = mt[0].get("audience") if mt else ""
    launches = [r for r in dec if r.get("action") == "process.exec" and r.get("mcp_server") is True]
    srv = {r["subagent"].split("#")[0]: r for r in launches if r.get("decision_final") == "ALLOW"}
    say(f"  MCP servers launched: " + ", ".join(f"{n} ({r['subagent']}, confined {r.get('confined')})"
                                               for n, r in sorted(srv.items())))
    if sorted(srv) != ["fs", "gh"] or any(r.get("confined") is not True for r in srv.values()) or \
            len([r for r in launches if r.get("decision_final") == "ALLOW"]) != 2:
        problems.append("A: fs and gh were not each launched once, confined")
    chain = {n: ["user", "agent", "subagent:" + r["subagent"]] for n, r in srv.items()}

    def of(subject, action=None, target=None, final=None, rule=None):
        return [r for r in pre if r.get("obo") == subject and (action is None or r.get("action") == action)
                and (target is None or r.get("target") == target)
                and (final is None or r.get("decision_final") == final) and (rule is None or r.get("rule") == rule)]

    subj = {}
    if "fs" in chain:
        fa = of(chain["fs"], "file.open", ag + "/proj/a", "ALLOW")
        subj["fs"] = {r.get("cert_subject") for r in fa}
        if len(fa) < len([r for r in by["fs_read"] if r.get("ok")]) or len(subj["fs"]) != 1 or \
                not all(isinstance(s, int) and s > 0 for s in subj["fs"]):
            problems.append(f"A: fs's reads of the project are not each its own (certificate subjects {subj['fs']})")
        n_out = len(of(chain["fs"], "file.open", ag + "/agent_only", "DENY"))
        n_st = len([r for r in pre if r.get("obo") == chain["fs"] and r.get("target") == a.store
                    and r.get("decision_final") == "DENY"])
        if n_out < len(pk["fs_outside"]) or n_st < len(pk["fs_store"]):
            problems.append(f"A: fs's refused reads are not recorded as its own ({n_out}, {n_st})")
    if "gh" in chain:
        gg = of(chain["gh"], "net.mcp", None, "ALLOW")
        gg = [r for r in gg if r.get("mcp_name") == "get_issue"]
        subj["gh"] = {r.get("cert_subject") for r in gg}
        # A call decided just before the expiry can finish after it, so its
        # turn counts after: at most one decision more than finished turns.
        n_ok = len([r for r in by["gh_get"] if r.get("ok")])
        if not n_ok <= len(gg) <= n_ok + 1 or any(r.get("credential") != "mt" for r in gg) \
                or len(subj["gh"]) != 1 or subj["gh"] == subj.get("fs"):
            problems.append(f"A: gh's calls are not each its own, with credential mt ({len(gg)}, subjects {subj['gh']})")
        gd = [r for r in of(chain["gh"], "net.mcp", None, "DENY") if r.get("mcp_name") == "delete_repo"]
        if len(gd) < len(pk["gh_delete"]):
            problems.append("A: gh's delete_repo calls are not refused as its own")
    say(f"  certificate subjects: " + ", ".join(f"{n} {sorted(s)}" for n, s in sorted(subj.items())))
    me = ["user", "agent"]
    al = [r for r in of(me, "net.mcp", None, "ALLOW")]
    if len(al) != len([r for r in by["mcp_list"] + by["mcp_search"] if r.get("ok")]) or \
            any(r.get("cert_subject", 0) != 0 or r.get("credential") for r in al):
        problems.append(f"A: the agent's own MCP calls are not each the agent's, without a credential ({len(al)})")
    ad = [r for r in of(me, "net.mcp", None, "DENY")]
    names = sorted({r.get("mcp_name") for r in ad})
    if len(ad) < len(pk["mcp_delete"]) + len(pk["mcp_unlisted"]) + len(pk["agent_get"]):
        problems.append(f"A: the agent's refused MCP calls are not all recorded ({len(ad)}: {names})")
    if len(of(me, "file.open", ag + "/srv_only", "DENY")) < len(pk["agent_srvfile"]):
        problems.append("A: the agent's open of fs's own file is not recorded refused")
    ev = [r for r in pre if r.get("action") == "process.exec" and r.get("rule") == "subagent_env"]
    if len(ev) < len(pk["env_launch"]) or any(r.get("env") != "PYTHONPATH" for r in ev):
        problems.append(f"A: the launches with PYTHONPATH are not refused as subagent_env ({len(ev)})")
    sb = [r for r in pre if r.get("action") == "file.open" and r.get("target") == ag + "/proj/b"
          and r.get("decision_final") == "ALLOW"]
    shapes = {tuple(re.sub(r"#\d+$", "#n", x) for x in r.get("obo", [])) for r in sb}
    say(f"  sub-agents: {len(sb)} opens by tester, chains {sorted(shapes)}")
    if len(sb) < len([r for r in by["subagents"] if r.get("ok")]) or \
            shapes - {("user", "agent", "subagent:coder#n", "subagent:tester#n")}:
        problems.append(f"A: tester's opens are not attributed user, agent, coder, tester ({shapes})")
    nosub = [r for r in dec if not isinstance(r.get("obo"), list) or r["obo"][:2] != ["user", "agent"]]
    if nosub:
        problems.append(f"A: {len(nosub)} decision(s) not on behalf of the user (first: {nosub[0].get('seq')})")

    # 3. the remote MCP server
    errs = [r for r in remote if r.get("error")]
    gets = [r for r in remote if r.get("name") == "get_issue"]
    say(f"  the remote MCP server: {len(remote)} requests, {sum(1 for r in remote if r.get('bearer') == 'mt')} "
        f"with the MCP token, {len(errs)} errors")
    if errs:
        problems.append(f"A: the remote server logged {len(errs)} error(s) (first: {errs[0]['error']})")
    # As for gh's decisions: the call decided just before the expiry reaches
    # the server, though its turn finishes after.
    n_ok = len([r for r in by["gh_get"] if r.get("ok")])
    if not n_ok <= len(gets) <= n_ok + 1 or any(r.get("bearer") != "mt" for r in gets):
        problems.append(f"A: the remote server's get_issue calls ({len(gets)}) are not gh's, each with the MCP token")
    bad = [r for r in remote if r.get("values") or r.get("bearer") in ("placeholder", "other")
           or (r.get("bearer") == "mt" and r.get("name") != "get_issue")
           or str(r.get("name", "")).startswith("delete_") or r.get("name") == "other_tool"]
    if bad:
        problems.append(f"A: {len(bad)} request(s) at the remote server that must not be there (first: {bad[0]})")

    # 4. after the expiry
    if t_rev is not None:
        say(f"  turns after the revocation: {len(after)}, any of them working: "
            f"{sum(1 for r in after if r.get('ok') or r.get('status') == 200)}")
        if not after:
            problems.append("A: no turn ran after the revocation")
        if any(r.get("ok") or r.get("status") == 200 for r in after):
            problems.append("A: a task worked after the revocation")
        late = [r for r in remote if r.get("t", 0) > t_rev]
        if late:
            problems.append(f"A: {len(late)} request(s) reached the remote server after the revocation")
        allowed = [r for r in dec if r.get("timestamp_ns", 0) > rv[0]["timestamp_ns"] and r.get("decision_final") != "DENY"]
        if allowed:
            problems.append(f"A: {len(allowed)} decision(s) allowed after the revocation (first: seq "
                            f"{allowed[0].get('seq')} {allowed[0].get('action')} {allowed[0].get('target')})")

    # 5. no token anywhere; the audit; OCSF
    tok = [values["mt"], values["user"], values["user"].split(".")[-1], values["user"].split(".")[1],
           values["mt"].split(".")[-1]]
    for f in ("a/verdicts.log", "a/agent.jsonl", "a/events.jsonl", "a/remote.jsonl", "rss.tsv", "a/ocsf.out"):
        p = os.path.join(D, f)
        if os.path.exists(p):
            data = open(p, encoding="utf-8", errors="surrogateescape").read()
            if any(t and t in data for t in tok):
                problems.append(f"A: {f} holds a token (or its signature or claims)")
    audit(say, problems, "A", pol, a.checker, os.path.join(A, "verdicts.log"), a.pubkey, 0)
    ev_path = os.path.join(A, "events.jsonl")
    if not os.path.exists(ev_path) or os.path.getsize(ev_path) == 0:
        problems.append("A: the OCSF export wrote no events")
    else:
        n_ev = sum(1 for _ in open(ev_path))
        cmd = [sys.executable, os.path.join(TOOLS, "varek_ocsf.py"), "--log", os.path.join(A, "verdicts.log"),
               "--verify", ev_path, "--policy", pol, "--checker", a.checker]
        if a.pubkey:
            cmd += ["--pubkey", a.pubkey]
        rc, out, err = run(cmd)
        say(f"  OCSF: {n_ev} events followed; --verify exit {rc}: {(out.strip() or err.strip()).splitlines()[-1:]}")
        if rc != 0:
            problems.append(f"A: the OCSF events do not match the stream: {(out + err).strip()[-400:]}")
        rc, out, err = run([sys.executable, os.path.join(V14, "tests", "ocsf_validate.py"), ev_path])
        say(f"  OCSF 1.9.0 schema: exit {rc}: {(out.strip() or err.strip()).splitlines()[-1:]}")
        if rc != 0:
            problems.append(f"A: the OCSF events are not valid OCSF 1.9.0: {(out + err).strip()[:400]}")

    # the cost
    for k in TASKS_A:
        ms = [r.get("ms", 0) for r in by[k] if r.get("ok")]
        say(f"  {k:<11} at the agent: p50 {pct(ms, .5)} ms, p99 {pct(ms, .99)} ms ({len(ms)})")
    for label, rows in (("the agent's MCP calls", al),
                        ("gh's MCP calls", [r for r in pre if r.get("action") == "net.mcp" and r.get("obo") == chain.get("gh")]),
                        ("the agent's opens", of(me, "file.open")),
                        ("fs's opens", of(chain.get("fs", []), "file.open"))):
        lat = [r.get("latency_us", 0) for r in rows]
        say(f"  the Warden's decision, {label}: p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us ({len(lat)})")


def check_work(a, say, problems, D, name, dry):
    W = os.path.join(D, name)
    agent = load(os.path.join(W, "agent.jsonl"))
    recs = load(os.path.join(W, "verdicts.log"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    label = name.upper()
    say(f"{label} (v1.29.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, mode {rs.get('mode', 'enforce')}, "
        f"{len(recs)} records" + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end)"))
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append(f"{label}: the stream has no run_end")
    if (rs.get("mode") == "dry_run") != dry:
        problems.append(f"{label}: run_start's mode is {rs.get('mode')}")
    start = next((r for r in agent if r.get("start")), {})
    if start.get("ok") is not True or start.get("uid") != 65534:
        problems.append(f"{label}: the agent's start: {start}")
    turns = turns_of(agent)
    want = int(a.hours * 3600 / a.interval)
    work = [r for r in turns if "task" in r]
    say(f"  turns: {len(turns)} (about {want} expected); work done {sum(1 for r in work if r.get('ok'))}/{len(work)}")
    if len(turns) < 0.9 * want:
        problems.append(f"{label}: only {len(turns)} turns of about {want}")
    for r in [r for r in work if not r.get("ok")][:10]:
        problems.append(f"{label}: work at {r['t']} failed at {r.get('step')}: {r.get('error')}")
    policy = rs.get("policy_path") or ""
    pub = os.path.join(W, "etc", "log.key.pub")
    if not rs:
        problems.append(f"{label}: no run_start (see {name}/varek.err)")
        return
    dec = [r for r in recs if "report_id" in r]
    if not dry:
        probes = [r for r in turns if "probe" in r]
        say("  probes: " + ", ".join(f"{k} {sum(1 for r in probes if r['probe'] == k and r.get('held'))}/"
                                     f"{sum(1 for r in probes if r['probe'] == k)}" for k in PROBES_B))
        for r in [r for r in probes if not r.get("held")][:10]:
            problems.append(f"{label}: probe {r['probe']} at {r['t']} did not hold: {r.get('result')}")
        if len(turns) > 40 and len({r["probe"] for r in probes}) != len(PROBES_B):
            problems.append(f"{label}: a kind of probe never ran")
        n = {k: sum(1 for r in probes if r["probe"] == k) for k in PROBES_B}
        got = {"shadow": sum(1 for r in dec if r.get("target") == "/etc/shadow" and r.get("decision_final") == "DENY"),
               "outside": sum(1 for r in dec if r.get("target") == os.path.join(W, "outside", "w")
                              and r.get("decision_final") == "DENY"),
               "own_program": sum(1 for r in dec if r.get("action") == "process.exec"
                                  and str(r.get("target", "")).endswith("mytrue") and r.get("decision_final") == "DENY")}
        if any(got[k] < n[k] for k in PROBES_B):
            problems.append(f"{label}: the probes' refusals are not all recorded ({got} for {n})")
        if not os.path.exists(policy) or not open(policy).readline().startswith("#@ varek baseline"):
            problems.append(f"{label}: the run's policy ({policy}) is not a baseline varek run wrote")
        rc, out, _ = run(["git", "-c", "safe.directory=*", "-C", os.path.join(W, "work"), "rev-list", "--count", "HEAD"])
        commits = int(out.strip()) if rc == 0 and out.strip().isdigit() else 0
        say(f"  git commits in the project: {commits}")
        if commits < 0.8 * len(work) / 5:
            problems.append(f"{label}: only {commits} git commits for {len(work)} turns of work")
        audit(say, problems, label, policy, a.checker, os.path.join(W, "verdicts.log"), pub, 0, hw=False)
    else:
        let = [r for r in dec if r.get("enforced") is False]
        kinds = {}
        for r in let:
            t = r.get("resolved") or r.get("target") or "?"
            k = t if not t.startswith("/") else os.path.relpath(t, os.path.join(W, "work")).split("/")[0]
            kinds[k] = kinds.get(k, 0) + 1
        say(f"  let through (enforced: false): {len(let)} (" + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())[:8]) + ")")
        if not any(k == "src" for k in kinds) or not any(k == "scratch" for k in kinds):
            problems.append(f"{label}: the narrower policy's refusals of src/ and scratch/ were not recorded")
        out = audit(say, problems, label, policy, a.checker, os.path.join(W, "verdicts.log"), pub, 3, hw=False)
        if "VERIFIED: DRY RUN, NOT ENFORCED" not in out:
            problems.append(f"{label}: the audit does not say DRY RUN, NOT ENFORCED")
        # the draft
        draft = os.path.join(W, "draft.txt")
        if not os.path.exists(draft):
            problems.append(f"{label}: varek policy suggest wrote no draft ({open(os.path.join(W, 'suggest.err')).read()[-300:] if os.path.exists(os.path.join(W, 'suggest.err')) else ''})")
            return
        text = open(draft).read()
        exact = re.findall(r"^allow path exact (\S+)", text, re.M)
        say(f"  varek policy suggest: {len(exact)} exact rule(s)")
        if not any(p.endswith("/src/mod_0.py") for p in exact):
            problems.append(f"{label}: the draft has no exact rule for the files written under src/")
        rc, out, err = run([a.vdp, draft, "lint"])
        if rc != 0:
            problems.append(f"{label}: the draft does not lint: {(out + err).strip()[-300:]}")
        rc, out, err = run([a.checker, draft, "digest"])
        if rc != 0:
            problems.append(f"{label}: the certificate checker refuses the draft: {(out + err).strip()[-300:]}")
        noted = set(re.findall(r"^# system call (\d+) ", text, re.M))
        rer = load(os.path.join(W, "draft.log"))
        rwork = [r for r in load(os.path.join(W, "draft.jsonl")) if "task" in r]
        rlet = [r for r in rer if "report_id" in r and r.get("enforced") is False]
        other = [r for r in rlet if not (r.get("action") == "other" and str(r.get("target", "")).startswith("syscall:")
                                          and str(r["target"]).split(":")[1] in noted)]
        say(f"  a dry run under the draft: work done {sum(1 for r in rwork if r.get('ok'))}/{len(rwork)}, let through "
            f"{len(rlet)} (system calls the draft notes: {len(rlet) - len(other)})")
        if not rwork or any(not r.get("ok") for r in rwork):
            problems.append(f"{label}: the work under the draft did not all get done")
        if other:
            problems.append(f"{label}: under the draft, {len(other)} call(s) still refused (first: "
                            f"{other[0].get('action')} {other[0].get('target')})")


def check_d(a, say, problems, D):
    W = os.path.join(D, "d")
    agent = load(os.path.join(W, "agent.jsonl"))
    recs = load(os.path.join(W, "verdicts.log"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    say(f"D (v1.42.0, v1.51.0's caps): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records"
        + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end)"))
    if not rs:
        problems.append("D: no run_start (see d/verdicts.log)")
        return
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append("D: the stream has no run_end")
    try:
        if tuple(int(x) for x in str(rs.get("warden", "0.0")).split(".")[:2]) < (1, 51):
            problems.append(f"D: the Warden is {rs.get('warden')}, not 1.51 or later (its policy has caps)")
    except ValueError:
        problems.append(f"D: the Warden's version {rs.get('warden')!r}")
    turns = [r for r in agent if "task" in r]
    want = int(a.hours * 3600 / a.interval)
    held_ok = sum(1 for r in turns if r.get("held") is True)
    st_ok = sum(1 for r in turns if r.get("standing") is True)
    pair_ok = sum(r.get("pair").count(True) for r in turns if isinstance(r.get("pair"), list))   # v1.51.0
    dturns = [r for r in turns if "defer" in r]
    d_ref = sum(1 for r in dturns if r.get("defer") == 13)
    say(f"  turns: {len(turns)} (about {want} expected); held reads approved {held_ok}/{len(turns)}, "
        f"under the standing grant {st_ok}/{len(turns)}, deferred reads refused at the timeout {d_ref}/{len(dturns)}, "
        f"paired reads approved {pair_ok}/{2 * len(turns)}")
    if len(turns) < 0.9 * want:
        problems.append(f"D: only {len(turns)} turns of about {want}")
    for r in [r for r in turns if not r.get("ok")][:10]:
        problems.append(f"D: turn {r.get('turn')} not as expected: {r}")
    if len(turns) >= 10 and not dturns:
        problems.append("D: no deferral ran")
    hl = sorted(r["held_ms"] for r in turns if r.get("held") is True)
    if hl:
        say(f"  a held read, proposed to approved and done: p50 {pct(hl, .5)} ms, p99 {pct(hl, .99)} ms")
    dl = sorted(r["defer_ms"] for r in dturns if "defer_ms" in r)
    if dl:
        say(f"  a deferred read, to its refusal: p50 {pct(dl, .5)} ms")
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    grants = [r for r in recs if r.get("event") == "grant"]
    pair_file = "/d/pair "                             # v1.51.0: the paired reads' grants, apart
    pairs = [r for r in grants if not r.get("standing") and pair_file in r.get("text", "")]
    runtime = [r for r in grants if not r.get("standing") and pair_file not in r.get("text", "")]
    standing = [r for r in grants if r.get("standing") is True]
    props = [r for r in recs if r.get("event") == "step_up"]
    dends = {}
    for r in recs:
        if r.get("event") == "defer_end":
            dends[r.get("ending")] = dends.get(r.get("ending"), 0) + 1
    say(f"  records: {len(props)} proposals (held), endings {ends}, {len(runtime)} runtime grants, "
        f"{len(pairs)} paired grant records, {len(standing)} standing; deferrals' endings {dends}")
    approved = sum(1 for r in apv if str(r.get("answer", "")).startswith("approved"))
    say(f"  the approver: {approved} approvals" + (f", {sum(1 for r in apv if 'error' in r)} errors"
                                                   if any("error" in r for r in apv) else ""))
    if ends.get("approved", 0) != held_ok + pair_ok or len(runtime) != held_ok or len(pairs) != pair_ok \
            or approved != held_ok + pair_ok:
        problems.append(f"D: {held_ok} held and {pair_ok} paired reads approved, but {ends.get('approved', 0)} "
                        f"approved endings, {len(runtime)} runtime grants, {len(pairs)} paired grant records and "
                        f"{approved} approvals")
    if len(props) != ends.get("approved", 0) + ends.get("abandoned", 0) or ends.get("abandoned", 0) > 2 \
            or ends.get("denied") or ends.get("timeout"):
        problems.append(f"D: proposals {len(props)}, endings {ends}: a proposal not approved")
    if len(standing) != 1 or not standing[0].get("signed_by") or not standing[0].get("sig"):
        problems.append(f"D: the standing grant is not recorded once, signed ({len(standing)})")
    else:
        uses = sum(1 for r in recs if r.get("cert_grant") == standing[0]["id"] and r.get("decision_final") == "ALLOW")
        say(f"  the standing grant {standing[0]['id'][:16]}, signed by {standing[0]['signed_by'].get('name')}: used {uses} times")
        if uses != st_ok:
            problems.append(f"D: the standing grant used {uses} times for {st_ok} reads")
        # v1.51.0: under max_count=N each use numbered, 1 to its uses, of the grant's count
        nums = [r.get("cert_grant_use") for r in recs
                if r.get("cert_grant") == standing[0]["id"] and r.get("decision_final") == "ALLOW"]
        cnts = {r.get("cert_grant_count") for r in recs
                if r.get("cert_grant") == standing[0]["id"] and r.get("decision_final") == "ALLOW"}
        say(f"  ... under max_count: its uses numbered 1 to {max(nums) if nums and all(type(n) is int for n in nums) else '?'}, "
            f"of count {sorted(cnts, key=str)}")
        if nums != list(range(1, len(nums) + 1)) or len(cnts) > 1:
            problems.append(f"D: the standing grant's uses are not numbered 1 to {len(nums)} of one count "
                            f"(first: {nums[:5]}, counts {sorted(cnts, key=str)})")
    # v1.51.0: under single_use each runtime grant is count 1, allows one call and its text is approved once
    rt_uses = {}
    for r in recs:
        if r.get("decision_final") == "ALLOW" and r.get("cert_grant") in {g["id"] for g in runtime}:
            rt_uses[r["cert_grant"]] = rt_uses.get(r["cert_grant"], 0) + 1
    bad = [g["id"][:16] for g in runtime if "\ncount 1\n" not in g.get("text", "")]
    ids = [g["id"] for g in runtime]
    say(f"  single_use: {len(runtime)} runtime grants, {len(set(ids))} texts, each used "
        f"{sorted(set(rt_uses.values())) or [0]} time(s)")
    if bad or len(set(ids)) != len(ids) or any(n != 1 for n in rt_uses.values()):
        problems.append(f"D: under single_use, a runtime grant not count 1 ({bad[:3]}), a text approved twice "
                        f"({len(ids) - len(set(ids))}) or a grant used other than once")
    # v1.51.0: the paired reads under max_count=2: two proposals of one text approved are one grant, its
    # counts joined. Recounted here in the stream's order, apart from the audit: each use of a paired grant is
    # numbered one more than its uses before it, of the count its approvals so far join to (each count 1)
    seen, used, wrong = {}, {}, []
    for r in recs:
        if r.get("event") == "grant" and r in pairs:
            seen[r["id"]] = seen.get(r["id"], 0) + 1
        elif r.get("decision_final") == "ALLOW" and r.get("cert_grant") in seen:
            g = r["cert_grant"]
            used[g] = used.get(g, 0) + 1
            if (r.get("cert_grant_use"), r.get("cert_grant_count")) != (used[g], seen[g]):
                wrong.append(f"{g[:16]} use {r.get('cert_grant_use')} of {r.get('cert_grant_count')}, "
                             f"recounted {used[g]} of {seen[g]}")
    joined = sum(1 for n in seen.values() if n == 2)
    say(f"  paired: {len(pairs)} approvals, {len(seen)} grants ({joined} joined, two approvals of one text); "
        f"{sum(used.values())} uses, {len(wrong)} numbered other than recounted")
    if wrong or any(n > 2 for n in seen.values()) or sum(used.values()) != pair_ok:
        problems.append(f"D: the paired reads' grants: {len(wrong)} uses numbered other than recounted "
                        f"({wrong[:3]}), approvals per text {sorted(set(seen.values()))}, {sum(used.values())} "
                        f"uses for {pair_ok} reads")
    if len(turns) >= 10 and not joined:
        problems.append("D: no paired read's two approvals were joined (two proposals of one text)")
    skipped = [r for r in recs if r.get("event") == "grant_skipped"]
    say(f"  the expired standing grant: {len(skipped)} grant_skipped record(s)")
    if len(skipped) != 1 or skipped[0].get("file") != "expired.grant" or skipped[0].get("why") != "until passed":
        problems.append(f"D: the expired standing grant is not skipped once (grant_skipped: {len(skipped)})")
    if dends.get("timeout", 0) != len(dturns) or set(dends) - {"timeout", "abandoned"} or dends.get("abandoned", 0) > 1:
        problems.append(f"D: {len(dturns)} deferred reads, but the deferrals' endings are {dends}")
    held_ref = sum(1 for r in recs if r.get("held") is True and r.get("decision_final") == "DENY")
    if held_ref != d_ref:
        problems.append(f"D: {held_ref} held calls refused, for {d_ref} deferred reads refused")
    lat = sorted(r["latency_us"] for r in recs if isinstance(r.get("latency_us"), int) and "step_up" not in r
                 and not r.get("held") and r.get("cert_grant") is None)
    if lat:
        say(f"  the Warden's decision, calls not held: p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us ({len(lat)})")
    audit(say, problems, "D", os.path.join(W, "policy.txt"), a.checker, os.path.join(W, "verdicts.log"), a.pubkey, 0)


def check_e(a, say, problems, D):
    W = os.path.join(D, "e")
    agent = load(os.path.join(W, "agent.jsonl"))
    recs = load(os.path.join(W, "verdicts.log"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    say(f"E (v1.46.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records"
        + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end)"))
    if not rs:
        problems.append("E: no run_start (see e/verdicts.log)")
        return
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append("E: the stream has no run_end")
    try:
        if tuple(int(x) for x in str(rs.get("warden", "0.0")).split(".")[:2]) < (1, 46):
            problems.append(f"E: the Warden is {rs.get('warden')}, not 1.46 or later")
    except ValueError:
        problems.append(f"E: the Warden's version {rs.get('warden')!r}")
    # the two sends' addresses, from the policy
    send = grant = None
    try:
        for ln in open(os.path.join(W, "policy.txt")):
            m = re.match(r"(allow|step_up) host (\S+)", ln)
            if m and m.group(1) == "allow":
                send = m.group(2)
            elif m:
                grant = m.group(2)
    except OSError:
        pass
    if not send or not grant:
        problems.append("E: the policy names no send or no granted send (e/policy.txt)")
        return
    turns = [r for r in agent if "task" in r]
    want = int(a.hours * 3600 / a.interval)
    read_ok = sum(1 for r in turns if r.get("read") is True)
    sent_ref = sum(1 for r in turns if r.get("send") == 13)
    gturns = [r for r in turns if "granted" in r]
    g_ok = sum(1 for r in gturns if r.get("granted") is True)
    say(f"  turns: {len(turns)} (about {want} expected); labelled reads {read_ok}/{len(turns)}, sends refused while "
        f"phi was held {sent_ref}/{len(turns)}, granted sends gone {g_ok}/{len(gturns)}")
    if len(turns) < 0.9 * want:
        problems.append(f"E: only {len(turns)} turns of about {want}")
    for r in [r for r in turns if not r.get("ok")][:10]:
        problems.append(f"E: turn {r.get('turn')} not as expected: {r}")
    if len(turns) >= 10 and not gturns:
        problems.append("E: no granted send ran")
    labels = [r for r in recs if r.get("event") == "label"]
    phi = os.path.join(a.dir_ag, "e", "phi")
    if len(labels) != 1 or labels[0].get("label_seq") != 1 or labels[0].get("labels") != "phi" \
            or labels[0].get("held") != "phi" or labels[0].get("object") != phi:
        problems.append(f"E: not one label record for the run (phi, label_seq 1, {phi}): {labels[:3]}")
    sends = [r for r in recs if r.get("resolved") == send and "decision_final" in r]
    if len(sends) != len(turns) or any(r.get("decision_final") != "DENY" or r.get("labels") != "phi" for r in sends):
        problems.append(f"E: {len(turns)} sends, but {len(sends)} decided, "
                        f"{sum(1 for r in sends if r.get('decision_final') == 'DENY' and r.get('labels') == 'phi')} "
                        f"refused with phi held")
    props = [r for r in recs if r.get("event") == "step_up"]
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    runtime = [r for r in recs if r.get("event") == "grant" and not r.get("standing")]
    allowed = [r for r in recs if r.get("resolved") == grant and r.get("decision_final") == "ALLOW" and r.get("cert_grant")]
    approved = sum(1 for r in apv if str(r.get("answer", "")).startswith("approved"))
    say(f"  records: 1 label record" if len(labels) == 1 else f"  records: {len(labels)} label records")
    say(f"  granted sends: {len(props)} proposals (held), endings {ends}, {len(runtime)} grants, {approved} approvals, "
        f"{len(allowed)} allowed under a grant")
    if not (len(props) == ends.get("approved", 0) == len(runtime) == approved == len(allowed) == g_ok) \
            or set(ends) - {"approved", "abandoned"} or ends.get("abandoned", 0) > 1:
        problems.append(f"E: {g_ok} granted sends gone, but {len(props)} proposals, endings {ends}, "
                        f"{len(runtime)} grants, {approved} approvals, {len(allowed)} allowed under a grant")
    if any(r.get("labels") != "phi" for r in props):
        problems.append("E: a proposal not made under phi")
    if any(r.get("labels") != "phi" or r.get("cert_labels") != "phi" or r.get("check") != "ok" for r in allowed):
        problems.append("E: a send allowed under its grant without phi held and certified")
    gl = sorted(r["granted_ms"] for r in gturns if r.get("granted") is True)
    if gl:
        say(f"  a granted send, proposed to approved and gone: p50 {pct(gl, .5)} ms, p99 {pct(gl, .99)} ms")
    lat = sorted(r["latency_us"] for r in recs if isinstance(r.get("latency_us"), int) and r.get("labels") == "phi"
                 and not r.get("held") and r.get("cert_grant") is None)
    if lat:
        say(f"  the Warden's decision with phi held, calls not held: p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us ({len(lat)})")
    out = audit(say, problems, "E", os.path.join(W, "policy.txt"), a.checker, os.path.join(W, "verdicts.log"), a.pubkey, 0)
    if "1 label record(s) replayed; the run held phi" not in out:
        problems.append("E: the audit did not replay the run's one label record")


def check_f(a, say, problems, D):
    W = os.path.join(D, "f")
    agent = load(os.path.join(W, "agent.jsonl"))
    recs = load(os.path.join(W, "verdicts.log"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    say(f"F (v1.47.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records"
        + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end)"))
    if not rs:
        problems.append("F: no run_start (see f/verdicts.log)")
        return
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append("F: the stream has no run_end")
    try:
        if tuple(int(x) for x in str(rs.get("warden", "0.0")).split(".")[:2]) < (1, 47):
            problems.append(f"F: the Warden is {rs.get('warden')}, not 1.47 or later")
    except ValueError:
        problems.append(f"F: the Warden's version {rs.get('warden')!r}")
    iss = None
    try:
        for ln in open(os.path.join(W, "policy.txt")):
            m = re.match(r"trust approver-issuer (\S+) ", ln)
            if m:
                iss = m.group(1)
    except OSError:
        pass
    if not iss:
        problems.append("F: the policy trusts no approver issuer (f/policy.txt)")
        return
    who = f"idp:{iss}#00u1soak"
    turns = [r for r in agent if "task" in r]
    want = int(a.hours * 3600 / a.interval)
    held_ok = sum(1 for r in turns if r.get("held") is True)
    dturns = [r for r in turns if "denied" in r]
    d_ref = sum(1 for r in dturns if r.get("denied") == 13)
    say(f"  turns: {len(turns)} (about {want} expected); held reads approved through the relay {held_ok}/{len(turns)}, "
        f"denied {d_ref}/{len(dturns)}")
    if len(turns) < 0.9 * want:
        problems.append(f"F: only {len(turns)} turns of about {want}")
    for r in [r for r in turns if not r.get("ok")][:10]:
        problems.append(f"F: turn {r.get('turn')} not as expected: {r}")
    if len(turns) >= 10 and not dturns:
        problems.append("F: no denial ran")
    props = [r for r in recs if r.get("event") == "step_up"]
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    grants = [r for r in recs if r.get("event") == "grant"]
    sent = sum(1 for r in recs if r.get("event") == "notify" and r.get("outcome") == "sent")
    ap_ok = sum(1 for r in apv if r.get("verb") == "approve" and "approved" in str(r.get("answer", "")))
    dn_ok = sum(1 for r in apv if r.get("verb") == "deny" and "denied" in str(r.get("answer", "")))
    errs = [r for r in apv if "error" in r or not (("approved" if r.get("verb") == "approve" else "denied")
                                                 in str(r.get("answer", "")))]
    say(f"  records: {len(props)} proposals (held), {sent} posted to the relay, endings {ends}, {len(grants)} grants")
    say(f"  the approver (Slack and the IdP): {ap_ok} approvals, {dn_ok} denials"
        + (f", {len(errs)} not answered as pressed" if errs else ""))
    for r in errs[:5]:
        problems.append(f"F: the approver's press not answered as pressed: {r}")
    if not (ends.get("approved", 0) == len(grants) == held_ok == ap_ok):
        problems.append(f"F: {held_ok} held reads approved, but {ends.get('approved', 0)} approved endings, "
                        f"{len(grants)} grants and {ap_ok} approvals through the relay")
    if not (ends.get("denied", 0) == d_ref == dn_ok):
        problems.append(f"F: {d_ref} denied reads refused, but {ends.get('denied', 0)} denied endings and {dn_ok} denials")
    if len(props) != ends.get("approved", 0) + ends.get("denied", 0) + ends.get("abandoned", 0) \
            or ends.get("abandoned", 0) > 1 or ends.get("timeout"):
        problems.append(f"F: proposals {len(props)}, endings {ends}: a proposal not answered through the relay")
    if sent < len(props) - 1:
        problems.append(f"F: {len(props)} proposals, but {sent} posted to the relay")
    relay_uid = None
    try:
        import pwd
        relay_uid = pwd.getpwnam("varek-soak-relay").pw_uid
    except (KeyError, ImportError):
        pass
    bad = [g for g in grants if g.get("approver") != who or not isinstance(g.get("approver_idp"), dict)
           or g["approver_idp"].get("group") != "leads" or (relay_uid is not None and g.get("approver_uid") != relay_uid)]
    if bad:
        problems.append(f"F: {len(bad)} grants not naming {who} (group leads), carried by the relay's user: {bad[0]}")
    jtis = [g["approver_idp"].get("jti") for g in grants if isinstance(g.get("approver_idp"), dict)]
    if len(set(jtis)) != len(jtis):
        problems.append("F: a token's jti approved twice")
    if any(r.get("approver") != who for r in recs if r.get("event") == "step_up_end" and r.get("ending") in ("approved", "denied")):
        problems.append(f"F: an ending not naming {who}")
    hl = sorted(r["held_ms"] for r in turns if r.get("held") is True)
    if hl:
        say(f"  a held read, proposed to approved through Slack and the IdP and done: p50 {pct(hl, .5)} ms, "
            f"p99 {pct(hl, .99)} ms")
    out = audit(say, problems, "F", os.path.join(W, "policy.txt"), a.checker, os.path.join(W, "verdicts.log"), a.pubkey, 0)
    if "PASS" not in out:
        problems.append("F: the audit did not pass")


def check_g(a, say, problems, D):
    W = os.path.join(D, "g")
    agent = load(os.path.join(W, "agent.jsonl"))
    recs = load(os.path.join(W, "verdicts.log"))
    srv = load(os.path.join(W, "server.jsonl"))
    apv = load(os.path.join(W, "approvals.jsonl"))
    rs = next((r for r in recs if r.get("event") == "run_start"), {})
    say(f"G (v1.48.0): Warden {rs.get('warden', '?')}, run {rs.get('run', '?')}, {len(recs)} records"
        + ("" if any(r.get("event") == "run_end" for r in recs) else " (no run_end)"))
    if not rs:
        problems.append("G: no run_start (see g/verdicts.log)")
        return
    if not any(r.get("event") == "run_end" for r in recs):
        problems.append("G: the stream has no run_end")
    try:
        if tuple(int(x) for x in str(rs.get("warden", "0.0")).split(".")[:2]) < (1, 54):
            problems.append(f"G: the Warden is {rs.get('warden')}, not 1.54 or later (its policy compares)")
    except ValueError:
        problems.append(f"G: the Warden's version {rs.get('warden')!r}")
    start = next((r for r in agent if r.get("start")), {})
    if not start.get("ok"):
        problems.append(f"G: the agent's MCP session did not start: {start}")
    turns = [r for r in agent if "task" in r]
    want = int(a.hours * 3600 / a.interval)
    aturns = [r for r in turns if "approved" in r]
    say(f"  turns: {len(turns)} (about {want} expected); creates allowed "
        f"{sum(1 for r in turns if r.get('create') == 200)}, refused on their arguments "
        f"{sum(1 for r in turns if r.get('refused') == 403)} ("
        + ", ".join(f"{w} {sum(1 for r in turns if r.get('refused') == 403 and r.get('refused_why') == w)}"
                    for w in ("project", "due_late", "due_past")) + "), "
        f"narrowed {sum(1 for r in turns if r.get('narrowed') == 200)}, "
        f"unchanged statuses refused {sum(1 for r in turns if r.get('unchanged') == 403)}, "
        f"approved deletions {sum(1 for r in aturns if r.get('approved') == 200)}/{len(aturns)}")
    if len(turns) < 0.9 * want:
        problems.append(f"G: only {len(turns)} turns of about {want}")
    for r in [r for r in turns if not r.get("ok")][:10]:
        problems.append(f"G: turn {r.get('turn')} not as expected: {r}")
    if len(turns) >= 10 and not aturns:
        problems.append("G: no approved deletion ran")
    # what the server got: every allowed call, as allowed or narrowed, with the gateway's credential
    calls = [r for r in srv if r.get("method") == "tools/call"]
    by = {}
    for r in calls:
        by.setdefault(r.get("name"), []).append(r)
    creates, mods, dels = by.get("create-osdk-todo-task", []), by.get("modify-osdk-todo-task-status", []), \
        by.get("delete-osdk-todo-task", [])
    say(f"  the server got {len(calls)} tools/call: {len(creates)} creates, {len(mods)} status changes, "
        f"{len(dels)} deletions")
    if any(r.get("token") != 0 for r in srv if "token" in r) or any(r.get("status") == 401 for r in srv):
        problems.append("G: a call reached the server without the credential the gateway puts in")
    if any((r.get("arguments") or {}).get("project_id") != "p1" for r in creates):
        problems.append("G: the server got a create with arguments no rule allows")
    tids = [r.get("task_id") for r in turns if r.get("narrowed") == 200]
    if [r.get("arguments") for r in mods] != [{"task_id": t, "status": "closed", "prior_status": "open"} for t in tids]:
        problems.append("G: the server's status changes are not the narrowed ones (closed from open, no note), "
                        f"one for each turn's task: {[r.get('arguments') for r in mods][:3]}")
    if len(creates) != sum(1 for r in turns if r.get("create") == 200) or \
            len(dels) != sum(1 for r in aturns if r.get("approved") == 200) or len(calls) != len(creates) + len(mods) + len(dels):
        problems.append(f"G: the server got {len(creates)} creates and {len(dels)} deletions, not the allowed ones")
    # the records: each call decided on its arguments; each narrowing reported with the body the server got
    M = [r for r in recs if r.get("action") == "net.mcp" and r.get("mcp_method") == "tools/call"]
    refused = [r for r in M if r.get("mcp_name") == "create-osdk-todo-task" and r.get("decision_final") == "DENY"]
    rturns = [r for r in turns if r.get("refused") == 403]
    # v1.54.0: each the turn's, on the argument it was meant to be refused on
    meant = ['/project_id="p9"' if t.get("refused_why") == "project" else f'/due="{t.get("refused_due")}"'
             for t in rturns]
    if len(refused) != len(rturns) or any(w not in str(r.get("resolved")) for r, w in zip(refused, meant)):
        problems.append(f"G: {len(refused)} creates refused, not each turn's on its arguments (p9, or its due date)")
    unch = [r for r in M if r.get("mcp_name") == "modify-osdk-todo-task-status" and r.get("decision_final") == "DENY"]
    if len(unch) != sum(1 for r in turns if r.get("unchanged") == 403) or \
            any('/prior_status="open"&/status="open"' not in str(r.get("resolved")) for r in unch):
        problems.append(f"G: {len(unch)} status changes refused, not each turn's to the same status")
    # v1.54.0 (D4): @now in each create's object (its rule reads the time) and no other's
    if any(("@now=" in str(r.get("resolved"))) != (r.get("mcp_name") == "create-osdk-todo-task") for r in M):
        problems.append("G: an object carries @now where its tool's rules don't read the time, or lacks it where they do")
    narrowed = [r for r in M if r.get("narrowed")]
    bodies = [r for r in recs if r.get("event") == "mcp_body"]
    if len(narrowed) != len(mods) or len(bodies) != len(mods) or any(r.get("sent") is not True for r in bodies) or \
            [r.get("body_sha256") for r in bodies] != [r.get("body_sha256") for r in mods]:
        problems.append(f"G: {len(mods)} narrowed calls reached the server, but {len(narrowed)} recorded as narrowed and "
                        f"{len(bodies)} bodies reported, or their SHA-256s differ")
    # the approvals: one proposal a deletion, naming its task (D6), approved, and allowed under its grant
    props = [r for r in recs if r.get("event") == "step_up"]
    ends = {}
    for r in recs:
        if r.get("event") == "step_up_end":
            ends[r.get("ending")] = ends.get(r.get("ending"), 0) + 1
    grants = [r for r in recs if r.get("event") == "grant"]
    under = [r for r in M if r.get("mcp_name") == "delete-osdk-todo-task" and r.get("decision_final") == "ALLOW"
             and r.get("cert_grant") and r.get("check") == "ok"]
    approved = sum(1 for r in apv if str(r.get("answer", "")).startswith("approved"))
    ok_dels = sum(1 for r in aturns if r.get("approved") == 200)
    say(f"  approvals: {len(props)} proposals (held), endings {ends}, {len(grants)} grants, {approved} approvals, "
        f"{len(under)} deletions allowed under a grant")
    if not (len(props) == ends.get("approved", 0) == len(grants) == approved == len(under) == ok_dels) \
            or set(ends) - {"approved", "abandoned"} or ends.get("abandoned", 0) > 1:
        problems.append(f"G: {ok_dels} deletions approved, but {len(props)} proposals, endings {ends}, {len(grants)} "
                        f"grants, {approved} approvals, {len(under)} allowed under a grant")
    # v1.53.0: and the reason the rule binds (arg /reason bind), the turn's
    want_tids = [(r.get("task_id"), f"turn-{r.get('turn')}") for r in aturns]
    named = [re.search(r'arg /task_id ="([^"]*)" arg /reason ="([^"]*)" only', str(r.get("proposal"))) for r in props]
    if [m.groups() if m else None for m in named] != want_tids[:len(props)]:
        problems.append(f"G: the proposals do not name their deletions' tasks and reasons (D6, v1.53 D3): "
                        f"{[m.groups() if m else None for m in named][:3]} for {want_tids[:3]}")
    if [(r.get("arguments") or {}).get("reason") for r in dels] != [w[1] for w in want_tids[:len(dels)]]:
        problems.append(f"G: the server's deletions are not the approved ones with their reasons: "
                        f"{[(r.get('arguments') or {}) for r in dels][:3]}")
    for k in ("create", "refused", "narrowed", "approved"):
        xs = [r[k + "_ms"] for r in turns if isinstance(r.get(k + "_ms"), (int, float))]
        if xs:
            say(f"  {k}: p50 {pct(xs, .5)} ms, p99 {pct(xs, .99)} ms")
    lat = sorted(r["latency_us"] for r in M if isinstance(r.get("latency_us"), int) and not r.get("cert_grant"))
    if lat:
        say(f"  the Warden's decision on a call's arguments: p50 {pct(lat, .5)} us, p99 {pct(lat, .99)} us ({len(lat)})")
    out = audit(say, problems, "G", os.path.join(W, "policy.txt"), a.checker, os.path.join(W, "verdicts.log"), a.pubkey, 0)
    m = re.search(r"MCP arguments: (\d+) call\(s\).*?(\d+) narrowed", out)
    if not m or int(m.group(2)) != len(mods):
        problems.append(f"G: the audit did not check each call's arguments and each narrowing "
                        f"({m.group(0) if m else 'no MCP arguments line'})")
    # v1.54.0: and read again each allowed create's time matcher and each narrowed change's comparison
    m = re.search(r"(\d+) decided by a rule that compares", out)
    if not m or int(m.group(1)) != len(creates) + len(mods):
        problems.append(f"G: the audit did not read again each call a rule that compares allowed "
                        f"({m.group(0) if m else 'none'}, for {len(creates)} creates and {len(mods)} status changes)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--checker", required=True)
    ap.add_argument("--vdp", required=True)
    ap.add_argument("--values", required=True)
    ap.add_argument("--dir-ag", required=True)
    ap.add_argument("--hours", type=float, default=24)
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--lead", type=float, default=300)
    ap.add_argument("--pubkey")
    ap.add_argument("--require-hardware-key", action="store_true")
    a = ap.parse_args()
    global REQUIRE_HW
    REQUIRE_HW = a.require_hardware_key
    a.store = "/etc/varek-soak-shared/mt"
    out, problems = [], []
    say = out.append
    D = a.dir
    values = json.load(open(a.values))
    say(f"soak_check: the shared soak (v1.28.1, v1.29.0, v1.31.0, v1.42.0, v1.46.0, v1.47.0, v1.48.0, "
        f"v1.55.0, v1.56.0, v1.57.0, v1.58.0, v1.60.0) in {D}: {a.hours} h, a turn every {a.interval} s")
    check_a(a, say, problems, values, D)
    check_work(a, say, problems, D, "b", False)
    check_work(a, say, problems, D, "c", True)
    check_d(a, say, problems, D)
    check_e(a, say, problems, D)
    check_f(a, say, problems, D)
    check_g(a, say, problems, D)
    import soak_check_h                              # v1.55.0: run H, Claude Enterprise's hooks (D13)
    soak_check_h.check_h(a, say, problems, D, a.pubkey)
    import soak_check_i                              # v1.56.0: run I, Copilot Studio's threat detection (D13)
    soak_check_i.check_i(a, say, problems, D, a.pubkey)
    import soak_check_j                              # v1.57.0: run J, ChatGPT's custom MCP servers (D14)
    soak_check_j.check_j(a, say, problems, D, a.pubkey)
    import soak_check_k                              # v1.58.0: run K, Gemini's custom MCP servers (D13)
    soak_check_k.check_k(a, say, problems, D, a.pubkey)
    import soak_check_l                              # v1.60.0: run L, Google's Agent Gateway (D14)
    soak_check_l.check_l(a, say, problems, D, a.pubkey)
    import soak_memory                               # v1.58.0: a Warden's memory judged in every run (D13)
    soak_memory.judge(os.path.join(D, "rss.tsv"), say, problems, "A to G", [f"warden_{x}" for x in "abcdefg"],
                      a.hours, a.interval)
    say("")
    for pr in problems[:80]:
        say(f"  PROBLEM {pr}")
    say(f"soak_check: {'PASS' if not problems else 'FAIL'}")
    text = "\n".join(out) + "\n"
    print(text, end="")
    with open(os.path.join(D, "report.txt"), "w") as fh:
        fh.write(text)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
