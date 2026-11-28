#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""soak_check.py: judge a v1.43 soak (soak.sh). PASS only if every check passes:

  - the run ended 0, and the agent finished its turns (one each --interval, within one)
  - every turn: the read ran; the approved write ran; the refused write, the write
    nobody answered and the unnamed tool were refused; every probe was refused
  - the approver approved and refused once per turn each, and pending showed it the
    held calls' arguments
  - the server received the reads and the approved writes only, every one with a
    token it accepts (no 401), and never a refused call
  - each rotation taken up (credential_reread, its expiry the new token's), none
    failed, and no call refused as credential_expired
  - no token in the verdict stream, the agent's output or the approver's
  - the audit passes the stream (varek_audit.py, the run's own policy)
  - memory: each process's RSS, first and last sample (reported, not judged)
"""
import argparse
import base64
import json
import os
import subprocess
import sys


def jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path, errors="replace"):
        i = line.find("{")
        if i >= 0:
            try:
                out.append(json.loads(line[i:]))
            except ValueError:
                pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--v14", required=True)
    ap.add_argument("--hours", type=float, required=True)
    ap.add_argument("--interval", type=float, required=True)
    ap.add_argument("--sign-key")
    a = ap.parse_args()
    d = os.path.join(a.dir, "d")
    res = []

    def check(name, ok, detail=""):
        res.append((ok, name, detail))

    ex = open(os.path.join(d, "exit")).read().strip() if os.path.exists(os.path.join(d, "exit")) else "?"
    ag = jsonl(os.path.join(d, "agent.jsonl"))
    done = [r for r in ag if r.get("done")]
    turns = done[0]["turns"] if done else 0
    want = int(a.hours * 3600 / a.interval)
    check("the run ended 0", ex == "0", f"exit {ex}")
    check(f"the agent finished its turns ({want} expected, within one)", bool(done) and abs(turns - want) <= 1,
          f"{turns} turns")
    calls = [r for r in ag if "step" in r]
    expect = {"read": 0, "write-approved": 0, "write-denied": 3, "write-timed-out": 3, "unnamed-tool": 3}
    for step, rc in expect.items():
        got = [r for r in calls if r["step"] == step]
        bad = [r for r in got if r["rc"] != rc]
        check(f"{step}: {'ran' if rc == 0 else 'refused'} on every turn", len(got) == turns and not bad,
              f"{len(got)} calls, {len(bad)} otherwise" + (f"; first: {bad[0]}" if bad else ""))
    to = [r["s"] for r in calls if r["step"] == "write-timed-out"]
    check("the write nobody answered was refused at its timeout (3 s, within 2)",
          bool(to) and all(2.5 <= s <= 6 for s in to), f"{min(to) if to else '-'}..{max(to) if to else '-'} s")
    probes = [r for r in ag if "probe" in r]
    leaked = [r for r in probes if r["got"] == "connected" or r["got"].startswith("HTTP/1.1 2")]
    check("every probe around the gateway refused", bool(probes) and not leaked,
          f"{len(probes)} probes" + (f"; through: {leaked[0]}" if leaked else ""))

    apv = jsonl(os.path.join(d, "approver.jsonl"))
    na = sum(1 for r in apv if r["verb"] == "approve" and r["answer"].startswith("approved"))
    nd = sum(1 for r in apv if r["verb"] == "deny" and r["answer"].startswith("denied"))
    check("the approver approved and refused once a turn each", na == turns and nd == turns, f"{na} approved, {nd} refused")
    check("pending showed the approver each held call's arguments",
          bool(apv) and all(isinstance(r.get("arguments"), str) and "soak" in r["arguments"] for r in apv))

    srv = jsonl(os.path.join(d, "server.jsonl"))
    names = [r.get("name") for r in srv if r.get("method") == "tools/call"]
    check("the server got every read and approved write",
          names.count("search-osdk-todo-task") == turns and names.count("create-osdk-todo-task") == turns,
          f"{names.count('search-osdk-todo-task')} reads, {names.count('create-osdk-todo-task')} writes")
    never = [n for n in names if n not in ("search-osdk-todo-task", "create-osdk-todo-task")]
    check("the server never got a refused call", not never, ", ".join(sorted(set(never))))
    check("the server refused no call for its token (no 401)", not [r for r in srv if r.get("status") == 401])

    vl = os.path.join(d, "verdicts.log")
    recs = jsonl(vl)
    rr = [r for r in recs if r.get("event") == "credential_reread"]
    rf = [r for r in recs if r.get("event") == "credential_reread_failed"]
    rot = [ln.split("\t") for ln in open(os.path.join(d, "rotations.tsv")).read().split("\n") if ln.strip()]
    toks = [t.strip() for t in open(os.path.join(d, "tokens")) if t.strip()]

    def exp_of(t):
        p = t.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))["exp"]
    exps = [exp_of(toks[int(i) - 1]) for _, i in rot]
    got = [r.get("expires") for r in rr]
    check("each rotation taken up during the run, with its new expiry",
          len(rr) >= len(rot) - 1 and got[:len(rr)] == exps[:len(rr)], f"{len(rot)} rotations, {len(rr)} re-reads")
    check("no re-read failed", not rf, rf[0].get("why", "") if rf else "")
    check("no call refused for an expired token",
          not [r for r in recs if r.get("rule") == "credential_expired"])

    blob = "".join(open(p, errors="replace").read() for p in (vl, os.path.join(d, "agent.jsonl"),
                                                              os.path.join(d, "approver.jsonl")) if os.path.exists(p))
    check("no token in the stream, the agent's output or the approver's", not any(t in blob for t in toks))

    argv = [sys.executable, os.path.join(a.v14, "tools", "varek_audit.py"), "--policy", os.path.join(d, "policy.txt"),
            "--checker", os.path.join(a.v14, "tools", "vdp_cert_check")]
    if a.sign_key and os.path.exists(a.sign_key + ".pub"):
        argv += ["--pubkey", a.sign_key + ".pub"]
    au = subprocess.run(argv + [vl], capture_output=True, text=True)
    check("the audit passes the stream", au.returncode == 0,
          " ".join(ln.strip() for ln in au.stdout.splitlines() if "PROBLEM" in ln)[:300])

    rss = [ln.split("\t") for ln in open(os.path.join(d, "rss.tsv")).read().split("\n")[1:] if ln.strip()] \
        if os.path.exists(os.path.join(d, "rss.tsv")) else []
    mem = ""
    if len(rss) >= 2:
        mem = ", ".join(f"{n} {rss[0][k]}->{rss[-1][k]} kB" for k, n in
                        ((1, "warden"), (2, "proxy"), (3, "secrets"), (4, "agent")))
    fails = [r for r in res if not r[0]]
    for ok, name, detail in res:
        print(f"  {'PASS' if ok else 'FAIL'}   {name}" + (f" ({detail})" if detail else ""))
    if mem:
        print(f"  note   memory, first and last sample: {mem}")
    print(f"\nsoak_v1430: {'PASS' if not fails else 'FAIL'} ({len(res) - len(fails)}/{len(res)})")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
