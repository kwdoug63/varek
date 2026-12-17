#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1550_audit.py — test_v1550.sh section 8: `varek_audit` on a hook run's
stream (docs/security/v1.55-claude-enterprise.md, D9, step 3). It audits
the streams sections 2 to 7 wrote (by the Warden's --decide-hooks, through
the front or its socket), then forged copies of them: each edited as
someone holding the log would edit it, the hash chain made to agree again
(tests/log_rechain.py), so only the audit's reading of the records, or the
signatures under a pinned key, can stop it.

    v1550_audit.py HOOKS_DIR FRONT_DIR WORKDIR [WARDEN]
      HOOKS_DIR: tests/v1550_hooks.py's WORKDIR; FRONT_DIR: tests/v1550_front.py's

With WARDEN, and libfaketime installed, it also runs a Warden whose clock
crosses UTC midnight, and audits the two segments its stream is written in.
"""
import glob
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time

HOOKS, FRONT, OUT = (os.path.abspath(x) for x in sys.argv[1:4])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT = os.path.join(HERE, "tools", "varek_audit.py")
CERT = os.path.join(HERE, "tools", "vdp_cert_check")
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
    rs = recs(src)
    out = edit(rs)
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


def stream(dirname):
    s = sorted(glob.glob(os.path.join(FRONT, dirname, "hooks.*.jsonl")))
    return s[0] if s else None


print("== 8. the audit ==")
# the streams as the Warden wrote them
P = {k: os.path.join(HOOKS, k + ".txt") for k in ("frames", "map", "grants", "dry")}
S = {k: os.path.join(HOOKS, k + ".jsonl") for k in P}
rc, o = audit(P["frames"], S["frames"])
check("a hook run's stream passes: frames of one to four calls, another organization's, files, unknown and "
      "unreadable types, over 64 calls and 64 MiB, a deadline passed, prompts counted, the retry recorded once",
      rc == 0 and "hooks, complete" in o and "varek_audit: PASS" in o, o)
check("... each allowed call's certificate re-checked, each refusal asked of the policy again",
      "70 certificates re-checked" in o and "refusals asked of the policy again" in o, o)
rc, o = audit(P["map"], S["map"])
check("the mapping's stream passes: each call on the address its tool_info gives (D2, D3), read again from it; "
      "arguments carried as the policy names", rc == 0 and "MCP arguments:" in o, o)
rc, o = audit(P["grants"], S["grants"])
check("the grants' stream passes: proposals, approvals, a grant used once by an allowed frame, none by a denied one",
      rc == 0 and "varek_audit: PASS" in o, o)
rc, o = audit(P["dry"], S["dry"])
check("a dry run's stream: verified, not enforced (exit 3), its refusals let through counted",
      rc == 3 and "VERIFIED: DRY RUN, NOT ENFORCED (2 call(s)" in o, o)
signed = sorted(glob.glob(os.path.join(HOOKS, "streams", "hooks.*.jsonl")))
pub = os.path.join(HOOKS, "hooks.key.pub")
if signed and os.path.exists(pub):
    rc, o = audit(P["dry"], signed[0], pubkey=pub)
    check("a signed stream (--sign-key), under the pinned key: integrity signed, PASS",
          rc == 0 and "integrity: signed\n" in o, o)
fp = os.path.join(FRONT, "front.txt")
for d, want in (("f.streams", 0), ("d.streams", 3)):
    s = stream(d)
    rc, o = audit(fp, s) if s else (None, f"no stream in {d}")
    check(f"the front's run {'(enforcing)' if want == 0 else '(dry run)'} passes, its prompts and connection tests "
          f"counted", rc == want, o)


# the OCSF export (v1.31; D9): each call an API Activity event, with who asked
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
    return (r.returncode, v.returncode, w.returncode, r.stderr + v.stdout + v.stderr + w.stdout + w.stderr,
            [json.loads(x) for x in lines(ev) if x.startswith("{")])


for name in ("map", "dry"):
    erc, vrc, wrc, eo, evs = ocsf(name)
    calls = [r for r in recs(S[name]) if r.get("hook") == "claude" and "decision_final" in r]
    frames = [r for r in recs(S[name]) if r.get("event") == "hook_frame"]
    api = [e for e in evs if e.get("class_uid") == 6003]
    fev = [e for e in evs if e.get("unmapped", {}).get("varek", {}).get("event") == "hook_frame"]
    by = {e["unmapped"]["varek"]["record"].get("seq"): e for e in api}
    good = erc == 0 and vrc == 0 and wrc == 0 and len(api) == len(calls) and len(fev) == len(frames)
    why = []
    for r in calls:
        e = by.get(r["seq"]) or {}
        user = (e.get("actor") or {}).get("user") or {}
        ok = (e.get("api", {}).get("operation") == "tools/call"
              and e.get("resources") == [{"name": r.get("hook_tool_name"), "type": "tool"}]
              and "process" not in e.get("actor", {})
              and e.get("api", {}).get("request", {}).get("uid") == f"{r['hook_request_id']}#{r['hook_call']}"
              and (not r.get("hook_actor_email") or user.get("email_addr") == r["hook_actor_email"])
              and e.get("action") == ("Allowed" if r["decision_final"] == "ALLOW" else "Denied")
              and (r["decision_final"] == "ALLOW" or name != "dry" or e.get("disposition") == "Detected"))
        if not ok:
            good = False
            why.append(json.dumps(e)[:600])
    for e, r in zip(fev, frames):
        allow = r.get("rule") == "hook_allowed"
        if e.get("action") != ("Allowed" if allow else "Denied") or \
                (not allow and e.get("disposition") != ("Detected" if name == "dry" else "Blocked")):
            good = False
            why.append(json.dumps(e)[:600])
    if name == "map":
        check("the OCSF export: each call an API Activity event, tools/call of the tool named, at its address, the "
              "person the platform names as its actor (not a process); each frame's answer an event; valid OCSF "
              "1.9.0, and --verify finds them the stream's", good, eo + "\n".join(why))
    else:
        check("... a dry run's: its refusals, and the frame refused, detected and not blocked", good,
              eo + "\n".join(why))



# D9: the stream goes on in a new segment each UTC day. A Warden whose clock
# (libfaketime) starts two seconds before midnight, asked once before it and
# once after
def day_turn(warden):
    lib = ([x for x in glob.glob("/usr/lib/*/faketime/libfaketime.so.1") + glob.glob("/usr/lib/faketime/libfaketime.so.1")
            if os.path.isfile(x)] or [None])[0]
    kg = os.path.join(HERE, "tools", "varek_keygen")
    if not lib or not os.access(kg, os.X_OK):
        return None
    d = os.path.join(OUT, "day")
    sd = os.path.join(d, "streams")
    subprocess.run(["rm", "-rf", d])
    os.makedirs(sd)
    t = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
    pol_ = os.path.join(d, "day.txt")
    with open(pol_, "w") as f:
        f.write(f"require warden 1.55\nhook claude tenant={t}\n"
                "allow mcp https://platform.hooks.invalid/ tools/call web_search\n")
    key = os.path.join(d, "day.key")
    subprocess.run([kg, key], check=True, capture_output=True)
    sock = os.path.join(d, "day.sock")
    env = dict(os.environ, LD_PRELOAD=lib, FAKETIME="@2026-12-17 23:59:58", FAKETIME_DONT_RESET="1")
    p = subprocess.Popen([warden, pol_, "--decide-hooks", sock, "--hooks-streams", sd, "--sign-key", key,
                          "--checkpoint-every", "2"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=open(os.path.join(d, "err"), "w"))
    answers = []
    try:
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        for i in range(4):
            if i == 2:
                time.sleep(2.5)                         # past midnight
            b = json.dumps({"type": "tool_call", "tenant_id": t, "request_id": f"day{i}",
                            "actor": {"type": "user", "id": "user_01"}, "session_id": "s", "model": "m",
                            "messages": [{"role": "assistant", "content": [
                                {"type": "tool_use", "id": "c1", "tool_name": "web_search", "input": {},
                                 "tool_info": {"type": "platform"}}]}]}).encode()
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(10)
            try:
                s.connect(sock)
                s.sendall(struct.pack("<IIQQ", 0x314B4857, 0, len(b), 0) + b)
                h = s.recv(4)
                m = struct.unpack("<I", h)[0]
                a = b""
                while len(a) < m:
                    c = s.recv(m - len(a))
                    if not c:
                        break
                    a += c
                answers.append(json.loads(a).get("action"))
            except (OSError, ValueError, struct.error):
                answers.append(None)
            finally:
                s.close()
    finally:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    segs = sorted(glob.glob(os.path.join(sd, "hooks.*.jsonl*")), key=lambda x: (len(x), x))
    return pol_, key + ".pub", segs, answers


if len(sys.argv) > 4:
    r = day_turn(os.path.abspath(sys.argv[4]))
    if r is None:
        print("  SKIP   D9: a run past UTC midnight goes on in a second segment (libfaketime or varek_keygen missing)")
    else:
        dp, dpub, segs, answers = r
        first = recs(segs[1])[0] if len(segs) == 2 else {}
        rc, o = audit(dp, *segs, pubkey=dpub) if len(segs) == 2 else (None, f"segments: {segs}")
        rc1, o1 = audit(dp, segs[1]) if len(segs) == 2 else (None, "")
        check("D9: a run past UTC midnight goes on in a second segment (NAME.jsonl.2), beginning with a checkpoint "
              "that names it and the chain value the first ended on; the audit passes the two, signed, under the "
              "pinned key, and refuses the second alone",
              answers == ["allow"] * 4 and first.get("event") == "checkpoint" and first.get("segment") == 2 and
              first.get("prev_chain") == recs(segs[0])[-1].get("chain") and rc == 0 and
              "integrity: signed" in o and "4 call records in 4 frames" in o and rc1 == 1 and
              "segment 2 does not begin" in o1, f"{answers} {segs} {first} {o} {o1}")

# forgeries
pol = P["grants"]
src = S["grants"]


def f_answer(rs):
    for r in rs:
        if r.get("event") == "hook_frame" and r.get("answer") == "deny" and r.get("decisions"):
            r["answer"] = "allow"
            r.pop("deny_reason", None)
            r.pop("reference_id", None)
            r["rule"] = "hook_allowed"
            break
    return rs


rc, o = audit(pol, forge(src, "answer", f_answer))
check("forged: a frame's answer changed from deny to allow: refused (its calls call for deny)",
      rc == 1 and "but its calls call for deny" in o, o)


def f_removed(rs):
    fr = next(r for r in rs if r.get("event") == "hook_frame" and len(r.get("decisions") or []) >= 2)
    gone = fr["decisions"][-1]
    out = []
    for r in rs:
        if r.get("seq") == gone and "decision_final" in r:
            continue
        if isinstance(r.get("seq"), int) and "decision_final" in r and r["seq"] > gone:
            r["seq"] -= 1
        if r.get("event") == "run_end":
            r["records"] -= 1
        if r.get("event") == "hook_frame" and r is not fr:
            r["decisions"] = [d - 1 if d > gone else d for d in r["decisions"]]
        out.append(r)
    return out


rc, o = audit(pol, forge(src, "removed", f_removed))
check("forged: a call's record removed (later seqs and run_end made to agree): refused (its frame lists it)",
      rc == 1 and "but the stream holds" in o, o)


def f_twice(rs):
    frs = [r for r in rs if r.get("event") == "hook_frame" and isinstance(r.get("request_id"), str)]
    old, new = frs[0]["request_id"], frs[-1]["request_id"]
    for r in rs:
        if r.get("event") == "hook_frame" and r.get("request_id") == new:
            r["request_id"] = old
        if r.get("hook_request_id") == new:
            r["hook_request_id"] = old
    return rs


rc, o = audit(pol, forge(src, "twice", f_twice))
check("forged: a webhook-id given to a second frame (decided twice): refused (D7)",
      rc == 1 and "decided a second time" in o, o)


def f_grant(rs):
    used = next(r for r in rs if r.get("cert_grant_use"))
    for r in rs:
        if r.get("rule") == "hook_frame" and "decision_final" in r:
            for k in ("cert_rule", "cert_witness", "cert_grant", "cert_grant_rule", "cert_grant_witness",
                      "cert_grant_use", "cert_grant_count", "check"):
                r[k] = used[k]
            r.update({"decision_final": "ALLOW", "rule": "mcp_allowed", "kernel_verdict": "ALLOW", "errno": 0})
            r.pop("hook_why", None)
            break
    return rs


rc, o = audit(pol, forge(src, "grant", f_grant))
check("forged: a denied frame's call recorded as allowed under the grant (the grant spent by a denied frame): "
      "refused (D6)", rc == 1 and "refused, but call(s) in it recorded as allowed" in o, o)


def f_origin(rs):
    for r in rs:
        if r.get("hook_verified_origin") is True and r.get("decision_final") == "ALLOW":
            r["hook_origin"] = "https://other.example.com"
            break
    return rs


rc, o = audit(P["map"], forge(S["map"], "origin", f_origin))
check("forged: an allowed connector call's origin changed (what Claude asked for rewritten): refused, its "
      "address read again from its tool_info", rc == 1 and "its tool_info's address" in o, o)


def f_dry(rs):
    for r in rs:
        if r.get("decision_final") == "DENY" and r.get("rule") == "default_deny_unknown":
            r["enforced"] = False
            break
    return rs


rc, o = audit(pol, forge(src, "dry", f_dry))
check("forged: a refusal in a run that enforces marked as let through: refused",
      rc == 1 and "in a run that enforces, marked enforced False" in o, o)


def f_tenant(rs):
    for r in rs:
        if r.get("event") == "run_start":
            r["tenant"] = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    return rs


rc, o = audit(pol, forge(src, "tenant", f_tenant))
check("forged: run_start naming another organization: refused (not the policy's tenant, D4)",
      rc == 1 and "is not the policy's" in o, o)


def f_actor(rs):
    for r in rs:
        if "decision_final" in r and "hook_actor_email" in r:
            r["hook_actor_email"] = "someone.else@example.com"
            break
    return rs


if signed and os.path.exists(pub):
    fs = forge(signed[0], "signed", f_actor)
    rc, o = audit(P["dry"], fs)
    check("forged: who asked (a call's actor) changed and re-chained, a change no record's reading shows: refused "
          "by the signatures the editor could not make again", rc == 1 and "signature does not verify" in o, o)
    try:
        import cryptography  # noqa: F401
        key = os.path.join(OUT, "other.key")
        if not os.path.exists(key):
            subprocess.run([os.path.join(HERE, "tools", "varek_keygen"), key], check=True, capture_output=True)
        rs_ = os.path.join(OUT, "resigned.jsonl")
        with open(rs_, "w") as f:
            subprocess.run([sys.executable, os.path.join(HERE, "tests", "log_rechain.py"), "--resign", key,
                            os.path.join(OUT, "signed.jsonl")], stdout=f, check=True, cwd=os.path.join(HERE, "tests"))
        rc0, o0 = audit(P["dry"], rs_)
        rc, o = audit(P["dry"], rs_, pubkey=pub)
        check("... signed again with the editor's own key: passes only as 'key not pinned'; under the pinned key, "
              "refused", rc0 == 0 and "key not pinned" in o0 and rc == 1, o0 + o)
    except ImportError:
        print("  SKIP   ... signed again with the editor's own key (Python's cryptography package not installed)")
print(f"v1550_audit: {n} checks, {'FAILED' if failed else 'all passed'}")
sys.exit(1 if failed else 0)
