#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1580_single_use.py: a call under a single_use line, proposed, approved,
made and asked for again within one second (v1.58 step 1,
docs/security/v1.58-gemini-enterprise.md, D12), as test_v1580.sh runs it:

    v1580_single_use.py WARDEN CERT DIR grant|hold

An agent under WARDEN reads one file again and again (grant: each refused
read proposes its grant; hold: pairs of reads held at once), and an approver
answers each proposal at once with the proposal's own text. Every approval
must be taken, each must allow one read, and the audit must pass. Until
v1.58 a second proposal within the same second had the first one's text and
was refused. Reading each grant borrows 3 MB, which must go back to the
kernel (step 4): the Warden's heap may hold no more than 2 MB. Prints what happened; exit 0, or 1 with the reasons."""
import glob
import json
import os
import signal
import socket
import subprocess
import sys
import time

WARDEN, CERT, D, MODE = sys.argv[1:5]
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.makedirs(D, exist_ok=True)
os.chmod(D, 0o755)
N = 24
data, agent, pol, log = (os.path.join(D, x) for x in ("one.csv", "agent.sh", "p.txt", "w.log"))
with open(data, "w") as f:
    f.write("row\n")
with open(agent, "w") as f:
    if MODE == "grant":
        f.write(f'n=0; while [ $n -lt {N} ]; do if read -r x < "{data}"; then echo ok; n=$((n + 1)); fi; done\n')
    else:
        f.write(f'for i in $(seq {N // 2}); do for j in 1 2; do ( if read -r x < "{data}"; then echo ok; '
                'else echo no; fi ) & done; wait; done\n')
for x in (data, agent):
    os.chmod(x, 0o755)
with open(pol, "w") as f:
    f.write("require warden 1.51\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\n"
            f"allow path /etc/ readonly\nallow path {agent} readonly\nallow exec /usr/bin/seq\n"
            f"step_up path {data} timeout=60 single_use mode={MODE}\n")


def ask(path, text):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(path)
    s.sendall(text.encode())
    s.shutdown(socket.SHUT_WR)
    out = b""
    while b := s.recv(65536):
        out += b
    s.close()
    return out.decode()


with open(log, "w") as lf, open(log + ".out", "w") as of:
    w = subprocess.Popen([WARDEN, pol, "--", "/bin/bash", agent], stdout=of, stderr=lf)
answers, texts, seen, sock, errs = [], [], set(), None, []


def heap():
    """the Warden's heap, resident, kB (None once it has ended)"""
    try:
        with open(f"/proc/{w.pid}/smaps") as f:
            it = iter(f)
            for l in it:
                if l.rstrip().endswith("[heap]"):
                    return next(int(x.split()[1]) for x in it if x.startswith("Rss:"))
    except (OSError, StopIteration):
        pass
    return None


mem = []
end = time.time() + 45
try:
    while w.poll() is None and time.time() < end:
        if sock is None:
            with open(log) as f:
                sock = next((x for l in f for x in [l[l.find("/run/varek-approve/"):].split(".sock")[0] + ".sock"]
                             if "/run/varek-approve/" in l and os.path.exists(x)), None)
            time.sleep(0.02)
            continue
        try:
            ps = [json.loads(l) for l in ask(sock, "pending").splitlines() if l.startswith("{")]
            new = [p for p in ps if p.get("id") and "proposal" in p and p["id"] not in seen]
            for p in new:
                seen.add(p["id"])
                texts.append(p["proposal"])
                answers.append(ask(sock, f"approve {p['id']}\n{p['proposal']}").strip())
                mem.append(heap())
        except OSError as e:                             # the run has ended, or why the approver could not ask
            errs.append(f"{type(e).__name__}: {e}")
        if any(a.startswith("refused") for a in answers) and MODE == "grant":
            break                                        # the agent would try until the proposal timed out
        time.sleep(0.005)
finally:
    ended = w.poll()
    if ended is None:
        w.send_signal(signal.SIGTERM)
    try:
        w.wait(20)
    except subprocess.TimeoutExpired:
        w.kill()
        w.wait()
with open(log + ".out") as f:
    ok = f.read().split().count("ok")
bad = [a for a in answers if not a.startswith("approved")]
until = [t.split("\nuntil ")[1].strip() for t in texts]
with open(log) as f:
    recs = [json.loads(l) for l in f if l.startswith("{")]
t0 = [r["timestamp_ns"] // 10**9 for r in recs if r.get("event") == "step_up"]
same = len(t0) - len(set(t0))
au = subprocess.run([sys.executable, os.path.join(HERE, "tools/varek_audit.py"), "--policy", pol, "--checker", CERT, log],
                    capture_output=True, text=True)
why = []
if bad:
    why.append(f"{len(bad)} of {len(answers)} approvals refused: {bad[0][:200]}")
if not bad and (ok != N or len(answers) != N):
    why.append(f"{ok} reads and {len(answers)} approvals, not {N} ({len(seen)} proposals seen; the run "
               + ("was still going after 45 s" if ended is None else f"ended, exit {ended}") + f"; {errs[:3]})")
if len(set(texts)) != len(texts):
    why.append(f"{len(texts) - len(set(texts))} proposals had another's text")
if not same:
    why.append("no two proposals fell within one second, so nothing was tested")
mem = [x for x in mem if x]
if not mem or max(mem) > 2048:
    why.append(f"the Warden's heap: at most 2,048 kB allowed, samples {mem}")
if au.returncode != 0:
    why.append("the audit: " + next((l for l in au.stdout.splitlines() if "PROBLEM" in l), au.stderr[-300:])[:300])
print(f"{len(answers)} proposals ({same} within a second of another), {len(answers) - len(bad)} approved, {ok} reads "
      f"allowed, the Warden's heap at most {max(mem, default=None)} kB, untils {until[0] if until else '-'} to {until[-1] if until else '-'}")
for x in why:
    print("  " + x)
sys.exit(1 if why else 0)
