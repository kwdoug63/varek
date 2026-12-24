#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1580_twin.py: an approval goes to the held call it was given for, though
an identical call arrives with it (v1.58,
docs/security/v1.58-gemini-enterprise.md, D12), as test_v1580.sh runs it:

    v1580_twin.py WARDEN CERT DIR

Under a single_use, mode=hold line, a reader's read of a file is held. The
Warden is stopped (SIGSTOP); the read's approval is sent, and a second reader
makes the same read; the Warden goes on (SIGCONT), and finds both waiting.
The first read must be allowed. The second is held, with a proposal of its
own, and allowed by its own approval. Until v1.58 the second took the first
one's grant, and the first was refused. Three rounds, then the audit. Prints
what happened; exit 0, or 1 with the reasons."""
import json
import os
import signal
import socket
import subprocess
import sys
import time

WARDEN, CERT, D = sys.argv[1:4]
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.makedirs(D, exist_ok=True)
os.chmod(D, 0o755)
ROUNDS = 3
data, agent, pol, log = (os.path.join(D, x) for x in ("one.csv", "agent.sh", "p.txt", "w.log"))
with open(data, "w") as f:
    f.write("row\n")
# each reader waits for a line on its own pipe, by builtins alone, so that its next call is the read of the file
with open(agent, "w") as f:
    f.write('rd() { read -r _ <&"$1"; if read -r x < "$3"; then echo "$2 ok"; else echo "$2 no"; fi; }\n')
    for r in range(ROUNDS):
        f.write(f'rd $1 first{r} "{data}" & rd $2 second{r} "{data}" & wait\n')
for x in (data, agent):
    os.chmod(x, 0o755)
with open(pol, "w") as f:
    f.write("require warden 1.51\nallow path /usr/ readonly\nallow path /lib readonly\nallow path /lib64 readonly\n"
            f"allow path /etc/ readonly\nallow path {agent} readonly\n"
            f"step_up path {data} timeout=60 single_use mode=hold\n")


def connect(text):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sock)
    s.sendall(text.encode())
    s.shutdown(socket.SHUT_WR)
    return s


def answer(s):
    out = b""
    while b := s.recv(65536):
        out += b
    s.close()
    return out.decode()


def until(what, f, t=20):
    end = time.time() + t
    while time.time() < end:
        v = f()
        if v:
            return v
        if w.poll() is not None:
            break
        time.sleep(0.01)
    raise RuntimeError(f"no {what} (the Warden {'runs' if w.poll() is None else 'has ended'})")


def find_sock():
    with open(log) as f:
        for ln in f:
            if "/run/varek-approve/" in ln:
                p = ln[ln.find("/run/varek-approve/"):].split(".sock")[0] + ".sock"
                if os.path.exists(p):
                    return p
    return None


def proposal():
    for ln in answer(connect("pending")).splitlines():
        if ln.startswith("{"):
            p = json.loads(ln)
            if "proposal" in p and p["id"] not in seen:
                seen.add(p["id"])
                return p
    return None


def opening():
    """how many of the agent's processes wait in an open: their notifications are with the Warden"""
    k = 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/cmdline") as f:
                if agent not in f.read().split("\0"):
                    continue
            with open(f"/proc/{pid}/syscall") as f:
                k += f.read().split()[0] in ("257", "56")      # openat: x86_64, arm64
        except OSError:
            continue
    return k


def stopped():
    with open(f"/proc/{w.pid}/stat") as f:
        return f.read().rsplit(")", 1)[1].split()[0] == "T"


why, seen = [], set()
pipes = [os.pipe(), os.pipe()]
lf, of = open(log, "w"), open(log + ".out", "w")
w = subprocess.Popen([WARDEN, pol, "--", "/bin/bash", agent, str(pipes[0][0]), str(pipes[1][0])], stdout=of, stderr=lf,
                     pass_fds=(pipes[0][0], pipes[1][0]))
try:
    sock = until("approvers' socket", find_sock)
    for r in range(ROUNDS):
        os.write(pipes[0][1], b"go\n")
        p1 = until(f"proposal for read {r}", proposal)
        w.send_signal(signal.SIGSTOP)
        until("stop", stopped)                 # or the approval alone could end its poll first
        a1 = connect(f"approve {p1['id']}\n{p1['proposal']}")
        os.write(pipes[1][1], b"go\n")
        until("second read", lambda: opening() >= 2, 10)
        w.send_signal(signal.SIGCONT)
        got = answer(a1).strip()
        if not got.startswith("approved"):
            why.append(f"round {r}: the first approval: {got}")
        p2 = until(f"proposal for the second read {r}", proposal, 5)
        got = answer(connect(f"approve {p2['id']}\n{p2['proposal']}")).strip()
        if not got.startswith("approved"):
            why.append(f"round {r}: the second approval: {got}")
    w.wait(20)
except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
    why.append(f"{type(e).__name__}: {e}")
finally:
    if w.poll() is None:
        w.send_signal(signal.SIGCONT)
        w.send_signal(signal.SIGTERM)
        try:
            w.wait(20)
        except subprocess.TimeoutExpired:
            w.kill()
            w.wait()
with open(log + ".out") as f:
    out = f.read().split("\n")
ok = [x for r in range(ROUNDS) for x in (f"first{r}", f"second{r}") if f"{x} ok" in out]
if len(ok) != 2 * ROUNDS:
    why.append(f"reads: {' '.join(sorted(x for x in out if x))}")
with open(log) as f:
    recs = [json.loads(ln) for ln in f if ln.startswith("{")]
lost = [r for r in recs if "then decided again" in r.get("step_up_why", "")]
if lost:
    why.append(f"{len(lost)} held and approved, then refused: {lost[0]['step_up_why']}")
au = subprocess.run([sys.executable, os.path.join(HERE, "tools/varek_audit.py"), "--policy", pol, "--checker", CERT, log],
                    capture_output=True, text=True)
if au.returncode != 0:
    why.append("the audit: " + next((x for x in au.stdout.splitlines() if "PROBLEM" in x), au.stderr[-300:])[:300])
print(f"{len(seen)} proposals, {len(ok)} of {2 * ROUNDS} reads allowed, "
      f"{sum(r.get('event') == 'grant' for r in recs)} grants, the audit {'passes' if au.returncode == 0 else 'fails'}")
for x in why:
    print("  " + x)
sys.exit(1 if why else 0)
