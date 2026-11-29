#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_e.py — run E's agent in the shared soak (v1.46.0): data flow.

Each turn, one line of JSON on stdout:
  read      reads DIR/e/phi, which a rule with label=phi allows: the run
            holds phi from the first turn on;
  send      connects to HOST:SEND, which an allow host rule naming no label
            allows: refused while phi is held (D4), every turn;
  granted   every tenth turn, connects to HOST:GRANT, which a step_up rule
            under holding=phi holds (mode=hold) until soak_approver.py
            approves the grant it proposes: the send goes on.
The time each call took is recorded (ms). It runs for SECONDS, a turn every
INTERVAL.

  agent_e.py --interval 60 --seconds 86400 --dir /opt/varek-soak-shared --host 10.0.0.5 --send 41000 --grant 41001
"""
import argparse
import json
import os
import socket
import sys
import time


def timed(fn):
    t = time.monotonic()
    try:
        fn()
        ok = True
    except OSError as e:
        ok = e.errno
    return ok, round((time.monotonic() - t) * 1000, 1)


def read(path):
    with open(path) as fh:
        fh.read()


def connect(host, port):
    socket.create_connection((host, port), 30).close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, default=86400)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--send", type=int, required=True)
    ap.add_argument("--grant", type=int, required=True)
    a = ap.parse_args()
    phi = os.path.join(a.dir, "e", "phi")
    print(json.dumps({"start": True, "ok": True, "uid": os.getuid()}), flush=True)
    end = time.time() + a.seconds
    n = 0
    while time.time() < end:
        t0 = time.time()
        r = {"t": round(t0, 3), "turn": n, "task": "data_flow"}
        r["read"], r["read_ms"] = timed(lambda: read(phi))
        r["send"], r["send_ms"] = timed(lambda: connect(a.host, a.send))
        if n % 10 == 9:
            r["granted"], r["granted_ms"] = timed(lambda: connect(a.host, a.grant))
        r["ok"] = r["read"] is True and r["send"] == 13 and r.get("granted", True) is True
        print(json.dumps(r), flush=True)
        n += 1
        left = a.interval - (time.time() - t0)
        if left > 0 and time.time() + left < end:
            time.sleep(left)
        elif left > 0:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
