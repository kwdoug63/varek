#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""agent_f.py — run F's agent in the shared soak (v1.47.0): approvals from an
identity provider, through the approval relay.

Each turn, one line of JSON on stdout:
  held    reads DIR/f/held, which a step_up rule (approvers=idp:leads,
          mode=hold, notify= to the relay) holds until soak_relay_approver.py
          presses Approve on the relay's Slack card and signs in at the IdP;
  denied  every tenth turn, reads DIR/f/denied, held by a rule of its own,
          whose card the approver presses Deny on: refused.
The time each read took is recorded (ms). It runs for SECONDS, a turn every
INTERVAL.

  agent_f.py --interval 60 --seconds 86400 --dir /opt/varek-soak-shared
"""
import argparse
import json
import os
import sys
import time


def read(path):
    t = time.monotonic()
    try:
        with open(path) as fh:
            fh.read()
        ok = True
    except OSError as e:
        ok = e.errno
    return ok, round((time.monotonic() - t) * 1000, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=60)
    ap.add_argument("--seconds", type=float, default=86400)
    ap.add_argument("--dir", required=True)
    a = ap.parse_args()
    d = os.path.join(a.dir, "f")
    print(json.dumps({"start": True, "ok": True, "uid": os.getuid()}), flush=True)
    end = time.time() + a.seconds
    n = 0
    while time.time() < end:
        t0 = time.time()
        r = {"t": round(t0, 3), "turn": n, "task": "relay"}
        r["held"], r["held_ms"] = read(os.path.join(d, "held"))
        if n % 10 == 9:
            r["denied"], r["denied_ms"] = read(os.path.join(d, "denied"))
        r["ok"] = r["held"] is True and r.get("denied", 13) == 13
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
